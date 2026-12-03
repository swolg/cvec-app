use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use deno_semver::npm::parse_npm_version;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{CatalogedVersions, ScanInputs};
use super::javascript::Projects;
use crate::core::models::{CoveredPackage, DependencyCoverageStatus, SourceSnapshot};
use crate::Error;

const MAX_BUILD_GRAPH_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BUILD_TARGETS: usize = 500;
pub(super) const IMPORTED_SOURCE: &str = "Imported build graph";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BuildGraph {
    version: u32,
    pub(crate) revision: String,
    inputs: BTreeMap<PathBuf, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    expected_targets: Vec<ExpectedBuildTargets>,
    targets: Vec<BuildGraphTarget>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedBuildTargets {
    project: PathBuf,
    ecosystem: String,
    targets: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BuildGraphTarget {
    project: PathBuf,
    ecosystem: String,
    target: String,
    roots: Vec<String>,
    packages: Vec<BuildGraphPackage>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BuildGraphPackage {
    id: String,
    purl: String,
    dependencies: Vec<String>,
}

fn invalid_graph() -> Error {
    Error::App(
        "The build graph has an invalid schema, input digest, or package relationship.".into(),
    )
}

impl BuildGraph {
    pub(crate) fn read(path: &Path) -> Result<Self, Error> {
        #[cfg(unix)]
        let file = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?
        .into();
        #[cfg(not(unix))]
        let file = std::fs::File::open(path)?;
        let text = crate::core::secure_fs::read_regular_text(file, MAX_BUILD_GRAPH_BYTES)?;
        Self::parse(&text)
    }

    pub(crate) fn parse(json: &str) -> Result<Self, Error> {
        let graph: Self = serde_json::from_str(json).map_err(|_| invalid_graph())?;
        if graph.version != 1
            || !matches!(graph.revision.len(), 40 | 64)
            || !hex(&graph.revision)
            || graph.inputs.len() > 10_000
            || graph.targets.is_empty()
            || graph.targets.len() > MAX_BUILD_TARGETS
            || graph.expected_targets.len() > MAX_BUILD_TARGETS
            || graph
                .inputs
                .iter()
                .any(|(path, digest)| !relative_path(path) || digest.len() != 64 || !hex(digest))
        {
            return Err(invalid_graph());
        }
        let valid_project = |project: &Path, ecosystem: &str| {
            relative_path(project) && graph.inputs.contains_key(project) && label(ecosystem, 32)
        };
        let mut expected_projects = BTreeMap::new();
        let mut expected_count = 0;
        for expected in &graph.expected_targets {
            expected_count += expected.targets.len();
            let mut names = BTreeSet::new();
            if !valid_project(&expected.project, &expected.ecosystem)
                || expected.targets.is_empty()
                || expected_count > MAX_BUILD_TARGETS
                || expected
                    .targets
                    .iter()
                    .any(|name| !label(name, 128) || !names.insert(name))
            {
                return Err(invalid_graph());
            }
            if expected_projects
                .insert((&expected.project, &expected.ecosystem), names)
                .is_some()
            {
                return Err(invalid_graph());
            }
        }
        let mut targets = BTreeSet::new();
        let mut packages = 0;
        for target in &graph.targets {
            packages += target.packages.len();
            if packages > 50_000
                || !valid_project(&target.project, &target.ecosystem)
                || expected_projects
                    .get(&(&target.project, &target.ecosystem))
                    .is_some_and(|expected| !expected.contains(&target.target))
                || !label(&target.target, 128)
                || !targets.insert((&target.project, &target.ecosystem, &target.target))
            {
                return Err(invalid_graph());
            }
            target.validate()?;
        }
        Ok(graph)
    }

    pub(crate) fn matches(&self, source: &SourceSnapshot) -> bool {
        source.dirty == Some(false) && source.revision.as_deref() == Some(self.revision.as_str())
    }

    pub(super) fn input_paths(&self) -> BTreeSet<PathBuf> {
        self.inputs.keys().cloned().collect()
    }

    pub(super) fn apply(
        &self,
        inputs: &ScanInputs,
        javascript: &Projects,
        catalog: &CatalogedVersions,
        audit: &mut CoverageAudit,
        nuget: &mut super::nuget_coverage::NugetResolution,
    ) -> Result<Vec<Value>, Error> {
        let mut projects = self
            .targets
            .iter()
            .map(|target| (&target.project, &target.ecosystem))
            .chain(
                self.expected_targets
                    .iter()
                    .map(|expected| (&expected.project, &expected.ecosystem)),
            );
        if self
            .inputs
            .iter()
            .any(|(path, digest)| !inputs.matches_sha256(path, digest))
            || projects
                .clone()
                .any(|(project, ecosystem)| !audit.has_project(project, ecosystem))
        {
            return Err(Error::App(
                "The imported build graph does not match the scanned project files.".into(),
            ));
        }
        if projects.any(|(project, ecosystem)| {
            ecosystem == "JavaScript"
                && javascript
                    .import_inputs(inputs, project)
                    .is_none_or(|required| {
                        required.iter().any(|path| !self.inputs.contains_key(path))
                    })
        }) {
            return Err(Error::App("The imported JavaScript build graph is missing required project, lockfile, or package manager input evidence.".into()));
        }
        let mut artifacts = BTreeMap::new();
        let mut verified_targets = Vec::new();
        let mut imported_packages = Vec::new();
        let mut nuget_targets =
            BTreeMap::<String, BTreeMap<String, BTreeSet<CoveredPackage>>>::new();
        for target in &self.targets {
            if audit.requires_platform(&target.project, &target.ecosystem, &target.target) {
                return Err(Error::App(format!(
                    "The imported build graph for {} must identify the platform for its {} target.",
                    target.project.display(),
                    target.target
                )));
            }
            let mut packages = BTreeSet::new();
            let mut nuget_packages = BTreeSet::new();
            let mut required_roots = if target.ecosystem == "JavaScript" {
                Projects::import_roots(inputs, &target.project, &target.target)
                    .ok_or_else(invalid_graph)?
            } else {
                BTreeMap::new()
            };
            let lock = javascript
                .resolution(&target.project)
                .map(|r| r.lock.as_path());
            let roots: BTreeSet<_> = target.roots.iter().map(String::as_str).collect();
            for package in &target.packages {
                let purl: PackageUrl<'static> =
                    package.purl.parse().map_err(|_| invalid_graph())?;
                if target.ecosystem == "JavaScript" && purl.ty() != "npm" {
                    return Err(invalid_graph());
                }
                let name = package_name(&purl);
                let version = purl.version().ok_or_else(invalid_graph)?;
                if let Some(requirements) = required_roots
                    .get_mut(&name)
                    .filter(|_| roots.contains(package.id.as_str()))
                {
                    let cataloged = lock.is_none_or(|path| {
                        path.ends_with("bun.lockb") || catalog.covers(path, &name, version)
                    });
                    if let Some(pinned) = parse_npm_version(version).ok().filter(|_| cataloged) {
                        requirements.retain(|req| {
                            req.range().is_some_and(|range| !range.satisfies(&pinned))
                        });
                        // A verified graph for this scope can establish a package manager override.
                        if !requirements.is_empty()
                            && audit
                                .project_targets(&target.project, "JavaScript")
                                .any(|row| {
                                    row.target == target.target
                                        && row.status == DependencyCoverageStatus::Verified
                                        && row.source_path.as_deref().map(Path::new) == lock
                                        && row
                                            .packages
                                            .iter()
                                            .any(|pin| pin.name == name && pin.version == version)
                                })
                        {
                            requirements.clear();
                        }
                    }
                    if requirements.is_empty() {
                        required_roots.remove(&name);
                    }
                }
                let kind = artifact_kind(purl.ty()).ok_or_else(invalid_graph)?;
                let id = crate::core::hashing::sha256_hex(
                    format!("cvec-build-graph\0{}\0{}", target.project.display(), purl).as_bytes(),
                );
                let location = format!("/{}", target.project.display());
                imported_packages.push((id.clone(), target));
                let pin = CoveredPackage {
                    name: name.clone(),
                    version: version.into(),
                };
                if target.ecosystem == "NuGet" && purl.ty() == "nuget" {
                    nuget_packages.insert(pin.clone());
                }
                packages.insert(pin);
                artifacts.entry(id.clone()).or_insert_with(|| json!({
                    "id": id, "name": name, "version": version, "purl": purl.to_string(), "type": kind,
                    "foundBy": "cvec-build-graph",
                    "locations": [{"path": location, "accessPath": location, "annotations": {"evidence": "primary"}}]
                }));
            }
            if let Some((name, _)) = required_roots.first_key_value() {
                return Err(Error::App(format!("The imported JavaScript build graph for {} ({}) does not include a matching version of its declared {name} dependency at the root.", target.project.display(), target.target)));
            }
            if target.ecosystem == "NuGet" {
                nuget_targets
                    .entry(target.project.to_string_lossy().replace('\\', "/"))
                    .or_default()
                    .insert(target.target.clone(), nuget_packages);
            }
            verified_targets.push((target, packages));
        }
        nuget.validate_imports(&nuget_targets)?;
        for (id, target) in imported_packages {
            audit.record_imported_artifact(&id, &target.project, &target.ecosystem, &target.target);
        }
        for (target, packages) in verified_targets {
            audit.record(
                &target.project,
                &target.ecosystem,
                &target.target,
                TargetEvidence::Verified {
                    source: Path::new(IMPORTED_SOURCE),
                    packages,
                },
            );
        }
        for expected in &self.expected_targets {
            audit.record_expected_targets(
                &expected.project,
                &expected.ecosystem,
                &expected.targets,
            );
        }
        nuget.apply_imports(nuget_targets, audit);
        Ok(artifacts.into_values().collect())
    }
}

impl BuildGraphTarget {
    fn validate(&self) -> Result<(), Error> {
        let mut nodes = BTreeMap::new();
        let mut edges = self.roots.len();
        for package in &self.packages {
            edges += package.dependencies.len();
            let purl: PackageUrl<'static> = package.purl.parse().map_err(|_| invalid_graph())?;
            if !label(&package.id, 256)
                || !label(&package.purl, 1024)
                || purl.version().is_none()
                || artifact_kind(purl.ty()).is_none()
                || nodes
                    .insert(package.id.as_str(), &package.dependencies)
                    .is_some()
                || edges > 200_000
            {
                return Err(invalid_graph());
            }
        }
        let mut pending = self.roots.iter().map(String::as_str).collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if seen.insert(id) {
                pending.extend(
                    nodes
                        .get(id)
                        .ok_or_else(invalid_graph)?
                        .iter()
                        .map(String::as_str),
                );
            }
        }
        if seen.len() != nodes.len() {
            return Err(invalid_graph());
        }
        Ok(())
    }
}

fn label(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_bytes
        && value.chars().all(|character| !character.is_control())
}

fn hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn relative_path(path: &Path) -> bool {
    label(&path.to_string_lossy(), 1024)
        && !path.to_string_lossy().contains('\\')
        && path.components().all(
            |part| matches!(part, Component::Normal(name) if !name.eq_ignore_ascii_case(".git")),
        )
}

fn artifact_kind(ecosystem: &str) -> Option<&'static str> {
    Some(match ecosystem {
        "npm" => "npm",
        "pypi" => "python",
        "nuget" => "dotnet",
        "maven" => "java-archive",
        "golang" => "go-module",
        "cargo" => "rust-crate",
        "gem" => "gem",
        "composer" => "php-composer",
        "hex" => "hex",
        "pub" => "pub",
        "swift" => "swift",
        "cocoapods" => "pod",
        _ => return None,
    })
}

fn package_name(purl: &PackageUrl<'_>) -> String {
    if matches!(purl.ty(), "golang" | "npm" | "composer") {
        return purl.namespace().map_or_else(
            || purl.name().to_owned(),
            |namespace| format!("{namespace}/{}", purl.name()),
        );
    }
    purl.name().to_owned()
}
