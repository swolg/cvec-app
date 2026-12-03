use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::inputs::ScanInputs;
use crate::core::models::{
    CoveredPackage, DependencyCoverageReport, DependencyCoverageStatus as Status,
    DependencyTargetCoverage, NormalizedFinding,
};

const MAX_REPORTED_TARGETS: usize = 500;
const MAX_REPORTED_PACKAGES: usize = 5_000;
const MAX_PACKAGES_PER_TARGET: usize = 1_000;
pub(super) type PackageProofs = BTreeMap<String, BTreeSet<CoveredPackage>>;
type TargetKey = (String, String, Option<String>);

#[derive(Default)]
pub(super) struct CoverageAudit {
    targets: BTreeMap<TargetKey, DependencyTargetCoverage>,
    static_sources: Vec<DependencyTargetCoverage>,
    lock_owners: BTreeMap<String, BTreeSet<String>>,
    resolution_warnings: Vec<(TargetKey, String)>,
    // A package can occur in several imported targets of the same project.
    imported_artifacts: BTreeMap<String, (String, BTreeSet<String>)>,
    pub(super) rejected_sources: BTreeSet<PathBuf>,
    proofs: PackageProofs,
    pub(super) verified_requirements: BTreeMap<String, BTreeSet<String>>,
    pub(super) platform_projects: BTreeSet<String>,
    platform_dependent_targets: BTreeSet<TargetKey>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FindingCoverage {
    // None requires a complete project because its earlier targets were unknown.
    pub(super) projects: BTreeMap<String, Option<BTreeSet<String>>>,
    pub(super) unassigned: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) imported_targets: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) javascript_locks: BTreeMap<String, BTreeSet<String>>,
}

impl FindingCoverage {
    pub(super) fn assigned(&self) -> bool {
        !self.projects.is_empty() || !self.imported_targets.is_empty()
    }
}

pub(super) struct CoverageSources<'a> {
    by_path: BTreeMap<&'a str, Vec<&'a DependencyTargetCoverage>>,
    imported_artifacts: &'a BTreeMap<String, (String, BTreeSet<String>)>,
}

fn target_key(project: &Path, ecosystem: &str, target: Option<&str>) -> TargetKey {
    (
        project.to_string_lossy().replace('\\', "/"),
        ecosystem.to_owned(),
        target.map(str::to_owned),
    )
}

fn scope_key(target: &DependencyTargetCoverage) -> String {
    format!("{}\0{}", target.ecosystem, target.target)
}

impl CoverageSources<'_> {
    pub(super) fn record_import(&self, coverage: &mut FindingCoverage, id: Option<&str>) {
        if let Some((project, targets)) = id.and_then(|id| self.imported_artifacts.get(id)) {
            coverage
                .imported_targets
                .entry(project.clone())
                .or_default()
                .extend(targets.iter().cloned());
        } else {
            coverage.unassigned = true;
        }
    }

    pub(super) fn record(
        &self,
        coverage: &mut FindingCoverage,
        finding: &NormalizedFinding,
        path: &str,
    ) {
        let Some(targets) = self.by_path.get(path) else {
            coverage.unassigned = true;
            return;
        };
        let javascript_lock = Path::new(path)
            .file_name()
            .is_some_and(|name| super::javascript::lockfiles().any(|lock| name == lock));
        let record_lock = |coverage: &mut FindingCoverage, target: &DependencyTargetCoverage| {
            if javascript_lock && target.ecosystem == "JavaScript" {
                coverage
                    .javascript_locks
                    .entry(target.project_path.clone())
                    .or_default()
                    .insert(path.to_owned());
            }
        };
        let mut mapped = false;
        for target in targets {
            // A shared source can cover multiple targets. A bounded preview can
            // establish presence, but only a full list can establish absence.
            if target.status != Status::Verified
                || target.packages.len() < target.package_count as usize
                || target.packages.iter().any(|package| {
                    Some(package.version.as_str()) == finding.package_version.as_deref()
                        && match target.ecosystem.as_str() {
                            "NuGet" => package.name.eq_ignore_ascii_case(&finding.package_name),
                            "Python" => super::normalize_python_package_name(&finding.package_name)
                                .is_some_and(|name| name == package.name),
                            _ => package.name == finding.package_name,
                        }
                })
            {
                mapped = true;
                record_lock(coverage, target);
                let scopes = coverage
                    .projects
                    .entry(target.project_path.clone())
                    .or_insert_with(|| Some(BTreeSet::new()));
                if target.status == Status::TargetListUnknown {
                    *scopes = None;
                } else if let Some(scopes) = scopes {
                    scopes.insert(scope_key(target));
                }
            }
        }
        if !mapped {
            // The catalog also includes packages outside the validated graph.
            // Keep their source projects in scope until each is fully verified.
            for target in targets {
                record_lock(coverage, target);
                coverage.projects.insert(target.project_path.clone(), None);
            }
        }
    }
}

pub(super) fn remove_rejected_sources(catalog: &mut Value, rejected: &BTreeSet<PathBuf>) {
    let mut removed = BTreeSet::new();
    if let Some(items) = catalog.get_mut("artifacts").and_then(Value::as_array_mut) {
        items.retain_mut(|item| {
            let Some(locations) = item.get_mut("locations").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = locations.len();
            locations.retain(|location| {
                !["path", "accessPath"].into_iter().any(|field| {
                    location[field].as_str().is_some_and(|path| {
                        rejected.contains(Path::new(path.trim_start_matches('/')))
                    })
                })
            });
            let discard = before != locations.len()
                && locations.iter().all(|location| {
                    location["annotations"]["evidence"].as_str() == Some("supporting")
                });
            if discard {
                if let Some(id) = item["id"].as_str() {
                    removed.insert(id.to_owned());
                }
            }
            !discard
        });
    }
    if let Some(edges) = catalog
        .get_mut("artifactRelationships")
        .and_then(Value::as_array_mut)
    {
        edges.retain(|edge| {
            !["parent", "child"]
                .into_iter()
                .any(|key| edge[key].as_str().is_some_and(|id| removed.contains(id)))
        });
    }
}

#[derive(Clone)]
pub(super) enum TargetEvidence<'a> {
    Verified {
        source: &'a Path,
        packages: BTreeSet<CoveredPackage>,
    },
    Missing(&'a str),
    Conflicting(&'a Path, &'a str),
    Unverified(Option<&'a Path>, &'a str),
}

impl CoverageAudit {
    pub(super) fn record_platform_target(&mut self, project: &Path, target: &str, local: bool) {
        let key = target_key(project, "JavaScript", Some(target));
        if local {
            self.platform_projects.insert(key.0.clone());
        }
        self.platform_dependent_targets.insert(key);
    }

    pub(super) fn requires_platform(&self, project: &Path, ecosystem: &str, target: &str) -> bool {
        self.platform_dependent_targets
            .contains(&target_key(project, ecosystem, Some(target)))
    }

    pub(super) fn associate_lock(&mut self, project: &Path, lock: &Path) {
        self.lock_owners
            .entry(project.to_string_lossy().replace('\\', "/"))
            .or_default()
            .insert(lock.to_string_lossy().replace('\\', "/"));
    }

    pub(super) fn record(
        &mut self,
        project: &Path,
        ecosystem: &str,
        target: &str,
        evidence: TargetEvidence<'_>,
    ) {
        let key = target_key(project, ecosystem, Some(target));
        let (status, source, reason, package_count, packages) = match evidence {
            TargetEvidence::Verified { source, packages } => {
                let count = packages.len() as u32;
                let preview = packages
                    .iter()
                    .take(MAX_PACKAGES_PER_TARGET)
                    .cloned()
                    .collect();
                self.proofs
                    .entry(source.to_string_lossy().replace('\\', "/"))
                    .or_default()
                    .extend(packages);
                (Status::Verified, Some(source), None, count, preview)
            }
            TargetEvidence::Missing(reason) => (Status::Missing, None, Some(reason), 0, Vec::new()),
            TargetEvidence::Conflicting(source, reason) => (
                Status::Conflicting,
                Some(source),
                Some(reason),
                0,
                Vec::new(),
            ),
            TargetEvidence::Unverified(source, reason) => {
                (Status::Unverified, source, Some(reason), 0, Vec::new())
            }
        };
        let previous = self.targets.insert(
            key.clone(),
            DependencyTargetCoverage {
                project_path: key.0,
                ecosystem: key.1,
                target: target.to_owned(),
                status,
                source_path: source.map(|path| path.to_string_lossy().replace('\\', "/")),
                reason: reason.map(str::to_owned),
                package_count,
                packages,
            },
        );
        if source == Some(Path::new(super::build_graph::IMPORTED_SOURCE)) {
            self.static_sources.extend(previous);
        }
    }

    pub(super) fn has_project(&self, project: &Path, ecosystem: &str) -> bool {
        let key = target_key(project, ecosystem, None);
        self.targets
            .range(key.clone()..)
            .next()
            .is_some_and(|(project_key, _)| project_key.0 == key.0 && project_key.1 == key.1)
    }

    pub(super) fn project_targets(
        &self,
        project: &Path,
        ecosystem: &str,
    ) -> impl Iterator<Item = &DependencyTargetCoverage> {
        let key = target_key(project, ecosystem, None);
        self.targets
            .range(key.clone()..)
            .take_while(move |(id, _)| id.0 == key.0 && id.1 == key.1)
            .map(|(_, target)| target)
    }

    pub(super) fn project_verified(&self, project: &Path, ecosystem: &str) -> bool {
        let mut targets = self.project_targets(project, ecosystem).peekable();
        targets.peek().is_some() && targets.all(|target| target.status == Status::Verified)
    }

    pub(super) fn warn_resolution(
        &mut self,
        project: &Path,
        ecosystem: &str,
        target: Option<&str>,
        message: String,
    ) {
        self.resolution_warnings
            .push((target_key(project, ecosystem, target), message));
    }

    pub(super) fn unresolved_warnings(&self) -> impl Iterator<Item = &str> {
        self.resolution_warnings
            .iter()
            .filter_map(|(key, warning)| {
                let resolved = if key.2.is_some() {
                    self.targets
                        .get(key)
                        .is_some_and(|target| target.status == Status::Verified)
                } else {
                    self.project_verified(Path::new(&key.0), &key.1)
                };
                (!resolved).then_some(warning.as_str())
            })
    }

    pub(super) fn unresolved_targets(&self) -> impl Iterator<Item = &DependencyTargetCoverage> {
        self.targets
            .values()
            .filter(|target| target.status != Status::Verified)
    }

    pub(super) fn verified_scopes(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut projects = BTreeMap::<String, BTreeSet<String>>::new();
        for target in self.targets.values() {
            let scopes = projects.entry(target.project_path.clone()).or_default();
            if target.status == Status::Verified {
                scopes.insert(scope_key(target));
            }
        }
        projects
    }

    pub(super) fn verified_sources(&self) -> impl Iterator<Item = &str> {
        self.targets
            .values()
            .filter(|target| target.status == Status::Verified)
            .filter_map(|target| target.source_path.as_deref())
            .filter(|source| *source != super::build_graph::IMPORTED_SOURCE)
    }

    pub(super) fn sources(&self) -> CoverageSources<'_> {
        let mut by_path = BTreeMap::<_, Vec<_>>::new();
        for target in self
            .targets
            .values()
            .chain(&self.static_sources)
            .filter(|target| {
                target.source_path.as_deref() != Some(super::build_graph::IMPORTED_SOURCE)
            })
        {
            by_path
                .entry(target.project_path.as_str())
                .or_default()
                .push(target);
            let aliases = self
                .lock_owners
                .get(&target.project_path)
                .into_iter()
                .flatten()
                .map(String::as_str);
            for source in target
                .source_path
                .as_deref()
                .into_iter()
                .chain(aliases)
                .filter(|source| *source != target.project_path)
            {
                let rows = by_path.entry(source).or_default();
                if !rows.last().is_some_and(|row| std::ptr::eq(*row, target)) {
                    rows.push(target);
                }
            }
        }
        CoverageSources {
            by_path,
            imported_artifacts: &self.imported_artifacts,
        }
    }

    pub(super) fn imported_scopes(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut scopes = BTreeMap::<_, BTreeSet<_>>::new();
        for target in self.targets.values().filter(|target| {
            target.status == Status::Verified
                && target.source_path.as_deref() == Some(super::build_graph::IMPORTED_SOURCE)
        }) {
            scopes
                .entry(target.project_path.clone())
                .or_default()
                .insert(scope_key(target));
        }
        scopes
    }

    pub(super) fn record_imported_artifact(
        &mut self,
        id: &str,
        project: &Path,
        ecosystem: &str,
        target: &str,
    ) {
        self.imported_artifacts
            .entry(id.to_owned())
            .or_insert_with(|| {
                (
                    project.to_string_lossy().replace('\\', "/"),
                    BTreeSet::new(),
                )
            })
            .1
            .insert(format!("{ecosystem}\0{target}"));
    }

    pub(super) fn take_package_proofs(&mut self) -> PackageProofs {
        std::mem::take(&mut self.proofs)
    }

    pub(super) fn discover_unverified(&mut self, inputs: &ScanInputs) {
        for path in inputs.paths().filter(|path| inputs.is_project(path)) {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name == "project.pbxproj" {
                if inputs
                    .read_text(path, super::MAX_SUPPORTED_MANIFEST_BYTES)
                    .map_or(true, |text| {
                        [
                            "XCRemoteSwiftPackageReference",
                            "XCLocalSwiftPackageReference",
                            "XCSwiftPackageProductDependency",
                        ]
                        .iter()
                        .any(|marker| text.contains(marker))
                    })
                    && !self.has_project(path, "SwiftPM")
                {
                    self.unknown_targets(path, "SwiftPM", "Package graph", None, "Supply the expected Xcode build targets and their resolved Swift packages.");
                }
                continue;
            }
            let Some(files) = crate::core::project_files::ProjectFiles::for_name(name) else {
                continue;
            };
            let sibling = |names: &[&str]| {
                names
                    .iter()
                    .map(|name| path.with_file_name(name))
                    .find(|p| inputs.includes(p) && inputs.is_project(p))
            };
            let project = sibling(files.manifests).or_else(|| {
                (name == "Package.resolved")
                    .then(|| swift_lock_owner(path, inputs))
                    .flatten()
            });
            let project = project.as_deref().unwrap_or(path);
            if files.ecosystem == "Python"
                && inputs.includes(&project.with_file_name("pyproject.toml"))
            {
                continue;
            }
            if path != project
                && files
                    .locks
                    .iter()
                    .any(|lock| lock.eq_ignore_ascii_case(name))
            {
                self.associate_lock(project, path);
            }
            if !self.has_project(project, files.ecosystem) {
                let source = sibling(files.locks);
                self.unknown_targets(
                    project,
                    files.ecosystem,
                    files.target,
                    source.as_deref(),
                    "Supply the expected build targets and their resolved dependency graphs.",
                );
            }
        }
    }

    pub(super) fn discover_lock_sources(
        &mut self,
        inputs: &ScanInputs,
        javascript: &super::javascript::Projects,
        sources: BTreeMap<PathBuf, String>,
    ) {
        let owners = self.sources();
        let unassigned: Vec<_> = sources
            .into_iter()
            .filter(|(path, _)| {
                inputs.is_project(path)
                    && inputs.includes(path)
                    && !javascript.owns_lock(path)
                    && !self.rejected_sources.contains(path)
                    && !owners
                        .by_path
                        .contains_key(path.to_string_lossy().replace('\\', "/").as_str())
            })
            .collect();
        for (path, ecosystem) in unassigned {
            self.unknown_targets(&path, &ecosystem, "Dependency graph", Some(&path),
                "Syft cataloged packages from this lockfile. Its project and expected build targets could not be verified.");
        }
    }

    pub(super) fn unknown_targets(
        &mut self,
        project: &Path,
        ecosystem: &str,
        target: &str,
        source: Option<&Path>,
        reason: &str,
    ) {
        let key = target_key(project, ecosystem, None);
        self.targets.insert(
            key.clone(),
            DependencyTargetCoverage {
                project_path: key.0,
                ecosystem: key.1,
                target: target.to_owned(),
                status: Status::TargetListUnknown,
                source_path: source.map(|p| p.to_string_lossy().replace('\\', "/")),
                reason: Some(reason.to_owned()),
                package_count: 0,
                packages: Vec::new(),
            },
        );
    }

    pub(super) fn record_expected_targets(
        &mut self,
        project: &Path,
        ecosystem: &str,
        targets: &[String],
    ) {
        self.static_sources
            .extend(self.targets.remove(&target_key(project, ecosystem, None)));
        for target in targets {
            let key = target_key(project, ecosystem, Some(target));
            if !self.targets.get(&key).is_some_and(|row| {
                row.source_path.as_deref() == Some(super::build_graph::IMPORTED_SOURCE)
            }) {
                self.static_sources.extend(self.targets.remove(&key));
                self.record(
                    project,
                    ecosystem,
                    target,
                    TargetEvidence::Missing(
                        "No resolved dependency graph was supplied for this expected target.",
                    ),
                );
            }
        }
    }

    pub(super) fn remove_rejected_proofs(&mut self) {
        self.proofs
            .retain(|source, _| !self.rejected_sources.contains(Path::new(source)));
        for target in self
            .targets
            .values_mut()
            .filter(|target| target.status == Status::Verified)
        {
            if target
                .source_path
                .as_deref()
                .is_some_and(|path| self.rejected_sources.contains(Path::new(path)))
            {
                target.status = Status::Conflicting;
                target.reason =
                    Some("This shared resolution file conflicts with a project it covers.".into());
                target.packages.clear();
                target.package_count = 0;
            }
        }
    }

    pub(super) fn into_report(self) -> DependencyCoverageReport {
        let projects_with_unknown_targets =
            self.targets.keys().filter(|key| key.2.is_none()).count() as u32;
        let total_rows = self.targets.len() as u32;
        let total_targets = total_rows - projects_with_unknown_targets;
        let verified_targets = total_rows - self.unresolved_targets().count() as u32;
        let mut targets: Vec<_> = self.targets.into_values().collect();
        if targets.len() > MAX_REPORTED_TARGETS {
            // Keep gaps visible even if a repository exceeds the detail budget.
            targets.sort_by_key(|target| target.status == Status::Verified);
            targets.truncate(MAX_REPORTED_TARGETS);
        }
        let mut remaining = MAX_REPORTED_PACKAGES;
        let mut truncated = targets.len() < total_rows as usize;
        for target in &mut targets {
            truncated |= target.packages.len() > remaining;
            target.packages.truncate(remaining);
            truncated |= target.packages.len() < target.package_count as usize;
            remaining -= target.packages.len();
        }
        DependencyCoverageReport {
            total_targets,
            verified_targets,
            projects_with_unknown_targets,
            truncated,
            targets,
        }
    }
}

fn swift_lock_owner(path: &Path, inputs: &ScanInputs) -> Option<PathBuf> {
    for parent in path.ancestors().skip(1) {
        let candidate = match parent.extension().and_then(|ext| ext.to_str()) {
            Some("xcodeproj") => parent.join("project.pbxproj"),
            Some("xcworkspace")
                if parent
                    .file_name()
                    .is_some_and(|name| name != "project.xcworkspace") =>
            {
                parent.join("contents.xcworkspacedata")
            }
            _ if parent.file_name().is_some_and(|name| name == ".swiftpm") => {
                parent.parent()?.join("Package.swift")
            }
            _ => continue,
        };
        if inputs.includes(&candidate) {
            return Some(candidate);
        }
    }
    None
}
