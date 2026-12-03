use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use deno_semver::npm::{parse_npm_version, parse_npm_version_req};
use serde::Deserialize;
use serde_json::Value;

use crate::core::models::CoveredPackage;
use crate::Error;

use super::coverage::{CoverageAudit, TargetEvidence};
use super::{
    inputs::{CatalogedVersions, ScanInputs, MAX_LOCKFILE_BYTES},
    javascript::{Manager, Projects},
    MAX_SUPPORTED_MANIFEST_BYTES,
};

type PackageVersions = BTreeMap<String, BTreeSet<String>>;

#[derive(Default)]
pub(super) struct NpmCoverage {
    packages_by_root: BTreeMap<PathBuf, PackageVersions>,
    pub(super) versions: CatalogedVersions,
}

impl NpmCoverage {
    pub(super) fn record(&mut self, name: &str, version: &str, component: &Value) {
        self.versions.record(name, version, component);
        for location in super::syft_locations(component) {
            if let Some(root) = location
                .get("value")
                .and_then(Value::as_str)
                .and_then(resolution_root)
            {
                self.packages_by_root
                    .entry(root)
                    .or_default()
                    .entry(name.to_owned())
                    .or_default()
                    .insert(version.to_owned());
            }
        }
    }

    pub(super) fn verify(
        &self,
        inputs: &ScanInputs,
        projects: &Projects,
        audit: &mut CoverageAudit,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let pnpm = read_pnpm_resolutions(inputs, projects, audit, &mut warnings);
        for manifest_path in inputs
            .paths()
            .filter(|path| inputs.is_project(path) && path.ends_with("package.json"))
        {
            if audit.has_project(manifest_path, "JavaScript") {
                continue;
            }
            let Some(manifest) = super::project_input::manifest(inputs, manifest_path) else {
                audit.record(
                    manifest_path,
                    "JavaScript",
                    "Runtime",
                    TargetEvidence::Unverified(
                        Some(manifest_path),
                        "package.json could not be read as a project manifest.",
                    ),
                );
                continue;
            };
            let directory = manifest_path.parent().unwrap_or_else(|| Path::new(""));
            let resolution = projects.resolution(manifest_path).and_then(|resolution| {
                if resolution.manager != Manager::Pnpm {
                    return None;
                }
                let root = resolution.lock.parent()?;
                let (lock, _) = pnpm.get(root)?;
                let importer = path_key(directory.strip_prefix(root).ok()?)?;
                lock.importers
                    .contains_key(&importer)
                    .then_some((lock, importer, root))
            });
            if let Some((lock, importer, root)) = &resolution {
                if lock.lockfile_version.as_deref() == Some("9.0") {
                    let source = root.join("pnpm-lock.yaml");
                    for field in ["dependencies", "optionalDependencies", "devDependencies"] {
                        let Some(evidence) =
                            lock.audit_group(&manifest, importer, field, &source, &self.versions)
                        else {
                            continue;
                        };
                        if matches!(evidence, TargetEvidence::Conflicting(..)) {
                            audit.rejected_sources.insert(source.clone());
                        }
                        audit.record(
                            manifest_path,
                            "JavaScript",
                            pnpm_group_label(field),
                            evidence,
                        );
                    }
                    continue;
                }
            }
            let has_dev = manifest["devDependencies"]
                .as_object()
                .is_some_and(|entries| !entries.is_empty());
            if projects.record_unresolved(manifest_path, has_dev, audit) {
                continue;
            }
            let missing = |name, specification| {
                let Some((name, specification)) = registry_dependency(name, specification) else {
                    return false;
                };
                let requirement = parse_npm_version_req(specification).ok();
                let range = requirement
                    .as_ref()
                    .and_then(|requirement| requirement.range());
                let covers = |packages: &PackageVersions| {
                    packages.get(name).is_some_and(|versions| {
                        // Dist-tags and source URLs have no locally comparable range.
                        range.is_none_or(|range| {
                            versions.iter().any(|version| {
                                parse_npm_version(version)
                                    .is_ok_and(|version| range.satisfies(&version))
                            })
                        })
                    })
                };
                !self.packages_by_root.get(directory).is_some_and(covers)
            };
            let production_missing = required_dependencies(&manifest, "dependencies")
                .any(|(name, specification)| missing(name, specification));
            let development_missing = required_dependencies(&manifest, "devDependencies")
                .filter(|(name, _)| {
                    manifest
                        .get("dependencies")
                        .and_then(|dependencies| dependencies.get(name))
                        .is_none()
                })
                .any(|(name, specification)| missing(name, specification));
            if production_missing {
                audit.warn_resolution(
                    manifest_path,
                    "JavaScript",
                    Some("Runtime"),
                    inventory_gap(manifest_path).to_string(),
                );
            }
            if development_missing {
                audit.warn_resolution(
                    manifest_path,
                    "JavaScript",
                    Some("Development"),
                    format!(
                        "Could not verify all JavaScript development dependencies in {}",
                        manifest_path.display()
                    ),
                );
            }
            let has_dependencies = |fields: &[&str]| {
                fields.iter().any(|field| {
                    manifest[*field]
                        .as_object()
                        .is_some_and(|entries| !entries.is_empty())
                })
            };
            for (target, has_dependencies, missing) in [
                (
                    "Runtime",
                    has_dependencies(&["dependencies", "optionalDependencies", "peerDependencies"]),
                    production_missing,
                ),
                (
                    "Development",
                    has_dependencies(&["devDependencies"]),
                    development_missing,
                ),
            ] {
                if target == "Development" && !has_dependencies {
                    continue;
                }
                let evidence = if missing {
                    TargetEvidence::Missing("This project has declared dependencies without a matching local resolution.")
                } else if has_dependencies {
                    TargetEvidence::Unverified(None, "The observed package versions could not establish the full dependency graph for this project.")
                } else {
                    TargetEvidence::Verified {
                        source: manifest_path,
                        packages: BTreeSet::new(),
                    }
                };
                audit.record(manifest_path, "JavaScript", target, evidence);
            }
        }
        warnings
    }
}

pub(super) fn resolution_root(path: &str) -> Option<PathBuf> {
    // Syft uses slash-prefixed paths relative to the scanned source.
    let path = Path::new(path.trim_start_matches('/'));
    let mut root = PathBuf::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return None;
        };
        if part == "node_modules" {
            return Some(root);
        }
        root.push(part);
    }
    matches!(
        root.file_name()?.to_str()?,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "deno.lock"
    )
    .then(|| root.parent().unwrap_or_else(|| Path::new("")).to_path_buf())
}

fn required_dependencies<'a>(
    manifest: &'a Value,
    key: &str,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    // Peer and optional dependencies can be absent from a complete install.
    manifest
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(move |(name, specification)| {
            let specification = specification.as_str()?.trim();
            manifest
                .get("optionalDependencies")
                .and_then(|optional| optional.get(name))
                .is_none()
                .then_some((name.as_str(), specification))
        })
}

pub(super) fn registry_dependency<'a>(
    name: &'a str,
    specification: &'a str,
) -> Option<(&'a str, &'a str)> {
    if ["file:", "link:", "portal:", "workspace:"]
        .iter()
        .any(|protocol| specification.starts_with(protocol))
        || specification.starts_with(['.', '/'])
    {
        return None;
    }
    Some(match specification.strip_prefix("npm:") {
        Some(alias) => alias
            .rsplit_once('@')
            .filter(|(target, _)| !target.is_empty())
            .unwrap_or((alias, "latest")),
        None => (name, specification),
    })
}

#[derive(Deserialize, Default)]
struct PnpmWorkspace {
    packages: Option<Vec<String>>,
    overrides: Option<PackageSpecifiers>,
    #[serde(default)]
    catalog: PackageSpecifiers,
    #[serde(default)]
    catalogs: BTreeMap<String, PackageSpecifiers>,
}

impl PnpmWorkspace {
    fn contains(&self, member: &Path) -> bool {
        let Some(patterns) = &self.packages else {
            return true;
        };
        let matches = |pattern: &str| {
            glob::Pattern::new(pattern.trim_start_matches("./").trim_end_matches('/')).is_ok_and(
                |pattern| {
                    pattern.matches_path_with(
                        member,
                        glob::MatchOptions {
                            require_literal_separator: true,
                            require_literal_leading_dot: true,
                            ..glob::MatchOptions::new()
                        },
                    )
                },
            )
        };
        patterns
            .iter()
            .any(|pattern| !pattern.starts_with('!') && matches(pattern))
            && !patterns
                .iter()
                .filter_map(|pattern| pattern.strip_prefix('!'))
                .any(matches)
    }
}

type PackageSpecifiers = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PnpmLock {
    lockfile_version: Option<String>,
    #[serde(default)]
    overrides: BTreeMap<String, String>,
    #[serde(default)]
    importers: BTreeMap<String, PnpmImporter>,
    #[serde(default)]
    snapshots: BTreeMap<String, PnpmSnapshot>,
}

#[derive(Deserialize)]
struct PnpmImporter {
    #[serde(default)]
    dependencies: BTreeMap<String, PnpmDependency>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, PnpmDependency>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: BTreeMap<String, PnpmDependency>,
}

#[derive(Deserialize)]
struct PnpmDependency {
    specifier: String,
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PnpmSnapshot {
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, String>,
}

fn pnpm_group_label(field: &str) -> &str {
    match field {
        "dependencies" => "Runtime",
        "optionalDependencies" => "Optional dependencies",
        _ => "Development",
    }
}

impl PnpmLock {
    fn audit_group<'a>(
        &self,
        manifest: &Value,
        importer: &str,
        field: &str,
        source: &'a Path,
        catalog: &CatalogedVersions,
    ) -> Option<TargetEvidence<'a>> {
        let importer_node = self.importers.get(importer)?;
        let locked = match field {
            "dependencies" => &importer_node.dependencies,
            "optionalDependencies" => &importer_node.optional_dependencies,
            _ => &importer_node.dev_dependencies,
        };
        let declared = manifest[field].as_object();
        if field != "dependencies"
            && locked.is_empty()
            && declared.is_none_or(|group| group.is_empty())
        {
            return None;
        }
        let unverified = || {
            TargetEvidence::Unverified(
                Some(source),
                "The pnpm importer uses resolution details that require its package-manager graph.",
            )
        };
        let conflict = || {
            TargetEvidence::Conflicting(
                source,
                "The pnpm lock importer differs from the current manifest or configured overrides.",
            )
        };
        if manifest["peerDependencies"]
            .as_object()
            .is_some_and(|peers| !peers.is_empty())
        {
            return Some(unverified());
        }
        if locked
            .keys()
            .any(|name| !declared.is_some_and(|entries| entries.contains_key(name)))
        {
            return Some(conflict());
        }
        let mut pending = Vec::new();
        for (name, raw) in declared.into_iter().flatten() {
            let Some(declared) = raw.as_str() else {
                return Some(unverified());
            };
            if declared.starts_with("catalog:") {
                return Some(unverified());
            }
            let expected = if field == "dependencies" {
                self.effective_specifier(importer, manifest, name, declared)
            } else {
                Some(declared)
            };
            let Some(expected) = expected else { continue };
            let Some(resolved) = locked.get(name) else {
                return Some(conflict());
            };
            if expected != resolved.specifier {
                return Some(conflict());
            }
            let Some(reference) = resolved.version.as_deref() else {
                return Some(unverified());
            };
            let Some((identity, specification)) = registry_dependency(name, expected) else {
                return Some(unverified());
            };
            let Some((name, version, _)) = pnpm_package_ref(identity, reference) else {
                return Some(unverified());
            };
            if name != identity
                || parse_npm_version_req(specification)
                    .ok()
                    .and_then(|req| req.range().cloned())
                    .is_some_and(|range| {
                        !parse_npm_version(version).is_ok_and(|version| range.satisfies(&version))
                    })
            {
                return Some(conflict());
            }
            pending.push((identity, reference));
        }

        let mut seen = BTreeSet::new();
        let mut packages = BTreeSet::new();
        while let Some((key, reference)) = pending.pop() {
            let Some((name, version, snapshot)) = pnpm_package_ref(key, reference) else {
                return Some(unverified());
            };
            if !seen.insert(snapshot.clone()) {
                continue;
            }
            if !catalog.covers(source, name, version) || seen.len() > 50_000 {
                return Some(unverified());
            }
            let Some(node) = self.snapshots.get(&snapshot) else {
                return Some(unverified());
            };
            packages.insert(CoveredPackage {
                name: name.to_owned(),
                version: version.to_owned(),
            });
            pending.extend(
                node.dependencies
                    .iter()
                    .chain(&node.optional_dependencies)
                    .map(|(name, reference)| (name.as_str(), reference.as_str())),
            );
        }
        Some(TargetEvidence::Verified { source, packages })
    }

    fn effective_specifier<'a>(
        &'a self,
        importer: &str,
        manifest: &Value,
        name: &str,
        declared: &'a str,
    ) -> Option<&'a str> {
        let Some(importer) = self.importers.get(importer) else {
            return Some(declared);
        };
        let resolved = importer
            .dependencies
            .get(name)
            .map(|entry| entry.specifier.as_str());
        let authorized = self.overrides.iter().any(|(selector, substitute)| {
            let matches = match pnpm_parent_selector(selector) {
                Some((parent, target)) => {
                    manifest
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| {
                            let version = manifest
                                .get("version")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            selector_applies(parent, name, version)
                        })
                        && selector_applies(target, name, declared)
                }
                None => selector_applies(selector, name, declared),
            };
            matches
                && (Some(substitute.as_str()) == resolved
                    || (substitute == "-" && resolved.is_none()))
        });
        // An importer cannot authorize a new requirement on its own. The
        // resolved specifier must be backed by a configured, applicable override.
        if authorized {
            resolved
        } else {
            Some(declared)
        }
    }
}

fn pnpm_package_ref<'a>(name: &'a str, reference: &'a str) -> Option<(&'a str, &'a str, String)> {
    let pin = reference.split('(').next()?;
    if parse_npm_version(pin).is_ok() {
        return Some((name, pin, format!("{name}@{reference}")));
    }
    let (name, version) = pin.rsplit_once('@')?;
    if name.is_empty() || parse_npm_version(version).is_err() {
        return None;
    }
    Some((name, version, reference.to_owned()))
}

fn pnpm_parent_selector(selector: &str) -> Option<(&str, &str)> {
    // A '>' after '@', a space or '|' belongs to a version range.
    let (delimiter, _) = selector.match_indices('>').find(|(index, _)| {
        *index > 0 && !matches!(selector.as_bytes()[index - 1], b'@' | b' ' | b'|')
    })?;
    Some((&selector[..delimiter], &selector[delimiter + 1..]))
}

fn selector_applies(selector: &str, name: &str, declared: &str) -> bool {
    if selector == name {
        return true;
    }
    selector
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('@'))
        .is_some_and(|selector| {
            selector == declared
                || parse_npm_version_req(selector)
                    .ok()
                    .zip(parse_npm_version_req(declared).ok())
                    .is_some_and(|(selector, declared)| selector.intersects(&declared))
        })
}

type PnpmResolutions = BTreeMap<PathBuf, (PnpmLock, Option<PnpmWorkspace>)>;

fn path_key(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() {
        Some(".".to_owned())
    } else {
        Some(path.to_str()?.replace('\\', "/"))
    }
}

pub(super) fn pnpm_members(inputs: &ScanInputs, root: &Path, source: &Path) -> BTreeSet<PathBuf> {
    let Ok(Some((lock, workspace))) = read_pnpm_resolution(inputs, root, source) else {
        return BTreeSet::new();
    };
    lock.importers
        .keys()
        .filter_map(|member| {
            let path = Path::new(member);
            (path
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
                && workspace
                    .as_ref()
                    .is_none_or(|workspace| workspace.contains(path)))
            .then(|| root.join(path))
        })
        .collect()
}

pub(super) fn declared_pnpm_members<'a>(
    inputs: &ScanInputs,
    root: &Path,
    directories: impl Iterator<Item = &'a Path>,
) -> Option<BTreeSet<PathBuf>> {
    let Some(workspace) = read_pnpm_workspace(inputs, root)
        .ok()?
        .filter(|workspace| workspace.packages.is_some())
    else {
        return Some(BTreeSet::new());
    };
    Some(
        directories
            .filter(|directory| {
                directory
                    .strip_prefix(root)
                    .is_ok_and(|member| workspace.contains(member))
            })
            .map(Path::to_path_buf)
            .collect(),
    )
}

fn read_pnpm_resolutions(
    inputs: &ScanInputs,
    projects: &Projects,
    audit: &mut CoverageAudit,
    warnings: &mut Vec<String>,
) -> PnpmResolutions {
    let mut resolutions = BTreeMap::new();
    for path in inputs.paths().filter(|path| {
        inputs.is_project(path) && path.ends_with("pnpm-lock.yaml") && projects.uses(path)
    }) {
        let root = path.parent().unwrap_or_else(|| Path::new(""));
        match read_pnpm_resolution(inputs, root, path) {
            Ok(Some(resolution)) => {
                resolutions.insert(root.to_path_buf(), resolution);
            }
            Ok(None) => {}
            Err(error) => {
                warnings.push(error.to_string());
                audit.rejected_sources.insert(path.to_path_buf());
            }
        }
    }
    resolutions
}

fn read_pnpm_resolution(
    inputs: &ScanInputs,
    root: &Path,
    path: &Path,
) -> Result<Option<(PnpmLock, Option<PnpmWorkspace>)>, Error> {
    let workspace = read_pnpm_workspace(inputs, root)?;
    let configured = pnpm_overrides(inputs, root, workspace.as_ref())?;
    let lock: PnpmLock = serde_saphyr::from_str(&inputs.read_text(path, MAX_LOCKFILE_BYTES)?)
        .map_err(|_| inventory_gap(path))?;
    if configured
        .as_ref()
        .is_some_and(|expected| &lock.overrides != expected)
    {
        return Err(inventory_gap(path));
    }
    Ok((configured.is_some() || lock.overrides.is_empty()).then_some((lock, workspace)))
}

fn read_pnpm_workspace(inputs: &ScanInputs, root: &Path) -> Result<Option<PnpmWorkspace>, Error> {
    let path = root.join("pnpm-workspace.yaml");
    if !inputs.includes(&path) {
        return Ok(None);
    }
    let workspace: Option<PnpmWorkspace> =
        serde_saphyr::from_str(&inputs.read_text(&path, MAX_SUPPORTED_MANIFEST_BYTES)?)
            .map_err(|_| inventory_gap(&path))?;
    if workspace
        .as_ref()
        .and_then(|workspace| workspace.packages.as_ref())
        .is_some_and(|patterns| {
            patterns.iter().any(|pattern| {
                let pattern = pattern.strip_prefix('!').unwrap_or(pattern);
                pattern.contains(['{', '}', '(', ')'])
                    || glob::Pattern::new(pattern.trim_start_matches("./").trim_end_matches('/'))
                        .is_err()
            })
        })
    {
        return Err(inventory_gap(&path));
    }
    Ok(workspace)
}

fn pnpm_overrides(
    inputs: &ScanInputs,
    root: &Path,
    workspace: Option<&PnpmWorkspace>,
) -> Result<Option<PackageSpecifiers>, Error> {
    let manifest_path = root.join("package.json");
    let manifest: Value = if inputs.includes(&manifest_path) {
        let contents = inputs.read_text(&manifest_path, MAX_SUPPORTED_MANIFEST_BYTES)?;
        serde_json::from_str(contents.trim_start_matches('\u{feff}'))
            .map_err(|_| inventory_gap(&manifest_path))?
    } else {
        Value::Null
    };
    let workspace_path = root.join("pnpm-workspace.yaml");
    let fallback = PnpmWorkspace::default();
    let workspace = workspace.unwrap_or(&fallback);
    // pnpm's legacy package.json settings take precedence when present.
    let legacy = manifest
        .pointer("/pnpm/overrides")
        .cloned()
        .map(serde_json::from_value::<PackageSpecifiers>)
        .transpose()
        .map_err(|_| inventory_gap(&manifest_path))?;
    let Some(mut overrides) = legacy.or_else(|| workspace.overrides.clone()) else {
        return Ok(None);
    };
    for (selector, specification) in &mut overrides {
        if let Some(reference) = specification.strip_prefix('$') {
            let referenced = ["optionalDependencies", "dependencies", "devDependencies"]
                .iter()
                .find_map(|field| manifest.get(field)?.get(reference)?.as_str());
            *specification = referenced
                .ok_or_else(|| inventory_gap(&manifest_path))?
                .to_owned();
        }
        if let Some(catalog_name) = specification.strip_prefix("catalog:") {
            let catalog = if catalog_name.is_empty() {
                Some(&workspace.catalog)
            } else {
                workspace.catalogs.get(catalog_name)
            };
            let target =
                pnpm_parent_selector(selector).map_or(selector.as_str(), |(_, target)| target);
            let name = target
                .match_indices('@')
                .find(|(index, _)| *index > 0)
                .map_or(target, |(index, _)| &target[..index]);
            *specification = catalog
                .and_then(|catalog| catalog.get(name))
                .cloned()
                .ok_or_else(|| inventory_gap(&workspace_path))?;
        }
    }
    Ok(Some(overrides))
}

pub(super) fn inventory_gap(manifest: &Path) -> Error {
    Error::Scanner(format!(
        "Incomplete npm inventory: could not verify the dependencies in {}. Make sure the lockfile or installed dependencies match the manifest, then retry.",
        manifest.display()
    ))
}
