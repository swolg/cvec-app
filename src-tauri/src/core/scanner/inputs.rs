use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use pep508_rs::{pep440_rs::Version, Requirement, VerbatimUrl, VersionOrUrl};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::secure_fs::read_regular_text;
use crate::Error;

use super::coverage::{CoverageAudit, TargetEvidence};
use crate::core::models::CoveredPackage;

mod cargo_sources;
use cargo_sources::{CargoResolution, SourceIssue};

pub(super) const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScanInputs {
    root: PathBuf,
    files: BTreeMap<PathBuf, InputFingerprint>,
    uncataloged_locks: BTreeMap<PathBuf, Option<InputFingerprint>>,
    non_projects: BTreeSet<PathBuf>,
    staging_inputs: BTreeMap<PathBuf, InputFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InputFingerprint {
    pub(super) digest: [u8; 32],
    modified: Option<SystemTime>,
}

#[derive(Deserialize)]
struct SyftFileList {
    files: Vec<SyftFile>,
}

#[derive(Deserialize)]
struct SyftFile {
    location: SyftFileLocation,
    metadata: SyftFileMetadata,
}

#[derive(Deserialize)]
struct SyftFileLocation {
    path: String,
}

#[derive(Deserialize)]
struct SyftFileMetadata {
    #[serde(rename = "type")]
    file_type: String,
}

impl ScanInputs {
    #[cfg(test)]
    pub(super) fn capture(root: &Path, report: &[u8]) -> Result<Self, Error> {
        Self::capture_with_build_inputs(root, report, &BTreeSet::new())
    }

    #[cfg(test)]
    pub(super) fn capture_with_build_inputs(
        root: &Path,
        report: &[u8],
        build_inputs: &BTreeSet<PathBuf>,
    ) -> Result<Self, Error> {
        Self::capture_source(root, report, build_inputs, false)
    }

    pub(super) fn capture_source(
        root: &Path,
        report: &[u8],
        build_inputs: &BTreeSet<PathBuf>,
        local_checkout: bool,
    ) -> Result<Self, Error> {
        let report: SyftFileList = serde_json::from_slice(report).map_err(|_| {
            incomplete("Syft did not return a valid file list for this repository.")
        })?;
        let root = root.canonicalize()?;
        let mut files = BTreeMap::new();
        let mut uncataloged_locks = BTreeMap::new();
        let mut available = BTreeSet::new();
        for file in report.files {
            if !matches!(
                file.metadata.file_type.as_str(),
                "RegularFile" | "SymbolicLink"
            ) {
                continue;
            }
            let path = file
                .location
                .path
                .strip_prefix('/')
                .unwrap_or(&file.location.path);
            let scan_input = is_scan_input(path);
            let path = Path::new(path);
            if local_checkout && is_project_input(path) {
                available.insert(path.to_path_buf());
            }
            let required = scan_input || build_inputs.contains(path);
            let possible_lock = !required && is_project_input(path) && candidate_lock(path);
            if possible_lock {
                uncataloged_locks.insert(path.to_path_buf(), fingerprint(&root, path, true).ok());
            } else if required {
                match fingerprint(&root, path, false) {
                    Ok(fingerprint) => {
                        files.insert(path.to_path_buf(), fingerprint);
                    }
                    Err(_) if scan_input => return Err(unreadable(path)),
                    // Optional inputs become required only if an import or the catalog uses them.
                    Err(_) => {}
                }
            }
        }
        let mut inputs = Self {
            root,
            files,
            uncataloged_locks,
            non_projects: BTreeSet::new(),
            staging_inputs: BTreeMap::new(),
        };
        (inputs.non_projects, inputs.staging_inputs) =
            super::project_input::classify(&inputs, &available, build_inputs);
        Ok(inputs)
    }

    pub(super) fn same_selected_inputs(&self, current: &Self) -> bool {
        self.root == current.root
            && self.files == current.files
            && self.non_projects == current.non_projects
            && self.staging_inputs == current.staging_inputs
    }

    pub(super) fn needs_lock_catalog(&self, current: &Self) -> bool {
        current
            .uncataloged_locks
            .iter()
            .any(|(path, now)| now.is_none() || self.uncataloged_locks.get(path) != Some(now))
    }

    pub(super) fn is_uncataloged_lock(&self, path: &Path) -> bool {
        self.uncataloged_locks.contains_key(path)
    }

    pub(super) fn select_cataloged_locks(
        &mut self,
        sources: &BTreeMap<PathBuf, String>,
        selected: &mut BTreeSet<PathBuf>,
    ) -> Result<(), Error> {
        for path in sources
            .keys()
            .filter(|path| is_project_input(path) && !path.to_str().is_some_and(is_scan_input))
        {
            if !self.includes(path) {
                let fingerprint = self
                    .uncataloged_locks
                    .remove(path)
                    .flatten()
                    .ok_or_else(|| unreadable(path))?;
                self.files.insert(path.clone(), fingerprint);
            }
            selected.insert(path.clone());
        }
        Ok(())
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.keys().map(PathBuf::as_path)
    }

    pub(super) fn includes(&self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    pub(super) fn is_project(&self, path: &Path) -> bool {
        is_project_input(path) && !self.non_projects.contains(path)
    }

    pub(super) fn reclassified_projects(&self) -> impl Iterator<Item = &Path> {
        self.non_projects.iter().map(PathBuf::as_path)
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn modified(&self, path: &Path) -> Option<SystemTime> {
        self.files.get(path)?.modified
    }

    pub(super) fn matches_sha256(&self, path: &Path, digest: &str) -> bool {
        self.files.get(path).is_some_and(|file| {
            digest.len() == 64
                && digest
                    .as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(file.digest)
                    .all(|(hex, byte)| {
                        std::str::from_utf8(hex)
                            .ok()
                            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                            == Some(byte)
                    })
        })
    }

    pub(super) fn read_text(&self, path: &Path, limit: u64) -> Result<String, Error> {
        let contents = open_input(&self.root, path)
            .and_then(|file| read_regular_text(file, limit))
            .map_err(|_| unreadable(path))?;
        Ok(contents)
    }
}

pub(super) fn is_project_input(path: &Path) -> bool {
    !path.components().any(|part| matches!(part, Component::Normal(value) if value == "node_modules" || value == ".yarn" || value == ".git"))
}

fn is_scan_input(path: &str) -> bool {
    // Source manifests and lockfiles also drive the saved project metadata.
    // Installed metadata can supply the resolved version of a dependency.
    crate::core::github::is_known_dependency_input(path)
        || matches!(
            path.rsplit('/').next(),
            Some(
                "bun.lock"
                    | "bun.lockb"
                    | "METADATA"
                    | "PKG-INFO"
                    | ".npmrc"
                    | ".yarnrc"
                    | ".yarnrc.yml"
                    | "bunfig.toml"
                    | ".pnpmfile.cjs"
            )
        )
}

fn candidate_lock(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(crate::core::project_files::lockfile_name)
}

pub(super) fn fingerprint(
    root: &Path,
    relative: &Path,
    bounded: bool,
) -> io::Result<InputFingerprint> {
    let mut file = open_input(root, relative)?;
    if bounded && file.metadata()?.len() > MAX_LOCKFILE_BYTES {
        return Err(io::Error::other(
            "Optional scan input exceeds the supported size",
        ));
    }
    let modified = file.metadata()?.modified().ok();
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    if file.metadata()?.modified().ok() != modified {
        return Err(io::Error::other(
            "Scan input changed while it was being read",
        ));
    }
    Ok(InputFingerprint {
        digest: hash.finalize().into(),
        modified,
    })
}

fn open_input(root: &Path, relative: &Path) -> io::Result<File> {
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid scan input path",
        ));
    }
    let target = root.join(relative).canonicalize()?;
    let anchored = target.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Scan input points outside the source directory",
        )
    })?;
    #[cfg(unix)]
    let file = crate::core::secure_fs::AnchoredRoot::open(root)?
        .entry(anchored, false)?
        .open()?;
    #[cfg(not(unix))]
    let file = File::open(root.join(anchored))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular scan input",
        ));
    }
    Ok(file)
}

pub(super) fn incomplete(reason: &str) -> Error {
    Error::Scanner(format!("Incomplete scan evidence: {reason}"))
}

fn unreadable(path: &Path) -> Error {
    incomplete(&format!(
        "Could not read {} inside the scan source. Check the file and retry.",
        path.display()
    ))
}

#[derive(Deserialize)]
struct CargoLock {
    #[serde(default, rename = "package")]
    packages: Vec<CargoPackage>,
    #[serde(default)]
    patch: CargoLockPatches,
}

#[derive(Default, Deserialize)]
struct CargoLockPatches {
    #[serde(default)]
    unused: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

#[derive(Default)]
pub(super) struct CatalogedVersions {
    by_file: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>,
}

impl CatalogedVersions {
    pub(super) fn record(&mut self, name: &str, version: &str, component: &Value) {
        for path in super::syft_locations(component)
            .filter_map(|location| location.get("value")?.as_str())
            .map(|path| Path::new(path.trim_start_matches('/')))
            .filter(|path| {
                path.components()
                    .all(|part| matches!(part, Component::Normal(_)))
            })
        {
            self.record_pin(path, name, version);
        }
    }

    pub(super) fn record_pin(&mut self, path: &Path, name: &str, version: &str) {
        self.by_file
            .entry(path.to_path_buf())
            .or_default()
            .entry(name.to_owned())
            .or_default()
            .insert(version.to_owned());
    }

    pub(super) fn covers(&self, path: &Path, name: &str, version: &str) -> bool {
        self.by_file
            .get(path)
            .and_then(|packages| packages.get(name))
            .is_some_and(|versions| versions.contains(version))
    }
}

fn cargo_locks<'a>(
    inputs: &'a ScanInputs,
    inventory: &CatalogedVersions,
    warnings: &mut Vec<String>,
    audit: &mut CoverageAudit,
) -> BTreeMap<&'a Path, CargoLock> {
    let mut locks = BTreeMap::new();
    for path in inputs.paths().filter(|path| {
        is_project_input(path) && path.file_name().is_some_and(|name| name == "Cargo.lock")
    }) {
        let lock = inputs
            .read_text(path, MAX_LOCKFILE_BYTES)
            .ok()
            .and_then(|text| toml::from_str::<CargoLock>(&text).ok())
            .filter(|lock| {
                lock.packages
                    .iter()
                    .filter(|package| package.source.is_some())
                    .all(|package| inventory.covers(path, &package.name, &package.version))
            });
        if let Some(lock) = lock {
            locks.insert(path.parent().unwrap_or_else(|| Path::new("")), lock);
        } else {
            audit.rejected_sources.insert(path.to_path_buf());
            warnings.push(unresolved(path).to_string());
        }
    }
    locks
}

fn verify_cargo_manifest(
    inputs: &ScanInputs,
    path: &Path,
    locks: &BTreeMap<&Path, CargoResolution<'_>>,
    manifests: &BTreeMap<&Path, toml::Value>,
    configured_roots: &BTreeSet<&Path>,
    audit: &mut CoverageAudit,
) {
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    let Some(manifest) = manifests.get(directory) else {
        return;
    };
    let package = manifest.get("package");
    let declared_workspace = package
        .and_then(|table| table.get("workspace"))
        .and_then(toml::Value::as_str);
    let workspace = match declared_workspace {
        Some(relative) => inputs
            .root()
            .join(directory)
            .join(relative)
            .canonicalize()
            .ok()
            .and_then(|workspace| {
                workspace
                    .strip_prefix(inputs.root())
                    .ok()
                    .filter(|path| manifests.contains_key(path))
                    .map(Path::to_path_buf)
            }),
        None => directory
            .ancestors()
            .find(|dir| {
                manifests
                    .get(dir)
                    .and_then(|manifest| manifest.get("workspace"))
                    .is_some_and(|workspace| cargo_workspace_contains(workspace, dir, directory))
            })
            .map(Path::to_path_buf),
    };
    let lock_root = workspace.as_deref().unwrap_or(directory);
    let lock_path = lock_root.join("Cargo.lock");
    let resolution = locks.get(lock_root);
    let lock = resolution.map(|resolution| resolution.lock);
    let patches = if directory
        .ancestors()
        .any(|dir| configured_roots.contains(dir))
    {
        Err(SourceIssue::Unverified("Repository Cargo configuration can change the selected package sources. Supply the resolved build graph."))
    } else {
        resolution.map_or(Ok(&[][..]), |resolution| {
            resolution.patches.as_deref().map_err(|issue| *issue)
        })
    };
    let inherited = workspace
        .as_deref()
        .and_then(|dir| manifests.get(dir))
        .and_then(|manifest| manifest.get("workspace"))
        .and_then(|workspace| workspace.get("dependencies"));
    let owner = lock.zip(package).and_then(|(lock, package)| {
        let name = package.get("name")?.as_str()?;
        let version = package.get("version").and_then(toml::Value::as_str);
        let mut candidates = lock.packages.iter().filter(|entry| {
            entry.source.is_none()
                && entry.name == name
                && version.is_none_or(|version| entry.version == version)
        });
        let owner = candidates.next()?;
        candidates.next().is_none().then_some(owner)
    });
    let targets = manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .map(|(target, table)| (Some(target.as_str()), table));
    let mut all_pins = BTreeSet::new();
    let mut missing_pin = false;
    for (target, table) in std::iter::once((None, manifest)).chain(targets) {
        for group in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let legacy_group = group.replace('-', "_");
            let declarations = table
                .get(group)
                .or_else(|| table.get(&legacy_group))
                .and_then(toml::Value::as_table)
                .into_iter()
                .flatten();
            let mut missing = Vec::new();
            let mut selected = Vec::new();
            let mut issue = patches.err();
            let mut conditional = target.is_some() || manifest.get("features").is_some();
            for (name, spec) in declarations {
                let (effective, base) =
                    if spec.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                        (
                            inherited.and_then(|table| table.get(name)),
                            workspace.as_deref(),
                        )
                    } else {
                        (Some(spec), Some(directory))
                    };
                // Cargo.lock records resolved packages and edges, but no selected
                // features. Workspace members may add features to inherited requests.
                conditional |= std::iter::once(spec)
                    .chain(effective)
                    .any(cargo_selects_features);
                let pin = match (effective, base, lock, owner) {
                    (Some(spec), Some(base), Some(lock), Some(owner)) => {
                        patches.and_then(|patches| {
                            cargo_dependency_pin(inputs, lock, owner, patches, base, name, spec)
                        })
                    }
                    _ => Err(SourceIssue::Missing),
                };
                match pin {
                    Ok(pin) => {
                        all_pins.insert((&pin.name, &pin.version, &pin.source));
                        selected.push(pin);
                    }
                    Err(error) => {
                        missing_pin = true;
                        missing.push(name.as_str());
                        if matches!(error, SourceIssue::Conflict(_))
                            || (issue.is_none() && error != SourceIssue::Missing)
                        {
                            issue = Some(error);
                        }
                    }
                }
            }
            if missing.is_empty()
                && selected.is_empty()
                && (target.is_some() || group != "dependencies")
            {
                continue;
            }
            let scope =
                target.map_or_else(|| group.to_owned(), |target| format!("{target} {group}"));
            if let Some(issue) = issue {
                if matches!(issue, SourceIssue::Conflict(_)) {
                    audit.rejected_sources.insert(lock_path.clone());
                }
                audit.record(path, "Cargo", &scope, issue.evidence(&lock_path));
            } else if !missing.is_empty() {
                audit.warn_resolution(
                    path,
                    "Cargo",
                    Some(&scope),
                    format!(
                        "Cargo.lock did not verify {scope} in {} ({})",
                        path.display(),
                        missing.join(", ")
                    ),
                );
                audit.record(
                    path,
                    "Cargo",
                    &scope,
                    TargetEvidence::Missing(
                        "Cargo.lock lacks one or more current dependency edges in this scope.",
                    ),
                );
            } else if conditional {
                audit.record(path, "Cargo", &scope, TargetEvidence::Unverified(lock.map(|_| lock_path.as_path()), "Cargo features and target predicates require the resolved graph for the selected build."));
            } else if let Some(lock) = lock {
                let evidence =
                    match patches.and_then(|patches| cargo_graph(lock, selected, patches)) {
                        Ok(packages) => TargetEvidence::Verified {
                            source: &lock_path,
                            packages,
                        },
                        Err(error) => {
                            if matches!(error, SourceIssue::Conflict(_)) {
                                audit.rejected_sources.insert(lock_path.clone());
                            }
                            error.evidence(&lock_path)
                        }
                    };
                audit.record(path, "Cargo", &scope, evidence);
            } else {
                audit.record(
                    path,
                    "Cargo",
                    &scope,
                    TargetEvidence::Verified {
                        source: path,
                        packages: BTreeSet::new(),
                    },
                );
            }
        }
    }
    if let Some((lock, owner)) = lock.zip(owner).filter(|_| !missing_pin) {
        if owner.dependencies.iter().any(|edge| {
            cargo_edge(lock, edge)
                .is_some_and(|pin| !all_pins.contains(&(&pin.name, &pin.version, &pin.source)))
        }) {
            audit.rejected_sources.insert(lock_path.clone());
            audit.record(
                path,
                "Cargo",
                "dependencies",
                TargetEvidence::Conflicting(
                    &lock_path,
                    "Cargo.lock retains a direct edge absent from this project's declarations.",
                ),
            );
        }
    }
}

fn cargo_workspace_contains(workspace: &toml::Value, root: &Path, project: &Path) -> bool {
    if root == project {
        return true;
    }
    let Ok(member) = project.strip_prefix(root) else {
        return false;
    };
    let matches = |field| {
        workspace
            .get(field)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .any(|path| {
                glob::Pattern::new(path.trim_start_matches("./").trim_end_matches('/')).is_ok_and(
                    |pattern| {
                        pattern.matches_path_with(
                            member,
                            glob::MatchOptions {
                                require_literal_separator: true,
                                ..glob::MatchOptions::new()
                            },
                        )
                    },
                )
            })
    };
    matches("members") && !matches("exclude")
}

fn cargo_dependency_pin<'a>(
    inputs: &ScanInputs,
    lock: &'a CargoLock,
    owner: &CargoPackage,
    patches: &[&CargoPackage],
    base: &Path,
    name: &str,
    spec: &toml::Value,
) -> Result<&'a CargoPackage, SourceIssue> {
    let local = spec.get("path").and_then(toml::Value::as_str);
    if local.is_some_and(|relative| {
        !inputs
            .root()
            .join(base)
            .join(relative)
            .join("Cargo.toml")
            .canonicalize()
            .ok()
            .is_some_and(|path| {
                path.strip_prefix(inputs.root())
                    .is_ok_and(|path| inputs.includes(path))
            })
    }) {
        return Err(SourceIssue::Missing);
    }
    let real_name = spec
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(name);
    let requirement = spec
        .get("version")
        .and_then(toml::Value::as_str)
        .or_else(|| spec.as_str());
    let requirement = requirement
        .map(semver::VersionReq::parse)
        .transpose()
        .map_err(|_| SourceIssue::Missing)?;
    let git = spec.get("git").and_then(toml::Value::as_str);
    if local.is_none()
        && git.is_none()
        && spec
            .get("registry")
            .is_some_and(|registry| registry.as_str() != Some("crates-io"))
    {
        return Err(SourceIssue::Unverified(
            "The Cargo registry name needs its configured source identity.",
        ));
    }
    let mut pin = None;
    let mut wrong_source = false;
    for entry in owner
        .dependencies
        .iter()
        .filter_map(|edge| cargo_edge(lock, edge))
        .filter(|entry| {
            entry.name == real_name
                && requirement.as_ref().is_none_or(|requirement| {
                    semver::Version::parse(&entry.version)
                        .is_ok_and(|version| requirement.matches(&version))
                })
        })
    {
        let matches = if let Some(url) = git {
            cargo_sources::git_matches(url, spec, entry)
        } else if local.is_some() {
            entry.source.is_none()
        } else {
            cargo_sources::registry_pin(entry, patches)
        };
        if matches {
            if pin.replace(entry).is_some() {
                return Err(SourceIssue::Unverified(
                    "The Cargo dependency has more than one matching locked source.",
                ));
            }
        } else {
            wrong_source = true;
        }
    }
    pin.ok_or(if wrong_source {
        SourceIssue::Conflict(
            "The locked package source differs from the current Cargo dependency.",
        )
    } else {
        SourceIssue::Missing
    })
}

fn cargo_selects_features(request: &toml::Value) -> bool {
    request.get("optional").and_then(toml::Value::as_bool) == Some(true)
        || request
            .get("features")
            .is_some_and(|features| features.as_array().is_none_or(|items| !items.is_empty()))
        || ["default-features", "default_features"].iter().any(|key| {
            request
                .get(*key)
                .is_some_and(|value| value.as_bool() != Some(true))
        })
}

fn cargo_edge<'a>(lock: &'a CargoLock, edge: &str) -> Option<&'a CargoPackage> {
    let mut identity = edge.splitn(3, ' ');
    let name = identity.next()?;
    let version = identity.next();
    let source = identity
        .next()
        .and_then(|source| source.strip_prefix('(')?.strip_suffix(')'));
    let mut matches = lock.packages.iter().filter(|entry| {
        entry.name == name
            && version.is_none_or(|version| version == entry.version)
            && source.is_none_or(|source| {
                entry.source.as_deref().is_some_and(|locked| {
                    source == locked
                        || (source.starts_with("git+")
                            && locked
                                .split_once('#')
                                .is_some_and(|(reference, _)| reference == source))
                })
            })
    });
    let node = matches.next()?;
    matches.next().is_none().then_some(node)
}

fn cargo_graph<'a>(
    lock: &'a CargoLock,
    mut pending: Vec<&'a CargoPackage>,
    patches: &[&CargoPackage],
) -> Result<BTreeSet<CoveredPackage>, SourceIssue> {
    let mut visited = BTreeSet::new();
    let mut packages = BTreeSet::new();
    while let Some(node) = pending.pop() {
        if !visited.insert((&node.name, &node.version, &node.source)) {
            continue;
        }
        if node.source.is_some() {
            packages.insert(CoveredPackage {
                name: node.name.clone(),
                version: node.version.clone(),
            });
        }
        for dependency in &node.dependencies {
            let child = cargo_edge(lock, dependency).ok_or(SourceIssue::Unverified(
                "The locked Cargo graph contains an ambiguous or missing edge.",
            ))?;
            if node.source.as_deref()
                == Some("registry+https://github.com/rust-lang/crates.io-index")
                && !cargo_sources::registry_pin(child, patches)
            {
                return Err(SourceIssue::Conflict("The locked transitive Cargo source is inconsistent with the current crates.io patches."));
            }
            pending.push(child);
        }
    }
    Ok(packages)
}

pub(super) fn verify_cargo_and_python(
    inputs: &ScanInputs,
    cargo: &CatalogedVersions,
    python: &PythonCoverage,
    audit: &mut CoverageAudit,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let locks = cargo_locks(inputs, cargo, &mut warnings, audit);
    let mut manifests = BTreeMap::new();
    for path in inputs.paths().filter(|path| {
        is_project_input(path) && path.file_name().is_some_and(|name| name == "Cargo.toml")
    }) {
        let manifest = inputs
            .read_text(path, super::MAX_SUPPORTED_MANIFEST_BYTES)
            .ok()
            .and_then(|text| toml::from_str(&text).ok());
        if let Some(manifest) = manifest {
            manifests.insert(path.parent().unwrap_or_else(|| Path::new("")), manifest);
        } else {
            audit.record(
                path,
                "Cargo",
                "dependencies",
                TargetEvidence::Unverified(
                    Some(path),
                    "Cargo.toml could not be read as a project manifest.",
                ),
            );
        }
    }
    let resolutions = locks
        .iter()
        .map(|(&root, lock)| (root, CargoResolution::new(inputs, root, lock, &manifests)))
        .collect();
    let configured_roots = cargo_sources::configured_roots(inputs);
    for path in inputs.paths().filter(|path| is_project_input(path)) {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        match name {
            "Cargo.toml" => {
                verify_cargo_manifest(
                    inputs,
                    path,
                    &resolutions,
                    &manifests,
                    &configured_roots,
                    audit,
                );
            }
            name if is_python_lock(name) => {
                if let Err(error) = python.verify_lock(inputs, path, name, &mut warnings) {
                    warnings.push(error.to_string());
                    audit.rejected_sources.insert(path.to_path_buf());
                }
            }
            "pyproject.toml" if !audit.has_project(path, "Python") => {
                let manifest = inputs
                    .read_text(path, super::MAX_SUPPORTED_MANIFEST_BYTES)
                    .ok()
                    .and_then(|text| toml::from_str::<toml::Value>(&text).ok());
                let Some(manifest) = manifest else {
                    audit.record(
                        path,
                        "Python",
                        "Runtime",
                        TargetEvidence::Unverified(
                            Some(path),
                            "pyproject.toml could not be read as a project manifest.",
                        ),
                    );
                    continue;
                };
                let requirements = manifest
                    .get("project")
                    .and_then(|project| project.get("dependencies"))
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str);
                let evidence = if let Err(error) =
                    verify_python_requirements(path, requirements, python)
                {
                    audit.warn_resolution(path, "Python", Some("Runtime"), error.to_string());
                    TargetEvidence::Missing(
                        "Resolved packages matching the current Python requirements are missing.",
                    )
                } else {
                    verify_python_groups(path, &manifest, python, &mut warnings);
                    TargetEvidence::Unverified(None, "The resolved Python graph could not be assigned to this project's environment.")
                };
                audit.record(path, "Python", "Runtime", evidence);
            }
            name if is_requirements_file(name) => {
                let resolved = inputs.read_text(path, MAX_LOCKFILE_BYTES).and_then(|text| {
                    verify_python_requirements(path, text.lines(), python)?;
                    Ok(text)
                });
                let evidence = match resolved {
                    Ok(text) => {
                        audit.verified_requirements.insert(
                            path.to_string_lossy().replace('\\', "/"),
                            python.verified_requirements(path, &text),
                        );
                        TargetEvidence::Unverified(Some(path), "Requirements and installed pins do not specify the complete resolved graph for an environment.")
                    }
                    Err(error) => {
                        audit.warn_resolution(
                            path,
                            "Python",
                            Some("Requirements"),
                            error.to_string(),
                        );
                        TargetEvidence::Missing(
                            "Resolved packages matching the current Python requirements are missing.",
                        )
                    }
                };
                audit.record(path, "Python", "Requirements", evidence);
            }
            _ => {}
        }
    }
    warnings
}

#[derive(Default)]
pub(super) struct PythonCoverage {
    pub(super) versions: CatalogedVersions,
    packages_by_root: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>,
    installed_by_root: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>,
}

impl PythonCoverage {
    pub(super) fn record(&mut self, name: &str, version: &str, component: &Value) {
        let Some(name) = super::normalize_python_package_name(name) else {
            return;
        };
        self.versions.record(&name, version, component);
        for location in
            super::syft_locations(component).filter_map(|location| location.get("value")?.as_str())
        {
            let Some(root) = python_resolution_root(location) else {
                continue;
            };
            self.packages_by_root
                .entry(root.to_path_buf())
                .or_default()
                .entry(name.clone())
                .or_default()
                .insert(version.to_owned());
            if matches!(location.rsplit('/').next(), Some("METADATA" | "PKG-INFO")) {
                self.installed_by_root
                    .entry(root.to_path_buf())
                    .or_default()
                    .entry(name.clone())
                    .or_default()
                    .insert(version.to_owned());
            }
        }
    }

    fn verified_requirements(&self, path: &Path, contents: &str) -> BTreeSet<String> {
        let declared = self.versions.by_file.get(path);
        let installed = path
            .parent()
            .and_then(|root| self.installed_by_root.get(root));
        let mut verified = BTreeMap::<_, bool>::new();
        for requirement in contents.lines().filter_map(parse_python_requirement) {
            let name = requirement.name.as_ref();
            let supported = requirement.marker.is_true()
                && !matches!(requirement.version_or_url, Some(VersionOrUrl::Url(_)))
                && [declared, installed].into_iter().flatten().any(|packages| {
                    packages.get(name).is_some_and(|versions| {
                        versions
                            .iter()
                            .any(|version| python_version_satisfies(&requirement, version))
                    })
                });
            verified
                .entry(name.to_owned())
                .and_modify(|current| *current &= supported)
                .or_insert(supported);
        }
        verified
            .into_iter()
            .filter_map(|(name, valid)| valid.then_some(name))
            .collect()
    }

    fn covers(&self, path: &Path, requirement: &Requirement<VerbatimUrl>) -> bool {
        path.parent()
            .and_then(|directory| self.packages_by_root.get(directory))
            .and_then(|packages| packages.get(requirement.name.as_ref()))
            .is_some_and(|versions| {
                versions
                    .iter()
                    .any(|version| python_version_satisfies(requirement, version))
            })
    }

    fn verify_lock(
        &self,
        inputs: &ScanInputs,
        path: &Path,
        name: &str,
        warnings: &mut Vec<String>,
    ) -> Result<(), Error> {
        let contents = inputs.read_text(path, MAX_LOCKFILE_BYTES)?;
        let packages = if name == "Pipfile.lock" {
            let parsed: BTreeMap<String, Value> =
                serde_json::from_str(&contents).map_err(|_| unresolved(path))?;
            parsed
                .into_iter()
                .filter(|(group, _)| group != "_meta")
                .map(|(_, group)| {
                    let group = group.as_object().ok_or_else(|| unresolved(path))?;
                    Ok(group
                        .iter()
                        .map(|(name, spec)| {
                            let version = spec
                                .get("version")
                                .and_then(Value::as_str)
                                .and_then(|version| version.strip_prefix("=="))
                                .map(str::to_owned);
                            (name.clone(), version)
                        })
                        .collect::<Vec<_>>())
                })
                .collect::<Result<Vec<_>, Error>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        } else {
            let parsed: toml::Table = toml::from_str(&contents).map_err(|_| unresolved(path))?;
            let key = if name.starts_with("pylock") {
                "packages"
            } else {
                "package"
            };
            parsed
                .get(key)
                .map(|entries| {
                    let entries = entries.as_array().ok_or_else(|| unresolved(path))?;
                    entries
                        .iter()
                        .map(|entry| {
                            let name = entry
                                .get("name")
                                .and_then(toml::Value::as_str)
                                .ok_or_else(|| unresolved(path))?;
                            let version = entry
                                .get("version")
                                .and_then(toml::Value::as_str)
                                .map(str::to_owned);
                            Ok((name.to_owned(), version))
                        })
                        .collect::<Result<Vec<_>, Error>>()
                })
                .transpose()?
                .unwrap_or_default()
        };
        let missing = packages
            .into_iter()
            .filter(|(name, version)| {
                !super::normalize_python_package_name(name)
                    .zip(version.as_ref())
                    .is_some_and(|(name, version)| self.versions.covers(path, &name, version))
            })
            .map(|(name, version)| {
                version.map_or_else(|| name.clone(), |version| format!("{name} {version}"))
            })
            .collect::<BTreeSet<_>>();
        if !missing.is_empty() {
            warnings.push(format!(
                "Syft did not verify {} resolved Python package entries from {} (including {}).",
                missing.len(),
                path.display(),
                missing
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(())
    }
}

fn is_requirements_file(name: &str) -> bool {
    name.starts_with("requirements") && name.ends_with(".txt")
}

fn is_python_lock(name: &str) -> bool {
    matches!(
        name,
        "uv.lock" | "poetry.lock" | "Pipfile.lock" | "pdm.lock" | "pylock.toml"
    ) || name.ends_with(".py.lock")
        || (name.starts_with("pylock.") && name.ends_with(".toml"))
}

fn python_resolution_root(location: &str) -> Option<&Path> {
    let path = Path::new(location.trim_start_matches('/'));
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if is_requirements_file(name) || is_python_lock(name) || name == "pyproject.toml" {
        return path.parent();
    }
    if !matches!(name, "METADATA" | "PKG-INFO") {
        return None;
    }
    // Use the project containing the virtual environment, or the directory
    // where packages were installed directly (for example pip install -t).
    let installation = path.ancestors().nth(2)?;
    let environment = installation.ancestors().find(|directory| {
        directory
            .file_name()
            .is_some_and(|name| name == ".venv" || name == "venv")
    });
    environment.and_then(Path::parent).or(Some(installation))
}

fn verify_python_requirements<'a>(
    path: &Path,
    requirements: impl Iterator<Item = &'a str>,
    packages: &PythonCoverage,
) -> Result<(), Error> {
    let missing = requirements
        // Platform-qualified dependencies may legitimately be absent.
        .filter_map(parse_python_requirement)
        .filter(|requirement| {
            requirement.marker.is_true()
                && !matches!(requirement.version_or_url, Some(VersionOrUrl::Url(_)))
        })
        .any(|requirement| !packages.covers(path, &requirement));
    if missing {
        return Err(unresolved(path));
    }
    Ok(())
}

fn verify_python_groups(
    path: &Path,
    manifest: &toml::Value,
    packages: &PythonCoverage,
    warnings: &mut Vec<String>,
) {
    let extras = manifest
        .get("project")
        .and_then(|project| project.get("optional-dependencies"))
        .and_then(toml::Value::as_table);
    let groups = manifest
        .get("dependency-groups")
        .and_then(toml::Value::as_table);
    let group_names = groups
        .into_iter()
        .flat_map(|groups| groups.keys())
        .filter_map(|group| super::normalize_python_package_name(group))
        .collect::<BTreeSet<_>>();
    for (kind, declarations) in [("extra", extras), ("dependency group", groups)] {
        for (group, declarations) in declarations.into_iter().flatten() {
            let missing = declarations.as_array().is_none_or(|entries| {
                entries.iter().any(|entry| {
                    if let Some(requirement) = entry.as_str() {
                        return !python_requirement_covered(path, requirement, packages);
                    }
                    kind != "dependency group"
                        || !entry
                            .get("include-group")
                            .and_then(toml::Value::as_str)
                            .and_then(super::normalize_python_package_name)
                            .is_some_and(|include| group_names.contains(&include))
                })
            });
            if missing {
                warnings.push(format!("Resolved Python packages for {kind} {group} in {} could not be verified. Provide an up-to-date lockfile covering this group.", path.display()));
            }
        }
    }
    let poetry = manifest.get("tool").and_then(|tool| tool.get("poetry"));
    let poetry_dev = poetry
        .and_then(|poetry| poetry.get("dev-dependencies"))
        .map(|table| ("dev", table));
    let poetry_groups = poetry
        .and_then(|poetry| poetry.get("group"))
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter_map(|(name, group)| Some((name.as_str(), group.get("dependencies")?)));
    for (group, dependencies) in poetry_dev.into_iter().chain(poetry_groups) {
        if dependencies.as_table().is_none_or(|entries| {
            entries
                .keys()
                .any(|entry| !python_requirement_covered(path, entry, packages))
        }) {
            warnings.push(format!("Resolved Python packages for Poetry group {group} in {} could not be verified. Provide an up-to-date poetry.lock covering this group.", path.display()));
        }
    }
}

fn python_requirement_covered(path: &Path, requirement: &str, packages: &PythonCoverage) -> bool {
    parse_python_requirement(requirement)
        .is_some_and(|requirement| packages.covers(path, &requirement))
}

pub(super) fn parse_python_requirement(value: &str) -> Option<Requirement<VerbatimUrl>> {
    let requirement = value.split(" #").next()?.split(" --hash=").next()?;
    requirement.trim().parse().ok()
}

pub(super) fn python_version_satisfies(
    requirement: &Requirement<VerbatimUrl>,
    version: &str,
) -> bool {
    match &requirement.version_or_url {
        Some(VersionOrUrl::VersionSpecifier(specifiers)) => version
            .parse::<Version>()
            .is_ok_and(|version| specifiers.contains(&version)),
        Some(VersionOrUrl::Url(_)) => false,
        None => version.parse::<Version>().is_ok(),
    }
}

fn unresolved(path: &Path) -> Error {
    incomplete(&format!("Could not verify the dependency inventory from {}. Check the manifest and restore its resolution before retrying.", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scan_inputs(root: &Path, files: &[(&str, &str)]) -> ScanInputs {
        let listing = files
            .iter()
            .map(|(path, text)| {
                let target = root.join(path);
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::write(target, text).unwrap();
                json!({"location":{"path": format!("/{path}")}, "metadata":{"type":"RegularFile"}})
            })
            .collect::<Vec<_>>();
        ScanInputs::capture(
            root,
            &serde_json::to_vec(&json!({"files": listing})).unwrap(),
        )
        .unwrap()
    }

    fn from_file(path: &str) -> Value {
        json!({"properties": [{"name":"syft:location:0:path", "value":path}]})
    }

    #[test]
    fn changed_or_new_uncataloged_locks_require_another_catalog() {
        let tmp = tempfile::tempdir().unwrap();
        let capture = |files: &[(&str, &str)]| scan_inputs(tmp.path(), files);
        let start = capture(&[("process.lock", "pid 1")]);
        let listing = json!({"files":[{"location":{"path":"/process.lock"},"metadata":{"type":"RegularFile"}}]});
        let same = ScanInputs::capture(tmp.path(), &serde_json::to_vec(&listing).unwrap()).unwrap();
        assert!(!start.needs_lock_catalog(&same));
        let changed = capture(&[("process.lock", "pid 2")]);
        assert!(start.needs_lock_catalog(&changed));
        let mut added = capture(&[
            ("process.lock", "pid 1"),
            (".terraform.lock.hcl", "provider"),
        ]);
        assert!(start.same_selected_inputs(&added));
        assert!(start.needs_lock_catalog(&added));
        let path = PathBuf::from(".terraform.lock.hcl");
        let mut selected = BTreeSet::new();
        added
            .select_cataloged_locks(
                &BTreeMap::from([(path.clone(), "Terraform".into())]),
                &mut selected,
            )
            .unwrap();
        assert!(selected.contains(&path));
        assert!(added.includes(&path));
        assert!(!added.is_uncataloged_lock(&path));
        assert!(!added.same_selected_inputs(&start));
    }

    #[test]
    fn validates_inherited_cargo_dev_and_target_dependencies_against_the_owner_and_lockfile() {
        let root = tempfile::tempdir().unwrap();
        let inputs = scan_inputs(root.path(), &[
            ("Cargo.toml", "[workspace]\nmembers = ['member']\n[workspace.dependencies]\nalias = {package = 'lib', version = '=1.0.0'}\n"),
            ("member/Cargo.toml", "[package]\nname = 'member'\nversion = '0.1.0'\n[dev-dependencies]\nalias.workspace = true\n[build-dependencies]\nlib = '=2.0.0'\n[target.'cfg(unix)'.dependencies]\nlib = '=1.0.0'\n"),
            ("Cargo.lock", r#"version = 4
[[package]]
name = 'member'
version = '0.1.0'
dependencies = ['lib 1.0.0']
[[package]]
name = 'lib'
version = '1.0.0'
source = 'registry+https://github.com/rust-lang/crates.io-index'
[[package]]
name = 'lib'
version = '2.0.0'
source = 'registry+https://github.com/rust-lang/crates.io-index'
"#),
        ]);
        let mut cargo = CatalogedVersions::default();
        let python = PythonCoverage::default();
        cargo.record("lib", "1.0.0", &from_file("/Cargo.lock"));
        cargo.record("lib", "2.0.0", &from_file("/sibling/Cargo.lock"));
        let mut audit = CoverageAudit::default();
        let warnings = verify_cargo_and_python(&inputs, &cargo, &python, &mut audit);
        assert!(audit.rejected_sources.contains(Path::new("Cargo.lock")));
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("Cargo.lock")));
        cargo.record("lib", "2.0.0", &from_file("/Cargo.lock"));
        let mut audit = CoverageAudit::default();
        let warnings = verify_cargo_and_python(&inputs, &cargo, &python, &mut audit);
        let warnings: Vec<_> = warnings
            .iter()
            .map(String::as_str)
            .chain(audit.unresolved_warnings())
            .collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("build-dependencies"));
    }

    #[test]
    fn verifies_python_groups_and_exact_lock_entries_with_corresponding_provenance() {
        let root = tempfile::tempdir().unwrap();
        let project = r#"
[project.optional-dependencies]
feature = ["feature-lib==2.0"]
[dependency-groups]
dev = ["Dev_Lib>=1", {include-group = "lint"}]
lint = ["lint-lib==3.0.0; python_version < '3.14'"]
"#;
        let inputs = scan_inputs(
            root.path(),
            &[
                ("app/pyproject.toml", project),
                (
                    "app/uv.lock",
                    "version = 1\n[[package]]\nname = 'dev-lib'\nversion = '1.0.0'\n",
                ),
            ],
        );
        let cargo = CatalogedVersions::default();
        let mut python = PythonCoverage::default();
        python.record("dev-lib", "1.0.0", &from_file("/other/uv.lock"));
        python.record("feature-lib", "1.0.0", &from_file("/app/uv.lock"));
        let warnings =
            verify_cargo_and_python(&inputs, &cargo, &python, &mut CoverageAudit::default());
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        python.record("dev-lib", "1.0.0", &from_file("/app/uv.lock"));
        python.record("feature-lib", "2.0.0", &from_file("/app/uv.lock"));
        python.record("lint-lib", "3.0", &from_file("/app/uv.lock"));
        assert!(
            verify_cargo_and_python(&inputs, &cargo, &python, &mut CoverageAudit::default())
                .is_empty()
        );
    }
}
