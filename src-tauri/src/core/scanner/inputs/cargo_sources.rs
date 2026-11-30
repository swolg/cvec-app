use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{
    cargo_dependency_pin, cargo_edge, cargo_selects_features, CargoLock, CargoPackage, ScanInputs,
    TargetEvidence,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceIssue {
    Missing,
    Unverified(&'static str),
    Conflict(&'static str),
}

impl SourceIssue {
    pub(super) fn evidence(self, path: &Path) -> TargetEvidence<'_> {
        match self {
            Self::Missing => {
                TargetEvidence::Missing("Cargo.lock is missing a declared dependency.")
            }
            Self::Unverified(reason) => TargetEvidence::Unverified(Some(path), reason),
            Self::Conflict(reason) => TargetEvidence::Conflicting(path, reason),
        }
    }
}

const UNKNOWN_PATCH: SourceIssue = SourceIssue::Unverified(
    "This Cargo patch requires the package manager's resolved build graph.",
);
const STALE_PATCH: SourceIssue =
    SourceIssue::Conflict("Cargo.lock does not match the patch declared by the workspace root.");

pub(super) struct CargoResolution<'a> {
    pub(super) lock: &'a CargoLock,
    pub(super) patches: Result<Vec<&'a CargoPackage>, SourceIssue>,
}

impl<'a> CargoResolution<'a> {
    pub(super) fn new(
        inputs: &ScanInputs,
        root: &Path,
        lock: &'a CargoLock,
        manifests: &BTreeMap<&Path, toml::Value>,
    ) -> Self {
        Self {
            lock,
            patches: check_patches(inputs, root, lock, manifests),
        }
    }
}

pub(super) fn configured_roots(inputs: &ScanInputs) -> BTreeSet<&Path> {
    inputs
        .paths()
        .filter(|path| {
            super::is_project_input(path)
                && (path.ends_with(".cargo/config") || path.ends_with(".cargo/config.toml"))
        })
        .filter_map(|path| {
            let directory = path.parent()?;
            // Cargo prefers the extensionless file if both exist.
            if path.ends_with("config.toml") && inputs.includes(&directory.join("config")) {
                return None;
            }
            let config = inputs
                .read_text(path, super::super::MAX_SUPPORTED_MANIFEST_BYTES)
                .ok()
                .and_then(|text| toml::from_str::<toml::Table>(&text).ok());
            let affects_sources = config.is_none_or(|config| {
                ["patch", "paths", "include"]
                    .iter()
                    .any(|key| config.contains_key(*key))
                    || config
                        .get("source")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|sources| {
                            sources
                                .values()
                                .any(|source| source.get("replace-with").is_some())
                        })
            });
            directory.parent().filter(|_| affects_sources)
        })
        .collect()
}

pub(super) fn registry_pin(entry: &CargoPackage, patches: &[&CargoPackage]) -> bool {
    if patches.iter().any(|patch| std::ptr::eq(*patch, entry)) {
        return true;
    }
    entry
        .source
        .as_deref()
        .is_some_and(|source| source.starts_with("registry+") || source.starts_with("sparse+"))
        && !patches
            .iter()
            .any(|patch| patch.name == entry.name && patch.version == entry.version)
}

pub(super) fn git_matches(url: &str, spec: &toml::Value, package: &CargoPackage) -> bool {
    let Some(locked) = package
        .source
        .as_deref()
        .and_then(|source| source.strip_prefix("git+"))
        .and_then(|source| reqwest::Url::parse(source).ok())
    else {
        return false;
    };
    if !locked.fragment().is_some_and(|hash| {
        matches!(hash.len(), 40 | 64) && hash.bytes().all(|b| b.is_ascii_hexdigit())
    }) {
        return false;
    }
    // Cargo stores the requested reference in the query and the peeled commit
    // in the fragment. An annotated tag object and its commit have different IDs.
    let mut selectors = ["rev", "tag", "branch"]
        .into_iter()
        .filter_map(|key| spec.get(key).map(|value| (key, value)));
    let mut locked_selectors = locked.query_pairs();
    let same_reference = match (selectors.next(), locked_selectors.next()) {
        (None, None) => true,
        (Some((key, value)), Some((locked_key, locked_value))) => {
            key == locked_key && value.as_str() == Some(locked_value.as_ref())
        }
        _ => false,
    };
    if !same_reference || selectors.next().is_some() || locked_selectors.next().is_some() {
        return false;
    }
    let mut origin = locked;
    origin.set_query(None);
    origin.set_fragment(None);
    reqwest::Url::parse(url).is_ok_and(|requested| requested == origin)
}

fn local_project<'a>(
    inputs: &ScanInputs,
    base: &Path,
    path: &str,
    manifests: &'a BTreeMap<&Path, toml::Value>,
) -> Result<(&'a Path, &'a toml::Value), SourceIssue> {
    let absolute = inputs
        .root()
        .join(base)
        .join(path)
        .canonicalize()
        .map_err(|_| UNKNOWN_PATCH)?;
    let directory = absolute
        .strip_prefix(inputs.root())
        .map_err(|_| UNKNOWN_PATCH)?;
    manifests
        .get_key_value(directory)
        .map(|(&dir, manifest)| (dir, manifest))
        .ok_or(UNKNOWN_PATCH)
}

fn check_patches<'a>(
    inputs: &ScanInputs,
    root: &Path,
    lock: &'a CargoLock,
    manifests: &BTreeMap<&Path, toml::Value>,
) -> Result<Vec<&'a CargoPackage>, SourceIssue> {
    let mut selected = Vec::new();
    let Some(manifest) = manifests.get(root) else {
        return Ok(selected);
    };
    if manifest.get("replace").is_some() {
        return Err(UNKNOWN_PATCH);
    }
    let Some(patch) = manifest.get("patch") else {
        return Ok(selected);
    };
    let mut local = Vec::new();
    for (registry, entries) in patch.as_table().ok_or(UNKNOWN_PATCH)? {
        if registry != "crates-io" && registry != "https://github.com/rust-lang/crates.io-index" {
            return Err(UNKNOWN_PATCH);
        }
        for (alias, spec) in entries.as_table().ok_or(UNKNOWN_PATCH)? {
            let name = spec
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(alias);
            let path = spec.get("path").and_then(toml::Value::as_str);
            let git = spec.get("git").and_then(toml::Value::as_str);
            if path.is_some() == git.is_some() {
                return Err(UNKNOWN_PATCH);
            }
            let mut local_manifest = None;
            let mut version = None;
            if let Some(path) = path {
                let (directory, manifest) = local_project(inputs, root, path, manifests)?;
                let package = manifest.get("package").ok_or(UNKNOWN_PATCH)?;
                if package.get("name").and_then(toml::Value::as_str) != Some(name) {
                    return Err(STALE_PATCH);
                }
                version = Some(
                    package
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .ok_or(UNKNOWN_PATCH)?,
                );
                local_manifest = Some((directory, manifest));
            }
            let range = spec
                .get("version")
                .map(|v| {
                    semver::VersionReq::parse(v.as_str().ok_or(UNKNOWN_PATCH)?)
                        .map_err(|_| UNKNOWN_PATCH)
                })
                .transpose()?;
            let matches = |pin: &CargoPackage| {
                pin.name == name
                    && range.as_ref().is_none_or(|range| {
                        semver::Version::parse(&pin.version).is_ok_and(|v| range.matches(&v))
                    })
                    && if let Some(git) = git {
                        git_matches(git, spec, pin)
                    } else {
                        version == Some(pin.version.as_str()) && pin.source.is_none()
                    }
            };
            let mut applied = lock.packages.iter().filter(|pin| matches(pin));
            if let Some(pin) = applied.next() {
                if applied.next().is_some() {
                    return Err(UNKNOWN_PATCH);
                }
                selected.push(pin);
                if let Some((directory, manifest)) = local_manifest {
                    local.push((directory, manifest, pin));
                }
            } else if !lock.patch.unused.iter().any(matches) {
                return Err(STALE_PATCH);
            }
        }
    }
    // A path patch's version does not identify its contents. Check its current
    // manifest against the consuming workspace lock, even if it has its own lock.
    let mut checked = BTreeSet::new();
    while let Some((dir, manifest, owner)) = local.pop() {
        let package = manifest.get("package").ok_or(UNKNOWN_PATCH)?;
        let version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .ok_or(UNKNOWN_PATCH)?;
        if package.get("name").and_then(toml::Value::as_str) != Some(&owner.name)
            || version != owner.version
        {
            return Err(STALE_PATCH);
        }
        if !checked.insert(dir) {
            continue;
        }
        if manifest.get("features").is_some() || manifest.get("target").is_some() {
            return Err(UNKNOWN_PATCH);
        }
        let mut edges = BTreeSet::new();
        for group in ["dependencies", "build-dependencies", "build_dependencies"] {
            if let Some(deps) = manifest.get(group) {
                for (name, spec) in deps.as_table().ok_or(UNKNOWN_PATCH)? {
                    if spec.get("workspace").is_some() || cargo_selects_features(spec) {
                        return Err(UNKNOWN_PATCH);
                    }
                    let child = spec
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .map(|path| local_project(inputs, dir, path, manifests))
                        .transpose()?;
                    let pin = cargo_dependency_pin(inputs, lock, owner, &selected, dir, name, spec)
                        .map_err(|issue| {
                            if issue == SourceIssue::Missing {
                                STALE_PATCH
                            } else {
                                issue
                            }
                        })?;
                    if let Some((directory, child)) = child {
                        local.push((directory, child, pin));
                    }
                    edges.insert((&pin.name, &pin.version, &pin.source));
                }
            }
        }
        for edge in &owner.dependencies {
            let pin = cargo_edge(lock, edge).ok_or(STALE_PATCH)?;
            if !edges.contains(&(&pin.name, &pin.version, &pin.source)) {
                // Workspace members may also have development-only edges.
                return Err(UNKNOWN_PATCH);
            }
        }
    }
    Ok(selected)
}
