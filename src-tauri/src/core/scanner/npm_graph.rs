use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use deno_semver::npm::{parse_npm_version, parse_npm_version_req};
use serde::Deserialize;
use serde_json::{json, Value};

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{CatalogedVersions, ScanInputs, MAX_LOCKFILE_BYTES};
use super::javascript::{Manager, Projects};
use super::npm_coverage::registry_dependency;
use super::MAX_SUPPORTED_MANIFEST_BYTES;
use crate::core::models::CoveredPackage;

type Declarations = BTreeMap<String, String>;
const MAX_VISITED_PACKAGES: usize = 50_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NpmLock {
    lockfile_version: u32,
    #[serde(default)]
    packages: BTreeMap<PathBuf, LockedNode>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LockedNode {
    name: Option<String>,
    version: Option<String>,
    resolved: Option<PathBuf>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    in_bundle: bool,
    #[serde(default)]
    has_shrinkwrap: bool,
    #[serde(default)]
    dependencies: Declarations,
    #[serde(default)]
    dev_dependencies: Declarations,
    #[serde(default)]
    optional_dependencies: Declarations,
    #[serde(default)]
    peer_dependencies: Declarations,
    #[serde(default)]
    peer_dependencies_meta: BTreeMap<String, Value>,
    workspaces: Option<Value>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    dependencies: Declarations,
    #[serde(default)]
    dev_dependencies: Declarations,
    #[serde(default)]
    optional_dependencies: Declarations,
    #[serde(default)]
    peer_dependencies: Declarations,
    #[serde(default)]
    peer_dependencies_meta: BTreeMap<String, Value>,
    workspaces: Option<Value>,
    overrides: Option<Value>,
}

#[derive(Clone, Copy)]
enum GraphError {
    Conflict(&'static str),
    Unverified(&'static str),
}

const DIFFERENT_REQUESTS: GraphError = GraphError::Conflict(
    "The lockfile's direct dependency declarations differ from this package.json.",
);
const DIFFERENT_VERSION: GraphError =
    GraphError::Conflict("A resolved dependency version contradicts the declared npm requirement.");
const MISSING_EDGE: GraphError = GraphError::Unverified(
    "The lockfile does not contain a complete, identifiable package graph for this project.",
);
const COMPLEX_OVERRIDE: GraphError =
    GraphError::Unverified("This npm override needs the package manager's resolved build graph.");

const MAX_OVERRIDE_DEPTH: usize = 32;
const MAX_OVERRIDE_RULES: usize = 4096;

#[derive(Default)]
struct OverrideRule<'a> {
    key: &'a str,
    name: &'a str,
    selector: Option<deno_semver::VersionReq>,
    replacement: Option<&'a str>,
    parent: Option<usize>,
    children: Vec<usize>,
}

struct Overrides<'a>(Vec<OverrideRule<'a>>);

impl Manifest {
    fn root_overrides(&self) -> Result<Overrides<'_>, GraphError> {
        let mut rules = Overrides(vec![OverrideRule::default()]);
        if let Some(config) = &self.overrides {
            rules.add_children(self, config, 0, 0)?;
        }
        Ok(rules)
    }
}

impl<'a> Overrides<'a> {
    fn add_children(
        &mut self,
        manifest: &'a Manifest,
        config: &'a Value,
        parent: usize,
        depth: usize,
    ) -> Result<(), GraphError> {
        if depth > MAX_OVERRIDE_DEPTH {
            return Err(COMPLEX_OVERRIDE);
        }
        for (key, value) in config.as_object().ok_or(COMPLEX_OVERRIDE)? {
            if key == "." && parent != 0 {
                continue;
            }
            if self.0.len() >= MAX_OVERRIDE_RULES {
                return Err(COMPLEX_OVERRIDE);
            }
            let (name, specifier) = key
                .rsplit_once('@')
                .filter(|(name, _)| !name.is_empty())
                .map_or((key.as_str(), "*"), |(name, spec)| (name, spec));
            if !valid_package_name(name) {
                return Err(COMPLEX_OVERRIDE);
            }
            let selector = if specifier == "*" {
                None
            } else {
                let selector = parse_npm_version_req(specifier).map_err(|_| COMPLEX_OVERRIDE)?;
                if selector.range().is_none() {
                    return Err(COMPLEX_OVERRIDE);
                }
                Some(selector)
            };
            let raw = match value {
                Value::String(spec) => spec.as_str(),
                Value::Object(nested) => nested
                    .get(".")
                    .map_or(Ok(specifier), |dot| dot.as_str().ok_or(COMPLEX_OVERRIDE))?,
                _ => return Err(COMPLEX_OVERRIDE),
            };
            let replacement = if let Some(reference) = raw.strip_prefix('$') {
                Some(
                    [
                        &manifest.dev_dependencies,
                        &manifest.optional_dependencies,
                        &manifest.dependencies,
                        &manifest.peer_dependencies,
                    ]
                    .into_iter()
                    .find_map(|group| group.get(reference).filter(|spec| !spec.is_empty()))
                    .ok_or(COMPLEX_OVERRIDE)?
                    .as_str(),
                )
            } else {
                (!matches!(raw, "" | "*")).then_some(raw)
            };
            let id = self.0.len();
            self.0.push(OverrideRule {
                key,
                name,
                selector,
                replacement,
                parent: Some(parent),
                children: Vec::new(),
            });
            self.0[parent].children.push(id);
            if value.is_object() {
                self.add_children(manifest, value, id, depth + 1)?;
            }
        }
        Ok(())
    }

    fn edge(
        &self,
        context: usize,
        name: &str,
        requested: &str,
    ) -> Result<(usize, Option<&'a str>), GraphError> {
        let mut shadowed = BTreeSet::new();
        let mut selected = None;
        for id in std::iter::successors(Some(context), |&id| self.0[id].parent) {
            for rule_id in self.0[id]
                .children
                .iter()
                .copied()
                .chain((id != 0).then_some(id))
            {
                let rule = &self.0[rule_id];
                if rule.name != name || !shadowed.insert(rule.key) {
                    continue;
                }
                if let Some(selector) = &rule.selector {
                    let request = registry_dependency(name, requested)
                        .and_then(|(_, spec)| parse_npm_version_req(spec).ok())
                        .filter(|req| req.range().is_some())
                        .ok_or(COMPLEX_OVERRIDE)?;
                    if !selector.intersects(&request) {
                        continue;
                    }
                }
                // Distinct overlapping selectors can depend on npm's declaration order.
                if selected.replace((rule_id, rule.replacement)).is_some() {
                    return Err(COMPLEX_OVERRIDE);
                }
            }
        }
        Ok(selected.unwrap_or((context, None)))
    }
}

pub(super) fn verify(
    inputs: &ScanInputs,
    projects: &Projects,
    catalog: &mut CatalogedVersions,
    audit: &mut CoverageAudit,
    native: bool,
) -> Vec<Value> {
    let mut supplemental = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    let mut locks = BTreeMap::new();
    for path in inputs.paths().filter(|path| inputs.is_project(path)) {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("package.json") => {
                let manifest = inputs
                    .read_text(path, MAX_SUPPORTED_MANIFEST_BYTES)
                    .ok()
                    .and_then(|text| {
                        serde_json::from_str::<Manifest>(text.trim_start_matches('\u{feff}')).ok()
                    });
                if let Some(manifest) = manifest {
                    manifests.insert(path.parent().unwrap_or(Path::new("")), manifest);
                } else {
                    audit.record(
                        path,
                        "JavaScript",
                        "Runtime",
                        TargetEvidence::Unverified(
                            Some(path),
                            "package.json could not be read as a project manifest.",
                        ),
                    );
                }
            }
            Some("npm-shrinkwrap.json" | "package-lock.json") => {
                let root = path.parent().unwrap_or_else(|| Path::new(""));
                let manifest = root.join("package.json");
                let orphan = !inputs.includes(&manifest) && !projects.owns_lock(path);
                let shrinkwrap = root.join("npm-shrinkwrap.json");
                if path.ends_with("package-lock.json")
                    && (projects.selected(&manifest, &shrinkwrap)
                        || orphan && inputs.includes(&shrinkwrap))
                {
                    audit.rejected_sources.insert(path.to_path_buf());
                    continue;
                }
                if !orphan && !projects.uses(path) {
                    continue;
                }
                let contents = inputs.read_text(path, MAX_LOCKFILE_BYTES).ok();
                let text = contents
                    .as_deref()
                    .map(|text| text.trim_start_matches('\u{feff}'));
                let lock = text.and_then(|text| serde_json::from_str::<NpmLock>(text).ok());
                if native && path.ends_with("npm-shrinkwrap.json") {
                    if let Some((lock, text)) = lock.as_ref().zip(text) {
                        let pins = lock.shrinkwrap_pins(text);
                        let extra = pins
                            .into_iter()
                            .filter_map(|pin| shrinkwrap_artifact(path, &pin, catalog))
                            .collect::<Vec<_>>();
                        supplemental.insert(path.to_path_buf(), extra);
                    }
                }
                locks.insert(path, lock);
            }
            _ => {}
        }
    }
    let mut conflicting = BTreeSet::new();
    let mut other_evidence = BTreeSet::new();
    for (directory, manifest) in &manifests {
        let project = directory.join("package.json");
        let Some(resolution) = projects
            .resolution(&project)
            .filter(|r| r.manager == Manager::Npm)
        else {
            continue;
        };
        let source = resolution.lock.as_path();
        let Some(lock) = locks.get(source) else {
            continue;
        };
        let root = source.parent().unwrap_or_else(|| Path::new(""));
        let importer = directory
            .strip_prefix(root)
            .expect("npm workspace root is an ancestor");
        let result = lock
            .as_ref()
            .filter(|lock| matches!(lock.lockfile_version, 2 | 3))
            .and_then(|lock| lock.packages.get(importer).map(|node| (lock, node)))
            .ok_or(MISSING_EDGE)
            .and_then(|(lock, node)| {
                let requests_match = node.dependencies == manifest.dependencies
                    && node.dev_dependencies == manifest.dev_dependencies
                    && node.optional_dependencies == manifest.optional_dependencies
                    && node.peer_dependencies == manifest.peer_dependencies
                    && node.peer_dependencies_meta == manifest.peer_dependencies_meta
                    && manifest
                        .name
                        .as_deref()
                        .zip(node.name.as_deref())
                        .is_none_or(|(source, locked)| source == locked)
                    && manifest
                        .version
                        .as_deref()
                        .zip(node.version.as_deref())
                        .is_none_or(|(source, locked)| source == locked)
                    && node.workspaces == manifest.workspaces;
                requests_match
                    .then_some((lock, node))
                    .ok_or(DIFFERENT_REQUESTS)
            });
        let overrides = manifests
            .get(root)
            .ok_or(MISSING_EDGE)
            .and_then(Manifest::root_overrides);
        let development = !manifest.dev_dependencies.is_empty();
        for (target, include_dev) in [("Runtime", false), ("Development", true)]
            .into_iter()
            .filter(|(_, dev)| !dev || development)
        {
            let selected = result.and_then(|(lock, node)| {
                lock.graph(
                    importer,
                    node,
                    include_dev,
                    overrides.as_ref().map_err(|e| *e)?,
                    source,
                    catalog,
                )
            });
            let evidence = match selected {
                Ok(packages) => {
                    other_evidence.insert(source);
                    TargetEvidence::Verified { source, packages }
                }
                Err(GraphError::Conflict(reason)) => {
                    conflicting.insert(source);
                    TargetEvidence::Conflicting(source, reason)
                }
                Err(GraphError::Unverified(reason)) => {
                    other_evidence.insert(source);
                    TargetEvidence::Unverified(Some(source), reason)
                }
            };
            audit.record(&project, "JavaScript", target, evidence);
        }
    }
    audit.rejected_sources.extend(
        conflicting
            .difference(&other_evidence)
            .map(|p| p.to_path_buf()),
    );
    for source in locks.keys().copied() {
        let root = source.parent().unwrap_or_else(|| Path::new(""));
        if !inputs.includes(&root.join("package.json")) {
            audit.unknown_targets(
                source,
                "JavaScript",
                "npm dependency graph",
                Some(source),
                "The lockfile has no project manifest to verify its dependency graph.",
            );
        }
    }
    supplemental
        .into_iter()
        .filter(|(path, _)| !audit.rejected_sources.contains(path))
        .flat_map(|(_, packages)| packages)
        .collect()
}

pub(super) fn workspace_members(
    inputs: &ScanInputs,
    source: &Path,
    manifests: &BTreeMap<&Path, Value>,
) -> BTreeSet<PathBuf> {
    let Some(root) = source.parent() else {
        return BTreeSet::new();
    };
    let lock = inputs
        .read_text(source, MAX_LOCKFILE_BYTES)
        .ok()
        .and_then(|text| serde_json::from_str::<NpmLock>(text.trim_start_matches('\u{feff}')).ok());
    let Some(lock) = lock else {
        return BTreeSet::new();
    };
    let Some(root_node) = lock.packages.get(Path::new("")) else {
        return BTreeSet::new();
    };
    let Some(current) = manifests
        .get(root)
        .and_then(|manifest| Manifest::deserialize(manifest).ok())
    else {
        return BTreeSet::new();
    };
    manifests
        .iter()
        .filter_map(|(&directory, data)| {
            let importer = directory.strip_prefix(root).ok()?;
            if importer.as_os_str().is_empty() {
                return None;
            }
            let member = Manifest::deserialize(data).ok()?;
            workspace_member(root_node, &current, importer, &member, &lock)
                .filter(|matches| *matches)
                .map(|_| directory.to_path_buf())
        })
        .collect()
}

fn workspace_member(
    root: &LockedNode,
    current: &Manifest,
    importer: &Path,
    member: &Manifest,
    lock: &NpmLock,
) -> Option<bool> {
    // The root's checked-in workspace configuration and the native lock's
    // workspace link must both name this same member.
    let config = current.workspaces.as_ref()?;
    if root.workspaces.as_ref()? != config {
        return None;
    }
    let name = member.name.as_deref()?;
    let link = lock.packages.get(&dependency_path(Path::new(""), name)?)?;
    Some(
        workspace_matches(config, importer)?
            && link.link
            && link.resolved.as_deref() == Some(importer)
            && lock.packages.contains_key(importer),
    )
}

pub(super) fn workspace_matches(config: &Value, importer: &Path) -> Option<bool> {
    let patterns = config
        .as_array()
        .or_else(|| config.get("packages")?.as_array())?;
    patterns.iter().try_fold(false, |matched, pattern| {
        let pattern = pattern.as_str()?;
        if pattern.starts_with('!') || pattern.contains(['{', '}', '(', ')']) {
            return None;
        }
        let pattern =
            glob::Pattern::new(pattern.trim_start_matches("./").trim_end_matches('/')).ok()?;
        Some(
            matched
                || pattern.matches_path_with(
                    importer,
                    glob::MatchOptions {
                        require_literal_separator: true,
                        ..glob::MatchOptions::new()
                    },
                ),
        )
    })
}

pub(super) fn valid_package_name(name: &str) -> bool {
    let (scope, name) = name
        .split_once('/')
        .map_or((None, name), |(scope, name)| (Some(scope), name));
    let valid = |value: &str| {
        !value.is_empty()
            && !matches!(value, "." | "..")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
    };
    valid(name) && scope.is_none_or(|scope| scope.strip_prefix('@').is_some_and(valid))
}

fn dependency_path(base: &Path, name: &str) -> Option<PathBuf> {
    valid_package_name(name).then(|| base.join("node_modules").join(name))
}

fn edges(node: &LockedNode, include_dev: bool) -> impl Iterator<Item = (&str, &str, bool)> {
    node.dependencies
        .iter()
        .chain(node.peer_dependencies.iter())
        .filter(|(name, _)| !node.optional_dependencies.contains_key(*name))
        .map(|(name, requested)| {
            let optional_peer = node
                .peer_dependencies_meta
                .get(name)
                .and_then(|meta| meta["optional"].as_bool())
                == Some(true)
                && !node.dependencies.contains_key(name);
            (name.as_str(), requested.as_str(), optional_peer)
        })
        .chain(
            node.optional_dependencies
                .iter()
                // An optional install may be skipped on a particular platform.
                // With no lock entry there is no evidence for that exclusion.
                .map(|(name, requested)| (name.as_str(), requested.as_str(), false)),
        )
        .chain(
            node.dev_dependencies
                .iter()
                .filter(move |(name, _)| {
                    include_dev
                        && !node.dependencies.contains_key(*name)
                        && !node.optional_dependencies.contains_key(*name)
                })
                .map(|(name, requested)| (name.as_str(), requested.as_str(), false)),
        )
}

fn shrinkwrap_artifact(
    source: &Path,
    pin: &CoveredPackage,
    catalog: &mut CatalogedVersions,
) -> Option<Value> {
    let name = pin.name.as_str();
    let version = pin.version.as_str();
    if !valid_package_name(name)
        || version.len() > 256
        || parse_npm_version(version).is_err()
        || catalog.covers(source, name, version)
    {
        return None;
    }
    let (scope, simple_name) = name
        .split_once('/')
        .map_or((None, name), |(scope, name)| (Some(scope), name));
    let mut purl = packageurl::PackageUrl::new("npm", simple_name).ok()?;
    if let Some(scope) = scope {
        purl.with_namespace(scope).ok()?;
    }
    purl.with_version(version).ok()?;
    let path = format!("/{}", source.to_string_lossy().replace('\\', "/"));
    let id =
        crate::core::hashing::sha256_hex(format!("cvec-npm-shrinkwrap\0{path}\0{purl}").as_bytes());
    catalog.record_pin(source, name, version);
    Some(
        json!({"id":id,"name":name,"version":version,"type":"npm","language":"javascript","purl":purl.to_string(),
        "foundBy":"cvec-npm-shrinkwrap","locations":[{"path":path,"accessPath":path,"annotations":{"evidence":"primary"}}]}),
    )
}

impl NpmLock {
    // Syft may omit npm-shrinkwrap.json. Its pins still identify packages for
    // Grype. Binding a graph to the project also requires its importer and edges.
    fn shrinkwrap_pins(&self, text: &str) -> BTreeSet<CoveredPackage> {
        let mut pins = BTreeSet::new();
        if self.lockfile_version == 1 {
            let Ok(legacy) = serde_json::from_str::<Value>(text) else {
                return pins;
            };
            let mut pending = vec![&legacy];
            let mut visited = 0;
            while let Some(parent) = pending.pop() {
                for (name, node) in parent["dependencies"].as_object().into_iter().flatten() {
                    visited += 1;
                    if visited > MAX_VISITED_PACKAGES {
                        return BTreeSet::new();
                    }
                    if let Some(version) = node["version"].as_str() {
                        let (name, version) =
                            registry_dependency(name, version).unwrap_or((name, version));
                        pins.insert(CoveredPackage {
                            name: name.to_owned(),
                            version: version.to_owned(),
                        });
                    }
                    pending.push(node);
                }
            }
        } else if matches!(self.lockfile_version, 2 | 3)
            && self.packages.len() <= MAX_VISITED_PACKAGES
        {
            for (path, node) in &self.packages {
                if node.link
                    || path
                        .components()
                        .any(|part| !matches!(part, Component::Normal(_)))
                {
                    continue;
                }
                let Some((_, installed)) =
                    path.to_str().and_then(|s| s.rsplit_once("node_modules/"))
                else {
                    continue;
                };
                if !valid_package_name(installed)
                    || !path.ends_with(Path::new("node_modules").join(installed))
                {
                    continue;
                }
                if let Some(version) = &node.version {
                    pins.insert(CoveredPackage {
                        name: node.name.as_deref().unwrap_or(installed).to_owned(),
                        version: version.clone(),
                    });
                }
            }
        }
        pins
    }

    fn graph(
        &self,
        root: &Path,
        owner: &LockedNode,
        include_dev: bool,
        overrides: &Overrides<'_>,
        source: &Path,
        catalog: &CatalogedVersions,
    ) -> Result<BTreeSet<CoveredPackage>, GraphError> {
        let mut pending = Vec::from([(root, owner, include_dev, 0)]);
        let mut seen = BTreeSet::from([(root, 0)]);
        let mut packages = BTreeSet::new();
        while let Some((from, current, dev, context)) = pending.pop() {
            for (name, requested, optional_peer) in edges(current, dev) {
                let Some((location, node)) = self.resolve(from, name) else {
                    if optional_peer {
                        continue;
                    }
                    return Err(MISSING_EDGE);
                };
                // Resolve the package placement first. Bundles and published shrinkwraps
                // keep the original request, even when an inherited override would match.
                let (next_context, override_spec) = if node.in_bundle
                    || location.ancestors().chain(from.ancestors()).any(|path| {
                        self.packages
                            .get(path)
                            .is_some_and(|ancestor| ancestor.has_shrinkwrap)
                    }) {
                    (0, None)
                } else {
                    overrides.edge(context, name, requested)?
                };
                if from.as_os_str().is_empty()
                    && override_spec.is_some_and(|spec| spec != requested)
                {
                    return Err(DIFFERENT_REQUESTS);
                }
                let mut selected = (location, node);
                if node.link {
                    if override_spec.is_some() {
                        return Err(COMPLEX_OVERRIDE);
                    }
                    let path = node
                        .resolved
                        .as_deref()
                        .filter(|path| {
                            path.components()
                                .all(|part| matches!(part, Component::Normal(_)))
                        })
                        .ok_or(MISSING_EDGE)?;
                    let member = self.packages.get(path).ok_or(MISSING_EDGE)?;
                    selected = (path, member);
                } else {
                    let requested = override_spec.unwrap_or(requested);
                    let (expected_name, specifier) =
                        registry_dependency(name, requested).unwrap_or((name, requested));
                    let resolved_name = node.name.as_deref().unwrap_or(name);
                    let version = node.version.as_deref().ok_or(MISSING_EDGE)?;
                    if expected_name != resolved_name
                        || !catalog.covers(source, resolved_name, version)
                    {
                        return Err(MISSING_EDGE);
                    }
                    let parsed = parse_npm_version_req(specifier).ok();
                    if let Some(range) = parsed.as_ref().and_then(|requirement| requirement.range())
                    {
                        if !parse_npm_version(version)
                            .is_ok_and(|version| range.satisfies(&version))
                        {
                            return Err(DIFFERENT_VERSION);
                        }
                    } else if override_spec.is_some() {
                        return Err(COMPLEX_OVERRIDE);
                    } else if location == from || node.resolved.is_none() {
                        return Err(MISSING_EDGE);
                    }
                    packages.insert(CoveredPackage {
                        name: resolved_name.to_owned(),
                        version: version.to_owned(),
                    });
                }
                if seen.insert((selected.0, next_context)) {
                    if seen.len() > MAX_VISITED_PACKAGES {
                        return Err(MISSING_EDGE);
                    }
                    pending.push((selected.0, selected.1, false, next_context));
                }
            }
        }
        Ok(packages)
    }

    fn resolve(&self, from: &Path, name: &str) -> Option<(&Path, &LockedNode)> {
        from.ancestors()
            .filter(|path| path.file_name().is_none_or(|part| part != "node_modules"))
            .find_map(|ancestor| {
                let location = dependency_path(ancestor, name)?;
                self.packages
                    .get_key_value(&location)
                    .map(|(path, node)| (path.as_path(), node))
            })
    }
}
