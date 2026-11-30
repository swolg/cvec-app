use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use deno_semver::npm::{parse_npm_version, parse_npm_version_req};
use jsonc_parser::{parse_to_serde_value, ParseOptions};
use serde::Deserialize;
use serde_json::Value;

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{is_project_input, CatalogedVersions, ScanInputs, MAX_LOCKFILE_BYTES};
use super::npm_coverage::registry_dependency;
use super::npm_graph::{valid_package_name, workspace_matches};
use super::MAX_SUPPORTED_MANIFEST_BYTES;
use crate::core::models::CoveredPackage;

const MAX_PACKAGES: usize = 50_000;
const OTHER_LOCKS: [&str; 4] = [
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

type Specifiers = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BunLock {
    lockfile_version: u32,
    config_version: Option<u32>,
    workspaces: BTreeMap<String, Project>,
    packages: BTreeMap<String, Vec<Value>>,
    #[serde(default)]
    overrides: Specifiers,
    patched_dependencies: Option<Value>,
    package_extensions: Option<Value>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Project {
    name: Option<String>,
    version: Option<String>,
    package_manager: Option<String>,
    workspaces: Option<Value>,
    overrides: Option<Specifiers>,
    resolutions: Option<Specifiers>,
    patched_dependencies: Option<Value>,
    package_extensions: Option<Value>,
    #[serde(flatten)]
    dependencies: Dependencies,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Dependencies {
    dependencies: Specifiers,
    dev_dependencies: Specifiers,
    optional_dependencies: Specifiers,
    peer_dependencies: Specifiers,
    peer_dependencies_meta: BTreeMap<String, Value>,
    optional_peers: BTreeSet<String>,
    os: Vec<String>,
    cpu: Vec<String>,
    libc: Vec<String>,
}

impl Dependencies {
    fn optional_peer(&self, name: &str) -> bool {
        self.optional_peers.contains(name)
            || self
                .peer_dependencies_meta
                .get(name)
                .and_then(|meta| meta["optional"].as_bool())
                == Some(true)
    }

    fn same_edges(&self, locked: &Self, development: bool) -> bool {
        self.groups(development)
            .zip(locked.groups(development))
            .all(|(current, locked)| current.keys().eq(locked.keys()))
            && self
                .peer_dependencies
                .keys()
                .all(|name| self.optional_peer(name) == locked.optional_peer(name))
    }

    fn groups(&self, development: bool) -> impl Iterator<Item = &Specifiers> {
        [
            Some(&self.dependencies),
            Some(&self.optional_dependencies),
            Some(&self.peer_dependencies),
            development.then_some(&self.dev_dependencies),
        ]
        .into_iter()
        .flatten()
    }

    fn edges(&self, development: bool) -> impl Iterator<Item = (&str, &str, bool)> {
        self.dependencies
            .iter()
            .filter(|(name, _)| !self.optional_dependencies.contains_key(*name))
            .map(|(name, request)| (name.as_str(), request.as_str(), false))
            .chain(
                self.optional_dependencies
                    .iter()
                    .map(|(name, request)| (name.as_str(), request.as_str(), true)),
            )
            .chain(
                self.peer_dependencies.iter().map(|(name, request)| {
                    (name.as_str(), request.as_str(), self.optional_peer(name))
                }),
            )
            .chain(
                self.dev_dependencies
                    .iter()
                    .filter(move |_| development)
                    .map(|(name, request)| (name.as_str(), request.as_str(), false)),
            )
    }
}

struct Workspace<'a> {
    project: Project,
    locked: &'a Project,
    location: &'a str,
}

#[derive(Clone, Copy)]
enum GraphError {
    Conflicting(&'static str),
    Unverified(&'static str),
}

const STALE_PROJECT: GraphError = GraphError::Conflicting(
    "The Bun lockfile describes different dependencies or workspace membership.",
);
const STALE_VERSION: GraphError = GraphError::Conflicting(
    "A version selected by Bun conflicts with the current project requirement.",
);
const INCOMPLETE_GRAPH: GraphError =
    GraphError::Unverified("The Bun lockfile and Syft inventory could not establish every package identity and dependency edge.");
const UNSUPPORTED_SOURCE: GraphError = GraphError::Unverified(
    "This Bun resolution uses a source or platform condition that needs additional build evidence.",
);

pub(super) fn verify(inputs: &ScanInputs, catalog: &CatalogedVersions, audit: &mut CoverageAudit) {
    for source in inputs.paths().filter(|path| {
        is_project_input(path) && path.file_name().is_some_and(|name| name == "bun.lock")
    }) {
        let root = source.parent().unwrap_or_else(|| Path::new(""));
        let project_path = root.join("package.json");
        let Some(project) = read_project(inputs, &project_path) else {
            continue;
        };
        if project.package_manager.as_deref().map_or_else(
            || has_other_lock(inputs, root),
            |manager| !manager.starts_with("bun@"),
        ) {
            continue;
        }
        let Some(lock) = read_lock(inputs, source) else {
            audit.rejected_sources.insert(source.to_path_buf());
            audit.record(
                &project_path,
                "JavaScript",
                "Runtime",
                TargetEvidence::Unverified(
                    Some(source),
                    "bun.lock could not be read as a supported text lockfile.",
                ),
            );
            continue;
        };
        if !matches!(lock.lockfile_version, 0..=2)
            || !matches!(lock.config_version, None | Some(0..=1))
        {
            audit.record(
                &project_path,
                "JavaScript",
                "Runtime",
                TargetEvidence::Unverified(
                    Some(source),
                    "This version of the Bun lockfile is unsupported.",
                ),
            );
            continue;
        }
        let Some(locked_root) = lock.workspaces.get("") else {
            audit.rejected_sources.insert(source.to_path_buf());
            audit.record(
                &project_path,
                "JavaScript",
                "Runtime",
                TargetEvidence::Conflicting(source, "bun.lock has no entry for its root project."),
            );
            continue;
        };
        let configuration = lock.settings(&project);
        let workspace_config = project.workspaces.clone();
        let mut workspaces = BTreeMap::from([(
            "",
            Workspace {
                project,
                locked: locked_root,
                location: "",
            },
        )]);
        for (relative, locked) in &lock.workspaces {
            let importer = Path::new(relative);
            if relative.is_empty()
                || relative.contains('\\')
                || !importer
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                || !workspace_config
                    .as_ref()
                    .and_then(|config| workspace_matches(config, importer))
                    .unwrap_or(false)
            {
                continue;
            }
            let directory = root.join(importer);
            if inputs.includes(&directory.join("bun.lock")) || has_other_lock(inputs, &directory) {
                continue;
            }
            let Some(project) = read_project(inputs, &directory.join("package.json")) else {
                continue;
            };
            if project
                .package_manager
                .as_deref()
                .is_some_and(|manager| !manager.starts_with("bun@"))
            {
                continue;
            }
            let Some(name) = locked
                .name
                .as_deref()
                .filter(|name| valid_package_name(name))
            else {
                continue;
            };
            if lock.workspace_link(name) != Some((name, relative.as_str())) {
                continue;
            }
            workspaces.insert(
                relative,
                Workspace {
                    project,
                    locked,
                    location: name,
                },
            );
        }
        for (relative, workspace) in &workspaces {
            let project = root.join(relative).join("package.json");
            let has_dev = !workspace.project.dependencies.dev_dependencies.is_empty()
                || !workspace.locked.dependencies.dev_dependencies.is_empty();
            for (target, development) in [("Runtime", false), ("Development", true)] {
                if development && !has_dev {
                    continue;
                }
                let resolved = configuration.and_then(|()| {
                    lock.graph(workspace, development, &workspaces, source, catalog)
                });
                let evidence = match resolved {
                    Ok(packages) => TargetEvidence::Verified { source, packages },
                    Err(GraphError::Conflicting(reason)) => {
                        audit.rejected_sources.insert(source.to_path_buf());
                        TargetEvidence::Conflicting(source, reason)
                    }
                    Err(GraphError::Unverified(reason)) => {
                        TargetEvidence::Unverified(Some(source), reason)
                    }
                };
                audit.record(&project, "JavaScript", target, evidence);
            }
        }
    }
}

fn read_project(inputs: &ScanInputs, path: &Path) -> Option<Project> {
    let text = inputs.read_text(path, MAX_SUPPORTED_MANIFEST_BYTES).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

fn read_lock(inputs: &ScanInputs, path: &Path) -> Option<BunLock> {
    let text = inputs.read_text(path, MAX_LOCKFILE_BYTES).ok()?;
    parse_to_serde_value(
        text.trim_start_matches('\u{feff}'),
        &ParseOptions {
            allow_comments: true,
            allow_trailing_commas: true,
            allow_loose_object_property_names: false,
            allow_missing_commas: false,
            allow_single_quoted_strings: false,
            allow_hexadecimal_numbers: false,
            allow_unary_plus_numbers: false,
            allow_bare_decimal_point_numbers: false,
            allow_non_finite_numbers: false,
            allow_extended_string_escapes: false,
        },
    )
    .ok()
}

fn has_other_lock(inputs: &ScanInputs, root: &Path) -> bool {
    OTHER_LOCKS
        .iter()
        .any(|name| inputs.includes(&root.join(name)))
}

impl BunLock {
    fn settings(&self, root: &Project) -> Result<(), GraphError> {
        if self.packages.len() > MAX_PACKAGES
            || [
                &root.patched_dependencies,
                &root.package_extensions,
                &self.patched_dependencies,
                &self.package_extensions,
            ]
            .into_iter()
            .flatten()
            .any(|value| !value.as_object().is_some_and(|object| object.is_empty()))
        {
            return Err(GraphError::Unverified(
                "The Bun lockfile uses package patches or extensions, or exceeds the graph limit.",
            ));
        }
        let overrides = root.overrides.as_ref().or(root.resolutions.as_ref());
        if !overrides.map_or_else(
            || self.overrides.is_empty(),
            |overrides| overrides == &self.overrides,
        ) {
            return Err(GraphError::Conflicting(
                "The current Bun overrides differ from the lockfile.",
            ));
        }
        if self.overrides.keys().any(|name| !valid_package_name(name)) {
            return Err(GraphError::Unverified(
                "The Bun graph uses a qualified override that needs package-manager evidence.",
            ));
        }
        Ok(())
    }

    fn workspace_link(&self, key: &str) -> Option<(&str, &str)> {
        let entry = self.packages.get(key)?.first()?.as_str()?;
        let (name, path) = split_selection(entry)?;
        Some((name, path.strip_prefix("workspace:")?))
    }

    fn graph<'a>(
        &'a self,
        workspace: &'a Workspace<'a>,
        development: bool,
        workspaces: &'a BTreeMap<&str, Workspace<'a>>,
        source: &Path,
        catalog: &CatalogedVersions,
    ) -> Result<BTreeSet<CoveredPackage>, GraphError> {
        let mut pending = vec![Pending::Workspace(workspace, development)];
        let mut visited = BTreeSet::from([workspace.location]);
        let mut covered = BTreeSet::new();
        while let Some(node) = pending.pop() {
            let (location, project, locked, dev);
            match &node {
                Pending::Workspace(owner, development) => {
                    owner.check(*development)?;
                    (location, project, locked, dev) = (
                        owner.location,
                        &owner.project.dependencies,
                        Some(&owner.locked.dependencies),
                        *development,
                    );
                }
                Pending::Package(placement, dependencies) => {
                    (location, project, locked, dev) =
                        (*placement, dependencies.as_ref(), None, false);
                }
            }
            for (name, original_request, optional) in project
                .edges(dev)
                .chain(locked.into_iter().flat_map(|locked| locked.edges(dev)))
            {
                if !valid_package_name(name) {
                    return Err(INCOMPLETE_GRAPH);
                }
                let request = self
                    .overrides
                    .get(name)
                    .map_or(original_request, String::as_str);
                let Some((key, selection)) = self.resolve(location, name) else {
                    if optional {
                        continue;
                    }
                    return Err(INCOMPLETE_GRAPH);
                };
                let (actual_name, resolved) = selection
                    .first()
                    .and_then(Value::as_str)
                    .and_then(split_selection)
                    .ok_or(INCOMPLETE_GRAPH)?;
                if let Some(path) = resolved.strip_prefix("workspace:") {
                    let member = workspaces.get(path).ok_or(STALE_PROJECT)?;
                    let version = member.project.version.as_deref().unwrap_or("0.0.0");
                    let request = workspace_range(request);
                    if actual_name != member.project.name.as_deref().unwrap_or("")
                        || actual_name != member.locked.name.as_deref().unwrap_or("")
                    {
                        return Err(STALE_PROJECT);
                    }
                    validate_version(name, request, actual_name, version)?;
                    if visited.insert(member.location) {
                        pending.push(Pending::Workspace(member, false));
                    }
                } else {
                    let [_, registry, info, ..] = selection.as_slice() else {
                        return Err(UNSUPPORTED_SOURCE);
                    };
                    if !registry.is_string() || parse_npm_version(resolved).is_err() {
                        return Err(UNSUPPORTED_SOURCE);
                    }
                    validate_version(name, request, actual_name, resolved)?;
                    if !catalog.covers(source, actual_name, resolved) {
                        return Err(INCOMPLETE_GRAPH);
                    }
                    if visited.insert(key) {
                        let dependencies: Dependencies =
                            serde_json::from_value(info.clone()).map_err(|_| INCOMPLETE_GRAPH)?;
                        if !dependencies.os.is_empty()
                            || !dependencies.cpu.is_empty()
                            || !dependencies.libc.is_empty()
                        {
                            return Err(UNSUPPORTED_SOURCE);
                        }
                        covered.insert(CoveredPackage {
                            name: actual_name.to_owned(),
                            version: resolved.to_owned(),
                        });
                        pending.push(Pending::Package(key, Box::new(dependencies)));
                    }
                }
            }
        }
        Ok(covered)
    }

    fn resolve(&self, from: &str, name: &str) -> Option<(&str, &Vec<Value>)> {
        std::iter::successors(Some(from), |placement| parent_placement(placement)).find_map(
            |placement| {
                let key = if placement.is_empty() {
                    name.to_owned()
                } else {
                    format!("{placement}/{name}")
                };
                self.packages
                    .get_key_value(&key)
                    .map(|(key, entry)| (key.as_str(), entry))
            },
        )
    }
}

enum Pending<'a> {
    Workspace(&'a Workspace<'a>, bool),
    Package(&'a str, Box<Dependencies>),
}

impl Workspace<'_> {
    fn check(&self, development: bool) -> Result<(), GraphError> {
        if self
            .locked
            .name
            .as_ref()
            .is_some_and(|name| self.project.name.as_ref() != Some(name))
            || self
                .locked
                .version
                .as_ref()
                .is_some_and(|version| self.project.version.as_ref() != Some(version))
            || !self
                .project
                .dependencies
                .same_edges(&self.locked.dependencies, development)
        {
            return Err(STALE_PROJECT);
        }
        let changed_tag_or_source = self
            .project
            .dependencies
            .groups(development)
            .zip(self.locked.dependencies.groups(development))
            .any(|(current, locked)| {
                current
                    .iter()
                    .zip(locked.values())
                    .any(|((name, current), locked)| {
                        current != locked
                            && !(has_static_range(name, current) && has_static_range(name, locked))
                    })
            });
        if changed_tag_or_source {
            return Err(GraphError::Unverified(
                "A changed Bun tag or source specifier needs a current package-manager resolution.",
            ));
        }
        Ok(())
    }
}

fn has_static_range(name: &str, request: &str) -> bool {
    registry_dependency(name, workspace_range(request))
        .and_then(|(_, request)| parse_npm_version_req(request).ok())
        .is_some_and(|request| request.range().is_some())
}

fn workspace_range(request: &str) -> &str {
    request.strip_prefix("workspace:").map_or(request, |range| {
        if matches!(range, "^" | "~") {
            "*"
        } else {
            range
        }
    })
}

fn split_selection(selection: &str) -> Option<(&str, &str)> {
    let separator = selection
        .char_indices()
        .skip(1)
        .find(|(_, part)| *part == '@')?
        .0;
    let (name, resolved) = selection.split_at(separator);
    valid_package_name(name).then_some((name, &resolved[1..]))
}

fn parent_placement(placement: &str) -> Option<&str> {
    if placement.is_empty() {
        return None;
    }
    let Some((parent, _)) = placement.rsplit_once('/') else {
        return Some("");
    };
    // Each package path segment may include a scope and a slash.
    let (prefix, last) = parent.rsplit_once('/').unwrap_or(("", parent));
    Some(if last.starts_with('@') {
        prefix
    } else {
        parent
    })
}

fn validate_version(
    name: &str,
    request: &str,
    actual_name: &str,
    version: &str,
) -> Result<(), GraphError> {
    let (expected, request) = registry_dependency(name, request).ok_or(UNSUPPORTED_SOURCE)?;
    if expected != actual_name {
        return Err(STALE_VERSION);
    }
    let request = parse_npm_version_req(request).map_err(|_| UNSUPPORTED_SOURCE)?;
    if let Some(range) = request.range() {
        let version = parse_npm_version(version).map_err(|_| INCOMPLETE_GRAPH)?;
        if !range.satisfies(&version) {
            return Err(STALE_VERSION);
        }
    }
    Ok(())
}
