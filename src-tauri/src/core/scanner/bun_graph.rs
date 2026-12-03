use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use deno_semver::npm::{parse_npm_version, parse_npm_version_req};
use jsonc_parser::{parse_to_serde_value, ParseOptions};
use serde::Deserialize;
use serde_json::Value;

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{CatalogedVersions, ScanInputs, MAX_LOCKFILE_BYTES};
use super::javascript::Projects;
use super::npm_coverage::registry_dependency;
use super::npm_graph::{valid_package_name, workspace_matches};
use super::MAX_SUPPORTED_MANIFEST_BYTES;
use crate::core::models::{CoveredPackage, RepoSourceType};

const MAX_PACKAGES: usize = 50_000;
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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Edge {
    Required,
    Optional,
    OptionalPeer,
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

    fn edges(&self, development: bool) -> impl Iterator<Item = (&str, &str, Edge)> {
        self.dependencies
            .iter()
            .filter(|(name, _)| !self.optional_dependencies.contains_key(*name))
            .map(|(name, request)| (name.as_str(), request.as_str(), Edge::Required))
            .chain(
                self.optional_dependencies
                    .iter()
                    .map(|(name, request)| (name.as_str(), request.as_str(), Edge::Optional)),
            )
            .chain(self.peer_dependencies.iter().map(|(name, request)| {
                (
                    name.as_str(),
                    request.as_str(),
                    if self.optional_peer(name) {
                        Edge::OptionalPeer
                    } else {
                        Edge::Required
                    },
                )
            }))
            .chain(
                self.dev_dependencies
                    .iter()
                    .filter(move |_| development)
                    .map(|(name, request)| (name.as_str(), request.as_str(), Edge::Required)),
            )
    }
}

struct Workspace<'a> {
    project: Project,
    locked: &'a Project,
    location: &'a str,
}

#[derive(Clone)]
enum GraphError {
    Conflicting(&'static str),
    Unverified(&'static str),
    Platform(String),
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

pub(super) fn verify(
    inputs: &ScanInputs,
    projects: &Projects,
    catalog: &CatalogedVersions,
    audit: &mut CoverageAudit,
    source_type: RepoSourceType,
) {
    let platform = (source_type == RepoSourceType::Local).then(Platform::host);
    for source in inputs
        .paths()
        .filter(|path| inputs.is_project(path) && path.ends_with("bun.lock") && projects.uses(path))
    {
        let root = source.parent().unwrap_or_else(|| Path::new(""));
        let project_path = root.join("package.json");
        let Some(project) = read_project(inputs, &project_path) else {
            continue;
        };
        let record_unresolved = |audit: &mut CoverageAudit, evidence: TargetEvidence<'_>| {
            audit.record(&project_path, "JavaScript", "Runtime", evidence.clone());
            if !project.dependencies.dev_dependencies.is_empty() {
                audit.record(&project_path, "JavaScript", "Development", evidence);
            }
        };
        let Some(lock) = read_lock(inputs, source) else {
            record_unresolved(
                audit,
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
            record_unresolved(
                audit,
                TargetEvidence::Unverified(
                    Some(source),
                    "This version of the Bun lockfile is unsupported.",
                ),
            );
            continue;
        }
        let Some(locked_root) = lock.workspaces.get("") else {
            audit.rejected_sources.insert(source.to_path_buf());
            record_unresolved(
                audit,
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
            let path = directory.join("package.json");
            if !projects.selected(&path, source) {
                continue;
            }
            let Some(project) = read_project(inputs, &path) else {
                continue;
            };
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
        let mut conflicting = false;
        let mut other_evidence = false;
        for (relative, workspace) in &workspaces {
            let project = root.join(relative).join("package.json");
            if !projects.selected(&project, source) {
                continue;
            }
            let has_dev = !workspace.project.dependencies.dev_dependencies.is_empty()
                || !workspace.locked.dependencies.dev_dependencies.is_empty();
            for (target, development) in [("Runtime", false), ("Development", true)] {
                if development && !has_dev {
                    continue;
                }
                let resolved = configuration.clone().and_then(|()| {
                    lock.graph(
                        workspace,
                        development,
                        &workspaces,
                        source,
                        catalog,
                        platform,
                    )
                });
                match resolved {
                    Ok((packages, conditional)) => {
                        other_evidence = true;
                        let target = if conditional {
                            audit.record_platform_target(&project, target, true);
                            platform
                                .expect("a verified platform condition has a platform")
                                .target(target)
                        } else {
                            target.to_owned()
                        };
                        audit.record(
                            &project,
                            "JavaScript",
                            &target,
                            TargetEvidence::Verified { source, packages },
                        );
                    }
                    Err(GraphError::Conflicting(reason)) => {
                        conflicting = true;
                        audit.record(
                            &project,
                            "JavaScript",
                            target,
                            TargetEvidence::Conflicting(source, reason),
                        );
                    }
                    Err(GraphError::Unverified(reason)) => {
                        other_evidence = true;
                        audit.record(
                            &project,
                            "JavaScript",
                            target,
                            TargetEvidence::Unverified(Some(source), reason),
                        );
                    }
                    Err(GraphError::Platform(reason)) => {
                        other_evidence = true;
                        audit.record_platform_target(&project, target, false);
                        audit.record(
                            &project,
                            "JavaScript",
                            target,
                            TargetEvidence::Unverified(Some(source), &reason),
                        );
                    }
                }
            }
        }
        if conflicting && !other_evidence {
            audit.rejected_sources.insert(source.to_path_buf());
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

pub(super) fn workspace_members(
    inputs: &ScanInputs,
    source: &Path,
    manifests: &BTreeMap<&Path, Value>,
) -> BTreeSet<PathBuf> {
    let Some(root) = source.parent() else {
        return BTreeSet::new();
    };
    let Some(config) = manifests
        .get(root)
        .and_then(|manifest| manifest.get("workspaces"))
    else {
        return BTreeSet::new();
    };
    let Some(lock) = read_lock(inputs, source) else {
        return BTreeSet::new();
    };
    lock.workspaces
        .iter()
        .filter_map(|(relative, locked)| {
            let path = Path::new(relative);
            let name = locked
                .name
                .as_deref()
                .filter(|name| valid_package_name(name))?;
            let directory = root.join(path);
            (!relative.is_empty()
                && !relative.contains('\\')
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                && workspace_matches(config, path) == Some(true)
                && lock.workspace_link(name) == Some((name, relative.as_str()))
                && manifests
                    .get(directory.as_path())
                    .and_then(|m| m["name"].as_str())
                    == Some(name))
            .then_some(directory)
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Platform {
    os: &'static str,
    cpu: &'static str,
    libc: Option<&'static str>,
}

impl Platform {
    fn host() -> Self {
        Self {
            os: match std::env::consts::OS {
                "macos" => "darwin",
                "windows" => "win32",
                other => other,
            },
            cpu: match std::env::consts::ARCH {
                "aarch64" => "arm64",
                "x86_64" => "x64",
                "x86" => "ia32",
                other => other,
            },
            libc: if cfg!(all(target_os = "linux", target_env = "gnu")) {
                Some("glibc")
            } else if cfg!(all(target_os = "linux", target_env = "musl")) {
                Some("musl")
            } else {
                None
            },
        }
    }

    fn target(self, role: &str) -> String {
        match self.libc {
            Some(libc) => format!("{role} (local {}/{}/{libc})", self.os, self.cpu),
            None => format!("{role} (local {}/{})", self.os, self.cpu),
        }
    }
}

fn applicability(
    package: &str,
    info: &Value,
    target: Option<Platform>,
) -> Result<(bool, bool), GraphError> {
    let mut conditional = false;
    let mut excludes = false;
    let mut unknown = None;
    for (field, actual) in [
        ("os", target.map(|platform| platform.os)),
        ("cpu", target.map(|platform| platform.cpu)),
        ("libc", target.and_then(|platform| platform.libc)),
    ] {
        let Some(entries) = info.get(field) else {
            continue;
        };
        let entries = if entries.is_string() {
            std::slice::from_ref(entries)
        } else {
            entries.as_array().map(Vec::as_slice).ok_or_else(|| {
                GraphError::Platform(format!(
                    "Unsupported Bun platform field {field} for {package}."
                ))
            })?
        };
        if entries.is_empty() {
            continue;
        }
        conditional = true;
        let mut matches = false;
        let mut positive = false;
        for value in entries {
            let rule = value
                .as_str()
                .filter(|s| !s.is_empty() && *s != "!" && !s.contains(char::is_whitespace))
                .ok_or_else(|| {
                    GraphError::Platform(format!(
                        "Unsupported Bun platform field {field} for {package}."
                    ))
                })?;
            if let Some(excluded) = rule.strip_prefix('!') {
                excludes |= Some(excluded) == actual || excluded == "any";
            } else {
                positive = true;
                matches |= Some(rule) == actual || rule == "any";
            }
        }
        if actual.is_none() {
            unknown = Some(field);
        } else {
            excludes |= positive && !matches;
        }
    }
    if !excludes {
        if let Some(field) = unknown {
            return Err(GraphError::Platform(format!(
                "Bun dependency {package} requires a build target with a known {field}."
            )));
        }
    }
    Ok((!excludes, conditional))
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
        platform: Option<Platform>,
    ) -> Result<(BTreeSet<CoveredPackage>, bool), GraphError> {
        let mut pending = vec![Pending::Workspace(workspace, development)];
        let mut visited = BTreeSet::from([workspace.location]);
        let mut covered = BTreeSet::new();
        let mut conditional = false;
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
            for (name, original_request, edge) in project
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
                    if edge == Edge::OptionalPeer {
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
                    let (applies, platform_bound) = applicability(actual_name, info, platform)?;
                    conditional |= platform_bound;
                    if !applies {
                        if edge != Edge::Required {
                            continue;
                        }
                        return Err(GraphError::Platform(format!("Required Bun dependency {actual_name} is incompatible with the build target.")));
                    }
                    validate_version(name, request, actual_name, resolved)?;
                    if !catalog.covers(source, actual_name, resolved) {
                        return Err(INCOMPLETE_GRAPH);
                    }
                    if visited.insert(key) {
                        let dependencies: Dependencies =
                            serde_json::from_value(info.clone()).map_err(|_| INCOMPLETE_GRAPH)?;
                        covered.insert(CoveredPackage {
                            name: actual_name.to_owned(),
                            version: resolved.to_owned(),
                        });
                        pending.push(Pending::Package(key, Box::new(dependencies)));
                    }
                }
            }
        }
        Ok((covered, conditional))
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const MAC: Platform = Platform {
        os: "darwin",
        cpu: "arm64",
        libc: None,
    };
    const LINUX: Platform = Platform {
        os: "linux",
        cpu: "x64",
        libc: Some("glibc"),
    };

    #[test]
    fn checks_bun_scalar_list_exclusions_and_unknown_platform_dimensions() {
        for rule in [
            json!({"os":"darwin"}),
            json!({"os":["darwin"]}),
            json!({"os":"!linux"}),
        ] {
            assert!(matches!(
                applicability("fsevents", &rule, Some(MAC)),
                Ok((true, true))
            ));
            assert!(matches!(
                applicability("fsevents", &rule, Some(LINUX)),
                Ok((false, true))
            ));
            assert!(
                matches!(applicability("fsevents", &rule, None), Err(GraphError::Platform(reason)) if reason.contains("known os"))
            );
        }
        let platform = json!({"os":["linux"], "cpu":["!arm64","x64"], "libc":"glibc"});
        assert!(matches!(
            applicability("example", &platform, Some(LINUX)),
            Ok((true, true))
        ));
        assert!(matches!(
            applicability("example", &platform, Some(MAC)),
            Ok((false, true))
        ));
        assert!(matches!(
            applicability(
                "example",
                &platform,
                Some(Platform {
                    libc: Some("musl"),
                    ..LINUX
                })
            ),
            Ok((false, true))
        ));
        assert!(
            matches!(applicability("example", &json!({"cpu":false}), Some(MAC)), Err(GraphError::Platform(reason)) if reason.contains("cpu"))
        );
    }

    #[test]
    fn only_a_provably_inapplicable_optional_bun_package_can_be_skipped() {
        let path = Path::new("bun.lock");
        for (optional, pinned, target, expected_count) in [
            (true, true, Some(MAC), Some(1)),
            (true, true, Some(LINUX), Some(0)),
            (false, true, Some(LINUX), None),
            (true, false, Some(MAC), None),
            (false, false, Some(MAC), None),
            (true, true, None, None),
        ] {
            let group = if optional {
                "optionalDependencies"
            } else {
                "dependencies"
            };
            let project_data = json!({group: {"fsevents":"2.3.3"}});
            let lock: BunLock = serde_json::from_value(json!({
                "lockfileVersion":2, "workspaces":{"":project_data},
                "packages":{"fsevents":["fsevents@2.3.3","",{"os":"darwin"},""]}
            }))
            .unwrap();
            let workspace = Workspace {
                project: serde_json::from_value(project_data).unwrap(),
                locked: &lock.workspaces[""],
                location: "",
            };
            let mut catalog = CatalogedVersions::default();
            if pinned {
                catalog.record(
                    "fsevents",
                    "2.3.3",
                    &json!({"properties":[{"name":"syft:location:0:path","value":"/bun.lock"}]}),
                );
            }
            let graph = lock.graph(&workspace, true, &BTreeMap::new(), path, &catalog, target);
            assert_eq!(
                graph.ok().map(|(packages, conditional)| {
                    assert!(conditional);
                    packages.len()
                }),
                expected_count
            );
        }
    }
}
