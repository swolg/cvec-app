use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use pep508_rs::{
    pep440_rs::{release_specifiers_to_ranges, Version, VersionSpecifiers},
    ExtraName, MarkerTree, PackageName, Requirement, VerbatimUrl, VersionOrUrl,
};
use serde::Deserialize;

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{
    is_project_input, parse_python_requirement, python_version_satisfies, PythonCoverage,
    ScanInputs, MAX_LOCKFILE_BYTES,
};
use crate::core::models::CoveredPackage;

const MAX_LOCK_TARGETS: usize = 64;
const MAX_VISITED_VARIANTS: usize = 20_000;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UvLock {
    version: u32,
    requires_python: String,
    #[serde(default)]
    resolution_markers: Vec<String>,
    #[serde(default)]
    manifest: UvManifest,
    #[serde(default, rename = "package")]
    packages: Vec<UvPackage>,
}

#[derive(Default, Deserialize)]
struct UvManifest {
    members: Option<BTreeSet<PackageName>>,
    #[serde(default)]
    constraints: Vec<UvRequirement>,
    #[serde(default)]
    overrides: Vec<UvRequirement>,
    #[serde(default)]
    excludes: BTreeSet<PackageName>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UvPackage {
    name: String,
    version: String,
    source: toml::Table,
    #[serde(default)]
    dependencies: Vec<UvEdge>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Vec<UvEdge>>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Vec<UvEdge>>,
    #[serde(default)]
    resolution_markers: Vec<String>,
    #[serde(default)]
    metadata: UvMetadata,
}

#[derive(Deserialize)]
struct UvEdge {
    name: String,
    version: Option<String>,
    source: Option<toml::Table>,
    marker: Option<String>,
    #[serde(default)]
    extra: Vec<ExtraName>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UvMetadata {
    #[serde(default)]
    requires_dist: Vec<UvRequirement>,
    #[serde(default)]
    requires_dev: BTreeMap<String, Vec<UvRequirement>>,
}

#[derive(Deserialize)]
struct UvRequirement {
    name: String,
    specifier: Option<VersionSpecifiers>,
    marker: Option<String>,
    #[serde(default)]
    extras: Vec<ExtraName>,
    #[serde(flatten)]
    other: toml::Table,
}

#[derive(Clone, Copy)]
enum GraphError {
    Conflict(&'static str),
    Unverified(&'static str),
}

type GraphResult<T> = Result<T, GraphError>;

const MODIFIED_REQUIREMENTS: GraphError = GraphError::Conflict(
    "The requested dependencies in uv.lock differ from the current project declarations.",
);
const UNKNOWN_SOURCE: GraphError = GraphError::Unverified(
    "A dependency uses a URL, local source, or index override requiring package-manager evidence.",
);
const INCOMPLETE_GRAPH: GraphError = GraphError::Unverified(
    "The lockfile does not define a unique dependency graph for this target.",
);
const CONSTRAINT_CONFLICT: GraphError =
    GraphError::Conflict("The uv resolution conflicts with the workspace dependency rules.");
const WORKSPACE_CONFLICT: GraphError = GraphError::Conflict(
    "The uv lockfile covers different workspace members than the current project.",
);
const SOURCE_CONFLICT: GraphError = GraphError::Conflict(
    "The locked package source differs from the current uv dependency source.",
);

impl UvRequirement {
    fn requirement(&self) -> GraphResult<Requirement<VerbatimUrl>> {
        let version_or_url = if self.other.is_empty() {
            self.specifier.clone().map(VersionOrUrl::VersionSpecifier)
        } else if self.specifier.is_none() {
            Some(VersionOrUrl::Url(source_url(&self.other)?))
        } else {
            return Err(UNKNOWN_SOURCE);
        };
        Ok(Requirement {
            name: self.name.parse().map_err(|_| INCOMPLETE_GRAPH)?,
            extras: self.extras.clone(),
            version_or_url,
            marker: marker(self.marker.as_deref())?,
            origin: None,
        })
    }
}

// Other source forms can depend on markers, indexes, or local build metadata.
fn source_url(source: &toml::Table) -> GraphResult<VerbatimUrl> {
    if source.len() != 1 {
        return Err(UNKNOWN_SOURCE);
    }
    let url = source
        .get("url")
        .and_then(toml::Value::as_str)
        .ok_or(UNKNOWN_SOURCE)?;
    let url = VerbatimUrl::parse_url(url).map_err(|_| UNKNOWN_SOURCE)?;
    matches!(url.scheme(), "https" | "http")
        .then_some(url)
        .ok_or(UNKNOWN_SOURCE)
}

fn verify_url_pin(url: &VerbatimUrl, pin: &UvPackage) -> GraphResult<()> {
    if !pin.source.contains_key("url") || source_url(&pin.source)? != *url {
        return Err(SOURCE_CONFLICT);
    }
    if let Some(wheel) = url
        .path()
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".whl"))
    {
        // A wheel filename identifies the distribution and version even when
        // two rows in a stale lock agree on the URL.
        if wheel.contains('%') {
            return Err(UNKNOWN_SOURCE);
        }
        let mut fields = wheel.split('-');
        let name: PackageName = fields
            .next()
            .ok_or(INCOMPLETE_GRAPH)?
            .parse()
            .map_err(|_| INCOMPLETE_GRAPH)?;
        let version: Version = fields
            .next()
            .ok_or(INCOMPLETE_GRAPH)?
            .parse()
            .map_err(|_| INCOMPLETE_GRAPH)?;
        if name.as_ref() != pin.name
            || pin.version.parse::<Version>().ok().as_ref() != Some(&version)
        {
            return Err(SOURCE_CONFLICT);
        }
    }
    Ok(())
}

type Sources<'a> = BTreeMap<PackageName, &'a toml::Value>;

fn project_sources(manifest: &toml::Table) -> GraphResult<Sources<'_>> {
    let mut sources = BTreeMap::new();
    if let Some(value) = manifest
        .get("tool")
        .and_then(|tool| tool.get("uv"))
        .and_then(|uv| uv.get("sources"))
    {
        for (name, source) in value.as_table().ok_or(UNKNOWN_SOURCE)? {
            if sources
                .insert(name.parse().map_err(|_| UNKNOWN_SOURCE)?, source)
                .is_some()
            {
                return Err(UNKNOWN_SOURCE);
            }
        }
    }
    Ok(sources)
}

struct WorkspacePatterns {
    members: Vec<glob::Pattern>,
    exclude: Vec<glob::Pattern>,
}

impl WorkspacePatterns {
    fn parse(config: &toml::Value) -> GraphResult<Self> {
        config.as_table().ok_or(INCOMPLETE_GRAPH)?;
        let patterns = |key| -> GraphResult<Vec<glob::Pattern>> {
            let Some(values) = config.get(key) else {
                return Ok(Vec::new());
            };
            values
                .as_array()
                .ok_or(INCOMPLETE_GRAPH)?
                .iter()
                .map(|value| {
                    let raw = value.as_str().ok_or(INCOMPLETE_GRAPH)?;
                    if raw.contains(['{', '}', '\\'])
                        || Path::new(raw).is_absolute()
                        || raw.split('/').any(|part| part == "..")
                    {
                        return Err(INCOMPLETE_GRAPH);
                    }
                    glob::Pattern::new(raw.trim_start_matches("./").trim_end_matches('/'))
                        .map_err(|_| INCOMPLETE_GRAPH)
                })
                .collect()
        };
        Ok(Self {
            members: patterns("members")?,
            exclude: patterns("exclude")?,
        })
    }

    fn includes(&self, relative: &Path) -> bool {
        let matches = |pattern: &glob::Pattern| {
            pattern.matches_path_with(
                relative,
                glob::MatchOptions {
                    require_literal_separator: true,
                    ..glob::MatchOptions::new()
                },
            )
        };
        self.members.iter().any(matches) && !self.exclude.iter().any(matches)
    }
}

#[derive(Default)]
struct WorkspaceRules {
    bounds: BTreeMap<String, Vec<Requirement<VerbatimUrl>>>,
    overridden: BTreeSet<String>,
    excludes: BTreeSet<String>,
}

fn workspace_rules(manifest: &toml::Table, lock: &UvLock) -> GraphResult<WorkspaceRules> {
    let uv = manifest.get("tool").and_then(|tool| tool.get("uv"));
    let excludes: BTreeSet<PackageName> = uv
        .and_then(|uv| uv.get("exclude-dependencies"))
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(|_| INCOMPLETE_GRAPH)?
        .unwrap_or_default();
    if excludes != lock.manifest.excludes {
        return Err(CONSTRAINT_CONFLICT);
    }
    let mut rules = WorkspaceRules {
        excludes: excludes.into_iter().map(|name| name.to_string()).collect(),
        ..WorkspaceRules::default()
    };
    for (field, entries) in [
        ("constraint-dependencies", &lock.manifest.constraints),
        ("override-dependencies", &lock.manifest.overrides),
    ] {
        let declared = parse_declarations(uv.and_then(|uv| uv.get(field)), None)?;
        let locked = entries
            .iter()
            .map(UvRequirement::requirement)
            .collect::<GraphResult<BTreeSet<_>>>()?;
        if declared != locked {
            return Err(CONSTRAINT_CONFLICT);
        }
        for requirement in declared {
            let name = requirement.name.to_string();
            if field == "override-dependencies"
                && (requirement.marker != MarkerTree::TRUE
                    || !requirement.extras.is_empty()
                    || !rules.overridden.insert(name.clone()))
            {
                return Err(GraphError::Unverified(
                    "This uv override needs the package manager's resolved build graph.",
                ));
            }
            rules.bounds.entry(name).or_default().push(requirement);
        }
    }
    Ok(rules)
}

fn check_members(
    members: &[&Path],
    projects: &BTreeMap<&Path, toml::Table>,
    owners: &BTreeMap<PathBuf, Vec<usize>>,
    lock: &UvLock,
) -> GraphResult<()> {
    let mut names = BTreeSet::new();
    let mut requires_python = release_specifiers_to_ranges(VersionSpecifiers::empty());
    let mut all_require_python = true;
    for &path in members {
        let project = projects[path].get("project").ok_or(INCOMPLETE_GRAPH)?;
        let name: PackageName = project
            .get("name")
            .and_then(toml::Value::as_str)
            .ok_or(INCOMPLETE_GRAPH)?
            .parse()
            .map_err(|_| INCOMPLETE_GRAPH)?;
        let Some([index]) = owners.get(path).map(Vec::as_slice) else {
            return Err(WORKSPACE_CONFLICT);
        };
        let owner = &lock.packages[*index];
        if owner.name != name.as_ref() || !names.insert(name) {
            return Err(WORKSPACE_CONFLICT);
        }
        if let Some(version) = project.get("version") {
            let current: Version = version
                .as_str()
                .ok_or(INCOMPLETE_GRAPH)?
                .parse()
                .map_err(|_| INCOMPLETE_GRAPH)?;
            if owner.version.parse::<Version>().ok().as_ref() != Some(&current) {
                return Err(WORKSPACE_CONFLICT);
            }
        }
        if let Some(value) = project.get("requires-python") {
            let spec = value
                .as_str()
                .ok_or(INCOMPLETE_GRAPH)?
                .parse()
                .map_err(|_| INCOMPLETE_GRAPH)?;
            requires_python = requires_python.intersection(&release_specifiers_to_ranges(spec));
        } else {
            all_require_python = false;
        }
    }
    if lock
        .manifest
        .members
        .as_ref()
        .is_some_and(|locked| *locked != names)
    {
        return Err(WORKSPACE_CONFLICT);
    }
    let locked =
        release_specifiers_to_ranges(lock.requires_python.parse().map_err(|_| INCOMPLETE_GRAPH)?);
    if !locked.subset_of(&requires_python) || (all_require_python && locked != requires_python) {
        return Err(GraphError::Conflict(
            "The locked Python version requirement differs from the current workspace.",
        ));
    }
    Ok(())
}

pub(super) fn verify(inputs: &ScanInputs, catalog: &PythonCoverage, audit: &mut CoverageAudit) {
    let mut locks = inputs
        .paths()
        .filter(|path| is_project_input(path) && path.ends_with("uv.lock"))
        .peekable();
    if locks.peek().is_none() {
        return;
    }
    let projects: BTreeMap<_, _> = inputs
        .paths()
        .filter(|path| is_project_input(path) && path.ends_with("pyproject.toml"))
        .filter_map(|path| {
            let text = inputs
                .read_text(path, super::MAX_SUPPORTED_MANIFEST_BYTES)
                .ok()?;
            Some((path, toml::from_str::<toml::Table>(&text).ok()?))
        })
        .collect();
    let workspaces: BTreeMap<_, _> = projects
        .iter()
        .filter_map(|(path, manifest)| {
            let config = manifest.get("tool")?.get("uv")?.get("workspace")?;
            Some((path.parent()?, WorkspacePatterns::parse(config)))
        })
        .collect();
    // Choose ownership from the checkout, independently of any old or nested lockfiles.
    let mut by_root = BTreeMap::<_, Vec<_>>::new();
    for (&path, manifest) in &projects {
        let directory = path.parent().unwrap_or(Path::new(""));
        let root = directory
            .ancestors()
            .find(|ancestor| {
                workspaces.get(ancestor).is_some_and(|patterns| {
                    *ancestor == directory
                        || patterns.as_ref().map_or(true, |patterns| {
                            patterns.includes(directory.strip_prefix(ancestor).unwrap())
                        })
                })
            })
            .unwrap_or(directory);
        if manifest.get("project").is_some() {
            by_root.entry(root).or_default().push(path);
        }
    }
    for path in locks {
        let root = path.parent().unwrap_or(Path::new(""));
        let Some(root_manifest) = projects.get(root.join("pyproject.toml").as_path()) else {
            continue;
        };
        let Some(members) = by_root.get(root) else {
            // A workspace member's stray lock cannot supply independent inventory.
            if root_manifest.contains_key("project") {
                audit.rejected_sources.insert(path.to_owned());
            }
            continue;
        };
        let Some(lock) = inputs
            .read_text(path, MAX_LOCKFILE_BYTES)
            .ok()
            .and_then(|contents| toml::from_str::<UvLock>(&contents).ok())
        else {
            continue;
        };
        let mut by_name = BTreeMap::<&str, Vec<usize>>::new();
        let mut owners = BTreeMap::<PathBuf, Vec<usize>>::new();
        for (index, package) in lock.packages.iter().enumerate() {
            by_name.entry(&package.name).or_default().push(index);
            let owner = package
                .source
                .get("editable")
                .or_else(|| package.source.get("virtual"));
            if let Some(owner) = owner.and_then(toml::Value::as_str) {
                let owner = Path::new(owner);
                if owner
                    .components()
                    .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
                {
                    let relative = if owner == Path::new(".") {
                        root.to_path_buf()
                    } else {
                        root.join(owner)
                    };
                    owners
                        .entry(relative.join("pyproject.toml"))
                        .or_default()
                        .push(index);
                }
            }
        }
        let rules = (|| {
            if let Some(patterns) = workspaces.get(root) {
                patterns.as_ref().map_err(|err| *err)?;
            }
            check_members(members, &projects, &owners, &lock)?;
            workspace_rules(root_manifest, &lock)
        })();
        let root_sources = project_sources(root_manifest);
        for &project in members {
            let manifest = &projects[project];
            let Some(manifest_project) = manifest.get("project").and_then(toml::Value::as_table)
            else {
                continue;
            };
            let Some([index]) = owners.get(project).map(Vec::as_slice) else {
                audit.record(
                    project,
                    "Python",
                    "Runtime",
                    TargetEvidence::Conflicting(
                        path,
                        "The uv lockfile does not identify this workspace project.",
                    ),
                );
                audit.rejected_sources.insert(path.to_path_buf());
                continue;
            };
            let owner = &lock.packages[*index];
            let dynamic = |field: &str| {
                manifest_project.get("dynamic").is_some_and(|value| {
                    value.as_array().is_none_or(|fields| {
                        fields.iter().any(|entry| entry.as_str() == Some(field))
                    })
                })
            };
            if dynamic("optional-dependencies") {
                audit.unknown_targets(project, "Python", "Package extras", Some(path),
                    "The build backend defines the package extras. Supply the expected targets and their resolved dependencies.");
            }
            let dynamic_dependencies = dynamic("dependencies");
            let sources = project_sources(manifest).and_then(|mut sources| {
                for (name, source) in root_sources.as_ref().map_err(|err| *err)? {
                    sources.entry(name.clone()).or_insert(*source);
                }
                Ok(sources)
            });
            let groups = manifest
                .get("dependency-groups")
                .and_then(toml::Value::as_table);
            let mut scopes = vec![(
                "Runtime".to_owned(),
                manifest_project.get("dependencies"),
                &owner.dependencies[..],
                &owner.metadata.requires_dist[..],
                Vec::new(),
            )];
            if let Some(extras) = manifest_project
                .get("optional-dependencies")
                .and_then(toml::Value::as_table)
            {
                for (extra, requirements) in extras {
                    let selected = extra.parse::<ExtraName>().ok().into_iter().collect();
                    let edges = owner
                        .optional_dependencies
                        .get(extra)
                        .map_or(&[][..], Vec::as_slice);
                    scopes.push((
                        format!("Extra {extra}"),
                        Some(requirements),
                        edges,
                        &owner.metadata.requires_dist,
                        selected,
                    ));
                }
            }
            for (group, requirements) in groups.into_iter().flatten() {
                let edges = owner
                    .dev_dependencies
                    .get(group)
                    .map_or(&[][..], Vec::as_slice);
                let metadata = owner
                    .metadata
                    .requires_dev
                    .get(group)
                    .map_or(&[][..], Vec::as_slice);
                scopes.push((
                    format!("Group {group}"),
                    Some(requirements),
                    edges,
                    metadata,
                    Vec::new(),
                ));
            }
            let variants = lock.targets();
            for (scope, requirements, edges, metadata, extras) in scopes {
                let Ok(variants) = &variants else {
                    audit.record(
                        project,
                        "Python",
                        &scope,
                        TargetEvidence::Unverified(
                            Some(path),
                            "The uv lock format or target markers are unsupported.",
                        ),
                    );
                    continue;
                };
                for (label, target) in variants {
                    let name = format!("{scope} · Python {}{label}", lock.requires_python);
                    let mut expected = parse_declarations(requirements, groups);
                    let mut selected: Vec<_> = edges.iter().collect();
                    if !extras.is_empty() {
                        expected = expected.and_then(|mut requirements| {
                            requirements.extend(parse_declarations(
                                manifest_project.get("dependencies"),
                                groups,
                            )?);
                            Ok(requirements)
                        });
                        selected.extend(owner.dependencies.iter());
                    }
                    let result = expected.and_then(|expected| {
                        let rules = rules.as_ref().map_err(|error| *error)?;
                        if dynamic_dependencies {
                            return Err(GraphError::Unverified("The build backend supplies the project dependencies. Supply its resolved build graph."));
                        }
                        let mut direct = BTreeMap::new();
                        for edge in &selected {
                            if let Some(index) = lock.resolve(edge, &by_name, target, &extras)? {
                                direct.insert(edge.name.as_str(), &lock.packages[index]);
                            }
                        }
                        verify_direct(&expected, metadata, &direct, target, &extras, rules, sources.as_ref().map_err(|err| *err)?)?;
                        lock.reachable(&by_name, selected, target, &extras, |package, local| {
                            if rules.excludes.contains(&package.name) {
                                return Err(CONSTRAINT_CONFLICT);
                            }
                            for requirement in rules.bounds.get(&package.name).into_iter().flatten() {
                                if !python_version_satisfies(requirement, &package.version)
                                    && active(target, &requirement.marker.clone().simplify_extras(&extras))? {
                                    return Err(CONSTRAINT_CONFLICT);
                                }
                            }
                            if !local && !catalog.versions.covers(path, &package.name, &package.version) {
                                return Err(GraphError::Unverified(
                                    "A reachable lockfile package was absent from the scanner inventory.",
                                ));
                            }
                            Ok(())
                        })
                    });
                    let evidence = match result {
                        Ok(packages) => TargetEvidence::Verified {
                            source: path,
                            packages,
                        },
                        Err(GraphError::Conflict(reason)) => {
                            audit.rejected_sources.insert(path.to_path_buf());
                            TargetEvidence::Conflicting(path, reason)
                        }
                        Err(GraphError::Unverified(reason)) => {
                            TargetEvidence::Unverified(Some(path), reason)
                        }
                    };
                    audit.record(project, "Python", &name, evidence);
                }
            }
        }
    }
}

fn parse_declarations(
    value: Option<&toml::Value>,
    groups: Option<&toml::Table>,
) -> GraphResult<BTreeSet<Requirement<VerbatimUrl>>> {
    let mut result = BTreeSet::new();
    let mut pending = Vec::new();
    let mut included = BTreeSet::new();
    if let Some(value) = value {
        pending.push(value);
    }
    while let Some(value) = pending.pop() {
        for entry in value.as_array().ok_or(INCOMPLETE_GRAPH)? {
            if let Some(raw) = entry.as_str() {
                let requirement = parse_python_requirement(raw).ok_or(INCOMPLETE_GRAPH)?;
                if matches!(requirement.version_or_url, Some(VersionOrUrl::Url(_))) {
                    return Err(UNKNOWN_SOURCE);
                }
                result.insert(requirement);
            } else {
                let group = entry
                    .get("include-group")
                    .and_then(toml::Value::as_str)
                    .ok_or(INCOMPLETE_GRAPH)?;
                let value = groups
                    .and_then(|groups| groups.get(group))
                    .ok_or(INCOMPLETE_GRAPH)?;
                if included.insert(group) {
                    pending.push(value);
                }
            }
        }
    }
    Ok(result)
}

fn marker(value: Option<&str>) -> GraphResult<MarkerTree> {
    value.map_or(Ok(MarkerTree::TRUE), |value| {
        value.parse().map_err(|_| INCOMPLETE_GRAPH)
    })
}

fn active(target: &MarkerTree, condition: &MarkerTree) -> GraphResult<bool> {
    if target.is_disjoint(condition) {
        Ok(false)
    } else if target.is_disjoint(&condition.negate()) {
        Ok(true)
    } else {
        Err(INCOMPLETE_GRAPH)
    }
}

fn verify_direct(
    expected: &BTreeSet<Requirement<VerbatimUrl>>,
    metadata: &[UvRequirement],
    direct: &BTreeMap<&str, &UvPackage>,
    target: &MarkerTree,
    extras: &[ExtraName],
    rules: &WorkspaceRules,
    sources: &Sources<'_>,
) -> GraphResult<()> {
    let mut requested = BTreeSet::new();
    for requirement in metadata {
        let condition = marker(requirement.marker.as_deref())?.simplify_extras(extras);
        if !active(target, &condition)? {
            continue;
        }
        let mut requirement = requirement.requirement()?;
        requirement.marker = MarkerTree::TRUE;
        requested.insert(requirement);
    }
    let mut declarations = BTreeSet::new();
    for requirement in expected {
        if active(target, &requirement.marker.clone().simplify_extras(extras))? {
            let mut requirement = requirement.clone();
            requirement.marker = MarkerTree::TRUE;
            declarations.insert(requirement);
        }
    }
    // A lock with only package versions cannot demonstrate that range or group
    // declarations stayed the same. A pin outside the range is a proven conflict.
    if declarations.iter().any(|requirement| {
        if rules.excludes.contains(requirement.name.as_ref()) {
            return direct.contains_key(requirement.name.as_ref());
        }
        direct.get(requirement.name.as_ref()).is_none_or(|pin| {
            !sources.contains_key(&requirement.name)
                && !rules.overridden.contains(requirement.name.as_ref())
                && !python_version_satisfies(requirement, &pin.version)
        })
    }) || direct.keys().any(|name| {
        !declarations
            .iter()
            .any(|requirement| requirement.name.as_ref() == *name)
    }) {
        return Err(MODIFIED_REQUIREMENTS);
    }
    if !declarations.is_empty() && metadata.is_empty() {
        return Err(INCOMPLETE_GRAPH);
    }
    // uv replaces the original range with the selected URL in requires-dist.
    let mut effective = BTreeSet::new();
    for mut declaration in declarations {
        if let Some(source) = sources.get(&declaration.name) {
            let url = source_url(source.as_table().ok_or(UNKNOWN_SOURCE)?)?;
            if let Some(pin) = direct.get(declaration.name.as_ref()) {
                verify_url_pin(&url, pin)?;
            }
            declaration.version_or_url = Some(VersionOrUrl::Url(url));
        } else if direct
            .get(declaration.name.as_ref())
            .is_some_and(|pin| pin.source.contains_key("url"))
        {
            return Err(SOURCE_CONFLICT);
        }
        effective.insert(declaration);
    }
    if effective != requested {
        return Err(MODIFIED_REQUIREMENTS);
    }
    Ok(())
}

impl UvLock {
    fn targets(&self) -> GraphResult<Vec<(String, MarkerTree)>> {
        if self.version != 1
            || self.resolution_markers.len() > MAX_LOCK_TARGETS
            || self.requires_python.parse::<VersionSpecifiers>().is_err()
        {
            return Err(INCOMPLETE_GRAPH);
        }
        if self.resolution_markers.is_empty() {
            return Ok(vec![(String::new(), MarkerTree::TRUE)]);
        }
        self.resolution_markers
            .iter()
            .map(|branch| Ok((format!(" · {branch}"), marker(Some(branch))?)))
            .collect()
    }

    fn resolve(
        &self,
        edge: &UvEdge,
        by_name: &BTreeMap<&str, Vec<usize>>,
        target: &MarkerTree,
        extras: &[ExtraName],
    ) -> GraphResult<Option<usize>> {
        if !active(
            target,
            &marker(edge.marker.as_deref())?.simplify_extras(extras),
        )? {
            return Ok(None);
        }
        let mut selected = None;
        for index in by_name.get(edge.name.as_str()).into_iter().flatten() {
            let package = &self.packages[*index];
            if edge
                .version
                .as_deref()
                .is_some_and(|version| version != package.version)
                || edge
                    .source
                    .as_ref()
                    .is_some_and(|source| source != &package.source)
            {
                continue;
            }
            let mut applies = package.resolution_markers.is_empty();
            for condition in &package.resolution_markers {
                applies |= active(target, &marker(Some(condition))?)?;
            }
            if applies && selected.replace(*index).is_some() {
                return Err(INCOMPLETE_GRAPH);
            }
        }
        selected.map(Some).ok_or(INCOMPLETE_GRAPH)
    }

    fn reachable(
        &self,
        by_name: &BTreeMap<&str, Vec<usize>>,
        root: Vec<&UvEdge>,
        target: &MarkerTree,
        extras: &[ExtraName],
        verify_package: impl Fn(&UvPackage, bool) -> GraphResult<()>,
    ) -> GraphResult<BTreeSet<CoveredPackage>> {
        let mut pending: Vec<_> = root.into_iter().map(|edge| (edge, extras)).collect();
        let mut visited = BTreeSet::new();
        let mut packages = BTreeSet::new();
        while let Some((edge, extras)) = pending.pop() {
            let Some(index) = self.resolve(edge, by_name, target, extras)? else {
                continue;
            };
            let package = &self.packages[index];
            if !visited.insert((index, &edge.extra)) {
                continue;
            }
            if visited.len() > MAX_VISITED_VARIANTS {
                return Err(INCOMPLETE_GRAPH);
            }
            let local =
                package.source.contains_key("editable") || package.source.contains_key("virtual");
            verify_package(package, local)?;
            if !local {
                packages.insert(CoveredPackage {
                    name: package.name.clone(),
                    version: package.version.clone(),
                });
            }
            pending.extend(
                package
                    .dependencies
                    .iter()
                    .map(|dependency| (dependency, edge.extra.as_slice())),
            );
            for extra in &edge.extra {
                pending.extend(
                    package
                        .optional_dependencies
                        .get(extra.as_ref())
                        .into_iter()
                        .flatten()
                        .map(|dependency| (dependency, edge.extra.as_slice())),
                );
            }
        }
        Ok(packages)
    }
}
