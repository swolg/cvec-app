use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use quick_xml::{events::Event, Reader};
use regex::Regex;
use serde::{de::DeserializeOwned, Deserialize};

use super::inputs::{incomplete, is_project_input, ScanInputs, MAX_LOCKFILE_BYTES};
use super::MAX_SUPPORTED_MANIFEST_BYTES;
use crate::core::models::{NugetDeclaration, NugetProject};
use crate::Error;

const MAX_TARGET_FRAMEWORKS: usize = 32;

#[derive(Default)]
pub(super) struct SharedManifests {
    central: BTreeMap<PathBuf, ScopedManifest>,
    build_props: BTreeMap<PathBuf, ScopedManifest>,
    build_targets: BTreeMap<PathBuf, ScopedManifest>,
}

type ScopedManifest = (PathBuf, Option<MsbuildFile>);
type ProjectManifests<'a> = [Option<(&'a Path, &'a MsbuildFile)>; 4];

#[derive(Default)]
pub(super) struct RestoreIntent {
    pub(super) frameworks: Vec<String>,
    pub(super) runtimes: BTreeMap<String, Option<BTreeSet<String>>>,
    pub(super) direct_references_known: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CentralVersion<'a> {
    requirement: Option<&'a str>,
    source: &'a Path,
    conditional: bool,
    target: Option<&'a str>,
}

#[derive(Deserialize, Default)]
struct MsbuildFile {
    #[serde(default, rename = "ItemGroup")]
    items: Vec<ItemGroup>,
    #[serde(default, rename = "PropertyGroup")]
    properties: Vec<PropertyGroup>,
    #[serde(default, rename = "Import")]
    imports: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename = "ImportGroup")]
    import_groups: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename = "Choose")]
    choices: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename = "Target")]
    targets: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename = "Sdk")]
    sdk_imports: Vec<serde::de::IgnoredAny>,
    #[serde(rename = "@Sdk")]
    sdk: Option<String>,
}

#[derive(Deserialize)]
struct ItemGroup {
    #[serde(rename = "@Condition")]
    condition: Option<String>,
    #[serde(default, rename = "PackageReference")]
    references: Vec<PackageItem>,
    #[serde(default, rename = "PackageVersion")]
    versions: Vec<PackageItem>,
}

#[derive(Deserialize)]
struct PropertyGroup {
    #[serde(rename = "@Condition")]
    condition: Option<String>,
    #[serde(default, rename = "TargetFramework")]
    framework: Vec<ConditionalValue>,
    #[serde(default, rename = "TargetFrameworks")]
    frameworks: Vec<ConditionalValue>,
    #[serde(default, rename = "RuntimeIdentifier")]
    runtime: Vec<ConditionalValue>,
    #[serde(default, rename = "RuntimeIdentifiers")]
    runtimes: Vec<ConditionalValue>,
    #[serde(default, rename = "TargetFrameworkVersion")]
    framework_version: Vec<String>,
    #[serde(default, rename = "ManagePackageVersionsCentrally")]
    central_versions: Vec<String>,
    #[serde(default, rename = "ImportDirectoryBuildProps")]
    import_build_props: Vec<String>,
    #[serde(default, rename = "ImportDirectoryBuildTargets")]
    import_build_targets: Vec<String>,
    #[serde(default, rename = "ImportDirectoryPackagesProps")]
    import_packages_props: Vec<String>,
}

#[derive(Deserialize)]
struct PackageItem {
    #[serde(rename = "@Include")]
    include: Option<String>,
    #[serde(rename = "@Update")]
    update: Option<String>,
    #[serde(rename = "@Remove")]
    remove: Option<String>,
    #[serde(rename = "@Condition")]
    condition: Option<String>,
    #[serde(rename = "@Version")]
    version_attribute: Option<String>,
    #[serde(default, rename = "Version")]
    version_elements: Vec<ConditionalValue>,
    #[serde(rename = "@VersionOverride")]
    override_attribute: Option<String>,
    #[serde(default, rename = "VersionOverride")]
    override_elements: Vec<ConditionalValue>,
}

#[derive(Deserialize)]
struct ConditionalValue {
    #[serde(rename = "$text")]
    value: Option<String>,
    #[serde(rename = "@Condition")]
    condition: Option<String>,
}

struct ScopedPackage<'a> {
    requirement: Option<&'a str>,
    has_metadata: bool,
    version_override: bool,
    conditional: bool,
    target: Option<&'a str>,
    applies: bool,
}

impl PackageItem {
    fn names(&self) -> impl Iterator<Item = &str> {
        self.include
            .as_deref()
            .into_iter()
            .flat_map(|include| include.split(';'))
            .map(str::trim)
            .filter(|name| is_package_id(name))
    }

    fn version_mutation(&self, scope: &ScopedPackage<'_>) -> Option<&str> {
        self.remove.as_deref().or_else(|| {
            scope
                .has_metadata
                .then_some(self.update.as_deref())
                .flatten()
        })
    }

    fn scope<'a>(
        &'a self,
        group: &'a ItemGroup,
        framework: Option<&'a str>,
    ) -> Option<ScopedPackage<'a>> {
        let item_conditions = group.condition.iter().chain(&self.condition);
        if item_conditions
            .clone()
            .any(|condition| matches_target(condition, framework) == Some(false))
        {
            return None;
        }

        // A metadata condition controls the value without removing the item.
        let applicability = |element: &ConditionalValue| {
            element
                .condition
                .as_deref()
                .map_or(Some(true), |condition| matches_target(condition, framework))
        };
        let active = |element: &ConditionalValue| applicability(element) != Some(false);
        let version_override =
            self.override_attribute.is_some() || self.override_elements.iter().any(active);
        let (attribute, elements) = if version_override {
            (
                self.override_attribute.as_deref(),
                self.override_elements.as_slice(),
            )
        } else {
            (
                self.version_attribute.as_deref(),
                self.version_elements.as_slice(),
            )
        };
        // MSBuild applies metadata in order, so a later assignment can replace a default.
        let mut values = elements.iter().rev().filter(|element| active(element));
        let effective = values.next();
        let ambiguous = effective.is_some_and(|element| {
            applicability(element).is_none() && (attribute.is_some() || values.next().is_some())
        });
        let requirement = match effective {
            None => attribute,
            Some(element) if !ambiguous => element.value.as_deref(),
            Some(_) => None,
        };
        let requirement = requirement
            .map(str::trim)
            .filter(|version| !version.is_empty() && version.len() <= 256);

        let mut conditions =
            item_conditions.chain(effective.and_then(|element| element.condition.as_ref()));
        let conditional = conditions.clone().next().is_some();
        let target = conditions.try_fold(None, |target: Option<&str>, condition| {
            let current = match framework {
                Some(framework) => (matches_target(condition, Some(framework)) == Some(true))
                    .then_some(framework)?,
                None => target_framework_condition(condition)?,
            };
            target
                .is_none_or(|target| target.eq_ignore_ascii_case(current))
                .then_some(Some(current))
        });
        let target = target.filter(|_| !ambiguous);
        Some(ScopedPackage {
            requirement,
            has_metadata: attribute.is_some() || effective.is_some(),
            version_override,
            conditional,
            target: target.flatten(),
            applies: !conditional || (framework.is_some() && target.is_some()),
        })
    }
}

fn matches_target(condition: &str, framework: Option<&str>) -> Option<bool> {
    static OR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\s+or\s+").expect("valid condition separator"));
    let framework = framework?;
    if let Some(target) = target_framework_condition(condition) {
        return Some(target.eq_ignore_ascii_case(framework));
    }
    OR.split(condition).try_fold(false, |matches, term| {
        target_framework_condition(term)
            .map(|target| matches || target.eq_ignore_ascii_case(framework))
    })
}

fn target_framework_condition(condition: &str) -> Option<&str> {
    let (left, right) = condition.split_once("==")?;
    fn unquote(part: &str) -> Option<&str> {
        let part = part.trim();
        let quote = part.as_bytes().first().copied()?;
        if matches!(quote, b'\'' | b'"') && part.as_bytes().last() == Some(&quote) {
            part.get(1..part.len() - 1)
        } else {
            None
        }
    }
    let (left, right) = (unquote(left)?, unquote(right)?);
    let framework = if left.eq_ignore_ascii_case("$(TargetFramework)") {
        right
    } else if right.eq_ignore_ascii_case("$(TargetFramework)") {
        left
    } else {
        return None;
    };
    is_literal_framework(framework).then_some(framework)
}

fn is_literal_framework(framework: &str) -> bool {
    !framework.is_empty()
        && framework.len() <= 64
        && framework
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}

fn mutation_matches(selector: &str, name: &str) -> bool {
    selector.split(';').map(str::trim).any(|part| {
        // Dynamic MSBuild item expressions may select any current reference.
        !part.is_empty() && (!is_package_id(part) || part.eq_ignore_ascii_case(name))
    })
}

fn literal_selector(selector: &str) -> bool {
    selector
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .all(is_package_id)
}

impl MsbuildFile {
    fn property<'a>(
        &'a self,
        select: impl Fn(&'a PropertyGroup) -> &'a Vec<String>,
    ) -> Option<bool> {
        self.properties
            .iter()
            .filter(|group| group.condition.is_none())
            .flat_map(select)
            .next_back()
            .and_then(|value| value.trim().to_ascii_lowercase().parse().ok())
    }

    fn frameworks(&self) -> impl Iterator<Item = &str> {
        self.properties
            .iter()
            .flat_map(|group| {
                group
                    .framework
                    .iter()
                    .chain(&group.frameworks)
                    .filter_map(|value| value.value.as_deref())
                    .chain(group.framework_version.iter().map(String::as_str))
            })
            .flat_map(|framework| framework.split(';'))
            .map(str::trim)
            .filter(|framework| is_literal_framework(framework))
    }
}

impl SharedManifests {
    pub(super) fn capture(inputs: &ScanInputs, warnings: &mut Vec<String>) -> Self {
        let mut shared = Self::default();
        for path in inputs.paths().filter(|path| is_project_input(path)) {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            let files = if name.eq_ignore_ascii_case("Directory.Packages.props") {
                &mut shared.central
            } else if name.eq_ignore_ascii_case("Directory.Build.props") {
                &mut shared.build_props
            } else if name.eq_ignore_ascii_case("Directory.Build.targets") {
                &mut shared.build_targets
            } else {
                continue;
            };
            let manifest = read_xml(inputs, path, "Project", MAX_SUPPORTED_MANIFEST_BYTES)
                .inspect_err(|error| warnings.push(error.to_string()))
                .ok();
            let folder = path.parent().unwrap_or_else(|| Path::new(""));
            files
                .entry(folder.to_path_buf())
                .and_modify(|(_, doc)| *doc = None)
                .or_insert_with(|| (path.to_path_buf(), manifest));
        }
        shared
    }

    pub(super) fn project(
        &self,
        inputs: &ScanInputs,
        path: &Path,
    ) -> Result<(NugetProject, RestoreIntent), Error> {
        let project: MsbuildFile = read_xml(inputs, path, "Project", MAX_SUPPORTED_MANIFEST_BYTES)?;
        let directory = path.parent().unwrap_or_else(|| Path::new(""));
        let build_props = closest_manifest(directory, &self.build_props)
            .filter(|_| project.property(|group| &group.import_build_props) != Some(false));
        let central = closest_manifest(directory, &self.central).filter(|_| {
            build_props.and_then(|(_, doc)| doc.property(|group| &group.import_packages_props))
                != Some(false)
        });
        let build_targets = closest_manifest(directory, &self.build_targets).filter(|_| {
            project
                .property(|group| &group.import_build_targets)
                .or_else(|| {
                    central.and_then(|(_, doc)| doc.property(|group| &group.import_build_targets))
                })
                .or_else(|| {
                    build_props
                        .and_then(|(_, doc)| doc.property(|group| &group.import_build_targets))
                })
                != Some(false)
        });
        let manifests = [build_props, central, Some((path, &project)), build_targets];
        let declared_frameworks = literal_project_frameworks(manifests).unwrap_or_default();
        let static_inputs = manifests.into_iter().flatten().all(|(_, manifest)| {
            manifest.imports.is_empty()
                && manifest.import_groups.is_empty()
                && manifest.choices.is_empty()
                && manifest.targets.is_empty()
                && manifest.sdk_imports.is_empty()
                && manifest.sdk.as_deref().is_none_or(|sdk| {
                    matches!(
                        sdk,
                        "Microsoft.NET.Sdk" | "Microsoft.NET.Sdk.Web" | "Microsoft.NET.Sdk.Worker"
                    )
                })
                && manifest
                    .items
                    .iter()
                    .flat_map(|group| &group.references)
                    .all(|item| item.include.as_deref().is_none_or(literal_selector))
        });
        let declarations = project_declarations(manifests, &declared_frameworks);
        // Other SDKs and legacy targets may add direct package references at restore time.
        let direct_references_known = static_inputs
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    extension.eq_ignore_ascii_case("csproj")
                        || extension.eq_ignore_ascii_case("vbproj")
                })
            && !declared_frameworks.is_empty()
            && declared_frameworks.iter().all(|framework| {
                framework
                    .strip_prefix("net")
                    .and_then(|value| value.split_once('.'))
                    .and_then(|(major, _)| major.parse::<u32>().ok())
                    .is_some_and(|major| major >= 5)
            })
            && declarations.iter().all(|declaration| {
                !declaration.conditional || declaration.target_framework.is_some()
            });
        let frameworks = project
            .frameworks()
            .chain(
                build_props
                    .into_iter()
                    .flat_map(|(_, doc)| doc.frameworks()),
            )
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        Ok((
            NugetProject {
                path: path.display().to_string(),
                frameworks: frameworks.into_iter().take(MAX_TARGET_FRAMEWORKS).collect(),
                declarations,
                resolution_path: None,
            },
            RestoreIntent {
                runtimes: declared_frameworks
                    .iter()
                    .map(|&framework| {
                        (
                            framework.to_owned(),
                            static_inputs
                                .then(|| runtime_identifiers(manifests, framework))
                                .flatten(),
                        )
                    })
                    .collect(),
                frameworks: declared_frameworks.into_iter().map(str::to_owned).collect(),
                direct_references_known,
            },
        ))
    }
}

fn runtime_identifiers(
    manifests: ProjectManifests<'_>,
    framework: &str,
) -> Option<BTreeSet<String>> {
    let mut single = Some("");
    let mut multiple = Some("");
    for (_, manifest) in manifests.into_iter().flatten() {
        for group in &manifest.properties {
            for (values, current) in [
                (&group.runtime, &mut single),
                (&group.runtimes, &mut multiple),
            ] {
                for value in values {
                    let mut conditions = group
                        .condition
                        .iter()
                        .chain(&value.condition)
                        .map(|condition| matches_target(condition, Some(framework)));
                    if conditions.clone().any(|matched| matched == Some(false)) {
                        continue;
                    }
                    *current = conditions
                        .all(|matched| matched == Some(true))
                        .then(|| value.value.as_deref().unwrap_or_default().trim());
                }
            }
        }
    }
    let runtimes = single?
        .split(';')
        .chain(multiple?.split(';'))
        .map(str::trim);
    let mut declared = BTreeSet::new();
    for runtime in runtimes.filter(|value| !value.is_empty()) {
        if !is_literal_framework(runtime) || declared.len() >= MAX_TARGET_FRAMEWORKS {
            return None;
        }
        declared.insert(runtime.to_ascii_lowercase());
    }
    Some(declared)
}

fn literal_project_frameworks(manifests: ProjectManifests<'_>) -> Option<Vec<&str>> {
    let mut single = Some("");
    let mut multiple = Some("");
    for (_, doc) in manifests.into_iter().flatten() {
        for group in &doc.properties {
            for (values, current) in [
                (&group.framework, &mut single),
                (&group.frameworks, &mut multiple),
            ] {
                for value in values {
                    *current = (group.condition.is_none() && value.condition.is_none())
                        .then(|| value.value.as_deref().unwrap_or_default().trim());
                }
            }
        }
    }
    let single = single?;
    if !single.is_empty() {
        return is_literal_framework(single).then_some(vec![single]);
    }

    let mut frameworks = BTreeMap::new();
    for framework in multiple?
        .split(';')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !is_literal_framework(framework) {
            return None;
        }
        frameworks
            .entry(framework.to_ascii_lowercase())
            .or_insert(framework);
        if frameworks.len() > MAX_TARGET_FRAMEWORKS {
            return None;
        }
    }
    (!frameworks.is_empty()).then(|| frameworks.into_values().collect())
}

fn project_declarations(
    manifests: ProjectManifests<'_>,
    frameworks: &[&str],
) -> Vec<NugetDeclaration> {
    if frameworks.is_empty() {
        return collect_declarations(manifests, None).into_iter().collect();
    }

    // Evaluate each inner build, then retain a single row for declarations shared by all builds.
    let mut by_declaration = BTreeMap::<NugetDeclaration, Vec<&str>>::new();
    for &framework in frameworks {
        for declaration in collect_declarations(manifests, Some(framework)) {
            by_declaration
                .entry(declaration)
                .or_default()
                .push(framework);
        }
    }
    let mut declarations = BTreeSet::new();
    for (declaration, targets) in by_declaration {
        // Unknown conditions leave item applicability uncertain within these frameworks.
        if declaration.conditional
            || declaration.target_framework.is_some()
            || targets.len() == frameworks.len()
        {
            declarations.insert(declaration);
        } else {
            declarations.extend(targets.into_iter().map(|framework| NugetDeclaration {
                target_framework: Some(framework.to_owned()),
                conditional: true,
                ..declaration.clone()
            }));
        }
    }
    declarations.into_iter().collect()
}

fn collect_declarations(
    manifests: ProjectManifests<'_>,
    framework: Option<&str>,
) -> BTreeSet<NugetDeclaration> {
    let central_versions = collect_central_versions(manifests, framework);
    let mut declarations = Vec::<(NugetDeclaration, bool)>::new();
    for (source, doc) in manifests.into_iter().flatten() {
        for group in &doc.items {
            for item in &group.references {
                let Some(scope) = item.scope(group, framework) else {
                    continue;
                };
                if let Some(selector) = item.version_mutation(&scope) {
                    let literal = literal_selector(selector);
                    declarations.retain_mut(|(declaration, version_override)| {
                        if !mutation_matches(selector, &declaration.name) {
                            return true;
                        }
                        let target_matches = scope
                            .target
                            .zip(declaration.target_framework.as_deref())
                            .map(|(update, original)| update.eq_ignore_ascii_case(original));
                        if target_matches == Some(false) {
                            return true;
                        }
                        let applies = literal && (scope.applies || target_matches == Some(true));
                        if item.remove.is_some() && applies {
                            return false;
                        }
                        if item.remove.is_none() && *version_override && !scope.version_override {
                            return true;
                        }
                        declaration.requirement_path = Some(source.display().to_string());
                        if let Some(requirement) = scope.requirement.filter(|_| applies) {
                            declaration.requirement = Some(requirement.to_owned());
                            declaration.unevaluated_reason = None;
                            if let Some(target) = scope.target.filter(|_| {
                                !declaration.conditional || declaration.target_framework.is_some()
                            }) {
                                declaration.target_framework = Some(target.to_owned());
                            }
                            declaration.conditional |= scope.conditional;
                            *version_override = scope.version_override;
                        } else {
                            declaration.requirement = None;
                            declaration.conditional = true;
                            declaration.unevaluated_reason =
                                Some("MSBuild changes this reference during evaluation.".into());
                        }
                        true
                    });
                    continue;
                }
                for name in item.names() {
                    let direct = scope
                        .requirement
                        .map(|requirement| (requirement, source, false, scope.target));
                    let requirement =
                        direct.or_else(|| {
                            if scope.has_metadata {
                                return None;
                            }
                            let choices = central_versions.get(&name.to_ascii_lowercase())?;
                            let mut applicable =
                                choices.iter().filter(|version| {
                                    scope.target.zip(version.target).is_none_or(
                                        |(target, central)| target.eq_ignore_ascii_case(central),
                                    )
                                });
                            let version = applicable.next()?;
                            let requirement = version.requirement?;
                            applicable.next().is_none().then_some((
                                requirement,
                                version.source,
                                version.conditional,
                                version.target,
                            ))
                        });
                    declarations.push((
                        NugetDeclaration {
                            name: name.to_owned(),
                            requirement: requirement.map(|(value, _, _, _)| value.to_owned()),
                            requirement_path: requirement
                                .map(|(_, path, _, _)| path.display().to_string()),
                            conditional: scope.conditional
                                || requirement.is_some_and(|(_, _, conditional, _)| conditional),
                            target_framework: scope
                                .target
                                .or(requirement
                                    .and_then(|(_, _, _, framework)| framework)
                                    .filter(|_| !scope.conditional))
                                .map(str::to_owned),
                            resolved_version: None,
                            evaluation_status: None,
                            unevaluated_reason: None,
                        },
                        scope.version_override,
                    ));
                }
            }
        }
    }
    declarations
        .into_iter()
        .map(|(declaration, _)| declaration)
        .collect()
}

fn collect_central_versions<'a>(
    manifests: ProjectManifests<'a>,
    framework: Option<&'a str>,
) -> BTreeMap<String, BTreeSet<CentralVersion<'a>>> {
    let mut versions = BTreeMap::<String, BTreeSet<CentralVersion<'a>>>::new();
    if manifests
        .iter()
        .rev()
        .flatten()
        .find_map(|(_, doc)| doc.property(|group| &group.central_versions))
        != Some(true)
    {
        return versions;
    }
    for (source, doc) in manifests.into_iter().flatten() {
        for group in &doc.items {
            for item in &group.versions {
                let Some(scope) = item.scope(group, framework) else {
                    continue;
                };
                if let Some(selector) = item.version_mutation(&scope) {
                    let literal = literal_selector(selector);
                    versions.retain(|name, choices| {
                        if !mutation_matches(selector, name) {
                            return true;
                        }
                        *choices = std::mem::take(choices)
                            .into_iter()
                            .filter_map(|mut choice| {
                                let target_matches =
                                    scope.target.zip(choice.target).map(|(update, original)| {
                                        update.eq_ignore_ascii_case(original)
                                    });
                                if target_matches == Some(false) {
                                    return Some(choice);
                                }
                                let applies =
                                    literal && (scope.applies || target_matches == Some(true));
                                if item.remove.is_some() && applies {
                                    return None;
                                }
                                choice.requirement = scope.requirement.filter(|_| applies);
                                choice.source = source;
                                if applies {
                                    if !choice.conditional || choice.target.is_some() {
                                        choice.target = scope.target.or(choice.target);
                                    }
                                    choice.conditional |= scope.conditional;
                                }
                                Some(choice)
                            })
                            .collect();
                        !choices.is_empty()
                    });
                } else {
                    for name in item.names() {
                        versions
                            .entry(name.to_ascii_lowercase())
                            .or_default()
                            .insert(CentralVersion {
                                requirement: scope.requirement,
                                source,
                                conditional: scope.conditional,
                                target: scope.target,
                            });
                    }
                }
            }
        }
    }
    versions
}

fn closest_manifest<'a>(
    directory: &Path,
    files: &'a BTreeMap<PathBuf, ScopedManifest>,
) -> Option<(&'a Path, &'a MsbuildFile)> {
    let (path, doc) = directory.ancestors().find_map(|folder| files.get(folder))?;
    Some((path.as_path(), doc.as_ref()?))
}

#[derive(Deserialize)]
struct LegacyPackages {
    #[serde(default, rename = "package")]
    packages: Vec<LegacyPackage>,
}

#[derive(Deserialize)]
struct LegacyPackage {
    #[serde(rename = "@id")]
    name: String,
    #[serde(rename = "@version")]
    version: String,
}

pub(super) fn legacy_packages(
    inputs: &ScanInputs,
    path: &Path,
) -> Result<Vec<(String, String)>, Error> {
    let doc: LegacyPackages = read_xml(inputs, path, "packages", MAX_LOCKFILE_BYTES)?;
    Ok(doc
        .packages
        .into_iter()
        .map(|package| (package.name, package.version))
        .collect())
}

pub(super) fn is_package_id(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn read_xml<T: DeserializeOwned>(
    inputs: &ScanInputs,
    path: &Path,
    root: &str,
    limit: u64,
) -> Result<T, Error> {
    let fail = || {
        incomplete(&format!(
            "Could not read NuGet metadata from {}.",
            path.display()
        ))
    };
    let contents = inputs.read_text(path, limit).map_err(|_| fail())?;
    let contents = contents.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(contents);
    reader.config_mut().trim_text(true);
    loop {
        match reader.read_event().map_err(|_| fail())? {
            Event::Start(tag) | Event::Empty(tag)
                if tag.local_name().as_ref() == root.as_bytes() =>
            {
                break
            }
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
            _ => return Err(fail()),
        }
    }
    quick_xml::de::from_str(contents).map_err(|_| fail())
}
