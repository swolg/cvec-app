use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::{is_project_input, ScanInputs, MAX_LOCKFILE_BYTES};
use super::nuget_manifest::{is_package_id, legacy_packages, RestoreIntent, SharedManifests};
use super::nuget_version::{meets_literal_requirement, parse_literal_requirement, NugetVersion};
use crate::core::models::{CoveredPackage, NugetDeclaration, NugetProject};
use crate::Error;

const MAX_REPORTED_PROJECTS: usize = 100;
const MAX_REPORTED_DECLARATIONS: usize = 2_000;
type PackagePins = BTreeSet<PackagePin>;
type NugetPackages = BTreeMap<Option<String>, PackagePins>;
type TargetMatch<'a> = (&'a str, &'a PackagePins);
type ProjectTargets<'a> = BTreeMap<&'a str, Option<TargetMatch<'a>>>;
type ResolvedNugetPackages = BTreeMap<String, BTreeSet<ResolvedNugetVersion>>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PackagePin {
    name: String,
    version: String,
    requested: Option<String>,
    direct: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ResolvedNugetVersion {
    pub(super) imported: bool,
    pub(super) version: String,
    pub(super) target_framework: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct EvaluatedNugetProject {
    pub(super) project: NugetProject,
    pub(super) resolved_packages: ResolvedNugetPackages,
    pub(super) verified_imported_frameworks: BTreeSet<String>,
}

impl EvaluatedNugetProject {
    pub(super) fn needs_declaration_check(&self, declaration: &NugetDeclaration) -> bool {
        self.project.resolution_path.is_none()
            && !declaration
                .target_framework
                .as_deref()
                .is_some_and(|target| {
                    self.verified_imported_frameworks
                        .contains(&target.to_ascii_lowercase())
                })
    }
}

#[derive(Default)]
pub(super) struct NugetCoverage {
    by_file: BTreeMap<PathBuf, BTreeSet<(String, String)>>,
}

#[derive(Deserialize)]
struct PackagesLock {
    dependencies: BTreeMap<String, BTreeMap<String, LockedPackage>>,
}

#[derive(Deserialize)]
struct LockedPackage {
    #[serde(rename = "type")]
    kind: String,
    resolved: Option<String>,
    requested: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectAssets {
    version: u32,
    project: AssetsProject,
    targets: BTreeMap<String, BTreeMap<String, AssetLibrary>>,
    libraries: BTreeMap<String, AssetLibrary>,
    #[serde(default)]
    logs: Vec<AssetLog>,
}

#[derive(Deserialize)]
struct AssetsProject {
    restore: ProjectRestore,
    #[serde(default)]
    frameworks: BTreeMap<String, AssetsFramework>,
}

#[derive(Deserialize)]
struct AssetsFramework {
    #[serde(default)]
    dependencies: BTreeMap<String, AssetsDependency>,
    #[serde(default, rename = "centralPackageVersions")]
    central_package_versions: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssetsDependency {
    version: Option<String>,
    #[serde(default)]
    auto_referenced: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectRestore {
    project_path: PathBuf,
    output_path: PathBuf,
    #[serde(default)]
    config_file_paths: Vec<PathBuf>,
    frameworks: BTreeMap<String, RestoreFramework>,
    #[serde(default, alias = "CentralPackageTransitivePinningEnabled")]
    central_package_transitive_pinning_enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreFramework {
    target_alias: Option<String>,
    #[serde(default)]
    project_references: BTreeMap<PathBuf, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssetLibrary {
    #[serde(rename = "type")]
    kind: String,
    msbuild_project: Option<PathBuf>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct AssetLog {
    level: String,
}

#[derive(Default)]
pub(super) struct NugetResolution {
    pub(super) warnings: Vec<String>,
    pub(super) artifacts: Vec<Value>,
    pub(super) projects: Vec<NugetProject>,
    pub(super) evaluated_projects: Vec<EvaluatedNugetProject>,
    pub(super) report_truncated: bool,
    pub(super) coverage: CoverageAudit,
}

type ImportedNugetTargets = BTreeMap<String, BTreeMap<String, BTreeSet<CoveredPackage>>>;

impl NugetResolution {
    pub(super) fn validate_imports(&self, projects: &ImportedNugetTargets) -> Result<(), Error> {
        for entry in &self.evaluated_projects {
            let Some(targets) = projects.get(&entry.project.path) else {
                continue;
            };
            for (target, pins) in targets {
                let mut versions = BTreeMap::new();
                for pin in pins {
                    let version =
                        NugetVersion::parse(&pin.version).filter(|_| is_package_id(&pin.name));
                    if !version.is_some_and(|version| {
                        versions
                            .insert(pin.name.to_ascii_lowercase(), version)
                            .is_none()
                    }) {
                        return Err(Error::Scanner(format!("The imported NuGet graph for {} ({target}) has an invalid or ambiguous package version.", entry.project.path)));
                    }
                }
                let framework = framework_key(target);
                if !entry
                    .project
                    .frameworks
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(framework))
                {
                    continue;
                }
                for declaration in entry.project.declarations.iter().filter(|decl| {
                    decl.unevaluated_reason.is_none()
                        && decl
                            .target_framework
                            .as_deref()
                            .map_or(!decl.conditional, |name| {
                                name.eq_ignore_ascii_case(framework)
                            })
                }) {
                    let range = declaration
                        .requirement
                        .as_deref()
                        .and_then(parse_literal_requirement);
                    if !versions
                        .get(&declaration.name.to_ascii_lowercase())
                        .is_some_and(|version| {
                            range.as_ref().is_none_or(|range| range.contains(version))
                        })
                    {
                        return Err(Error::Scanner(format!("The imported NuGet graph for {} ({target}) does not cover its declared {} dependency.", entry.project.path, declaration.name)));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn apply_imports(
        &mut self,
        mut projects: ImportedNugetTargets,
        audit: &CoverageAudit,
    ) {
        for entry in &mut self.evaluated_projects {
            let Some(targets) = projects.remove(&entry.project.path) else {
                continue;
            };
            let project = Path::new(&entry.project.path);
            let mut unresolved_frameworks = BTreeSet::new();
            let mut unknown_targets = false;
            for row in audit.project_targets(project, "NuGet") {
                match row.status {
                    crate::core::models::DependencyCoverageStatus::TargetListUnknown => {
                        unknown_targets = true
                    }
                    crate::core::models::DependencyCoverageStatus::Verified => {}
                    _ => {
                        unresolved_frameworks
                            .insert(framework_key(&row.target).to_ascii_lowercase());
                    }
                }
            }
            if !unknown_targets {
                entry.verified_imported_frameworks.extend(
                    targets
                        .keys()
                        .filter(|target| !target.contains('/'))
                        .map(|target| target.to_ascii_lowercase())
                        .filter(|framework| !unresolved_frameworks.contains(framework)),
                );
            }
            for versions in entry.resolved_packages.values_mut() {
                versions.retain(|version| {
                    !version
                        .target_framework
                        .as_ref()
                        .is_some_and(|target| targets.contains_key(target))
                });
            }
            for (target, pins) in targets {
                for pin in pins {
                    entry
                        .resolved_packages
                        .entry(pin.name.to_ascii_lowercase())
                        .or_default()
                        .insert(ResolvedNugetVersion {
                            imported: true,
                            version: pin.version,
                            target_framework: Some(target.clone()),
                        });
                }
            }
            if audit.project_verified(Path::new(&entry.project.path), "NuGet")
                && entry.project.resolution_path.is_none()
            {
                entry.project.resolution_path = Some(super::build_graph::IMPORTED_SOURCE.into());
                if let Some(reported) = self
                    .projects
                    .iter_mut()
                    .find(|project| project.path == entry.project.path)
                {
                    reported
                        .resolution_path
                        .clone_from(&entry.project.resolution_path);
                }
            }
        }
    }
}

impl NugetCoverage {
    pub(super) fn record(&mut self, name: &str, version: &str, component: &Value) {
        for path in super::syft_locations(component)
            .filter_map(|property| property.get("value").and_then(Value::as_str))
        {
            self.by_file
                .entry(PathBuf::from(path.trim_start_matches('/')))
                .or_default()
                .insert((name.to_ascii_lowercase(), version.to_owned()));
        }
    }

    pub(super) fn resolve(
        &self,
        inputs: &ScanInputs,
        native: bool,
    ) -> Result<NugetResolution, Error> {
        let mut resolution = NugetResolution::default();
        let mut projects = BTreeMap::<&Path, Vec<&Path>>::new();
        let mut assets_by_project = BTreeMap::<PathBuf, Vec<_>>::new();
        let mut verified_files = BTreeMap::new();
        let mut supplemental_locks = BTreeMap::<&Path, Vec<Value>>::new();
        let mut restored_artifacts = Vec::new();
        for path in inputs.paths().filter(|path| is_project_input(path)) {
            let name = file_name(path);
            if is_lockfile(&name) {
                let packages = lock_packages(inputs, path).ok().flatten();
                let supplemental = (native && name != "packages.lock.json")
                    .then_some("cvec-nuget-project-lockfile");
                match packages.filter(|packages| {
                    self.catalog_packages(
                        path,
                        packages,
                        supplemental,
                        supplemental_locks.entry(path).or_default(),
                    )
                }) {
                    Some(packages) => {
                        verified_files.insert(path.to_path_buf(), packages);
                    }
                    None => {
                        resolution
                            .coverage
                            .rejected_sources
                            .insert(path.to_path_buf());
                        resolution.warnings.push(format!(
                            "Could not verify the resolved NuGet packages in {}",
                            path.display()
                        ));
                    }
                }
            } else if is_project(&name) {
                projects.entry(directory(path)).or_default().push(path);
            } else if name == "project.assets.json" && native {
                let assets = inputs
                    .read_text(path, MAX_LOCKFILE_BYTES)
                    .ok()
                    .and_then(|text| {
                        serde_json::from_str::<ProjectAssets>(text.trim_start_matches('\u{feff}'))
                            .ok()
                    });
                match assets {
                    Some(assets) => {
                        if let Some(project) =
                            local_relative(inputs, &assets.project.restore.project_path)
                        {
                            assets_by_project
                                .entry(project)
                                .or_default()
                                .push((path, assets));
                        }
                    }
                    None => {
                        resolution
                            .coverage
                            .rejected_sources
                            .insert(path.to_path_buf());
                        resolution.warnings.push(format!(
                            "Could not read the NuGet restore data in {}.",
                            path.display()
                        ));
                    }
                }
            } else if name == "packages.config" {
                let packages = legacy_packages(inputs, path).map(|packages| {
                    let pinned = packages
                        .into_iter()
                        .map(|(name, version)| PackagePin {
                            name,
                            version,
                            requested: None,
                            direct: None,
                        })
                        .collect();
                    BTreeMap::from([(None, pinned)])
                });
                let supplemental = native.then_some("cvec-nuget-packages-config");
                match packages.ok().filter(|packages| {
                    self.catalog_packages(
                        path,
                        packages,
                        supplemental,
                        supplemental_locks.entry(path).or_default(),
                    )
                }) {
                    Some(packages) => {
                        verified_files.insert(path.to_path_buf(), packages);
                    }
                    None => resolution.warnings.push(format!(
                        "No resolved NuGet packages were cataloged from {}",
                        path.display()
                    )),
                }
            }
        }
        let shared = if projects.is_empty() {
            SharedManifests::default()
        } else {
            SharedManifests::capture(inputs, &mut resolution.warnings)
        };
        let mut left = MAX_REPORTED_DECLARATIONS;
        let mut report_truncated = false;
        for (folder, projects) in projects {
            for project in &projects {
                let (mut details, intent) =
                    shared.project(inputs, project).unwrap_or_else(|error| {
                        resolution.warnings.push(error.to_string());
                        (
                            NugetProject {
                                path: project.display().to_string(),
                                frameworks: Vec::new(),
                                declarations: Vec::new(),
                                resolution_path: None,
                            },
                            RestoreIntent::default(),
                        )
                    });
                let named_lock = folder.join(format!(
                    "packages.{}.lock.json",
                    project
                        .file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .replace(' ', "_")
                ));
                let standard_files = (projects.len() == 1).then(|| {
                    [
                        folder.join("packages.lock.json"),
                        folder.join("packages.config"),
                    ]
                });
                let project_file = std::iter::once(named_lock)
                    .chain(standard_files.into_iter().flatten())
                    .find(|path| inputs.includes(path));
                let mut resolved = project_file.as_deref().and_then(|path| {
                    verified_files
                        .get(path)
                        .map(|packages| (path, packages, false))
                });
                let lock_warning = resolved.and_then(|(path, packages, _)| {
                    restore_warning(&details, &intent, project, path, packages)
                });
                let mut failure_source = project_file.as_deref();
                let mut fallback_failure = None;
                let conventional_assets = folder.join("obj/project.assets.json");
                let restored;
                if let Some([(path, assets)]) = assets_by_project.get(*project).map(Vec::as_slice) {
                    if resolved.is_none() || lock_warning.is_some() {
                        failure_source = Some(path);
                        match assets.packages(inputs, project, path) {
                            Ok(packages) => {
                                if let Some(warning) =
                                    restore_warning(&details, &intent, project, path, &packages)
                                {
                                    fallback_failure = Some(warning);
                                    resolution
                                        .coverage
                                        .rejected_sources
                                        .insert(path.to_path_buf());
                                } else {
                                    if let Some((path, _, _)) = resolved {
                                        supplemental_locks.remove(path);
                                        resolution
                                            .coverage
                                            .rejected_sources
                                            .insert(path.to_path_buf());
                                    }
                                    restored = Some(packages);
                                    resolved =
                                        restored.as_ref().map(|packages| (*path, packages, true));
                                }
                            }
                            Err(reason) => {
                                resolution
                                    .coverage
                                    .rejected_sources
                                    .insert(path.to_path_buf());
                                fallback_failure = Some(format!(
                                    "NuGet dependency coverage for {} could not be verified from {} ({reason}). Run restore or provide packages.lock.json.",
                                    project.display(), path.display()
                                ));
                            }
                        }
                    } else {
                        // The lock is the selected graph. Any separate local restore can
                        // have a different selection, even when it belongs to this project.
                        resolution
                            .coverage
                            .rejected_sources
                            .insert(path.to_path_buf());
                    }
                } else if resolved.is_none()
                    && projects.len() == 1
                    && inputs.includes(&conventional_assets)
                {
                    failure_source = Some(&conventional_assets);
                    fallback_failure = Some(format!(
                        "NuGet restore data in {} could not be uniquely associated with {}. Refresh this project's restore.",
                        conventional_assets.display(), project.display()
                    ));
                }
                if resolved.is_none() && project_file.is_none() {
                    if let Some(failure) = &fallback_failure {
                        resolution.warnings.push(failure.clone());
                    } else {
                        resolution.coverage.warn_resolution(project, "NuGet", None, format!(
                            "NuGet dependency coverage for {} requires packages.lock.json, a current project.assets.json or an imported build graph for this project.",
                            project.display()
                        ));
                    }
                }
                if !resolved.is_some_and(|(_, packages, _)| packages.contains_key(&None))
                    && (intent.frameworks.is_empty()
                        || intent.runtimes.values().any(Option::is_none))
                {
                    resolution.coverage.unknown_targets(project, "NuGet", "MSBuild targets", None,
                        "The expected frameworks or runtime identifiers depend on MSBuild evaluation.");
                }
                let mut resolved_packages = ResolvedNugetPackages::new();
                if let Some((path, packages, from_assets)) = resolved {
                    let project_targets = map_project_targets(&intent, packages);
                    let warning = (!from_assets).then_some(lock_warning).flatten();
                    if let Some(warning) = warning {
                        resolution
                            .coverage
                            .rejected_sources
                            .insert(path.to_path_buf());
                        supplemental_locks.remove(path);
                        record_missing_targets(&mut resolution.coverage, project, &intent, || {
                            TargetEvidence::Conflicting(path, &warning)
                        });
                        resolution.warnings.push(warning);
                    } else if !from_assets
                        || self.catalog_packages(
                            path,
                            packages,
                            Some("cvec-nuget-project-assets"),
                            &mut restored_artifacts,
                        )
                    {
                        details.resolution_path = Some(path.display().to_string());
                        let graph_bound = intent.direct_references_known
                            || from_assets
                            || packages.contains_key(&None);
                        for (target, pinned) in packages {
                            let target_framework = target.as_deref().map(|target| {
                                let framework = framework_key(target);
                                let declared = project_targets
                                    .iter()
                                    .find_map(|(declared, matched)| {
                                        matched
                                            .filter(|(target, _)| *target == framework)
                                            .map(|_| *declared)
                                    })
                                    .unwrap_or(framework);
                                format!("{declared}{}", &target[framework.len()..])
                            });
                            let target = target_framework.as_deref().unwrap_or("packages.config");
                            let target_evidence = if graph_bound {
                                TargetEvidence::Verified {
                                    source: path,
                                    packages: pinned
                                        .iter()
                                        .map(|pin| CoveredPackage {
                                            name: pin.name.clone(),
                                            version: pin.version.clone(),
                                        })
                                        .collect(),
                                }
                            } else {
                                TargetEvidence::Unverified(Some(path), "The complete MSBuild dependency declarations could not be established from the project inputs.")
                            };
                            resolution
                                .coverage
                                .record(project, "NuGet", target, target_evidence);
                            for pin in pinned {
                                resolved_packages
                                    .entry(pin.name.to_ascii_lowercase())
                                    .or_default()
                                    .insert(ResolvedNugetVersion {
                                        imported: false,
                                        version: pin.version.clone(),
                                        target_framework: target_framework.clone(),
                                    });
                            }
                        }
                    } else {
                        resolution
                            .coverage
                            .rejected_sources
                            .insert(path.to_path_buf());
                        let warning = format!(
                            "Could not verify the resolved NuGet package identities in {}.",
                            path.display()
                        );
                        record_missing_targets(&mut resolution.coverage, project, &intent, || {
                            TargetEvidence::Unverified(Some(path), &warning)
                        });
                        resolution.warnings.push(warning);
                    }
                } else {
                    record_missing_targets(&mut resolution.coverage, project, &intent, || {
                        failure_source.map_or(TargetEvidence::Missing(
                            "Provide packages.lock.json, a current project.assets.json, or an imported build graph for this target."
                        ), |path| {
                            TargetEvidence::Unverified(Some(path), fallback_failure.as_deref().unwrap_or(
                                "The available NuGet data could not verify this target. Refresh its restore or import its resolved build graph."
                            ))
                        })
                    });
                }
                resolution.evaluated_projects.push(EvaluatedNugetProject {
                    project: details.clone(),
                    resolved_packages,
                    verified_imported_frameworks: BTreeSet::new(),
                });
                if resolution.projects.len() == MAX_REPORTED_PROJECTS {
                    report_truncated = true;
                    continue;
                }
                report_truncated |= details.declarations.len() > left;
                details.declarations.truncate(left);
                left -= details.declarations.len();
                resolution.projects.push(details);
            }
        }
        if report_truncated {
            resolution.report_truncated = true;
            resolution
                .warnings
                .push("The NuGet declaration report reached its size limit.".into());
        }
        resolution.artifacts = supplemental_locks
            .into_values()
            .flatten()
            .chain(restored_artifacts)
            .collect();
        Ok(resolution)
    }

    fn catalog_packages(
        &self,
        path: &Path,
        packages: &NugetPackages,
        supplemental: Option<&str>,
        artifacts: &mut Vec<Value>,
    ) -> bool {
        if packages
            .values()
            .flatten()
            .any(|pin| !valid_package(&pin.name, &pin.version))
        {
            return false;
        }
        let already_cataloged = self.by_file.get(path);
        let mut uncataloged = packages
            .values()
            .flatten()
            .map(|pin| (&pin.name, &pin.version))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|(name, version)| {
                !already_cataloged.is_some_and(|entries| {
                    entries.contains(&(name.to_ascii_lowercase(), (*version).clone()))
                })
            })
            .peekable();
        if let Some(cataloger) = supplemental {
            artifacts.extend(
                uncataloged.map(|(name, version)| nuget_artifact(name, version, path, cataloger)),
            );
            return true;
        }
        uncataloged.peek().is_none()
    }
}

fn map_project_targets<'a>(
    intent: &'a RestoreIntent,
    packages: &'a NugetPackages,
) -> ProjectTargets<'a> {
    intent
        .frameworks
        .iter()
        .map(|framework| {
            (
                framework.as_str(),
                match_restored_target(framework, packages, &intent.frameworks),
            )
        })
        .collect()
}

fn restore_warning(
    details: &NugetProject,
    intent: &RestoreIntent,
    project: &Path,
    path: &Path,
    packages: &NugetPackages,
) -> Option<String> {
    let targets = map_project_targets(intent, packages);
    if let Some((missing, target)) =
        first_uncovered_declaration(&details.declarations, packages, &targets)
    {
        let target = target.map_or_else(String::new, |framework| format!(" for {framework}"));
        return Some(format!("NuGet resolution in {} does not cover {}{target} declared by {}. Refresh the restore metadata.", path.display(), missing.name, project.display()));
    }
    if let Some((pin, target)) =
        first_removed_direct_reference(&details.declarations, intent, &targets)
    {
        return Some(format!("NuGet resolution in {} still lists {} as a direct dependency of {} for {target}. Refresh the restore metadata.", path.display(), pin.name, project.display()));
    }
    (!restore_targets_match(&targets, packages, intent)).then(|| {
        format!("NuGet resolution in {} does not match the target frameworks or runtimes declared by {}. Refresh the restore metadata.", path.display(), project.display())
    })
}

fn record_missing_targets<'a>(
    coverage: &mut CoverageAudit,
    project: &Path,
    intent: &RestoreIntent,
    evidence: impl Fn() -> TargetEvidence<'a>,
) {
    for framework in intent.frameworks.iter().map(String::as_str) {
        coverage.record(project, "NuGet", framework, evidence());
        for runtime in intent
            .runtimes
            .get(framework)
            .and_then(Option::as_ref)
            .into_iter()
            .flatten()
        {
            coverage.record(
                project,
                "NuGet",
                &format!("{framework}/{runtime}"),
                evidence(),
            );
        }
    }
}

fn lock_packages(inputs: &ScanInputs, path: &Path) -> Result<Option<NugetPackages>, Error> {
    let contents = inputs.read_text(path, MAX_LOCKFILE_BYTES)?;
    let packages = serde_json::from_str::<PackagesLock>(contents.trim_start_matches('\u{feff}'))
        .ok()
        .and_then(|lock| {
            let mut restored = NugetPackages::new();
            for (target, packages) in &lock.dependencies {
                let mut effective = packages.iter().collect::<Vec<_>>();
                // RID sections override individual nodes, including their outgoing
                // edges. Project nodes participate in resolution without being packages.
                if let Some((framework, _)) = target.split_once('/') {
                    let overrides: BTreeSet<_> = packages
                        .keys()
                        .map(|name| name.to_ascii_lowercase())
                        .collect();
                    effective.extend(
                        lock.dependencies
                            .get(framework)?
                            .iter()
                            .filter(|(name, _)| !overrides.contains(&name.to_ascii_lowercase())),
                    );
                }
                if !complete_nuget_target(effective.iter().map(|(name, node)| {
                    TargetNode {
                        name,
                        transitive_version: node
                            .resolved
                            .as_deref()
                            .filter(|_| node.kind.eq_ignore_ascii_case("transitive")),
                        dependencies: &node.dependencies,
                    }
                })) {
                    return None;
                }
                let pinned = restored.entry(Some(target.clone())).or_default();
                for (name, package) in effective {
                    if !package.kind.eq_ignore_ascii_case("project") {
                        let direct = package.kind.eq_ignore_ascii_case("direct");
                        pinned.insert(PackagePin {
                            name: name.clone(),
                            version: package.resolved.clone()?,
                            requested: package.requested.clone().filter(|_| direct),
                            direct: Some(direct),
                        });
                    }
                }
            }
            Some(restored)
        });
    Ok(packages)
}

struct TargetNode<'a> {
    name: &'a str,
    transitive_version: Option<&'a str>,
    dependencies: &'a BTreeMap<String, String>,
}

fn complete_nuget_target<'a>(nodes: impl Iterator<Item = TargetNode<'a>>) -> bool {
    let mut graph = BTreeMap::new();
    for node in nodes {
        if graph.insert(node.name.to_ascii_lowercase(), node).is_some() {
            return false;
        }
    }
    // A direct or centrally pinned version can legitimately override incoming
    // requests. A transitive-only disagreement needs further restore evidence.
    graph.values().all(|node| {
        node.dependencies.iter().all(|(name, range)| {
            graph
                .get(&name.to_ascii_lowercase())
                .is_some_and(|destination| {
                    destination.transitive_version.is_none_or(|version| {
                        range.trim() == "*"
                            || meets_literal_requirement(version, range) == Some(true)
                    })
                })
        })
    })
}

fn restore_targets_match(
    project_targets: &ProjectTargets<'_>,
    packages: &NugetPackages,
    intent: &RestoreIntent,
) -> bool {
    if packages.contains_key(&None) || project_targets.is_empty() {
        return true;
    }
    let frameworks = packages
        .keys()
        .flatten()
        .filter(|target| !target.contains('/'))
        .count();
    let matched: BTreeSet<_> = project_targets
        .values()
        .flatten()
        .map(|(framework, _)| framework)
        .collect();
    if matched.len() != project_targets.len() || matched.len() != frameworks {
        return false;
    }
    let has_declared_runtimes = intent
        .runtimes
        .values()
        .flatten()
        .any(|runtimes| !runtimes.is_empty());
    project_targets.iter().all(|(declared, target)| {
        let Some((framework, _)) = target else {
            return false;
        };
        let Some(expected) = intent.runtimes.get(*declared).and_then(Option::as_ref) else {
            return true;
        };
        // Restore can include an explicit command-line RID when the project specifies none.
        if !has_declared_runtimes {
            return true;
        }
        let observed = packages
            .keys()
            .flatten()
            .filter_map(|target| {
                let (base, runtime) = target.split_once('/')?;
                (base == *framework).then(|| runtime.to_ascii_lowercase())
            })
            .collect::<BTreeSet<_>>();
        &observed == expected
    })
}

fn first_removed_direct_reference<'a>(
    declarations: &[NugetDeclaration],
    intent: &RestoreIntent,
    targets: &ProjectTargets<'a>,
) -> Option<(&'a PackagePin, &'a str)> {
    if !intent.direct_references_known {
        return None;
    }
    targets.iter().find_map(|(framework, target)| {
        let (_, pinned) = (*target)?;
        pinned
            .iter()
            .find(|pin| {
                pin.direct == Some(true)
                    && !declarations.iter().any(|declaration| {
                        declaration.name.eq_ignore_ascii_case(&pin.name)
                            && declaration
                                .target_framework
                                .as_deref()
                                .is_none_or(|target| target.eq_ignore_ascii_case(framework))
                    })
            })
            .map(|pin| (pin, *framework))
    })
}

fn first_uncovered_declaration<'a>(
    declarations: &'a [NugetDeclaration],
    packages: &'a NugetPackages,
    project_targets: &ProjectTargets<'a>,
) -> Option<(&'a NugetDeclaration, Option<&'a str>)> {
    declarations.iter().find_map(|declaration| {
        if declaration.unevaluated_reason.is_some() {
            return None;
        }
        if let Some(legacy) = packages.get(&None) {
            return (!declaration.conditional && !declaration_covered(declaration, legacy))
                .then_some((declaration, None));
        }
        if let Some(target) = declaration.target_framework.as_deref() {
            let matched = if project_targets.is_empty() {
                // In a dynamically evaluated project, the restore identifies the active targets.
                Some(match_restored_target(target, packages, &[])?)
            } else {
                *project_targets.get(target)?
            };
            return uncovered_target(declaration, packages, target, matched);
        }
        if declaration.conditional {
            return None;
        }
        if !project_targets.is_empty() {
            return project_targets.iter().find_map(|(target, matched)| {
                uncovered_target(declaration, packages, target, *matched)
            });
        }
        if packages.is_empty() {
            return Some((declaration, None));
        }
        packages
            .iter()
            .find(|(_, pinned)| !declaration_covered(declaration, pinned))
            .map(|(target, _)| (declaration, target.as_deref()))
    })
}

fn uncovered_target<'a>(
    declaration: &'a NugetDeclaration,
    packages: &'a NugetPackages,
    declared: &'a str,
    matched: Option<TargetMatch<'a>>,
) -> Option<(&'a NugetDeclaration, Option<&'a str>)> {
    let Some((framework, pinned)) = matched else {
        return Some((declaration, Some(declared)));
    };
    if !declaration_covered(declaration, pinned) {
        return Some((declaration, Some(declared)));
    }
    packages.iter().find_map(|(target, pinned)| {
        let target = target.as_deref()?;
        let (base, _) = target.split_once('/')?;
        (base == framework && !declaration_covered(declaration, pinned))
            .then_some((declaration, Some(target)))
    })
}

fn declaration_covered(declaration: &NugetDeclaration, pinned: &PackagePins) -> bool {
    let requirement = declaration
        .requirement
        .as_deref()
        .and_then(parse_literal_requirement);
    let mut matching = pinned
        .iter()
        .filter(|pin| pin.name.eq_ignore_ascii_case(&declaration.name))
        .peekable();
    matching.peek().is_some()
        && matching.all(|pin| {
            pin.direct != Some(false)
                && requirement.as_ref().is_none_or(|requirement| {
                    NugetVersion::parse(&pin.version)
                        .is_none_or(|version| requirement.contains(&version))
                        && pin.requested.as_deref().is_none_or(|requested| {
                            parse_literal_requirement(requested).as_ref() == Some(requirement)
                        })
                })
        })
}

fn match_restored_target<'a>(
    framework: &str,
    packages: &'a NugetPackages,
    declared: &[String],
) -> Option<TargetMatch<'a>> {
    let targets = packages.iter().filter_map(|(target, pinned)| {
        let target = target.as_deref()?;
        (!target.contains('/')).then_some((target, pinned))
    });
    if let Some(exact) = targets
        .clone()
        .find(|(target, _)| target.eq_ignore_ascii_case(framework))
    {
        return Some(exact);
    }

    // Lockfiles may include the SDK's implicit platform version in a framework name.
    let (release, platform) = framework.split_once('-')?;
    if !release
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("net"))
        || numeric_release(release.get(3..)?).is_none()
        || platform.is_empty()
        || !platform.bytes().all(|byte| byte.is_ascii_alphabetic())
    {
        return None;
    }
    let mut candidates = targets.filter(|(target, _)| {
        target
            .get(..framework.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(framework))
            && target
                .get(framework.len()..)
                .is_some_and(|version| numeric_release(version).is_some())
            && !declared
                .iter()
                .any(|other| other.eq_ignore_ascii_case(target))
    });
    let matched = candidates.next()?;
    candidates.next().is_none().then_some(matched)
}

fn framework_key(target: &str) -> &str {
    target.split('/').next().unwrap_or(target)
}

fn numeric_release(version: &str) -> Option<[u32; 4]> {
    let mut release = [0; 4];
    for (index, part) in version.split('.').enumerate() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *release.get_mut(index)? = part.parse().ok()?;
    }
    Some(release)
}

impl ProjectAssets {
    fn packages(
        &self,
        inputs: &ScanInputs,
        project: &Path,
        path: &Path,
    ) -> Result<NugetPackages, &'static str> {
        let restore = &self.project.restore;
        if !matches!(self.version, 3 | 4)
            || self
                .logs
                .iter()
                .any(|log| log.level.eq_ignore_ascii_case("error"))
            || self.targets.is_empty()
            || restore.frameworks.is_empty()
            || !restore
                .frameworks
                .keys()
                .all(|framework| self.targets.contains_key(framework))
            || local_relative(inputs, &restore.output_path).as_deref() != Some(directory(path))
        {
            return Err("incomplete restore or unrecognized output location");
        }
        let restored = inputs
            .modified(path)
            .ok_or("restore timestamp is unavailable")?;
        let mut referenced = BTreeSet::from([project.to_path_buf()]);
        for reference in restore
            .frameworks
            .values()
            .flat_map(|framework| framework.project_references.keys())
        {
            referenced.insert(
                local_relative(inputs, reference)
                    .filter(|path| inputs.includes(path))
                    .ok_or("project reference is outside the scan")?,
            );
        }
        for library in self
            .libraries
            .values()
            .filter(|library| library.kind == "project")
        {
            let relative = library
                .msbuild_project
                .as_ref()
                .ok_or("project reference is missing a path")?;
            let reference = inputs.root().join(directory(project)).join(relative);
            referenced.insert(
                local_relative(inputs, &reference)
                    .filter(|path| inputs.includes(path))
                    .ok_or("project reference is outside the scan")?,
            );
        }
        let configs = restore
            .config_file_paths
            .iter()
            .filter_map(|path| {
                local_relative(inputs, path)
                    .or_else(|| path.strip_prefix(inputs.root()).ok().map(Path::to_path_buf))
            })
            .collect::<Vec<_>>();
        let nearby_build_inputs = inputs.paths().filter(|path| {
            let name = file_name(path);
            let is_build_input = name.ends_with(".props")
                || name.ends_with(".targets")
                || matches!(name.as_str(), "nuget.config" | "global.json");
            is_project_input(path)
                && is_build_input
                && !path
                    .components()
                    .any(|part| part.as_os_str() == "obj" || part.as_os_str() == "bin")
        });
        if referenced
            .iter()
            .map(PathBuf::as_path)
            .chain(nearby_build_inputs)
            .chain(configs.iter().map(PathBuf::as_path))
            .any(|input| {
                inputs
                    .modified(input)
                    .is_none_or(|modified| modified > restored)
            })
        {
            return Err("dependency inputs are newer than the restore or unavailable");
        }
        let resolved = self
            .targets
            .values()
            .flat_map(|target| target.iter())
            .filter(|(_, library)| library.kind == "package")
            .map(|(identity, _)| identity.as_str())
            .collect::<BTreeSet<_>>();
        let expected = self
            .libraries
            .iter()
            .filter(|(_, library)| library.kind == "package")
            .map(|(identity, _)| identity.as_str())
            .collect::<BTreeSet<_>>();
        if resolved != expected {
            return Err("target packages disagree with the restore inventory");
        }
        let mut restored = NugetPackages::new();
        for (target, packages) in &self.targets {
            let framework = framework_key(target);
            let manifest = self.project.frameworks.get(framework);
            let direct: BTreeMap<_, _> = manifest
                .into_iter()
                .flat_map(|group| &group.dependencies)
                .map(|(name, dependency)| (name.to_ascii_lowercase(), dependency))
                .collect();
            let central: BTreeMap<_, _> = manifest
                .filter(|_| restore.central_package_transitive_pinning_enabled)
                .into_iter()
                .flat_map(|group| &group.central_package_versions)
                .map(|(name, version)| (name.to_ascii_lowercase(), version))
                .collect();
            if !complete_nuget_target(packages.iter().map(|(identity, node)| {
                let (name, version) = identity.split_once('/').unwrap_or((identity, ""));
                let id = name.to_ascii_lowercase();
                let transitive = node.kind == "package"
                    && !direct.contains_key(&id)
                    && !central.get(&id).is_some_and(|range| {
                        meets_literal_requirement(version, range) == Some(true)
                    });
                TargetNode {
                    name,
                    transitive_version: transitive.then_some(version),
                    dependencies: &node.dependencies,
                }
            })) {
                return Err("a target dependency is missing, ambiguous or inconsistent with its requested versions");
            }
            let alias = restore
                .frameworks
                .get(framework)
                .and_then(|info| info.target_alias.as_deref())
                .unwrap_or(framework);
            let pinned = restored
                .entry(Some(format!("{alias}{}", &target[framework.len()..])))
                .or_default();
            for (identity, _) in packages
                .iter()
                .filter(|(_, package)| package.kind == "package")
            {
                let (name, version) = identity
                    .split_once('/')
                    .ok_or("invalid resolved package identity")?;
                let reference = direct.get(&name.to_ascii_lowercase()).copied();
                pinned.insert(PackagePin {
                    name: name.to_owned(),
                    version: version.to_owned(),
                    requested: reference.and_then(|reference| reference.version.clone()),
                    direct: manifest
                        .map(|_| reference.is_some_and(|reference| !reference.auto_referenced)),
                });
            }
        }
        Ok(restored)
    }
}

fn valid_package(name: &str, version: &str) -> bool {
    let (release, build) = version
        .split_once('+')
        .map_or((version, None), |(release, build)| (release, Some(build)));
    let (numeric, prerelease) = release
        .split_once('-')
        .map_or((release, None), |(numeric, prerelease)| {
            (numeric, Some(prerelease))
        });
    is_package_id(name)
        && version.len() <= 256
        && numeric_release(numeric).is_some()
        && [build, prerelease].into_iter().flatten().all(|suffix| {
            suffix.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        })
}

fn nuget_artifact(name: &str, version: &str, path: &Path, cataloger: &str) -> Value {
    let location = format!("/{}", path.display());
    let id = crate::core::hashing::sha256_hex(
        format!("{cataloger}\0{location}\0{name}/{version}").as_bytes(),
    );
    json!({
        "id": id,
        "name": name,
        "version": version,
        "purl": format!("pkg:nuget/{name}@{}", version.replace('+', "%2B")),
        "type": "dotnet",
        "language": "dotnet",
        "foundBy": cataloger,
        "locations": [{"path": location, "accessPath": location, "annotations": {"evidence": "primary"}}]
    })
}

fn local_relative(inputs: &ScanInputs, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    path.canonicalize()
        .ok()?
        .strip_prefix(inputs.root())
        .ok()
        .map(Path::to_path_buf)
}

fn directory(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new(""))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn is_project(name: &str) -> bool {
    [".csproj", ".fsproj", ".vbproj"]
        .iter()
        .any(|extension| name.ends_with(extension))
}

fn is_lockfile(name: &str) -> bool {
    name == "packages.lock.json" || (name.starts_with("packages.") && name.ends_with(".lock.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input_list(paths: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "files": paths.iter().map(|path| json!({
                "location": { "path": format!("/{path}") },
                "metadata": { "type": "RegularFile" }
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    #[test]
    fn requires_resolved_nuget_packages_from_the_correct_project_lockfile() {
        let root = tempfile::tempdir().unwrap();
        let project = "app/Fixture.csproj";
        let lock = "app/packages.lock.json";
        std::fs::create_dir(root.path().join("app")).unwrap();
        std::fs::write(root.path().join(project), "<Project/>").unwrap();
        let inputs = ScanInputs::capture(root.path(), &input_list(&[project])).unwrap();
        let mut coverage = NugetCoverage::default();
        assert!(coverage
            .resolve(&inputs, true)
            .unwrap()
            .coverage
            .unresolved_warnings()
            .any(|warning| warning.contains(project)));
        std::fs::write(
            root.path().join(lock),
            r#"{"dependencies":{"net8.0":{
            "Example":{"type":"Direct","resolved":"1.0.0"},
            "Sibling":{"type":"Project"}
        }}}"#,
        )
        .unwrap();
        let inputs = ScanInputs::capture(root.path(), &input_list(&[project, lock])).unwrap();
        coverage.record(
            "Example",
            "1.0.0",
            &json!({ "properties": [{
                "name": "syft:location:0:path", "value": "/other/packages.lock.json"
            }]}),
        );
        assert!(coverage.resolve(&inputs, true).unwrap().warnings[0].contains(lock));
        coverage.record(
            "Example",
            "1.0.0",
            &json!({ "properties": [{
                "name": "syft:location:0:path", "value": "/app/packages.lock.json"
            }]}),
        );
        assert!(coverage.resolve(&inputs, true).unwrap().warnings.is_empty());
    }

    #[test]
    fn adds_only_current_assets_tied_to_the_scanned_project_and_output() {
        let root = tempfile::tempdir().unwrap();
        let project = "Fixture.csproj";
        let assets = "obj/project.assets.json";
        std::fs::create_dir(root.path().join("obj")).unwrap();
        std::fs::write(root.path().join(project), "<Project/>").unwrap();
        let scan = |project_path, library: &str, output: &Path| {
            let entry = |identity: &str| json!({identity: {"type":"package"}});
            std::fs::write(
                root.path().join(assets),
                json!({
                    "version": 3,
                    "project": {"restore": {
                        "projectPath": project_path,
                        "outputPath": output,
                        "frameworks": {"net8.0": {}}
                    }},
                    "libraries": entry(library),
                    "targets": {"net8.0": entry("Example/1.0.0")}
                })
                .to_string(),
            )
            .unwrap();
            ScanInputs::capture(root.path(), &input_list(&[project, assets])).unwrap()
        };
        let coverage = NugetCoverage::default();
        let output = root.path().join("obj");
        let project_path = root.path().join(project);
        for inputs in [
            scan(root.path().join("Foreign.csproj"), "Example/1.0.0", &output),
            scan(project_path.clone(), "Example/2.0.0", &output),
            scan(project_path.clone(), "Example/1.0.0", root.path()),
        ] {
            let resolution = coverage.resolve(&inputs, true).unwrap();
            assert!(resolution.artifacts.is_empty());
            assert_eq!(
                resolution.warnings.len() + resolution.coverage.unresolved_warnings().count(),
                1
            );
        }

        for requirement in ["[2.0.0]", "[2.0.0,3.0.0)", "(1.0.0,2.0.0]"] {
            std::fs::write(&project_path, format!("<Project><ItemGroup><PackageReference Include=\"Example\" Version=\"{requirement}\" /></ItemGroup></Project>")).unwrap();
            let inputs = scan(project_path.clone(), "Example/1.0.0", &output);
            let resolution = coverage.resolve(&inputs, true).unwrap();
            assert!(resolution.artifacts.is_empty());
            assert!(resolution.projects[0].resolution_path.is_none());
            assert!(resolution.warnings[0].contains("does not cover Example"));
        }

        std::fs::write(&project_path, r#"<Project><ItemGroup><PackageReference Include="Example" Version="[1.0.0.0,2.0.0)" /></ItemGroup></Project>"#).unwrap();
        let inputs = scan(project_path.clone(), "Example/1.0.0", &output);
        let resolution = coverage.resolve(&inputs, true).unwrap();
        assert_eq!(resolution.artifacts[0]["purl"], "pkg:nuget/Example@1.0.0");
        assert!(resolution.warnings.is_empty());
        std::fs::File::open(project_path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
            .unwrap();
        let inputs = ScanInputs::capture(root.path(), &input_list(&[project, assets])).unwrap();
        let resolution = coverage.resolve(&inputs, true).unwrap();
        assert!(resolution.artifacts.is_empty());
        assert!(resolution.warnings[0].contains("newer"));
    }

    #[test]
    fn rejects_a_cataloged_nuget_lock_that_conflicts_with_its_project() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("App.csproj"),
            r#"<Project>
                <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
                <ItemGroup><PackageReference Include="Example" Version="[2.0.0]" /></ItemGroup>
            </Project>"#,
        )
        .unwrap();
        let resolve = |net9: Value| {
            let mut targets =
                json!({"net8.0": {"Example": {"type": "Direct", "resolved": "2.0.0"}}});
            if !net9.is_null() {
                targets["net9.0"] = net9;
            }
            std::fs::write(
                root.path().join("packages.lock.json"),
                json!({"version": 1, "dependencies": targets}).to_string(),
            )
            .unwrap();
            let inputs = ScanInputs::capture(
                root.path(),
                &input_list(&["App.csproj", "packages.lock.json"]),
            )
            .unwrap();
            let mut coverage = NugetCoverage::default();
            for target in targets.as_object().unwrap().values() {
                if let Some(version) = target["Example"]["resolved"].as_str() {
                    coverage.record("Example", version, &json!({"properties":[{"name":"syft:location:0:path","value":"/packages.lock.json"}]}));
                }
            }
            coverage.resolve(&inputs, true)
        };
        for stale_target in [
            json!({"Example": {"type": "Direct", "resolved": "1.0.0"}}),
            json!({"Example": {"type": "Transitive", "resolved": "2.0.0"}}),
            json!({}),
            Value::Null,
        ] {
            let result = resolve(stale_target).unwrap();
            assert!(result.projects[0].resolution_path.is_none());
            assert!(result
                .coverage
                .rejected_sources
                .contains(Path::new("packages.lock.json")));
            assert!(result.warnings[0].contains("does not cover Example for net9.0"));
        }
        let current = resolve(json!({"Example": {"type": "Direct", "resolved": "2.0.0"}})).unwrap();
        assert_eq!(
            current.projects[0].resolution_path.as_deref(),
            Some("packages.lock.json")
        );
        assert!(current.warnings.is_empty());
    }

    #[test]
    fn requires_current_restore_frameworks_without_direct_dependencies_on_every_target() {
        let root = tempfile::tempdir().unwrap();
        let project = "App.csproj";
        let lock = "packages.App.lock.json";
        std::fs::write(
            root.path().join(project),
            r#"<Project>
                <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
                <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
                  <PackageReference Include="Example" Version="[1.0.0]" />
                </ItemGroup>
            </Project>"#,
        )
        .unwrap();
        let scan = |extra: Value| {
            let mut targets =
                json!({"net8.0": {"Example": {"type": "Direct", "resolved": "1.0.0"}}});
            targets
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            std::fs::write(
                root.path().join(lock),
                json!({"version": 1, "dependencies": targets}).to_string(),
            )
            .unwrap();
            let inputs = ScanInputs::capture(root.path(), &input_list(&[project, lock])).unwrap();
            NugetCoverage::default().resolve(&inputs, true).unwrap()
        };
        for stale in [
            json!({}),
            json!({"net9.0": {}, "net7.0": {"Retired": {"type": "Direct", "resolved": "2.0.0"}}}),
        ] {
            let resolution = scan(stale);
            assert!(resolution.projects[0].resolution_path.is_none());
            assert!(resolution.artifacts.is_empty());
            assert!(resolution.warnings[0].contains("target frameworks"));
        }

        let current = scan(json!({"net9.0": {}}));
        assert_eq!(current.projects[0].resolution_path.as_deref(), Some(lock));
        assert_eq!(current.artifacts.len(), 1);
        assert!(current.warnings.is_empty());
    }

    #[test]
    fn rejects_stale_requested_ranges_even_when_the_pin_still_satisfies_the_project() {
        let root = tempfile::tempdir().unwrap();
        let project = "App.csproj";
        let lock = "packages.App.lock.json";
        std::fs::write(
            root.path().join(project),
            r#"<Project>
                <PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup>
                <ItemGroup><PackageReference Include="Example" Version="1.0" /></ItemGroup>
            </Project>"#,
        )
        .unwrap();
        let scan = |requested: Option<&str>| {
            let mut row = json!({"type": "Direct", "resolved": "2.0.0"});
            if let Some(requested) = requested {
                row["requested"] = json!(requested);
            }
            std::fs::write(
                root.path().join(lock),
                json!({"version": 1, "dependencies": {"net9.0": {"Example": row}}}).to_string(),
            )
            .unwrap();
            let inputs = ScanInputs::capture(root.path(), &input_list(&[project, lock])).unwrap();
            NugetCoverage::default().resolve(&inputs, true).unwrap()
        };
        let stale = scan(Some("[2.0.0, )"));
        assert!(stale.projects[0].resolution_path.is_none());
        assert!(stale.artifacts.is_empty());
        assert!(stale.warnings[0].contains("does not cover Example for net9.0"));

        for requested in [Some("[1.0.0, )"), None] {
            let current = scan(requested);
            assert_eq!(current.projects[0].resolution_path.as_deref(), Some(lock));
            assert_eq!(current.artifacts[0]["purl"], "pkg:nuget/Example@2.0.0");
            assert!(current.warnings.is_empty());
        }
    }

    #[test]
    fn maps_implicit_platform_versions_without_borrowing_another_target() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("App.csproj"),
            r#"<Project>
                <PropertyGroup><TargetFrameworks>net9.0-windows;net9.0-windows10.0.19041.0</TargetFrameworks></PropertyGroup>
                <ItemGroup>
                  <PackageReference Include="Example" Version="[1.0.0]" Condition="'$(TargetFramework)' == 'net9.0-windows'" />
                  <PackageReference Include="Example" Version="[2.0.0]" Condition="'$(TargetFramework)' == 'net9.0-windows10.0.19041.0'" />
                </ItemGroup>
            </Project>"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("packages.App.lock.json"),
            r#"{"version":1,"dependencies":{
                "net9.0-windows7.0":{"Example":{"type":"Direct","resolved":"1.0.0"}},
                "net9.0-windows7.0/win-x64":{"Example":{"type":"Direct","resolved":"1.0.0","requested":"[1.0.0]"}},
                "net9.0-windows10.0.19041.0":{"Example":{"type":"Direct","resolved":"2.0.0"}}
            }}"#,
        )
        .unwrap();
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&["App.csproj", "packages.App.lock.json"]),
        )
        .unwrap();
        let resolution = NugetCoverage::default().resolve(&inputs, true).unwrap();
        assert!(resolution.warnings.is_empty());
        assert!(resolution.projects[0].resolution_path.is_some());
        assert_eq!(resolution.artifacts.len(), 2);
        let versions = &resolution.evaluated_projects[0].resolved_packages["example"];
        assert_eq!(
            versions
                .iter()
                .map(|entry| (entry.target_framework.as_deref(), entry.version.as_str()))
                .collect::<Vec<_>>(),
            [
                (Some("net9.0-windows"), "1.0.0"),
                (Some("net9.0-windows/win-x64"), "1.0.0"),
                (Some("net9.0-windows10.0.19041.0"), "2.0.0")
            ]
        );
    }

    #[test]
    fn shows_literal_projects_and_central_constraints_before_a_restore() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("tool")).unwrap();
        std::fs::write(
            root.path().join("tool/App.csproj"),
            r#"
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup><PackageReference Include="Central.Lib" /></ItemGroup>
  <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
  <ItemGroup Condition="'$(TargetFramework)' == 'net9.0'">
    <PackageReference Include="Optional.Lib"><Version>[3.1.0]</Version></PackageReference>
    <PackageReference Update="Metadata.Only" Version="2.0.0" />
  </ItemGroup>
</Project>"#,
        )
        .unwrap();
        std::fs::write(root.path().join("Directory.Packages.props"), r#"
<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Central.Lib" Version="2.3.4" />
    <PackageVersion Include="Unused.Lib" Version="1.0.0" />
  </ItemGroup>
</Project>"#).unwrap();
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&["tool/App.csproj", "Directory.Packages.props"]),
        )
        .unwrap();
        let resolution = NugetCoverage::default().resolve(&inputs, true).unwrap();
        assert!(resolution.artifacts.is_empty());
        assert!(resolution.warnings.is_empty());
        assert_eq!(resolution.coverage.unresolved_warnings().count(), 1);
        let project = &resolution.projects[0];
        assert_eq!(project.frameworks, ["net8.0", "net9.0"]);
        assert_eq!(project.path, "tool/App.csproj");
        assert!(project.resolution_path.is_none());
        assert_eq!(
            project.declarations,
            vec![
                NugetDeclaration {
                    name: "Central.Lib".into(),
                    requirement: Some("2.3.4".into()),
                    requirement_path: Some("Directory.Packages.props".into()),
                    conditional: false,
                    target_framework: None,
                    resolved_version: None,
                    evaluation_status: None,
                    unevaluated_reason: None,
                },
                NugetDeclaration {
                    name: "Optional.Lib".into(),
                    requirement: Some("[3.1.0]".into()),
                    requirement_path: Some("tool/App.csproj".into()),
                    conditional: true,
                    target_framework: Some("net9.0".into()),
                    resolved_version: None,
                    evaluation_status: None,
                    unevaluated_reason: None,
                },
            ]
        );
    }

    #[test]
    fn scopes_conditional_metadata_using_inherited_target_frameworks() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("Directory.Build.props"),
            r#"<Project><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup></Project>"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("App.csproj"),
            r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Example.Library" Version="[1.0.0]" />
    <PackageReference Update="Example.Library">
      <Version Condition="'$(TargetFramework)' == 'net9.0'">[2.0.0]</Version>
    </PackageReference>
    <PackageReference Include="Metadata.Library">
      <Version Condition="'$(Configuration)' == 'Release'">[3.0.0]</Version>
      <Version>[1.0.0]</Version>
      <Version Condition="'$(TargetFramework)' == 'net9.0'">[2.0.0]</Version>
    </PackageReference>
    <PackageReference Include="Unknown.Metadata">
      <Version>[1.0.0]</Version>
      <Version Condition="'$(Configuration)' == 'Release'">[3.0.0]</Version>
    </PackageReference>
    <PackageReference Include="Conditional.Library" Version="[1.0.0]" Condition="'$(Configuration)' == 'Release'" />
    <PackageReference Update="Conditional.Library" Version="[2.0.0]" Condition="'$(TargetFramework)' == 'net9.0'" />
  </ItemGroup>
</Project>"#,
        )
        .unwrap();
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&["App.csproj", "Directory.Build.props"]),
        )
        .unwrap();
        let resolution = NugetCoverage::default().resolve(&inputs, true).unwrap();
        let declarations = &resolution.projects[0].declarations;
        let actual: Vec<_> = declarations
            .iter()
            .map(|item| {
                (
                    item.name.as_str(),
                    item.target_framework.as_deref(),
                    item.requirement.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("Conditional.Library", None, Some("[1.0.0]")),
                ("Conditional.Library", None, Some("[2.0.0]")),
                ("Example.Library", Some("net8.0"), Some("[1.0.0]")),
                ("Example.Library", Some("net9.0"), Some("[2.0.0]")),
                ("Metadata.Library", Some("net8.0"), Some("[1.0.0]")),
                ("Metadata.Library", Some("net9.0"), Some("[2.0.0]")),
                ("Unknown.Metadata", None, None),
            ]
        );
        assert!(declarations.iter().all(|item| item.conditional));
    }

    #[test]
    fn catalogs_named_lockfiles_and_legacy_pins_for_the_projects_they_belong_to() {
        let root = tempfile::tempdir().unwrap();
        let inputs = [
            "App.csproj",
            "Helper.fsproj",
            "packages.App.lock.json",
            "legacy/Old.vbproj",
            "legacy/packages.config",
        ];
        std::fs::create_dir(root.path().join("legacy")).unwrap();
        std::fs::write(root.path().join(inputs[0]), r#"<Project><ItemGroup><PackageReference Include="Library" Version="2.0" /></ItemGroup></Project>"#).unwrap();
        for path in [inputs[1], inputs[3]] {
            std::fs::write(root.path().join(path), "<Project/>").unwrap();
        }
        std::fs::write(
            root.path().join(inputs[2]),
            r#"{"dependencies":{"net8.0":{"Library":{"type":"Direct","resolved":"2.1.0"}}}}"#,
        )
        .unwrap();
        std::fs::write(root.path().join(inputs[4]), r#"<?xml version="1.0"?><packages><package id="Legacy.Lib" version="1.2.3" /></packages>"#).unwrap();
        let capture = || ScanInputs::capture(root.path(), &input_list(&inputs)).unwrap();
        let coverage = NugetCoverage::default();
        let resolution = coverage.resolve(&capture(), true).unwrap();
        assert_eq!(
            resolution.artifacts[0]["purl"],
            "pkg:nuget/Legacy.Lib@1.2.3"
        );
        assert_eq!(resolution.artifacts[1]["purl"], "pkg:nuget/Library@2.1.0");
        assert_eq!(
            resolution.projects[0].resolution_path.as_deref(),
            Some(inputs[2])
        );
        assert!(resolution.projects[1].resolution_path.is_none());
        assert_eq!(
            resolution.projects[2].resolution_path.as_deref(),
            Some(inputs[4])
        );
        assert!(resolution.warnings.is_empty());
        assert_eq!(resolution.coverage.unresolved_warnings().count(), 1);

        std::fs::write(root.path().join(inputs[0]), r#"<Project><ItemGroup><PackageReference Include="Library" Version="[3.0]" /></ItemGroup></Project>"#).unwrap();
        let stale = coverage.resolve(&capture(), true).unwrap();
        assert!(stale.projects[0].resolution_path.is_none());
        assert_eq!(stale.artifacts.len(), 1);
        assert_eq!(stale.artifacts[0]["purl"], "pkg:nuget/Legacy.Lib@1.2.3");
        assert!(stale
            .warnings
            .iter()
            .any(|warning| warning.contains("does not cover Library")));
    }
}
