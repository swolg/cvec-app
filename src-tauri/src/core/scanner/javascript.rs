use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use deno_semver::{
    npm::{parse_npm_version, parse_npm_version_req},
    VersionReq,
};
use serde_json::Value;

use super::coverage::{CoverageAudit, TargetEvidence};
use super::inputs::ScanInputs;

const LOCKS: [(Manager, &str); 6] = [
    (Manager::Npm, "npm-shrinkwrap.json"),
    (Manager::Npm, "package-lock.json"),
    (Manager::Bun, "bun.lock"),
    (Manager::Bun, "bun.lockb"),
    (Manager::Pnpm, "pnpm-lock.yaml"),
    (Manager::Yarn, "yarn.lock"),
];

pub(super) fn lockfiles() -> impl Iterator<Item = &'static str> {
    LOCKS.into_iter().map(|(_, name)| name)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Manager {
    Npm,
    Bun,
    Pnpm,
    Yarn,
}

impl Manager {
    fn declared(value: &Value) -> Option<Self> {
        let (name, version) = value.as_str()?.split_once('@')?;
        parse_npm_version(version).ok()?;
        match name {
            "npm" => Some(Self::Npm),
            "bun" => Some(Self::Bun),
            "pnpm" => Some(Self::Pnpm),
            "yarn" => Some(Self::Yarn),
            _ => None,
        }
    }

    fn config_files(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &[".npmrc"],
            Self::Bun => &["bunfig.toml", ".npmrc"],
            Self::Pnpm => &["pnpm-workspace.yaml", ".npmrc", ".pnpmfile.cjs"],
            Self::Yarn => &[".yarnrc", ".yarnrc.yml"],
        }
    }
}

#[derive(Clone)]
pub(super) struct Resolution {
    pub(super) manager: Manager,
    pub(super) lock: PathBuf,
}

#[derive(Clone)]
enum Selection {
    Selected(Resolution),
    Missing(String),
    Unverified(String),
    Conflicting(String),
    NoLock,
}

pub(super) struct Projects {
    choices: BTreeMap<PathBuf, Selection>,
    owned_locks: BTreeSet<PathBuf>,
}

impl Projects {
    pub(super) fn select(inputs: &ScanInputs) -> Self {
        let project_directories: BTreeSet<_> = inputs
            .paths()
            .filter(|path| inputs.is_project(path) && path.ends_with("package.json"))
            .filter_map(Path::parent)
            .collect();
        let manifests: BTreeMap<_, _> = project_directories
            .iter()
            .filter_map(|&root| {
                Some((
                    root,
                    super::project_input::manifest(inputs, &root.join("package.json"))?,
                ))
            })
            .collect();
        let mut roots: BTreeSet<_> = manifests.keys().copied().collect();
        roots.extend(
            inputs
                .paths()
                .filter(|path| inputs.is_project(path) && path.ends_with("pnpm-workspace.yaml"))
                .filter_map(Path::parent),
        );
        let mut owned_locks = BTreeSet::new();
        let mut selections = BTreeMap::new();
        let mut workspaces = BTreeMap::<PathBuf, &Path>::new();
        let mut declared_workspaces = BTreeMap::<PathBuf, &Path>::new();
        for root in roots {
            let candidates: Vec<_> = LOCKS
                .into_iter()
                .map(|(manager, name)| (manager, root.join(name)))
                .filter(|(_, file)| inputs.includes(file))
                .collect();
            owned_locks.extend(candidates.iter().map(|(_, path)| path.clone()));
            let declaration = manifests
                .get(root)
                .and_then(|value| value.get("packageManager"));
            let mut selection = select_root(declaration, &candidates);
            let pnpm = match &selection {
                Selection::Selected(resolution) => resolution.manager == Manager::Pnpm,
                _ => inputs.includes(&root.join("pnpm-workspace.yaml")),
            };
            let detected_members = project_directories
                .iter()
                .copied()
                .filter(|directory| *directory != root && directory.starts_with(root));
            let declared_members = if pnpm {
                super::npm_coverage::declared_pnpm_members(inputs, root, detected_members)
            } else {
                declared_members(manifests.get(root), root, detected_members)
            };
            let mut verified_members = BTreeSet::new();
            match &selection {
                Selection::Selected(resolution) => {
                    verified_members = workspace_members(inputs, root, resolution, &manifests);
                    if let Some(reason) = match &declared_members {
                        None => Some("The workspace membership in the project configuration could not be verified.".into()),
                        Some(declared) => declared.difference(&verified_members).next().map(|directory| {
                            format!("The selected workspace lockfile {} lacks a verified entry for {}.", resolution.lock.display(), directory.join("package.json").display())
                        }),
                    } {
                        selection = Selection::Unverified(reason);
                    }
                }
                Selection::Unverified(_) if declaration.is_none() => {
                    // A member of a workspace described by either candidate cannot
                    // assume which resolver owns it while the root is ambiguous.
                    let mut managers = BTreeSet::new();
                    for (manager, lock) in &candidates {
                        if managers.insert(*manager) {
                            verified_members.extend(workspace_members(
                                inputs,
                                root,
                                &Resolution {
                                    manager: *manager,
                                    lock: lock.clone(),
                                },
                                &manifests,
                            ));
                        }
                    }
                }
                Selection::NoLock
                    if declared_members
                        .as_ref()
                        .is_none_or(|members| !members.is_empty()) =>
                {
                    selection = Selection::Unverified("A workspace lockfile is required to verify the declared workspace projects.".into());
                }
                _ => {}
            }
            for member in declared_members.into_iter().flatten() {
                declared_workspaces.insert(member, root);
            }
            for member in verified_members {
                // A more specific workspace is considered after its ancestors.
                workspaces.insert(member, root);
            }
            selections.insert(root, selection);
        }

        let choices = manifests.iter().map(|(&directory, manifest)| {
            let path = directory.join("package.json");
            let own = &selections[directory];
            let workspace = workspaces.get(directory).or_else(|| {
                declared_workspaces.get(directory).filter(|_| !matches!(own, Selection::Selected(_)))
            });
            let choice = match workspace.and_then(|root| selections.get(root)) {
                Some(Selection::Selected(resolution)) => {
                    if manifest.get("packageManager").is_some_and(|value| Manager::declared(value) != Some(resolution.manager)) {
                        Selection::Conflicting(format!("This workspace project declares a different package manager from {}.", resolution.lock.display()))
                    } else {
                        Selection::Selected(resolution.clone())
                    }
                }
                Some(selection) => selection.clone(),
                None => own.clone(),
            };
            (path, choice)
        }).collect();
        Self {
            choices,
            owned_locks,
        }
    }

    pub(super) fn resolution(&self, project: &Path) -> Option<&Resolution> {
        match self.choices.get(project) {
            Some(Selection::Selected(resolution)) => Some(resolution),
            _ => None,
        }
    }

    pub(super) fn selected(&self, project: &Path, lock: &Path) -> bool {
        self.resolution(project)
            .is_some_and(|resolution| resolution.lock == lock)
    }

    pub(super) fn uses(&self, lock: &Path) -> bool {
        self.choices.values().any(
            |choice| matches!(choice, Selection::Selected(resolution) if resolution.lock == lock),
        )
    }

    pub(super) fn owns_lock(&self, lock: &Path) -> bool {
        self.owned_locks.contains(lock)
    }

    pub(super) fn selected_locks(&self) -> impl Iterator<Item = (&Path, &Path)> {
        self.choices
            .iter()
            .filter_map(|(project, choice)| match choice {
                Selection::Selected(resolution) => {
                    Some((project.as_path(), resolution.lock.as_path()))
                }
                _ => None,
            })
    }

    pub(super) fn record_unresolved(
        &self,
        path: &Path,
        has_dev: bool,
        audit: &mut CoverageAudit,
    ) -> bool {
        let evidence = match self.choices.get(path) {
            Some(Selection::Missing(reason)) => TargetEvidence::Missing(reason),
            Some(Selection::Unverified(reason)) => TargetEvidence::Unverified(None, reason),
            Some(Selection::Conflicting(reason)) => TargetEvidence::Conflicting(path, reason),
            Some(Selection::Selected(resolution)) => TargetEvidence::Unverified(
                Some(&resolution.lock),
                if resolution.manager == Manager::Yarn {
                    "Import a resolved Yarn build graph for this project and target."
                } else {
                    "The selected lockfile did not provide a verifiable dependency graph."
                },
            ),
            _ => return false,
        };
        audit.record(path, "JavaScript", "Runtime", evidence.clone());
        if has_dev {
            audit.record(path, "JavaScript", "Development", evidence);
        }
        if self.resolution(path).is_none() {
            for lock in self
                .owned_locks
                .iter()
                .filter(|lock| lock.parent() == path.parent())
            {
                audit.associate_lock(path, lock);
            }
        }
        true
    }

    // Unknown or competing sources cannot establish the provenance of an import.
    pub(super) fn import_inputs(
        &self,
        inputs: &ScanInputs,
        project: &Path,
    ) -> Option<BTreeSet<PathBuf>> {
        let choice = self.choices.get(project)?;
        let mut required = BTreeSet::from([project.to_path_buf()]);
        let directory = project.parent()?;
        let (root, configs) = match choice {
            Selection::Selected(resolution) => {
                required.insert(resolution.lock.clone());
                (resolution.lock.parent()?, resolution.manager.config_files())
            }
            Selection::NoLock => (directory, &[][..]),
            _ => return None,
        };
        let root_manifest = root.join("package.json");
        if inputs.includes(&root_manifest) {
            required.insert(root_manifest);
        }
        for scope in directory
            .ancestors()
            .take_while(|scope| scope.starts_with(root))
        {
            for name in configs {
                let path = scope.join(name);
                if inputs.includes(&path) {
                    required.insert(path);
                }
            }
        }
        Some(required)
    }

    pub(super) fn import_roots(
        inputs: &ScanInputs,
        project: &Path,
        target: &str,
    ) -> Option<BTreeMap<String, Vec<VersionReq>>> {
        let fields: &[&str] = if target == "Runtime" || target.starts_with("Runtime (") {
            &["dependencies"]
        } else if target == "Development" || target.starts_with("Development (") {
            &["dependencies", "devDependencies"]
        } else {
            return Some(BTreeMap::new());
        };
        let manifest = super::project_input::manifest(inputs, project)?;
        let mut roots = BTreeMap::<_, Vec<_>>::new();
        for &field in fields {
            let Some(entries) = manifest.get(field) else {
                continue;
            };
            for (name, value) in entries.as_object()? {
                let specifier = value.as_str()?;
                if manifest["optionalDependencies"].get(name).is_none() {
                    if let Some((name, specifier)) =
                        super::npm_coverage::registry_dependency(name, specifier)
                    {
                        if let Ok(requirement) = parse_npm_version_req(specifier) {
                            roots.entry(name.to_owned()).or_default().push(requirement);
                        }
                    }
                }
            }
        }
        Some(roots)
    }
}

fn declared_members<'a>(
    manifest: Option<&Value>,
    root: &Path,
    directories: impl Iterator<Item = &'a Path>,
) -> Option<BTreeSet<PathBuf>> {
    let Some(config) = manifest.and_then(|manifest| manifest.get("workspaces")) else {
        return Some(BTreeSet::new());
    };
    super::npm_graph::workspace_matches(config, Path::new(""))?;
    directories
        .map(|directory| {
            let member = directory.strip_prefix(root).ok()?;
            let declared = super::npm_graph::workspace_matches(config, member)?;
            Some(declared.then(|| directory.to_path_buf()))
        })
        .collect::<Option<Vec<_>>>()
        .map(|members| members.into_iter().flatten().collect())
}

fn select_root(declaration: Option<&Value>, candidates: &[(Manager, PathBuf)]) -> Selection {
    let manager = if let Some(value) = declaration {
        let Some(manager) = Manager::declared(value) else {
            return Selection::Unverified(
                "The packageManager declaration could not be used to select a lockfile.".into(),
            );
        };
        manager
    } else {
        match candidates.first() {
            None => return Selection::NoLock,
            Some((manager, _)) if candidates.iter().all(|(other, _)| other == manager) => *manager,
            Some(_) => return Selection::Unverified(format!("Several package managers have lockfiles here. Declare packageManager to select one: {}.", candidates.iter().map(|(_, path)| path.display().to_string()).collect::<Vec<_>>().join(", "))),
        }
    };
    match candidates
        .iter()
        .find(|(candidate, _)| *candidate == manager)
    {
        Some((_, lock)) => Selection::Selected(Resolution {
            manager,
            lock: lock.clone(),
        }),
        None => Selection::Missing(format!(
            "The declared package manager needs {} to verify this project's dependencies.",
            LOCKS
                .into_iter()
                .filter(|(candidate, _)| *candidate == manager)
                .map(|(_, path)| path)
                .collect::<Vec<_>>()
                .join(" or ")
        )),
    }
}

fn workspace_members(
    inputs: &ScanInputs,
    root: &Path,
    resolution: &Resolution,
    manifests: &BTreeMap<&Path, Value>,
) -> BTreeSet<PathBuf> {
    let root_manifest = manifests.get(root);
    if resolution.manager != Manager::Pnpm
        && root_manifest.and_then(|m| m.get("workspaces")).is_none()
    {
        return BTreeSet::new();
    }
    match resolution.manager {
        Manager::Npm => super::npm_graph::workspace_members(inputs, &resolution.lock, manifests),
        Manager::Bun => super::bun_graph::workspace_members(inputs, &resolution.lock, manifests),
        Manager::Pnpm => super::npm_coverage::pnpm_members(inputs, root, &resolution.lock),
        Manager::Yarn => {
            let Some(config) = root_manifest.and_then(|m| m.get("workspaces")) else {
                return BTreeSet::new();
            };
            manifests
                .keys()
                .filter(|directory| {
                    directory.strip_prefix(root).ok().is_some_and(|member| {
                        !member.as_os_str().is_empty()
                            && super::npm_graph::workspace_matches(config, member) == Some(true)
                    })
                })
                .map(|path| path.to_path_buf())
                .collect()
        }
    }
}
