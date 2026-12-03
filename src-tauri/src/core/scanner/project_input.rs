use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::inputs::{fingerprint, InputFingerprint, ScanInputs};
use super::MAX_SUPPORTED_MANIFEST_BYTES;

pub(super) fn classify(
    inputs: &ScanInputs,
    available: &BTreeSet<PathBuf>,
    explicit_inputs: &BTreeSet<PathBuf>,
) -> (BTreeSet<PathBuf>, BTreeMap<PathBuf, InputFingerprint>) {
    let mut non_projects: BTreeSet<_> = inputs
        .paths()
        .filter(|path| {
            super::inputs::is_project_input(path)
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("composer.json"))
        })
        .filter(|path| {
            manifest(inputs, path).is_some_and(|doc| {
                doc["$schema"].as_str() == Some("https://ui.shadcn.com/schema/registry-item.json")
                    && ![
                        "require",
                        "require-dev",
                        "autoload",
                        "autoload-dev",
                        "replace",
                        "provide",
                        "conflict",
                        "repositories",
                        "suggest",
                        "minimum-stability",
                        "prefer-stable",
                        "config",
                        "scripts",
                        "bin",
                    ]
                    .iter()
                    .any(|field| doc.get(*field).is_some())
                    && doc["type"]
                        .as_str()
                        .and_then(|kind| kind.strip_prefix("registry:"))
                        .is_some_and(|kind| {
                            !kind.is_empty()
                                && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
            })
        })
        .map(Path::to_path_buf)
        .collect();
    let mut fingerprints = BTreeMap::new();
    if available.is_empty() || !inputs.root().join(".git").exists() {
        return (non_projects, fingerprints);
    }

    let projects: BTreeMap<_, _> = inputs
        .paths()
        .filter(|path| super::inputs::is_project_input(path) && path.ends_with("package.json"))
        .filter_map(|path| Some((path.parent()?, manifest(inputs, path)?)))
        .collect();
    let candidates: BTreeMap<_, _> = projects
        .iter()
        .filter_map(|(&directory, package)| {
            let path = directory.join("package.json");
            if explicit_inputs.contains(&path)
                || package.get("packageManager").is_some()
                || package.get("workspaces").is_some()
                || super::javascript::lockfiles().any(|name| inputs.includes(&directory.join(name)))
                || [
                    ".npmrc",
                    ".yarnrc",
                    ".yarnrc.yml",
                    "bunfig.toml",
                    "pnpm-workspace.yaml",
                    ".pnpmfile.cjs",
                ]
                .iter()
                .any(|name| inputs.includes(&directory.join(name)))
            {
                return None;
            }
            let owners = directory.ancestors().skip(1);
            // A workspace member can intentionally share the root's package metadata.
            if owners.clone().any(|root| {
                inputs.includes(&root.join("pnpm-workspace.yaml"))
                    || projects
                        .get(root)
                        .and_then(|p| p.get("workspaces"))
                        .is_some_and(|config| {
                            directory.strip_prefix(root).ok().and_then(|member| {
                                super::npm_graph::workspace_matches(config, member)
                            }) != Some(false)
                        })
            }) {
                return None;
            }
            let mut owners = owners.filter(|root| {
                projects
                    .get(root)
                    .is_some_and(|owner| release_copy(package, owner))
            });
            let owner = owners.next()?;
            owners
                .next()
                .is_none()
                .then_some((path, (directory, owner, package)))
        })
        .collect();

    let paths: Vec<_> = candidates.keys().filter_map(|path| path.to_str()).collect();
    for batch in paths.chunks(64) {
        let mut args = vec![
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
        ];
        args.extend_from_slice(batch);
        let ignored =
            crate::core::git::run_sync(inputs.root(), &args, Duration::from_secs(5), 512 * 1024);
        let Ok(ignored) = ignored else { continue };
        if !ignored.status.success() {
            continue;
        }
        for path in ignored
            .stdout
            .split(|byte| *byte == 0)
            .filter_map(|path| std::str::from_utf8(path).ok())
        {
            let path = Path::new(path);
            let Some((directory, owner, package)) = candidates.get(path) else {
                continue;
            };
            let Some(entries) =
                matching_entries(inputs.root(), available, directory, owner, package)
            else {
                continue;
            };
            non_projects.insert(path.to_path_buf());
            fingerprints.extend(entries);
        }
    }
    (non_projects, fingerprints)
}

pub(super) fn manifest(inputs: &ScanInputs, path: &Path) -> Option<Value> {
    let contents = inputs.read_text(path, MAX_SUPPORTED_MANIFEST_BYTES).ok()?;
    serde_json::from_str::<Value>(contents.trim_start_matches('\u{feff}'))
        .ok()
        .filter(Value::is_object)
}

fn release_copy(package: &Value, owner: &Value) -> bool {
    package["name"]
        .as_str()
        .is_some_and(|name| !name.is_empty())
        && package["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty())
        && package["files"]
            .as_array()
            .is_some_and(|files| !files.is_empty())
        && [
            "name",
            "version",
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
            "peerDependenciesMeta",
            "files",
            "bin",
            "main",
            "module",
            "exports",
            "browser",
            "overrides",
            "resolutions",
            "pnpm",
        ]
        .iter()
        .all(|key| package.get(*key) == owner.get(*key))
        && package.get("devDependencies").is_none_or(|deps| {
            deps.as_object().is_some_and(|deps| deps.is_empty())
                || owner.get("devDependencies") == Some(deps)
        })
}

fn matching_entries(
    root: &Path,
    available: &BTreeSet<PathBuf>,
    copy: &Path,
    owner: &Path,
    manifest: &Value,
) -> Option<BTreeMap<PathBuf, InputFingerprint>> {
    fn paths<'a>(value: &'a Value, items: &mut Vec<&'a str>) -> Option<()> {
        match value {
            Value::String(path) => items.push(path),
            Value::Array(values) => values.iter().try_for_each(|value| paths(value, items))?,
            Value::Object(values) => values.values().try_for_each(|value| paths(value, items))?,
            Value::Null => {}
            _ => return None,
        }
        Some(())
    }
    let mut files = Vec::new();
    for field in ["bin", "main", "module", "exports", "browser"] {
        paths(&manifest[field], &mut files)?;
    }
    if files.is_empty() || files.len() > 32 {
        return None;
    }
    let mut entries = BTreeMap::new();
    for file in files {
        let entry = Path::new(file.strip_prefix("./").unwrap_or(file));
        if file.contains(['\\', '*'])
            || entry.as_os_str().is_empty()
            || !entry
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return None;
        }
        let (original, staged) = (owner.join(entry), copy.join(entry));
        if !available.contains(&original) || !available.contains(&staged) {
            return None;
        }
        let original_hash = fingerprint(root, &original, true).ok()?;
        let staged_hash = fingerprint(root, &staged, true).ok()?;
        if original_hash.digest != staged_hash.digest {
            return None;
        }
        entries.extend([(original, original_hash), (staged, staged_hash)]);
    }
    Some(entries)
}
