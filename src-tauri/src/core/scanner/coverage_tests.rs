use std::fs;

use serde_json::json;

use super::*;
use crate::core::models::DependencyCoverageStatus as Status;

struct Fixture {
    root: tempfile::TempDir,
    files: Vec<String>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            files: Vec::new(),
        }
    }

    fn write(&mut self, path: &str, contents: impl AsRef<[u8]>) {
        let file = self.root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, contents).unwrap();
        if !self.files.iter().any(|file| file == path) {
            self.files.push(path.to_owned());
        }
    }

    fn scan(
        &self,
        packages: &[(&str, &str, &str, &str)],
        graph: Option<&build_graph::BuildGraph>,
    ) -> ScanInventory {
        self.scan_source(packages, graph, RepoSourceType::Local)
    }

    fn scan_source(
        &self,
        packages: &[(&str, &str, &str, &str)],
        graph: Option<&build_graph::BuildGraph>,
        source_type: RepoSourceType,
    ) -> ScanInventory {
        let cdx = json!({"bomFormat":"CycloneDX", "specVersion":"1.7", "components": packages.iter().map(|(ecosystem, name, version, path)| json!({
            "type":"library", "name":name, "version":version, "purl":format!("pkg:{ecosystem}/{name}@{version}"),
            "properties":[{"name":"syft:location:0:path", "value":format!("/{path}")}]
        })).collect::<Vec<_>>()});
        let native = json!({"artifacts":packages.iter().enumerate().map(|(index, (ecosystem, name, version, path))| json!({
            "id":index.to_string(), "name":name, "version":version, "purl":format!("pkg:{ecosystem}/{name}@{version}"),
            "locations":[{"path":format!("/{path}")}]
        })).collect::<Vec<_>>()});
        let files = json!({"files": self.files.iter().map(|path| json!({
            "location":{"path":format!("/{path}")}, "metadata":{"type":"RegularFile"}
        })).collect::<Vec<_>>()});
        let mut evidence =
            ScanEvidence::for_nuget_test(self.root.path(), Vec::new(), Vec::new(), None);
        evidence.source_type = source_type;
        let build_inputs = graph
            .map(build_graph::BuildGraph::input_paths)
            .unwrap_or_default();
        evidence.inputs = Arc::new(
            inputs::ScanInputs::capture_source(
                self.root.path(),
                &serde_json::to_vec(&files).unwrap(),
                &build_inputs,
                source_type == RepoSourceType::Local,
            )
            .unwrap(),
        );
        let mut inventory = ScanInventory::parse(
            serde_json::to_vec(&cdx).unwrap(),
            Some(serde_json::to_vec(&native).unwrap()),
            evidence,
            graph,
        )
        .unwrap();
        inventory
            .evidence
            .record_project_coverage(std::mem::take(&mut inventory.audit));
        inventory
    }
}

#[test]
fn npm_requires_workspace_ownership_and_keeps_the_selected_versions() {
    let mut fixture = Fixture::new();
    fixture.write("package.json", r#"{"name":"root","workspaces":["apps/*"]}"#);
    fixture.write(
        "apps/web/package.json",
        r#"{"name":"web","dependencies":{"fixture-lib":"^1"}}"#,
    );
    fixture.write("apps/api/package.json", r#"{"name":"api","dependencies":{"fixture-lib":"^2"},"devDependencies":{"fixture-test":"3.0.0"}}"#);
    fixture.write(
        "independent/package.json",
        r#"{"name":"independent","dependencies":{"fixture-lib":"^1"}}"#,
    );
    fixture.write("package-lock.json", r#"{"lockfileVersion":3,"packages":{
      "":{"name":"root","workspaces":["apps/*"]},
      "apps/web":{"name":"web","dependencies":{"fixture-lib":"^1"}},
      "apps/api":{"name":"api","dependencies":{"fixture-lib":"^2"},"devDependencies":{"fixture-test":"3.0.0"}},
      "node_modules/web":{"link":true,"resolved":"apps/web"},
      "node_modules/api":{"link":true,"resolved":"apps/api"},
      "node_modules/fixture-lib":{"version":"1.0.0"},
      "apps/api/node_modules/fixture-lib":{"version":"2.0.0"},
      "node_modules/fixture-test":{"version":"3.0.0"}
    }}"#);
    let inventory = fixture.scan(
        &[
            ("npm", "fixture-lib", "1.0.0", "package-lock.json"),
            ("npm", "fixture-lib", "2.0.0", "package-lock.json"),
            ("npm", "fixture-test", "3.0.0", "package-lock.json"),
        ],
        None,
    );
    let report = inventory.evidence.project_coverage.unwrap();
    let row = |project, target| {
        report
            .targets
            .iter()
            .find(|row| row.project_path == project && row.target == target)
            .unwrap()
    };
    assert_eq!(
        row("independent/package.json", "Runtime").status,
        Status::Missing
    );
    assert_eq!(
        row("apps/web/package.json", "Runtime").packages[0].version,
        "1.0.0"
    );
    assert_eq!(
        row("apps/api/package.json", "Runtime").packages[0].version,
        "2.0.0"
    );
    assert_eq!(row("apps/api/package.json", "Runtime").package_count, 1);
    assert_eq!(row("apps/api/package.json", "Development").package_count, 2);
    assert!(!report.is_complete());
    assert!(inventory.rejected_sources.is_empty());
}

#[test]
fn bun_proves_workspace_resolutions_from_its_own_package_paths() {
    let mut fixture = Fixture::new();
    fixture.write("package.json", r#"{"name":"root","packageManager":"bun@1.4.5","workspaces":["apps/*"],"dependencies":{"fixture-lib":"1.0.0"},"devDependencies":{"fixture-test":"3.0.0"}}"#);
    fixture.write(
        "apps/api/package.json",
        r#"{"name":"@example/api","version":"1.0.0","dependencies":{"fixture-lib":"2.0.0"}}"#,
    );
    fixture.write(
        "apps/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"@example/api":"workspace:*"}}"#,
    );
    fixture.write(
        "tools/package.json",
        r#"{"name":"tools","dependencies":{"fixture-lib":"1.0.0"}}"#,
    );
    fixture.write("bun.lock", r#"{
        // A text lock has its own workspace and nested package paths.
        "lockfileVersion": 2,
        "configVersion": 1,
        "workspaces": {
            "": {"name":"root", "dependencies":{"fixture-lib":"1.0.0"}, "devDependencies":{"fixture-test":"3.0.0"},},
            "apps/api": {"name":"@example/api", "version":"1.0.0", "dependencies":{"fixture-lib":"2.0.0"}},
            "apps/web": {"name":"web", "version":"1.0.0", "dependencies":{"@example/api":"workspace:*"}},
        },
        "packages": {
            "fixture-lib": ["fixture-lib@1.0.0","",{},""],
            "fixture-test": ["fixture-test@3.0.0","",{},""],
            "@example/api": ["@example/api@workspace:apps/api"],
            "web": ["web@workspace:apps/web"],
            "@example/api/fixture-lib": ["fixture-lib@2.0.0","",{"peerDependencies":{"optional-peer":"^1"},"optionalPeers":["optional-peer"]},""],
        },
    }"#);
    let packages = [
        ("npm", "fixture-lib", "1.0.0", "bun.lock"),
        ("npm", "fixture-lib", "2.0.0", "bun.lock"),
        ("npm", "fixture-test", "3.0.0", "bun.lock"),
    ];
    let inventory = fixture.scan(&packages, None);
    let report = inventory.evidence.project_coverage.unwrap();
    assert_eq!(report.verified_targets, 4);
    assert_eq!(report.total_targets, 5);
    let selected = |path, target| {
        report
            .targets
            .iter()
            .find(|row| row.project_path == path && row.target == target)
            .unwrap()
    };
    assert_eq!(
        selected("package.json", "Runtime").packages[0].version,
        "1.0.0"
    );
    assert_eq!(selected("package.json", "Development").package_count, 2);
    for project in ["apps/api/package.json", "apps/web/package.json"] {
        let runtime = selected(project, "Runtime");
        assert_eq!(runtime.status, Status::Verified);
        assert_eq!(runtime.packages[0].version, "2.0.0");
        assert_eq!(runtime.package_count, 1);
    }
    assert_eq!(
        selected("tools/package.json", "Runtime").status,
        Status::Missing
    );

    fixture.write(
        "apps/api/package.json",
        r#"{"name":"@example/api","version":"1.0.0","dependencies":{"fixture-lib":"^2.0.0"}}"#,
    );
    assert_eq!(
        fixture
            .scan(&packages, None)
            .evidence
            .project_coverage
            .unwrap()
            .verified_targets,
        4
    );
    fixture.write(
        "apps/api/package.json",
        r#"{"name":"@example/api","version":"1.0.0","dependencies":{"fixture-lib":"next"}}"#,
    );
    let changed_tag = fixture.scan(&packages, None);
    assert!(!changed_tag.rejected_sources.contains(Path::new("bun.lock")));
    assert!(changed_tag
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .any(|target| target.project_path == "apps/api/package.json"
            && target.status == Status::Unverified));
    fixture.write(
        "apps/api/package.json",
        r#"{"name":"@example/api","version":"1.0.0","dependencies":{"fixture-lib":"1.0.0"}}"#,
    );
    let stale = fixture.scan(&packages, None);
    assert!(!stale.rejected_sources.contains(Path::new("bun.lock")));
    assert!(stale
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .any(|target| target.project_path == "apps/api/package.json"
            && target.status == Status::Conflicting));
}

#[test]
fn npm_requires_optional_dependency_pins_but_allows_absent_optional_peers() {
    let mut fixture = Fixture::new();
    let manifest = json!({"dependencies":{"parent":"1"}});
    fixture.write("package.json", manifest.to_string());
    let mut lock = json!({"lockfileVersion":3,"packages":{"":manifest,"node_modules/parent":{
        "version":"1.0.0","peerDependencies":{"plugin":"1"},"peerDependenciesMeta":{"plugin":{"optional":true}}
    }}});
    let pins = [
        ("npm", "parent", "1.0.0", "package-lock.json"),
        ("npm", "leaf", "1.0.0", "package-lock.json"),
    ];
    for (optional, pinned, status) in [
        (false, false, Status::Verified),
        (true, false, Status::Unverified),
        (true, true, Status::Verified),
    ] {
        if optional {
            lock["packages"]["node_modules/parent"]["optionalDependencies"] = json!({"leaf":"1"});
        }
        if pinned {
            lock["packages"]["node_modules/leaf"] = json!({"version":"1.0.0"});
        }
        fixture.write("package-lock.json", lock.to_string());
        let report = fixture
            .scan(if pinned { &pins } else { &pins[..1] }, None)
            .evidence
            .project_coverage
            .unwrap();
        assert_eq!(report.targets[0].status, status);
        if pinned {
            assert_eq!(report.targets[0].package_count, 2);
        }
    }
}

#[test]
fn npm_applies_root_overrides_to_the_reachable_version() {
    let mut fixture = Fixture::new();
    let root = json!({"name":"app","dependencies":{"parent":"1.0.0","reference":"2.0.0"}});
    let mut manifest = root.clone();
    let mut lock = json!({"lockfileVersion":3,"packages":{
        "":root, "node_modules/parent":{"version":"1.0.0","dependencies":{"leaf":"^1.0.0"}},
        "node_modules/reference":{"version":"2.0.0"},"node_modules/leaf":{"version":"1.1.0"}
    }});
    for (rule, version, status) in [
        (json!({"leaf":"1.2.0"}), "1.1.0", Status::Conflicting),
        (json!({"leaf":"1.2.0"}), "1.2.0", Status::Verified),
        (
            json!({"leaf@^1":{".":"$reference"}}),
            "2.0.0",
            Status::Verified,
        ),
        (json!({"leaf@^2":"3.0.0"}), "1.1.0", Status::Verified),
        (
            json!({"parent":{"leaf":"1.2.0"}}),
            "1.1.0",
            Status::Conflicting,
        ),
        (
            json!({"parent":{"leaf":"1.2.0"}}),
            "1.2.0",
            Status::Verified,
        ),
    ] {
        manifest["overrides"] = rule;
        lock["packages"]["node_modules/leaf"]["version"] = json!(version);
        fixture.write("package.json", manifest.to_string());
        fixture.write("package-lock.json", lock.to_string());
        let inventory = fixture.scan(
            &[
                ("npm", "parent", "1.0.0", "package-lock.json"),
                ("npm", "reference", "2.0.0", "package-lock.json"),
                ("npm", "leaf", version, "package-lock.json"),
            ],
            None,
        );
        assert_eq!(
            inventory
                .rejected_sources
                .contains(Path::new("package-lock.json")),
            status == Status::Conflicting
        );
        assert_eq!(
            inventory.evidence.project_coverage.unwrap().targets[0].status,
            status
        );
    }
}

#[test]
fn npm_uses_the_original_request_inside_bundles_and_published_shrinkwraps() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"dependencies":{"parent":"1.0.0"},"overrides":{"leaf":"2.0.0"}}"#,
    );
    for (bundled, shrinkwrap, version, expected) in [
        (true, false, "1.0.0", Status::Verified),
        (false, true, "1.0.0", Status::Verified),
        (false, true, "2.0.0", Status::Conflicting),
    ] {
        fixture.write("package-lock.json",json!({"lockfileVersion":3,"packages":{
            "":{"dependencies":{"parent":"1.0.0"}},
            "node_modules/parent":{"version":"1.0.0","hasShrinkwrap":shrinkwrap,"dependencies":{"leaf":"1.0.0"}},
            "node_modules/parent/node_modules/leaf":{"version":version,"inBundle":bundled}
        }}).to_string());
        let scan = fixture.scan(
            &[
                ("npm", "parent", "1.0.0", "package-lock.json"),
                ("npm", "leaf", version, "package-lock.json"),
            ],
            None,
        );
        assert_eq!(
            scan.evidence.project_coverage.unwrap().targets[0].status,
            expected
        );
    }
}

#[test]
fn bun_local_tarballs_need_package_version_evidence() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"dependencies":{"fixture":"file:./fixture.tgz"}}"#,
    );
    fixture.write("bun.lock", r#"{"lockfileVersion":2,"workspaces":{"":{"dependencies":{"fixture":"file:./fixture.tgz"}}},"packages":{"fixture":["fixture@./fixture.tgz",{}]}}"#);
    let inventory = fixture.scan(&[("npm", "fixture", "./fixture.tgz", "bun.lock")], None);
    let coverage = inventory.evidence.project_coverage.unwrap();
    assert_eq!(coverage.targets[0].status, Status::Unverified);
    assert!(inventory.rejected_sources.is_empty());
}

#[test]
fn python_rejects_a_stale_request_and_proves_version_per_marker() {
    let mut fixture = Fixture::new();
    fixture.write(
        "pyproject.toml",
        r#"[project]
name="app"
version="1.0.0"
requires-python=">=3.11"
dependencies=["fixture-py<2; sys_platform == 'linux'", "fixture-py>=2; sys_platform != 'linux'"]
[tool.uv]
constraint-dependencies=["fixture-py==1.0.0; sys_platform == 'linux'"]
"#,
    );
    let lock = r#"version=1
requires-python=">=3.11"
resolution-markers=["sys_platform == 'linux'", "sys_platform != 'linux'"]
[manifest]
constraints=[{name="fixture-py",specifier="==1.0.0",marker="sys_platform == 'linux'"}]

[[package]]
name="app"
version="1.0.0"
source={virtual="."}
dependencies=[
  {name="fixture-py",version="1.0.0",marker="sys_platform == 'linux'"},
  {name="fixture-py",version="2.0.0",marker="sys_platform != 'linux'"}
]
[package.metadata]
requires-dist=[
  {name="fixture-py",specifier="<2",marker="sys_platform == 'linux'"},
  {name="fixture-py",specifier=">=2",marker="sys_platform != 'linux'"}
]

[[package]]
name="fixture-py"
version="1.0.0"
source={registry="https://pypi.org/simple"}

[[package]]
name="fixture-py"
version="2.0.0"
source={registry="https://pypi.org/simple"}
"#;
    fixture.write("uv.lock", lock);
    let packages = [
        ("pypi", "app", "1.0.0", "uv.lock"),
        ("pypi", "fixture-py", "1.0.0", "uv.lock"),
        ("pypi", "fixture-py", "2.0.0", "uv.lock"),
    ];
    let current = fixture
        .scan(&packages, None)
        .evidence
        .project_coverage
        .unwrap();
    assert!(current.is_complete(), "{current:?}");
    assert_eq!(current.targets.len(), 2);
    for target in current.targets {
        let expected = if target.target.contains("!=") {
            "2.0.0"
        } else {
            "1.0.0"
        };
        assert_eq!(target.packages[0].version, expected);
        assert_eq!(target.package_count, 1);
    }
    fixture.write(
        "uv.lock",
        lock.replace("specifier=\"<2\"", "specifier=\"<3\""),
    );
    let stale = fixture.scan(&packages, None);
    assert!(stale.rejected_sources.contains(Path::new("uv.lock")));
    let report = stale.evidence.project_coverage.unwrap();
    assert_eq!(report.verified_targets, 0);
    assert!(report
        .targets
        .iter()
        .all(|target| target.status == Status::Conflicting));
    let mut native: Value = serde_json::from_slice(stale.companion.as_ref().unwrap()).unwrap();
    coverage::remove_rejected_sources(&mut native, &stale.rejected_sources);
    assert_eq!(native["artifacts"], json!([]));
}

#[test]
fn uv_requires_the_current_source_in_both_metadata_and_the_selected_pin() {
    let mut fixture = Fixture::new();
    let manifest = "[project]\nname='app'\nversion='1'\nrequires-python='>=3.9'\ndependencies=['leaf>=2,<3']\n";
    let url = "https://example.test/leaf-1-py3-none-any.whl";
    let url_field = format!("url='{url}'");
    let registry = "registry='https://pypi.org/simple'";
    let range = "specifier='>=2,<3'";
    for (source, metadata, pin_source, version, status) in [
        ("", range, registry, "2", Status::Verified),
        (url, range, registry, "2", Status::Conflicting),
        (url, &url_field, registry, "1", Status::Conflicting),
        (url, range, &url_field, "1", Status::Conflicting),
        (url, &url_field, &url_field, "1", Status::Verified),
        (url, &url_field, &url_field, "3", Status::Conflicting),
        ("", &url_field, &url_field, "1", Status::Conflicting),
    ] {
        let mut project = manifest.to_owned();
        if !source.is_empty() {
            project += &format!("[tool.uv.sources]\nLeaf={{url='{source}'}}\n");
        }
        fixture.write("pyproject.toml", project);
        fixture.write("uv.lock",format!("version=1\nrequires-python='>=3.9'\n[[package]]\nname='app'\nversion='1'\nsource={{virtual='.'}}\ndependencies=[{{name='leaf'}}]\n[package.metadata]\nrequires-dist=[{{name='leaf',{metadata}}}]\n[[package]]\nname='leaf'\nversion='{version}'\nsource={{{pin_source}}}\n"));
        let scan = fixture.scan(&[("pypi", "leaf", version, "uv.lock")], None);
        assert_eq!(
            scan.rejected_sources.contains(Path::new("uv.lock")),
            status == Status::Conflicting
        );
        assert_eq!(
            scan.evidence.project_coverage.unwrap().targets[0].status,
            status
        );
    }
}

#[test]
fn uv_workspace_members_use_their_own_source_before_the_workspace_default() {
    let mut fixture = Fixture::new();
    let url = "https://example.test/leaf-1-py3-none-any.whl";
    let root =
        format!("[tool.uv.workspace]\nmembers=['member']\n[tool.uv.sources]\nleaf={{url='{url}'}}");
    let project =
        "[project]\nname='app'\nversion='1'\nrequires-python='>=3.9'\ndependencies=['leaf']\n";
    fixture.write("pyproject.toml", root);
    fixture.write("uv.lock", format!("version=1\nrequires-python='>=3.9'\n[[package]]\nname='app'\nversion='1'\nsource={{virtual='member'}}\ndependencies=[{{name='leaf'}}]\n[package.metadata]\nrequires-dist=[{{name='leaf',url='{url}'}}]\n[[package]]\nname='leaf'\nversion='1'\nsource={{url='{url}'}}"));
    for (member, status) in [
        (project.to_owned(), Status::Verified),
        (format!("{project}[tool.uv.sources]\nleaf={{url='https://example.test/leaf-2-py3-none-any.whl'}}"), Status::Conflicting),
        (format!("{project}[tool.uv.sources]\nleaf=[{{url='{url}',marker=\"sys_platform == 'linux'\"}}]"), Status::Unverified),
    ] {
        fixture.write("member/pyproject.toml", member);
        let report = fixture.scan(&[("pypi","leaf","1","uv.lock")], None).evidence.project_coverage.unwrap();
        assert_eq!(report.targets.iter().find(|row| row.project_path == "member/pyproject.toml").unwrap().status, status);
    }
}

#[test]
fn uv_requires_the_intersection_of_current_workspace_python_versions() {
    let mut fixture = Fixture::new();
    fixture.write("pyproject.toml","[project]\nname='app'\nversion='1'\nrequires-python='>=3.9,<4'\n[tool.uv.workspace]\nmembers=['member']");
    fixture.write(
        "member/pyproject.toml",
        "[project]\nname='member'\nversion='1'\nrequires-python='>=3.10'",
    );
    for (locked, status) in [
        (">=3.9,<4", Status::Conflicting),
        (">=3.10,<4.0", Status::Verified),
    ] {
        fixture.write("uv.lock",format!("version=1\nrequires-python='{locked}'\n[manifest]\nmembers=['app','member']\n[[package]]\nname='app'\nversion='1'\nsource={{virtual='.'}}\n[[package]]\nname='member'\nversion='1'\nsource={{virtual='member'}}"));
        let scan = fixture.scan(&[], None);
        assert_eq!(
            scan.rejected_sources.contains(Path::new("uv.lock")),
            status == Status::Conflicting
        );
        let report = scan.evidence.project_coverage.unwrap();
        assert_eq!(report.targets.len(), 2);
        assert!(report.targets.iter().all(|row| row.status == status));
    }
}

#[test]
fn uv_keeps_backend_defined_dependencies_and_extras_open_for_build_evidence() {
    let mut fixture = Fixture::new();
    fixture.write("uv.lock", "version=1\nrequires-python='>=3.9'\n[[package]]\nname='app'\nversion='1'\nsource={editable='.'}");
    for (field, runtime, unknown) in [
        ("version", Status::Verified, 0),
        ("dependencies", Status::Unverified, 0),
        ("optional-dependencies", Status::Verified, 1),
    ] {
        let version = if field == "version" {
            ""
        } else {
            "version='1'\n"
        };
        fixture.write(
            "pyproject.toml",
            format!("[project]\nname='app'\n{version}requires-python='>=3.9'\ndynamic=['{field}']"),
        );
        let report = fixture.scan(&[], None).evidence.project_coverage.unwrap();
        assert_eq!(report.projects_with_unknown_targets, unknown);
        assert_eq!(
            report
                .targets
                .iter()
                .find(|row| row.target.starts_with("Runtime"))
                .unwrap()
                .status,
            runtime
        );
        assert_eq!(report.is_complete(), field == "version");
    }
}

#[test]
fn uv_uses_current_workspace_membership_and_independent_locks() {
    let mut fixture = Fixture::new();
    let root = "[project]\nname='root'\nversion='1'\nrequires-python='>=3.9'\n[tool.uv.workspace]\nmembers=['packages/*']\n";
    let header = "version=1\nrequires-python='>=3.9'\n";
    let root_package = "[[package]]\nname='root'\nversion='1'\nsource={virtual='.'}\n";
    let member = "[[package]]\nname='member'\nversion='1'\nsource={virtual='packages/sub'}\n";
    fixture.write(
        "packages/sub/pyproject.toml",
        "[project]\nname='member'\nversion='1'\nrequires-python='>=3.9'",
    );
    fixture.write(
        "packages/sub/uv.lock",
        format!("{header}{}", member.replace("packages/sub", ".")),
    );
    let shared = format!("{header}[manifest]\nmembers=['root','member']\n{root_package}{member}");
    for (exclude, lock, expected_member, complete) in [
        (false, shared.as_str(), "uv.lock", true),
        (true, shared.as_str(), "packages/sub/uv.lock", false),
        (
            true,
            &format!("{header}{root_package}"),
            "packages/sub/uv.lock",
            true,
        ),
        (false, &format!("{header}{root_package}"), "uv.lock", false),
    ] {
        fixture.write(
            "pyproject.toml",
            format!(
                "{root}{}",
                if exclude {
                    "exclude=['packages/sub']"
                } else {
                    ""
                }
            ),
        );
        fixture.write("uv.lock", lock);
        let inventory = fixture.scan(&[], None);
        let report = inventory.evidence.project_coverage.unwrap();
        assert_eq!(report.is_complete(), complete, "{report:?}");
        let member = report
            .targets
            .iter()
            .find(|row| row.project_path == "packages/sub/pyproject.toml")
            .unwrap();
        assert_eq!(member.source_path.as_deref(), Some(expected_member));
        if exclude {
            assert_eq!(member.status, Status::Verified);
        }
        assert_eq!(
            inventory.rejected_sources.contains(Path::new("uv.lock")),
            !complete
        );
        assert_eq!(
            inventory
                .rejected_sources
                .contains(Path::new("packages/sub/uv.lock")),
            !exclude
        );
    }
}

#[test]
fn uv_checks_root_constraints_against_the_lock_manifest_and_transitive_pins() {
    let mut fixture = Fixture::new();
    fixture.write(
        "pyproject.toml",
        "[tool.uv.workspace]\nmembers=['app']\n[tool.uv]\nconstraint-dependencies=['leaf==2.0']\n",
    );
    fixture.write("app/pyproject.toml", "[project]\nname='app'\nversion='1.0'\nrequires-python='>=3.11'\ndependencies=['parent']\n[tool.uv]\nconstraint-dependencies=['leaf==9.0']\n");
    let graph = r#"version=1
requires-python=">=3.11"
[manifest]
constraints=[{name="leaf",specifier="==REQUIREMENT"}]
[[package]]
name="app"
version="1.0"
source={virtual="app"}
dependencies=[{name="parent"}]
[package.metadata]
requires-dist=[{name="parent"}]
[[package]]
name="parent"
version="1.0"
source={registry="https://pypi.org/simple"}
dependencies=[{name="leaf"}]
[[package]]
name="leaf"
version="PIN"
source={registry="https://pypi.org/simple"}
"#;
    for (requirement, pin, status) in [
        ("1.0", "1.0", Status::Conflicting),
        ("2.0", "1.0", Status::Conflicting),
        ("2.0", "2.0", Status::Verified),
    ] {
        fixture.write(
            "uv.lock",
            graph
                .replace("REQUIREMENT", requirement)
                .replace("PIN", pin),
        );
        let inventory = fixture.scan(
            &[
                ("pypi", "parent", "1.0", "uv.lock"),
                ("pypi", "leaf", pin, "uv.lock"),
            ],
            None,
        );
        assert_eq!(
            inventory.rejected_sources.contains(Path::new("uv.lock")),
            status == Status::Conflicting
        );
        let report = inventory.evidence.project_coverage.unwrap();
        assert_eq!(
            report
                .targets
                .iter()
                .find(|row| row.project_path == "app/pyproject.toml")
                .unwrap()
                .status,
            status
        );
    }
}

#[test]
fn uv_preserves_declared_metadata_when_workspace_rules_replace_or_exclude_a_pin() {
    let mut fixture = Fixture::new();
    for (field, restriction, locked, has_edge, version, status) in [
        (
            "override-dependencies",
            "leaf==2",
            "overrides=[{name='leaf',specifier='==2'}]",
            true,
            "2",
            Status::Verified,
        ),
        (
            "override-dependencies",
            "leaf==2",
            "overrides=[{name='leaf',specifier='==1'}]",
            true,
            "1",
            Status::Conflicting,
        ),
        (
            "override-dependencies",
            "leaf==2",
            "overrides=[{name='leaf',specifier='==2'}]",
            true,
            "1",
            Status::Conflicting,
        ),
        (
            "exclude-dependencies",
            "leaf",
            "excludes=['leaf']",
            false,
            "1",
            Status::Verified,
        ),
        (
            "exclude-dependencies",
            "leaf",
            "excludes=['leaf']",
            true,
            "1",
            Status::Conflicting,
        ),
        (
            "exclude-dependencies",
            "leaf",
            "",
            true,
            "1",
            Status::Conflicting,
        ),
    ] {
        fixture.write("pyproject.toml",format!("[project]\nname='app'\nversion='1'\nrequires-python='>=3.11'\ndependencies=['leaf==1']\n[tool.uv]\n{field}=['{restriction}']"));
        let (edge, leaf) = if has_edge {
            ("dependencies=[{name='leaf'}]",format!("[[package]]\nname='leaf'\nversion='{version}'\nsource={{registry='https://pypi.org/simple'}}"))
        } else {
            ("", String::new())
        };
        fixture.write("uv.lock",format!("version=1\nrequires-python='>=3.11'\n[manifest]\n{locked}\n[[package]]\nname='app'\nversion='1'\nsource={{virtual='.'}}\n{edge}\n[package.metadata]\nrequires-dist=[{{name='leaf',specifier='==1'}}]\n{leaf}"));
        let packages: Vec<_> = has_edge
            .then_some(("pypi", "leaf", version, "uv.lock"))
            .into_iter()
            .collect();
        let scan = fixture.scan(&packages, None);
        assert_eq!(
            scan.evidence.project_coverage.unwrap().targets[0].status,
            status
        );
    }
}

#[test]
fn nuget_rejects_retired_references_and_preserves_rid_specific_resolution() {
    let mut fixture = Fixture::new();
    fixture.write("App.csproj", r#"<Project Sdk="Microsoft.NET.Sdk">
      <PropertyGroup><TargetFramework>net10.0</TargetFramework><RuntimeIdentifiers>linux-x64;osx-arm64</RuntimeIdentifiers></PropertyGroup>
      <ItemGroup><PackageReference Include="Fixture.Core" Version="[1.0.0]" /></ItemGroup>
    </Project>"#);
    let lock = |retired| {
        let mut base =
            json!({"Fixture.Core":{"type":"Direct","requested":"[1.0.0]","resolved":"1.0.0"}});
        if retired {
            base["Fixture.Retired"] =
                json!({"type":"Direct","requested":"[2.0.0]","resolved":"2.0.0"});
        }
        json!({"version":1,"dependencies":{
            "net10.0":base,
            "net10.0/linux-x64":{"Fixture.Runtime":{"type":"Transitive","resolved":"1.0.0"}},
            "net10.0/osx-arm64":{"Fixture.Runtime":{"type":"Transitive","resolved":"1.1.0"}}
        }})
        .to_string()
    };
    let mut packages = vec![
        ("nuget", "Fixture.Core", "1.0.0", "packages.lock.json"),
        ("nuget", "Fixture.Runtime", "1.0.0", "packages.lock.json"),
        ("nuget", "Fixture.Runtime", "1.1.0", "packages.lock.json"),
    ];
    fixture.write("packages.lock.json", lock(false));
    let report = fixture
        .scan(&packages, None)
        .evidence
        .project_coverage
        .unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.targets.len(), 3);
    assert_eq!(report.targets[0].package_count, 1);
    assert_eq!(report.targets[1].packages[1].version, "1.0.0");
    assert_eq!(report.targets[2].packages[1].version, "1.1.0");
    fixture.write("packages.lock.json", lock(true));
    packages.push(("nuget", "Fixture.Retired", "2.0.0", "packages.lock.json"));
    let stale = fixture.scan(&packages, None);
    assert!(stale
        .rejected_sources
        .contains(Path::new("packages.lock.json")));
    assert!(stale
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .all(|target| target.status == Status::Conflicting));
    assert!(stale.evidence.nuget_projects[0].resolution_path.is_none());
}

#[test]
fn nuget_requires_complete_dependency_edges_inside_each_effective_target() {
    let mut fixture = Fixture::new();
    fixture.write("App.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RuntimeIdentifier>linux-x64</RuntimeIdentifier></PropertyGroup><ItemGroup><PackageReference Include="Parent" Version="[1.0.0]" /></ItemGroup></Project>"#);
    let lock = json!({"version":1,"dependencies":{
        "net8.0":{
            "Parent":{"type":"Direct","requested":"[1.0.0]","resolved":"1.0.0","dependencies":{"leaf":"1.0.0"}},
            "Leaf":{"type":"Transitive","resolved":"1.0.0"},
            "Local":{"type":"Project","dependencies":{"Parent":"1.0.0"}}
        },
        "net8.0/linux-x64":{
            "PARENT":{"type":"Direct","requested":"[1.0.0]","resolved":"1.0.0","dependencies":{"OnlyOnLinux":"1.0.0"}},
            "OnlyOnLinux":{"type":"Transitive","resolved":"1.0.0","dependencies":{"LEAF":"1.0.0"}}
        }
    }});
    let packages = [
        ("nuget", "Parent", "1.0.0", "packages.lock.json"),
        ("nuget", "Leaf", "1.0.0", "packages.lock.json"),
        ("nuget", "OnlyOnLinux", "1.0.0", "packages.lock.json"),
    ];
    fixture.write("packages.lock.json", lock.to_string());
    assert!(fixture
        .scan(&packages, None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
    for (target, missing) in [("net8.0", "Leaf"), ("net8.0/linux-x64", "OnlyOnLinux")] {
        let mut stale = lock.clone();
        stale["dependencies"][target]
            .as_object_mut()
            .unwrap()
            .remove(missing);
        fixture.write("packages.lock.json", stale.to_string());
        let inventory = fixture.scan(&packages, None);
        assert!(inventory
            .rejected_sources
            .contains(Path::new("packages.lock.json")));
        assert!(!inventory.evidence.project_coverage.unwrap().is_complete());
    }
    let mut competing = lock.clone();
    competing["dependencies"]["net8.0"]["Local"]["dependencies"]["Leaf"] = json!("[2.0.0]");
    fixture.write("packages.lock.json", competing.to_string());
    assert!(!fixture
        .scan(&packages, None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
    // An explicit root reference can legitimately take precedence over a transitive range.
    fixture.write("App.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RuntimeIdentifier>linux-x64</RuntimeIdentifier></PropertyGroup><ItemGroup><PackageReference Include="Parent" Version="[1.0.0]"/><PackageReference Include="Leaf" Version="[1.0.0]"/></ItemGroup></Project>"#);
    competing["dependencies"]["net8.0"]["Leaf"] =
        json!({"type":"Direct","requested":"[1.0.0]","resolved":"1.0.0"});
    fixture.write("packages.lock.json", competing.to_string());
    assert!(fixture
        .scan(&packages, None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
}

#[test]
fn findings_from_a_shared_advisory_require_evidence_for_every_project() {
    use coverage::TargetEvidence;

    let root = tempfile::tempdir().unwrap();
    let mut earlier = ScanEvidence::for_nuget_test(root.path(), Vec::new(), Vec::new(), None);
    let mut audit = coverage::CoverageAudit::default();
    let mut artifacts = Vec::new();
    let mut matches = Vec::new();
    for directory in ["web", "admin"] {
        let project = format!("{directory}/package.json");
        let source = format!("{directory}/bun.lock");
        audit.record(
            Path::new(&project),
            "JavaScript",
            "Runtime",
            TargetEvidence::Unverified(Some(Path::new(&source)), "Platform-specific resolution"),
        );
        let artifact = json!({
            "id": directory, "name": "fixture", "version":"1.0.0", "type":"npm", "purl":"pkg:npm/fixture@1.0.0",
            "locations":[{"path":format!("/{source}"),"annotations":{"evidence":"primary"}}]
        });
        matches.push(json!({
            "artifact":artifact,
            "vulnerability":{"id":"GHSA-fixture","severity":"High"},
            "matchDetails":[{"type":"exact-direct-match"}]
        }));
        artifacts.push(artifact);
    }
    let source = grype_report::SourceInventory::parse(
        &serde_json::to_vec(&json!({"artifacts":artifacts})).unwrap(),
    )
    .unwrap();
    let findings = grype_report::parse_repository(
        &serde_json::to_vec(&json!({"matches":matches})).unwrap(),
        grype_report::Verification::Native(&source),
        &audit.sources(),
        &mut earlier.finding_coverage,
    )
    .unwrap();
    assert_eq!(findings.len(), 1);
    earlier.record_project_coverage(audit);
    let finding = &findings[0];
    let coverage = &earlier.finding_coverage[&finding.fingerprint];
    assert_eq!(coverage.projects.len(), 2);
    assert!(!coverage.unassigned);
    assert!(!earlier.covers_finding(&earlier.scope, Some(coverage), &finding.package_name));

    let current = |admin_verified| {
        let mut evidence = ScanEvidence::for_nuget_test(root.path(), Vec::new(), Vec::new(), None);
        let mut audit = coverage::CoverageAudit::default();
        for (project, verified) in [
            ("web/package.json", true),
            ("admin/package.json", admin_verified),
        ] {
            let project = Path::new(project);
            let source = project.with_file_name("bun.lock");
            evidence.scope.javascript_locks.insert(
                project.to_string_lossy().into_owned(),
                source.to_string_lossy().into_owned(),
            );
            let resolution = if verified {
                TargetEvidence::Verified {
                    source: &source,
                    packages: BTreeSet::new(),
                }
            } else {
                TargetEvidence::Missing("Missing lockfile")
            };
            audit.record(project, "JavaScript", "Runtime", resolution);
        }
        audit.record(
            Path::new("tools/Cargo.toml"),
            "Cargo",
            "dependencies",
            TargetEvidence::Missing("Missing lockfile"),
        );
        evidence.record_project_coverage(audit);
        evidence
    };
    assert!(!current(false).covers_finding(&earlier.scope, Some(coverage), &finding.package_name));
    assert!(current(true).covers_finding(&earlier.scope, Some(coverage), &finding.package_name));
    let mut switched = current(true);
    switched
        .scope
        .javascript_locks
        .insert("web/package.json".into(), "web/yarn.lock".into());
    assert!(!switched.covers_finding(&earlier.scope, Some(coverage), &finding.package_name));
    assert!(!current(true).covers_finding(&earlier.scope, None, &finding.package_name));
}

#[test]
fn dart_without_a_resolved_graph_prevents_complete_coverage() {
    let mut fixture = Fixture::new();
    fixture.write("web/package.json", r#"{"name":"web"}"#);
    fixture.write(
        "app/pubspec.yaml",
        "name: example_app\ndependencies:\n  collection: ^1.19.1\n",
    );
    let scan = fixture.scan(&[("pub", "example_app", "1.0.0", "app/pubspec.yaml")], None);
    let report = scan.evidence.project_coverage.unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.verified_targets, 1);
    assert_eq!(report.projects_with_unknown_targets, 1);
    assert!(report.targets.iter().any(|target| {
        target.project_path == "app/pubspec.yaml"
            && target.ecosystem == "Dart"
            && target.status == Status::TargetListUnknown
    }));
}

#[test]
fn a_static_resolution_does_not_replace_an_unseen_imported_target() {
    let mut fixture = Fixture::new();
    let manifest = r#"{"name":"web"}"#;
    fixture.write("package.json", manifest);
    let graph = build_graph::BuildGraph::parse(&json!({
        "version": 1, "revision": "a".repeat(40),
        "inputs":{"package.json":crate::core::hashing::sha256_hex(manifest.as_bytes())},
        "targets":[{"project":"package.json", "ecosystem":"JavaScript", "target":"Packaging", "roots":[], "packages":[]}]
    }).to_string()).unwrap();
    let earlier = fixture.scan(&[], Some(&graph));
    let current = fixture.scan(&[], None);
    assert!(current
        .evidence
        .project_coverage
        .as_ref()
        .unwrap()
        .is_complete());
    let coverage = FindingCoverage {
        imported_targets: BTreeMap::from([(
            "package.json".into(),
            BTreeSet::from(["JavaScript\0Packaging".into()]),
        )]),
        ..Default::default()
    };
    assert!(!current
        .evidence
        .covers_finding(&earlier.evidence.scope, Some(&coverage), "fixture"));
}

#[test]
fn gradle_requires_current_graphs_for_all_expected_targets() {
    let mut fixture = Fixture::new();
    let manifest = r#"plugins { java }
dependencies { implementation("audit.fixture:component:${providers.gradleProperty("componentVersion").get()}") }
"#;
    let properties = "componentVersion=1.0.0\n";
    fixture.write("build.gradle.kts", manifest);
    fixture.write("gradle.properties", properties);
    let missing = fixture.scan(&[], None).evidence.project_coverage.unwrap();
    assert_eq!(missing.targets[0].status, Status::TargetListUnknown);
    assert_eq!(missing.total_targets, 0);
    assert_eq!(missing.projects_with_unknown_targets, 1);
    assert!(!missing.is_complete());

    let revision = "a".repeat(40);
    let mut receipt = json!({
        "version":1, "revision":revision, "inputs":{
            "build.gradle.kts":crate::core::hashing::sha256_hex(manifest.as_bytes()),
            "gradle.properties":crate::core::hashing::sha256_hex(properties.as_bytes())
        },
        "targets":[{
          "project":"build.gradle.kts","ecosystem":"Gradle","target":"testRuntimeClasspath",
          "roots":["component"],"packages":[
            {"id":"component","purl":"pkg:maven/audit.fixture/component@1.0.0","dependencies":["support"]},
            {"id":"support","purl":"pkg:maven/audit.fixture/support@2.0.0","dependencies":[]}
          ]
        }]
    });
    let graph = build_graph::BuildGraph::parse(&receipt.to_string()).unwrap();
    assert!(graph.matches(&SourceSnapshot {
        revision: Some(revision.clone()),
        dirty: Some(false)
    }));
    assert!(!graph.matches(&SourceSnapshot {
        revision: Some(revision),
        dirty: Some(true)
    }));
    let matched = fixture.scan(&[], Some(&graph));
    assert!(!matched.evidence.default_scope);
    let report = matched.evidence.project_coverage.unwrap();
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(report.projects_with_unknown_targets, 1);
    assert_eq!(report.total_targets, 1);
    assert_eq!(report.verified_targets, 1);
    let test_target = report
        .targets
        .iter()
        .find(|target| target.target == "testRuntimeClasspath")
        .unwrap();
    assert_eq!(test_target.status, Status::Verified);
    assert_eq!(test_target.package_count, 2);
    assert_eq!(matched.additional_artifacts.len(), 2);

    receipt["expectedTargets"] = json!([{
        "project":"build.gradle.kts", "ecosystem":"Gradle",
        "targets":["runtimeClasspath", "testRuntimeClasspath"]
    }]);
    let graph = build_graph::BuildGraph::parse(&receipt.to_string()).unwrap();
    let partial = fixture.scan(&[], Some(&graph));
    let report = partial.evidence.project_coverage.as_ref().unwrap();
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(report.projects_with_unknown_targets, 0);
    assert_eq!(report.total_targets, 2);
    assert_eq!(report.verified_targets, 1);
    let runtime = report
        .targets
        .iter()
        .find(|target| target.target == "runtimeClasspath")
        .unwrap();
    assert_eq!(runtime.status, Status::Missing);

    receipt["targets"].as_array_mut().unwrap().push(json!({
        "project":"build.gradle.kts", "ecosystem":"Gradle", "target":"runtimeClasspath",
        "roots":["component"],
        "packages":[{"id":"component", "purl":"pkg:maven/audit.fixture/component@1.0.0", "dependencies":[]}]
    }));
    let graph = build_graph::BuildGraph::parse(&receipt.to_string()).unwrap();
    let complete = fixture.scan(&[], Some(&graph));
    let report = complete.evidence.project_coverage.as_ref().unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert!(complete.evidence.default_scope);
    assert_eq!(report.verified_targets, 2);
    assert_eq!(report.targets[0].target, "runtimeClasspath");
    assert_eq!(report.targets[0].package_count, 1);
    assert_eq!(report.targets[1].target, "testRuntimeClasspath");
    assert_eq!(report.targets[1].package_count, 2);
    assert!(!partial.evidence.scope.covers(&complete.evidence.scope));

    fixture.write("gradle.properties", "componentVersion=3.0.0\n");
    let stale = fixture.scan(&[], Some(&graph));
    let report = stale.evidence.project_coverage.unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.projects_with_unknown_targets, 1);
    assert!(stale.additional_artifacts.is_empty());

    fixture.write("gradle.properties", properties);
    // A present file omitted by the scanner's resolver cannot verify an import.
    fixture.files.retain(|file| file != "gradle.properties");
    let excluded = fixture.scan(&[], Some(&graph));
    assert!(!excluded.evidence.project_coverage.unwrap().is_complete());
    assert!(excluded.additional_artifacts.is_empty());
}

#[test]
fn a_current_nuget_assets_graph_can_replace_a_conflicting_lock() {
    let mut fixture = Fixture::new();
    fixture.write(
        "App.csproj",
        r#"<Project Sdk="Microsoft.NET.Sdk">
      <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
      <ItemGroup><PackageReference Include="Example" Version="[2.0.0]" /></ItemGroup>
    </Project>"#,
    );
    fixture.write(
        "packages.lock.json",
        r#"{"version":1,"dependencies":{
        "net10.0":{"Example":{"type":"Direct","requested":"[1.0.0]","resolved":"1.0.0"}}
    }}"#,
    );
    fixture.write("obj/project.assets.json", json!({
        "version":3,
        "project":{
            "restore":{
                "projectPath":fixture.root.path().join("App.csproj"),
                "outputPath":fixture.root.path().join("obj"),
                "frameworks":{"net10.0":{}}
            },
            "frameworks":{"net10.0":{"dependencies":{"Example":{"target":"Package","version":"[2.0.0]"}}}}
        },
        "libraries":{"Example/2.0.0":{"type":"package"}},
        "targets":{"net10.0":{"Example/2.0.0":{"type":"package"}}}
    }).to_string());
    let inventory = fixture.scan(&[("nuget", "Example", "1.0.0", "packages.lock.json")], None);
    assert!(inventory
        .rejected_sources
        .contains(Path::new("packages.lock.json")));
    assert_eq!(
        inventory.evidence.nuget_projects[0]
            .resolution_path
            .as_deref(),
        Some("obj/project.assets.json")
    );
    let coverage = inventory.evidence.project_coverage.unwrap();
    assert!(coverage.is_complete(), "{coverage:?}");
    assert_eq!(coverage.targets[0].packages[0].version, "2.0.0");
    assert_eq!(inventory.additional_artifacts[0]["version"], "2.0.0");
}

#[test]
fn nuget_assets_require_each_edge_in_the_same_framework() {
    let mut fixture = Fixture::new();
    fixture.write("App.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="Parent" Version="[1.0.0]" /></ItemGroup></Project>"#);
    let target = json!({"Parent/1.0.0":{"type":"package","dependencies":{"leaf":"1.0.0"}},"Leaf/1.0.0":{"type":"package"}});
    let direct = json!({"dependencies":{"Parent":{"target":"Package","version":"[1.0.0]"}}});
    let mut assets = json!({
        "version":3, "project":{
            "restore":{"projectPath":fixture.root.path().join("App.csproj"),"outputPath":fixture.root.path().join("obj"),"frameworks":{"net8.0":{},"net9.0":{}}},
            "frameworks":{"net8.0":direct,"net9.0":direct}
        },
        "libraries":{"Parent/1.0.0":{"type":"package"},"Leaf/1.0.0":{"type":"package"}},
        "targets":{"net8.0":target,"net9.0":target}
    });
    fixture.write("obj/project.assets.json", assets.to_string());
    assert!(fixture
        .scan(&[], None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
    assets["targets"]["net9.0"]["Parent/1.0.0"]["dependencies"]["leaf"] = json!("[2.0.0]");
    fixture.write("obj/project.assets.json", assets.to_string());
    assert!(!fixture
        .scan(&[], None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
    assets["project"]["restore"]["CentralPackageTransitivePinningEnabled"] = json!(true);
    assets["project"]["frameworks"]["net9.0"]["centralPackageVersions"] = json!({"Leaf":"[1.0.0]"});
    fixture.write("obj/project.assets.json", assets.to_string());
    assert!(fixture
        .scan(&[], None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());
    assets["targets"]["net9.0"]
        .as_object_mut()
        .unwrap()
        .remove("Leaf/1.0.0");
    fixture.write("obj/project.assets.json", assets.to_string());
    let scan = fixture.scan(&[], None);
    assert!(scan
        .rejected_sources
        .contains(Path::new("obj/project.assets.json")));
    assert!(scan.evidence.nuget_projects[0].resolution_path.is_none());
    assert!(!scan.evidence.project_coverage.unwrap().is_complete());
}

#[test]
fn discarding_a_conflicting_source_keeps_the_same_package_with_independent_evidence() {
    let mut result = json!({"artifacts": [
        {"id":"shared", "locations":[{"path":"/stale/uv.lock"}, {"path":"/current/uv.lock"}]},
        {"id":"retired", "locations":[{"path":"/stale/uv.lock"},{"path":"/pyproject.toml","annotations":{"evidence":"supporting"}}]}
    ],"artifactRelationships":[{"parent":"shared","child":"retired","type":"dependency-of"}]});
    coverage::remove_rejected_sources(
        &mut result,
        &BTreeSet::from([PathBuf::from("stale/uv.lock")]),
    );
    assert_eq!(
        result["artifacts"],
        json!([{"id":"shared","locations":[{"path":"/current/uv.lock"}]}])
    );
    assert_eq!(result["artifactRelationships"], json!([]));
}

#[test]
fn pnpm_importer_must_belong_to_the_current_workspace() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"name":"root","packageManager":"pnpm@10.0.0"}"#,
    );
    fixture.write("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");
    fixture.write("packages/.generated/package.json", "{}");
    for project in [
        "packages/client/package.json",
        "tools/standalone/package.json",
    ] {
        fixture.write(project, r#"{"dependencies":{"example":"^1"}}"#);
    }
    fixture.write(
        "pnpm-lock.yaml",
        r#"lockfileVersion: '9.0'
importers:
  .: {}
  packages/client:
    dependencies:
      example:
        specifier: '^1'
        version: 1.0.0
  tools/standalone:
    dependencies:
      example:
        specifier: '^1'
        version: 1.0.0
packages:
  example@1.0.0: {}
snapshots:
  example@1.0.0: {}
"#,
    );
    let report = fixture
        .scan(&[("npm", "example", "1.0.0", "pnpm-lock.yaml")], None)
        .evidence
        .project_coverage
        .unwrap();
    let status = |project| {
        report
            .targets
            .iter()
            .find(|target| target.project_path == project)
            .unwrap()
            .status
    };
    assert_eq!(status("packages/client/package.json"), Status::Verified);
    assert_eq!(status("tools/standalone/package.json"), Status::Missing);
    assert_eq!(status("packages/.generated/package.json"), Status::Verified);
}

#[test]
fn cargo_rejects_a_retired_direct_version_of_a_package_that_is_still_declared() {
    let mut fixture = Fixture::new();
    fixture.write(
        "Cargo.toml",
        "[package]\nname = 'app'\nversion = '0.1.0'\n[dependencies]\nexample = '=1.0.0'\n",
    );
    fixture.write(
        "Cargo.lock",
        r#"version = 4
[[package]]
name = 'app'
version = '0.1.0'
dependencies = ['example 1.0.0', 'example 2.0.0']
[[package]]
name = 'example'
version = '1.0.0'
source = 'registry+https://github.com/rust-lang/crates.io-index'
[[package]]
name = 'example'
version = '2.0.0'
source = 'registry+https://github.com/rust-lang/crates.io-index'
"#,
    );
    let inventory = fixture.scan(
        &[
            ("cargo", "example", "1.0.0", "Cargo.lock"),
            ("cargo", "example", "2.0.0", "Cargo.lock"),
        ],
        None,
    );
    let coverage = inventory.evidence.project_coverage.unwrap();
    assert_eq!(coverage.targets[0].status, Status::Conflicting);
    assert!(inventory.rejected_sources.contains(Path::new("Cargo.lock")));
}

#[test]
fn cargo_checks_patch_sources_and_the_patched_manifest_against_the_consumer_lock() {
    let mut fixture = Fixture::new();
    fixture.write(
        "Cargo.toml",
        "[workspace]\nmembers=['app']\nexclude=['fork']\n[patch.crates-io]\nlib={path='fork'}",
    );
    fixture.write(
        "app/Cargo.toml",
        "[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nlib='=1.0.0'",
    );
    let fork = "[package]\nname='lib'\nversion='1.0.0'\n[dependencies]\nleaf='=2.0.0'";
    let registry = "source='registry+https://github.com/rust-lang/crates.io-index'";
    let lock = "version=4\n[[package]]\nname='app'\nversion='1.0.0'\ndependencies=['lib']\n[[package]]\nname='lib'\nversion='1.0.0'\n";
    let pins = [
        ("cargo", "lib", "1.0.0", "Cargo.lock"),
        ("cargo", "leaf", "2.0.0", "Cargo.lock"),
    ];
    for (manifest, nodes, status) in [
        (fork.to_owned(), registry.to_owned(), Status::Conflicting),
        (fork.to_owned(), String::new(), Status::Conflicting),
        (
            fork.to_owned(),
            format!("dependencies=['leaf']\n[[package]]\nname='leaf'\nversion='2.0.0'\n{registry}"),
            Status::Verified,
        ),
        (
            fork.replace("version='1.0.0'", "version='3.0.0'"),
            format!("{registry}\n[[patch.unused]]\nname='lib'\nversion='3.0.0'"),
            Status::Verified,
        ),
    ] {
        fixture.write("fork/Cargo.toml", manifest);
        fixture.write("Cargo.lock", format!("{lock}{nodes}"));
        let scan = fixture.scan(&pins, None);
        let report = scan.evidence.project_coverage.unwrap();
        let app = report
            .targets
            .iter()
            .find(|row| row.project_path == "app/Cargo.toml")
            .unwrap();
        assert_eq!(app.status, status);
        assert_eq!(
            scan.rejected_sources.contains(Path::new("Cargo.lock")),
            status == Status::Conflicting
        );
        if status == Status::Verified {
            assert_eq!(app.package_count, 1);
            assert_eq!(
                app.packages[0].name,
                if nodes.contains("patch.unused") {
                    "lib"
                } else {
                    "leaf"
                }
            );
        }
    }
}

#[test]
fn cargo_requires_a_current_patch_for_a_registry_packages_transitive_path_edge() {
    let mut fixture = Fixture::new();
    let manifest = "[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nparent='1'\n";
    let registry = "source='registry+https://github.com/rust-lang/crates.io-index'";
    fixture.write("Cargo.lock", format!("version=4\n[[package]]\nname='app'\nversion='1.0.0'\ndependencies=['parent']\n[[package]]\nname='parent'\nversion='1.0.0'\n{registry}\ndependencies=['leaf']\n[[package]]\nname='leaf'\nversion='1.0.0'"));
    fixture.write("fork/Cargo.toml", "[package]\nname='leaf'\nversion='1.0.0'");
    for (patch, config, status) in [
        (
            "[patch.crates-io]\nleaf={path='fork'}",
            "[build]\njobs=2",
            Status::Verified,
        ),
        ("", "[build]\njobs=2", Status::Conflicting),
        (
            "",
            "[patch.crates-io]\nleaf={path='fork'}",
            Status::Unverified,
        ),
    ] {
        fixture.write("Cargo.toml", format!("{manifest}{patch}"));
        fixture.write(".cargo/config.toml", config);
        let scan = fixture.scan(&[("cargo", "parent", "1.0.0", "Cargo.lock")], None);
        let report = scan.evidence.project_coverage.unwrap();
        assert_eq!(
            report
                .targets
                .iter()
                .find(|row| row.project_path == "Cargo.toml")
                .unwrap()
                .status,
            status
        );
        assert_eq!(
            scan.rejected_sources.contains(Path::new("Cargo.lock")),
            status == Status::Conflicting
        );
    }
}

#[test]
fn cargo_validates_the_requested_git_reference_separately_from_the_peeled_commit() {
    let mut fixture = Fixture::new();
    let origin = "https://example.test/lib";
    let commit = "a".repeat(40);
    let tag_object = "b".repeat(40);
    let queries = [
        (
            format!("rev='{tag_object}'"),
            format!("?rev={tag_object}"),
            Status::Verified,
        ),
        (
            format!("rev='{commit}'"),
            format!("?rev={tag_object}"),
            Status::Conflicting,
        ),
        (
            "branch='release/v1'".into(),
            "?branch=release%2Fv1".into(),
            Status::Verified,
        ),
        (
            "tag='release/v1'".into(),
            "?branch=release%2Fv1".into(),
            Status::Conflicting,
        ),
        (String::new(), "?branch=main".into(), Status::Conflicting),
        (String::new(), String::new(), Status::Verified),
    ];
    for (reference, query, status) in queries {
        let reference = if reference.is_empty() {
            reference
        } else {
            format!(",{reference}")
        };
        fixture.write("Cargo.toml", format!("[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nlib={{git='{origin}'{reference}}}"));
        fixture.write("Cargo.lock", format!("version=4\n[[package]]\nname='app'\nversion='1.0.0'\ndependencies=['lib']\n[[package]]\nname='lib'\nversion='1.0.0'\nsource='git+{origin}{query}#{commit}'"));
        let scan = fixture.scan(&[("cargo", "lib", "1.0.0", "Cargo.lock")], None);
        assert_eq!(
            scan.evidence.project_coverage.unwrap().targets[0].status,
            status
        );
        assert_eq!(
            scan.rejected_sources.contains(Path::new("Cargo.lock")),
            status == Status::Conflicting
        );
    }
}

#[test]
fn cargo_features_on_an_inherited_or_local_declaration_need_build_evidence() {
    let mut fixture = Fixture::new();
    fixture.write("Cargo.lock", "version=4\n[[package]]\nname='app'\nversion='1.0.0'\ndependencies=['smallvec']\n[[package]]\nname='smallvec'\nversion='1.15.2'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n");
    for (workspace, member, status) in [
        ("", "", Status::Verified),
        (",features=['serde']", "", Status::Unverified),
        ("", ",features=['serde']", Status::Unverified),
        (",default-features=false", "", Status::Unverified),
    ] {
        fixture.write("Cargo.toml", format!("[workspace]\nmembers=['app']\n[workspace.dependencies]\nsmallvec={{version='1'{workspace}}}\n"));
        fixture.write("app/Cargo.toml", format!("[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nsmallvec={{workspace=true{member}}}\n"));
        let inventory = fixture.scan(&[("cargo", "smallvec", "1.15.2", "Cargo.lock")], None);
        let report = inventory.evidence.project_coverage.unwrap();
        assert_eq!(
            report
                .targets
                .iter()
                .find(|row| row.project_path == "app/Cargo.toml")
                .unwrap()
                .status,
            status
        );
    }
}

#[test]
fn nuget_requires_the_declared_runtime_for_each_inner_build() {
    let mut fixture = Fixture::new();
    let project = r#"<Project Sdk="Microsoft.NET.Sdk">
      <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
      <PropertyGroup Condition="'$(TargetFramework)' == 'net8.0'"><RuntimeIdentifier>linux-x64</RuntimeIdentifier></PropertyGroup>
      <PropertyGroup><RuntimeIdentifiers Condition="'$(TargetFramework)' == 'net9.0'">win-x64;win-arm64</RuntimeIdentifiers></PropertyGroup>
    </Project>"#;
    fixture.write("App.csproj", project);
    let mut lock = json!({"dependencies":{"net8.0":{},"net9.0":{}}});
    for extra in [
        json!({}),
        json!({"net9.0/linux-x64":{},"net8.0/win-x64":{},"net8.0/win-arm64":{}}),
    ] {
        let mut stale = lock.clone();
        stale["dependencies"]
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        fixture.write("packages.lock.json", stale.to_string());
        let scan = fixture.scan(&[], None);
        assert!(scan
            .rejected_sources
            .contains(Path::new("packages.lock.json")));
        let report = scan.evidence.project_coverage.unwrap();
        assert!(!report.is_complete());
        assert_eq!(report.total_targets, 5);
        assert!(report
            .targets
            .iter()
            .all(|row| row.status == Status::Conflicting));
    }
    for target in ["net8.0/linux-x64", "net9.0/win-x64", "net9.0/win-arm64"] {
        lock["dependencies"][target] = json!({});
    }
    fixture.write("packages.lock.json", lock.to_string());
    let complete = fixture.scan(&[], None).evidence;
    assert!(complete.default_scope);
    assert_eq!(complete.project_coverage.unwrap().verified_targets, 5);
    fixture.write(
        "App.csproj",
        project.replace(
            "'$(TargetFramework)' == 'net9.0'",
            "'$(Configuration)' == 'Release'",
        ),
    );
    let dynamic = fixture.scan(&[], None).evidence;
    let report = dynamic.project_coverage.unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.projects_with_unknown_targets, 1);
    assert!(report
        .targets
        .iter()
        .any(|row| row.target == "net8.0" && row.status == Status::Verified));
}

#[test]
fn swift_and_pods_keep_resolved_files_attached_to_their_own_project() {
    let mut fixture = Fixture::new();
    for manifest in [
        "web/package.json",
        "lib/Package.swift",
        "ios/Podfile",
        "App.xcodeproj/project.pbxproj",
    ] {
        fixture.write(
            manifest,
            if manifest.ends_with("package.json") {
                "{}"
            } else {
                ""
            },
        );
    }
    let xcode_lock = "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    let locks = [
        "lib/Package.resolved",
        "ios/Podfile.lock",
        xcode_lock,
        "standalone/Package.resolved",
    ];
    for lock in locks {
        fixture.write(lock, "{}");
    }
    let report = fixture.scan(&[], None).evidence.project_coverage.unwrap();
    assert_eq!(report.projects_with_unknown_targets, 4);
    assert_eq!(report.verified_targets, 1);
    for (name, project, source) in [
        ("SwiftPM", "lib/Package.swift", locks[0]),
        ("CocoaPods", "ios/Podfile", locks[1]),
        ("SwiftPM", "App.xcodeproj/project.pbxproj", locks[2]),
        ("SwiftPM", locks[3], locks[3]),
    ] {
        assert!(report.targets.iter().any(|row| row.ecosystem == name
            && row.project_path == project
            && row.source_path.as_deref() == Some(source)));
    }
    fixture.files.retain(|path| path != xcode_lock);
    fixture.write(
        "App.xcodeproj/project.pbxproj",
        "isa = XCRemoteSwiftPackageReference;",
    );
    assert!(fixture
        .scan(&[], None)
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .any(|row| row.project_path == "App.xcodeproj/project.pbxproj"));
}

#[test]
fn legacy_shrinkwrap_pins_remain_visible_without_claiming_a_verified_graph() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"dependencies":{"alias":"npm:@example/lib@1.0.0"}}"#,
    );
    fixture.write("npm-shrinkwrap.json", r#"{"lockfileVersion":1,"dependencies":{"alias":{"version":"npm:@example/lib@1.0.0","dependencies":{"nested":{"version":"2.0.0"}}}}}"#);
    let inventory = fixture.scan(&[], None);
    let purls: BTreeSet<_> = inventory
        .additional_artifacts
        .iter()
        .map(|a| a["purl"].as_str().unwrap())
        .collect();
    assert_eq!(
        purls,
        BTreeSet::from(["pkg:npm/%40example/lib@1.0.0", "pkg:npm/nested@2.0.0"])
    );
    assert!(!inventory.evidence.project_coverage.unwrap().is_complete());
}

#[test]
fn nuget_imports_only_supersede_missing_resolution_for_the_verified_project_and_targets() {
    let mut fixture = Fixture::new();
    let project = r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
        <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'"><PackageReference Include="Example" Version="[1.0.0]" /></ItemGroup>
        <ItemGroup Condition="'$(TargetFramework)' == 'net9.0'"><PackageReference Include="Example" Version="[1.0.0]" /></ItemGroup></Project>"#;
    fixture.write("App.csproj", project);
    fixture.write("other/App.csproj", project);
    let target = |tfm: &str, version: &str| {
        json!({"project":"App.csproj","ecosystem":"NuGet","target":tfm,"roots":["lib"],
        "packages":[{"id":"lib","purl":format!("pkg:nuget/Example@{version}"),"dependencies":[]}]})
    };
    let scan = |fixture: &Fixture, targets: Vec<Value>| {
        let graph = build_graph::BuildGraph::parse(
            &json!({"version":1,"revision":"a".repeat(40),"inputs":{
            "App.csproj":crate::core::hashing::sha256_hex(project.as_bytes())},"targets":targets})
            .to_string(),
        )
        .unwrap();
        fixture.scan(&[], Some(&graph))
    };
    let partial = scan(&fixture, vec![target("net8.0", "1.0.0")]);
    assert!(partial
        .evidence
        .coverage_warnings
        .iter()
        .any(|w| w.contains("for App.csproj requires")));
    assert!(partial
        .evidence
        .nuget_projects
        .iter()
        .all(|p| p.resolution_path.is_none()));
    let app = partial
        .nuget_evaluated
        .iter()
        .find(|entry| entry.project.path == "App.csproj")
        .unwrap();
    assert_eq!(app.project.declarations.len(), 2);
    for declaration in &app.project.declarations {
        assert_eq!(
            app.needs_declaration_check(declaration),
            declaration.target_framework.as_deref() == Some("net9.0")
        );
    }
    let invalid = scan(
        &fixture,
        vec![target("net8.0", "1.0.0"), target("net9.0", "2.0.0")],
    );
    assert!(invalid.additional_artifacts.is_empty());
    assert!(invalid
        .evidence
        .coverage_warnings
        .iter()
        .any(|w| w.contains("does not cover its declared Example")));
    fixture.write("obj/project.assets.json", "{");
    let checked = scan(
        &fixture,
        vec![target("net8.0", "1.0.0"), target("net9.0", "1.0.0")],
    );
    let warnings = &checked.evidence.coverage_warnings;
    assert!(!warnings
        .iter()
        .any(|w| w.contains("for App.csproj requires")));
    assert!(warnings
        .iter()
        .any(|w| w.contains("other/App.csproj requires")));
    assert!(warnings
        .iter()
        .any(|w| w.contains("obj/project.assets.json")));
}

#[test]
fn same_named_static_targets_cannot_replace_imported_occurrences_or_older_ambiguous_evidence() {
    let mut fixture = Fixture::new();
    let manifest = r#"{"name":"app"}"#;
    fixture.write("package.json", manifest);
    let graph = build_graph::BuildGraph::parse(&json!({"version":1,"revision":"a".repeat(40),
        "inputs":{"package.json":crate::core::hashing::sha256_hex(manifest.as_bytes())},
        "targets":[{"project":"package.json","ecosystem":"JavaScript","target":"Runtime","roots":["tool"],
        "packages":[{"id":"tool","purl":"pkg:npm/example@1.0.0","dependencies":[]}]}]
    }).to_string()).unwrap();
    let previous = fixture.scan(&[], Some(&graph)).evidence;
    let current = fixture.scan(&[], None).evidence;
    let targets = BTreeSet::from(["JavaScript\0Runtime".to_owned()]);
    let static_location = FindingCoverage {
        projects: BTreeMap::from([("package.json".into(), Some(targets.clone()))]),
        ..Default::default()
    };
    let imported = FindingCoverage {
        imported_targets: BTreeMap::from([("package.json".into(), targets)]),
        ..Default::default()
    };
    assert!(current.covers_finding(&previous.scope, Some(&static_location), "example"));
    assert!(!current.covers_finding(&previous.scope, Some(&imported), "example"));
    assert!(!current.covers_finding(&previous.scope, None, "example"));
    assert!(previous.covers_finding(&previous.scope, Some(&imported), "example"));
    let mut legacy = serde_json::to_value(&previous.scope).unwrap();
    legacy.as_object_mut().unwrap().remove("imported_scopes");
    legacy["projects_with_build_graph"] = json!(["package.json"]);
    let legacy = serde_json::from_value(legacy).unwrap();
    assert!(!current.covers_finding(&legacy, Some(&static_location), "example"));
    assert!(previous.covers_finding(&legacy, Some(&static_location), "example"));
}

#[test]
fn an_unassigned_lockfile_with_cataloged_packages_prevents_complete_coverage() {
    let mut fixture = Fixture::new();
    fixture.write("web/package.json", "{}");
    fixture.write("infra/.terraform.lock.hcl", "provider {}");
    fixture.write("build/process.lock", "12345");
    let report = fixture
        .scan(
            &[("terraform", "example", "1.0.0", "infra/.terraform.lock.hcl")],
            None,
        )
        .evidence
        .project_coverage
        .unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.projects_with_unknown_targets, 1);
    assert_eq!(report.verified_targets, 1);
    assert!(report
        .targets
        .iter()
        .any(|target| target.project_path == "infra/.terraform.lock.hcl"
            && target.ecosystem == "terraform"));
}

#[test]
fn repository_discovery_classifies_registry_items_and_proven_release_copies() {
    let mut fixture = Fixture::new();
    let git = |args: &[&str]| {
        let output =
            crate::core::git::run_sync(fixture.root.path(), args, Duration::from_secs(5), 8192)
                .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    fixture.write(".gitignore", "dist/\n");
    fixture.write("package.json", r#"{"name":"release","version":"1.0.0","packageManager":"npm@10.9.8","bin":{"release":"run.js"},"files":["run.js"],"dependencies":{"lib":"1"}}"#);
    fixture.write("package-lock.json", r#"{"lockfileVersion":3,"packages":{"":{"name":"release","version":"1.0.0","dependencies":{"lib":"1"}},"node_modules/lib":{"version":"1.0.0"}}}"#);
    fixture.write("run.js", "const entry = true;\n");
    let copy = r#"{"name":"release","version":"1.0.0","bin":{"release":"run.js"},"files":["run.js"],"dependencies":{"lib":"1"}}"#;
    fixture.write("dist/package/package.json", copy);
    fixture.write("dist/package/run.js", "const entry = true;\n");
    fixture.write("dist/changed/package.json", copy);
    fixture.write("dist/changed/run.js", "const entry = false;\n");
    let mut development_copy: Value = serde_json::from_str(copy).unwrap();
    development_copy["devDependencies"] = json!({"test-runner":"1"});
    fixture.write(
        "dist/development/package.json",
        development_copy.to_string(),
    );
    fixture.write("dist/development/run.js", "const entry = true;\n");
    fixture.write(
        "dist/independent/package.json",
        r#"{"name":"independent","dependencies":{"other":"2"}}"#,
    );
    fixture.write(
        "new/package.json",
        r#"{"name":"new","dependencies":{"other":"2"}}"#,
    );
    let registry = r#"{"$schema":"https://ui.shadcn.com/schema/registry-item.json","name":"composer","type":"registry:ui"}"#;
    fixture.write("tracked/composer.json", registry);
    fixture.write("untracked/composer.json", registry);
    let mut mixed: Value = serde_json::from_str(registry).unwrap();
    mixed["require"] = json!({"example/package":"^1"});
    fixture.write("mixed/composer.json", mixed.to_string());
    fixture.write(
        "php/composer.json",
        r#"{"require":{"example/package":"^1"}}"#,
    );
    fixture.write("broken/composer.json", r#"{"require":"#);
    let git = |args: &[&str]| {
        let result =
            crate::core::git::run_sync(fixture.root.path(), args, Duration::from_secs(5), 8192)
                .unwrap();
        assert!(result.status.success());
    };
    git(&[
        "add",
        "--",
        ".gitignore",
        "package.json",
        "package-lock.json",
        "run.js",
        "tracked/composer.json",
    ]);
    let packages = [
        ("npm", "lib", "1.0.0", "package-lock.json"),
        (
            "npm",
            "local-artifact",
            "2.0.0",
            "dist/package/node_modules/local-artifact/package.json",
        ),
    ];
    let inventory = fixture.scan(&packages, None);
    let report = inventory.evidence.project_coverage.as_ref().unwrap();
    let has_project = |name| {
        report
            .targets
            .iter()
            .any(|target| target.project_path == name)
    };
    for project in [
        "tracked/composer.json",
        "untracked/composer.json",
        "dist/package/package.json",
    ] {
        assert!(!has_project(project), "{project}");
    }
    for project in [
        "php/composer.json",
        "broken/composer.json",
        "mixed/composer.json",
        "dist/changed/package.json",
        "dist/development/package.json",
        "dist/independent/package.json",
        "new/package.json",
    ] {
        assert!(has_project(project), "{project}");
    }
    assert!(inventory
        .packages
        .iter()
        .any(|package| package.name == "local-artifact"));
    let github = fixture.scan_source(&packages, None, RepoSourceType::Github);
    assert!(github
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .any(|target| target.project_path == "dist/package/package.json"));

    fixture.write("dist/package/run.js", "const entry = 1;\n");
    let changed = fixture.scan(&packages, None);
    assert!(!inventory
        .evidence
        .inputs
        .same_selected_inputs(&changed.evidence.inputs));
    assert!(changed
        .evidence
        .project_coverage
        .unwrap()
        .targets
        .iter()
        .any(|target| target.project_path == "dist/package/package.json"));
}

#[test]
fn npm_nested_overrides_follow_each_edge_into_a_hoisted_package() {
    let mut fixture = Fixture::new();
    let mut manifest = json!({"dependencies":{"parent":"1","other":"1"}});
    let mut lock = json!({"lockfileVersion":3,"packages":{
        "":manifest, "node_modules/parent":{"version":"1.0.0","dependencies":{"shared":"1"}},
        "node_modules/other":{"version":"1.0.0","dependencies":{"shared":"1","leaf":"2"}},
        "node_modules/shared":{"version":"1.0.0","dependencies":{"leaf":"^1"}},
        "node_modules/leaf":{"version":"1.2.0"},
        "node_modules/other/node_modules/leaf":{"version":"2.0.0"}
    }});
    manifest["overrides"] = json!({"parent":{"shared":{"leaf":"1.2.0"}}});
    fixture.write("package.json", manifest.to_string());
    let packages = [
        ("npm", "parent", "1.0.0", "package-lock.json"),
        ("npm", "other", "1.0.0", "package-lock.json"),
        ("npm", "shared", "1.0.0", "package-lock.json"),
        ("npm", "leaf", "1.2.0", "package-lock.json"),
        ("npm", "leaf", "2.0.0", "package-lock.json"),
    ];
    for lock_version in [2, 3] {
        lock["lockfileVersion"] = json!(lock_version);
        fixture.write("package-lock.json", lock.to_string());
        assert!(fixture
            .scan(&packages, None)
            .evidence
            .project_coverage
            .unwrap()
            .is_complete());
    }
    lock["packages"]["node_modules/leaf"]["version"] = json!("1.1.0");
    fixture.write("package-lock.json", lock.to_string());
    let mut stale = packages;
    stale[3].2 = "1.1.0";
    assert_eq!(
        fixture
            .scan(&stale, None)
            .evidence
            .project_coverage
            .unwrap()
            .targets[0]
            .status,
        Status::Conflicting
    );

    manifest["overrides"] = json!({"parent":{"shared":{"leaf@^1":"1.1.0","leaf@^1.0.0":"1.2.0"}}});
    fixture.write("package.json", manifest.to_string());
    let unresolved = fixture.scan(&stale, None);
    assert_eq!(
        unresolved.evidence.project_coverage.unwrap().targets[0].status,
        Status::Unverified
    );
    assert!(unresolved.rejected_sources.is_empty());
}

#[test]
fn javascript_lock_selection_and_imports_require_the_chosen_inputs_and_each_target() {
    use crate::core::hashing::sha256_hex;
    let mut fixture = Fixture::new();
    let mut manifest =
        json!({"dependencies":{"example":"1"},"devDependencies":{"test-runner":"1"}});
    fixture.write("app/package.json", manifest.to_string());
    fixture.write("app/package-lock.json", r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"example":"2"}},"node_modules/example":{"version":"2.0.0"}}}"#);
    let yarn_lock = "# yarn lockfile v1\n\nexample@1:\n  version \"1.0.0\"\n\ntest-runner@1:\n  version \"1.0.0\"\n";
    fixture.write("app/yarn.lock", yarn_lock);
    fixture.write(
        "independent/package.json",
        r#"{"name":"separate","dependencies":{"library":"1"}}"#,
    );
    fixture.write("independent/package-lock.json", r#"{"lockfileVersion":3,"packages":{"":{"name":"separate","dependencies":{"library":"1"}},"node_modules/library":{"version":"1.0.0"}}}"#);
    let packages = [
        ("npm", "example", "1.0.0", "app/yarn.lock"),
        ("npm", "example", "2.0.0", "app/package-lock.json"),
        ("npm", "library", "1.0.0", "independent/package-lock.json"),
        ("npm", "test-runner", "1.0.0", "app/yarn.lock"),
    ];
    let mixed = fixture.scan(&packages, None);
    assert!(mixed.rejected_sources.is_empty());
    let report = mixed.evidence.project_coverage.unwrap();
    let runtime = report
        .targets
        .iter()
        .find(|row| row.project_path == "app/package.json" && row.target == "Runtime")
        .unwrap();
    assert_eq!(runtime.status, Status::Unverified);
    assert!(runtime.reason.as_ref().unwrap().contains("app/yarn.lock"));
    assert!(report.targets.iter().any(
        |row| row.project_path == "independent/package.json" && row.status == Status::Verified
    ));

    manifest["packageManager"] = json!("yarn@1.22.22");
    let manifest = manifest.to_string();
    fixture.write("app/package.json", &manifest);
    let yarn_config = "enableGlobalCache: false\n";
    fixture.write("app/.yarnrc.yml", yarn_config);
    let selected = fixture.scan(&packages, None);
    let report = selected.evidence.project_coverage.unwrap();
    assert!(report
        .targets
        .iter()
        .filter(|row| row.project_path == "app/package.json")
        .all(|row| row.status == Status::Unverified
            && row.source_path.as_deref() == Some("app/yarn.lock")));
    assert!(selected.rejected_sources.is_empty());

    let graph = |files: Value, all: bool| {
        let mut targets = vec![
            json!({"project":"app/package.json","ecosystem":"JavaScript","target":"Runtime",
            "roots":["example"],"packages":[{"id":"example","purl":"pkg:npm/example@1.0.0","dependencies":[]}]}),
        ];
        if all {
            targets.push(
                json!({"project":"app/package.json","ecosystem":"JavaScript","target":"Development",
                "roots":["example","runner"],"packages":[
                  {"id":"example","purl":"pkg:npm/example@1.0.0","dependencies":[]},
                  {"id":"runner","purl":"pkg:npm/test-runner@1.0.0","dependencies":[]}
                ]}),
            );
        }
        let expected = if all {
            vec!["Runtime", "Development"]
        } else {
            vec!["Runtime"]
        };
        build_graph::BuildGraph::parse(&json!({"version":1,"revision":"a".repeat(40),
            "inputs":files,"targets":targets,
            "expectedTargets":[{"project":"app/package.json","ecosystem":"JavaScript","targets":expected}]
        }).to_string()).unwrap()
    };
    let files = json!({"app/package.json":sha256_hex(manifest.as_bytes()), "app/yarn.lock":sha256_hex(yarn_lock.as_bytes()), "app/.yarnrc.yml":sha256_hex(yarn_config.as_bytes())});
    for missing in ["app/yarn.lock", "app/.yarnrc.yml"] {
        let mut incomplete = files.clone();
        incomplete.as_object_mut().unwrap().remove(missing);
        let invalid = fixture.scan(&packages, Some(&graph(incomplete, true)));
        assert!(invalid.additional_artifacts.is_empty());
        assert!(invalid
            .evidence
            .coverage_warnings
            .iter()
            .any(|warning| warning.contains("missing required")));
    }
    let partial = fixture.scan(&packages, Some(&graph(files.clone(), false)));
    let report = partial.evidence.project_coverage.unwrap();
    assert!(report
        .targets
        .iter()
        .any(|row| row.project_path == "app/package.json"
            && row.target == "Runtime"
            && row.status == Status::Verified));
    assert!(report
        .targets
        .iter()
        .any(|row| row.project_path == "app/package.json"
            && row.target == "Development"
            && row.status != Status::Verified));
    let graph = graph(files, true);
    let complete = fixture.scan(&packages, Some(&graph));
    assert!(complete.evidence.project_coverage.unwrap().is_complete());
    assert!(fixture
        .scan(&packages[..3], Some(&graph))
        .additional_artifacts
        .is_empty());
    let mut wrong_version = serde_json::to_value(&graph).unwrap();
    wrong_version["targets"][0]["packages"][0]["purl"] = json!("pkg:npm/example@1.2.0");
    let wrong_version = build_graph::BuildGraph::parse(&wrong_version.to_string()).unwrap();
    assert!(fixture
        .scan(&packages, Some(&wrong_version))
        .additional_artifacts
        .is_empty());
    let mut incomplete = serde_json::to_value(&graph).unwrap();
    incomplete["targets"][0]["roots"] = json!([]);
    incomplete["targets"][0]["packages"] = json!([]);
    let incomplete = build_graph::BuildGraph::parse(&incomplete.to_string()).unwrap();
    let incomplete = fixture.scan(&packages, Some(&incomplete));
    assert!(incomplete.additional_artifacts.is_empty());
    assert!(incomplete
        .evidence
        .coverage_warnings
        .iter()
        .any(|warning| warning.contains("declared example dependency")));
    let stale_source = SourceSnapshot {
        revision: Some("b".repeat(40)),
        dirty: Some(false),
    };
    assert!(!graph.matches(&stale_source));
}

#[test]
fn bun_local_platform_evidence_cannot_cover_an_older_unrestricted_target() {
    use crate::core::hashing::sha256_hex;

    let mut fixture = Fixture::new();
    let manifest = r#"{"name":"app","optionalDependencies":{"example":"1"}}"#;
    let lock = r#"{"lockfileVersion":2,"workspaces":{"":{"name":"app","optionalDependencies":{"example":"1"}}},"packages":{"example":["example@1.0.0","",{"os":"darwin"},""]}}"#;
    fixture.write("package.json", manifest);
    fixture.write("bun.lock", lock);
    let packages = [("npm", "example", "1.0.0", "bun.lock")];
    let local = fixture.scan(&packages, None).evidence;
    let report = local.project_coverage.as_ref().unwrap();
    let target = &report.targets[0];
    assert_eq!(target.status, Status::Verified);
    assert!(target.target.starts_with("Runtime (local "));
    let exact = FindingCoverage {
        projects: BTreeMap::from([(
            "package.json".into(),
            Some(BTreeSet::from([format!("JavaScript\0{}", target.target)])),
        )]),
        ..Default::default()
    };
    assert!(local.covers_finding(&local.scope, Some(&exact), "example"));

    let mut old = local.scope.clone();
    old.platform_projects.clear();
    let broad = BTreeSet::from(["JavaScript\0Runtime".into()]);
    old.project_scopes
        .insert("package.json".into(), broad.clone());
    let broad = FindingCoverage {
        projects: BTreeMap::from([("package.json".into(), Some(broad))]),
        ..Default::default()
    };
    assert!(!local.covers_finding(&old, Some(&broad), "example"));
    assert!(!local.covers_finding(&old, None, "example"));
    assert!(!local.default_scope);

    let remote = fixture
        .scan_source(&packages, None, RepoSourceType::Github)
        .evidence;
    let remote_target = &remote.project_coverage.as_ref().unwrap().targets[0];
    assert_eq!(remote_target.status, Status::Unverified);
    assert!(remote_target.reason.as_ref().unwrap().contains("known os"));
    assert!(!remote.covers_finding(&local.scope, Some(&exact), "example"));

    let import = |target| {
        let graph = build_graph::BuildGraph::parse(&json!({"version":1,"revision":"a".repeat(40),
            "inputs":{"package.json":sha256_hex(manifest.as_bytes()),"bun.lock":sha256_hex(lock.as_bytes())},
            "targets":[{"project":"package.json","ecosystem":"JavaScript","target":target,
              "roots":[],"packages":[]}] }).to_string()).unwrap();
        fixture
            .scan_source(&packages, Some(&graph), RepoSourceType::Github)
            .evidence
    };
    let generic = import("Runtime");
    assert!(!generic.project_coverage.unwrap().is_complete());
    assert!(generic
        .coverage_warnings
        .iter()
        .any(|warning| warning.contains("identify the platform")));
    let specific = import("Runtime (Linux x64)").project_coverage.unwrap();
    assert_eq!(specific.verified_targets, 1);
    assert!(!specific.is_complete());
}

#[test]
fn reconciliation_requires_the_previous_target_and_lock() {
    use coverage::TargetEvidence;

    let mut fixture = Fixture::new();
    fixture.write("package.json", r#"{"name":"example"}"#);
    let project = Path::new("package.json");
    let runtime = BTreeSet::from(["JavaScript\0Runtime".into()]);
    let static_finding = FindingCoverage {
        projects: BTreeMap::from([("package.json".into(), Some(runtime.clone()))]),
        ..Default::default()
    };
    let imported_finding = FindingCoverage {
        imported_targets: BTreeMap::from([("package.json".into(), runtime)]),
        ..Default::default()
    };
    let record = |target, source| {
        let mut audit = coverage::CoverageAudit::default();
        audit.record(
            project,
            "JavaScript",
            target,
            TargetEvidence::Verified {
                source: Path::new(source),
                packages: BTreeSet::new(),
            },
        );
        audit
    };
    let mut previous = fixture.scan(&[], None).evidence;
    previous
        .scope
        .javascript_locks
        .insert("package.json".into(), "yarn.lock".into());
    let mut current = previous.clone();
    current.record_project_coverage(record("Runtime (Linux x64)", build_graph::IMPORTED_SOURCE));
    assert!(!current.covers_finding(&previous.scope, Some(&static_finding), "example"));

    let mut partial = record("Runtime", "yarn.lock");
    partial.record_expected_targets(project, "JavaScript", &["Runtime".to_owned()]);
    current.record_project_coverage(partial);
    assert!(!current.covers_finding(&previous.scope, Some(&static_finding), "example"));

    current.record_project_coverage(record("Runtime", build_graph::IMPORTED_SOURCE));
    assert!(current.covers_finding(&previous.scope, Some(&imported_finding), "example"));
    current
        .scope
        .javascript_locks
        .insert("package.json".into(), "package-lock.json".into());
    assert!(!current.covers_finding(&previous.scope, Some(&imported_finding), "example"));
    previous.scope.javascript_locks.clear();
    assert!(!current.covers_finding(&previous.scope, Some(&imported_finding), "example"));
}

#[test]
fn a_runtime_import_cannot_clear_an_unproven_development_target_or_omit_declared_roots() {
    use crate::core::hashing::sha256_hex;

    let mut fixture = Fixture::new();
    let manifest = r#"{"name":"app","devDependencies":{"test-runner":"1"}}"#;
    let unsupported_lock = r#"{"lockfileVersion":42,"workspaces":{"":{}},"packages":{}}"#;
    fixture.write("bun/package.json", manifest);
    fixture.write("bun/bun.lock", unsupported_lock);
    let no_lock = r#"{"name":"app","dependencies":{"example":"1"}}"#;
    fixture.write("without-lock/package.json", no_lock);
    let invalid_manifest = r#""invalid""#;
    fixture.write("invalid/package.json", invalid_manifest);
    let graph = |project, inputs: Value| {
        build_graph::BuildGraph::parse(
            &json!({"version":1,"revision":"a".repeat(40),
                "inputs":inputs,"targets":[{"project":project,"ecosystem":"JavaScript",
                  "target":"Runtime","roots":[],"packages":[]}]
            })
            .to_string(),
        )
        .unwrap()
    };
    let split = graph(
        "bun/package.json",
        json!({"bun/package.json":sha256_hex(manifest.as_bytes()),
        "bun/bun.lock":sha256_hex(unsupported_lock.as_bytes())}),
    );
    let scan = fixture.scan(&[], Some(&split));
    let report = scan.evidence.project_coverage.unwrap();
    assert!(report
        .targets
        .iter()
        .any(|target| target.project_path == "bun/package.json"
            && target.target == "Development"
            && target.status != Status::Verified));
    for (project, manifest) in [
        ("without-lock/package.json", no_lock),
        ("invalid/package.json", invalid_manifest),
    ] {
        let empty = graph(project, json!({(project):sha256_hex(manifest.as_bytes())}));
        let scan = fixture.scan(&[], Some(&empty));
        assert!(scan
            .evidence
            .project_coverage
            .unwrap()
            .targets
            .iter()
            .any(|target| target.project_path == project && target.status != Status::Verified));
    }
}

#[test]
fn a_missing_workspace_link_cannot_verify_an_empty_workspace() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"name":"example-root","version":"1.0.0","workspaces":["apps/*"]}"#,
    );
    fixture.write(
        "apps/worker/package.json",
        r#"{"name":"example-worker","version":"1.0.0"}"#,
    );
    let mut lock = json!({"lockfileVersion":3,"packages":{
      "":{"name":"example-root","version":"1.0.0","workspaces":["apps/*"]}
    }});
    fixture.write("package-lock.json", lock.to_string());
    let report = fixture.scan(&[], None).evidence.project_coverage.unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.total_targets, 2);
    assert_eq!(report.verified_targets, 0);

    lock["packages"]["apps/worker"] = json!({"name":"example-worker","version":"1.0.0"});
    lock["packages"]["node_modules/example-worker"] = json!({"link":true,"resolved":"apps/worker"});
    fixture.write("package-lock.json", lock.to_string());
    assert!(fixture
        .scan(&[], None)
        .evidence
        .project_coverage
        .unwrap()
        .is_complete());

    fixture.write(
        "apps/standalone/package.json",
        r#"{"name":"standalone","packageManager":"bun@1.4.5"}"#,
    );
    fixture.write(
        "apps/standalone/bun.lock",
        r#"{"lockfileVersion":2,"workspaces":{"":{"name":"standalone"}},"packages":{}}"#,
    );
    let report = fixture.scan(&[], None).evidence.project_coverage.unwrap();
    assert!(!report.is_complete());
    assert!(report.targets.iter().any(|target| target.project_path
        == "apps/standalone/package.json"
        && target.source_path.as_deref() == Some("apps/standalone/bun.lock")
        && target.status == Status::Verified));
}

#[test]
fn pnpm_configuration_without_package_patterns_does_not_claim_unlinked_projects() {
    let mut fixture = Fixture::new();
    fixture.write(
        "package.json",
        r#"{"name":"app","packageManager":"pnpm@11.15.1"}"#,
    );
    fixture.write("pnpm-workspace.yaml", "frozenLockfile: true\n");
    fixture.write(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
    );
    fixture.write(".next/package.json", r#"{"type":"commonjs"}"#);
    fixture.write(
        "tools/independent/package.json",
        r#"{"name":"independent"}"#,
    );
    let evidence = fixture.scan(&[], None).evidence;
    assert!(evidence.project_coverage.unwrap().is_complete());
    assert_eq!(evidence.scope.javascript_locks.len(), 1);
}

#[test]
fn nuget_identifies_foreign_restore_without_marking_other_targets_verified() {
    use crate::core::hashing::sha256_hex;
    let mut fixture = Fixture::new();
    let project = r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks><RuntimeIdentifier>linux-x64</RuntimeIdentifier></PropertyGroup><ItemGroup><PackageReference Include="Example" Version="[1.0.0]" /></ItemGroup></Project>"#;
    fixture.write("App.csproj", project);
    let foreign = fixture.root.path().join("foreign/Other.csproj");
    fixture.write("obj/project.assets.json", json!({
        "version":3,"project":{"restore":{"projectPath":foreign,"outputPath":"/other/obj","frameworks":{}}},
        "targets":{},"libraries":{}
    }).to_string());
    let graph = build_graph::BuildGraph::parse(&json!({
        "version":1,"revision":"a".repeat(40),
        "inputs":{"App.csproj":sha256_hex(project.as_bytes())},
        "targets":[{"project":"App.csproj","ecosystem":"NuGet","target":"net8.0","roots":["example"],
        "packages":[{"id":"example","purl":"pkg:nuget/Example@1.0.0","dependencies":[]}]}]
    }).to_string()).unwrap();
    let result = fixture.scan(&[], Some(&graph));
    let report = result.evidence.project_coverage.unwrap();
    assert_eq!(report.total_targets, 4);
    assert_eq!(report.verified_targets, 1);
    for row in report.targets {
        if row.target == "net8.0" {
            assert_eq!(row.status, Status::Verified);
        } else {
            assert_eq!(row.status, Status::Unverified);
            assert!(row
                .reason
                .unwrap()
                .contains("could not be uniquely associated"));
            assert_eq!(row.source_path.as_deref(), Some("obj/project.assets.json"));
        }
    }
}
