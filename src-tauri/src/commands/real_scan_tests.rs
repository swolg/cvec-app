use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::models::{
    DependencyCoverageStatus, DependencyQuery, RepoDetail, RepoFindingState, ReviewFilters,
    ReviewQuery, ScanRunStatus,
};

const LODASH_MANIFEST: &str =
    r#"{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"VERSION"}}"#;
const NPM_LOCK: &str = r#"{
    "name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,
    "packages":{
        "":{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"VERSION"}},
        "node_modules/lodash":{"version":"VERSION"}
    }
}"#;

struct TestRepo {
    path: PathBuf,
    database: PathBuf,
    repo: RepoRecord,
}

impl TestRepo {
    fn new(root: &Path, name: &str) -> Self {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        git(&path, &["init", "-q"]);
        let database = root.join(format!("{name}.sqlite"));
        let db = Database::new(database.clone()).unwrap();
        db.sync_repositories(&repo_discovery::discover_repositories(&path).unwrap())
            .unwrap();
        let repo = db.list_active_repositories().unwrap().pop().unwrap();
        Self {
            path,
            database,
            repo,
        }
    }

    fn write(&self, name: &str, contents: &str) {
        let path = self.path.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn detail(&self) -> RepoDetail {
        Database::new(self.database.clone())
            .unwrap()
            .repo_detail(self.repo.id)
            .unwrap()
    }

    async fn scan(
        &self,
        cache: &Path,
        versions: &ScannerVersions,
        after_scan: impl AsyncFnOnce(&PreparedScanRoot),
    ) -> Result<ScanReviewChanges, Error> {
        let db = Database::new(self.database.clone()).unwrap();
        let run = db.insert_scan_start(self.repo.id, versions).unwrap();
        let prepared = prepare_local_scan_root(self.path.clone()).await.unwrap();
        let source = prepared.source_snapshot();
        let result =
            match scanner::scan_repository_with_progress(&self.path, Some(cache), |_| {}).await {
                Ok(output) => {
                    after_scan(&prepared).await;
                    persist_prepared_scan(db.clone(), self.repo.clone(), run, prepared, output)
                        .await
                        .map(|(changes, _)| changes)
                }
                Err(cause) => Err(cause),
            };
        if let Err(cause) = &result {
            db.fail_scan(self.repo.id, run, &cause.to_string(), Some(&source))
                .unwrap();
        }
        let latest = self.detail().latest_scan.unwrap();
        assert_eq!(latest.id, run);
        assert_eq!(latest.evidence_complete, result.is_ok());
        let expected = if result.is_ok() {
            ScanRunStatus::Completed
        } else {
            ScanRunStatus::Failed
        };
        assert_eq!(latest.status, expected);
        println!(
            "{} scan {run}: {:?}",
            self.path.file_name().unwrap().to_string_lossy(),
            result
        );
        result
    }
}

fn git(path: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "{args:?}");
}

fn open_fingerprints(detail: &RepoDetail) -> Vec<&str> {
    let mut fingerprints: Vec<_> = detail
        .findings
        .iter()
        .filter(|finding| finding.state != RepoFindingState::Resolved)
        .map(|finding| finding.fingerprint.as_str())
        .collect();
    fingerprints.sort_unstable();
    fingerprints
}

fn assert_preserved(repo: &TestRepo, baseline: &RepoDetail, error: Error, reason: &str) {
    assert!(error.to_string().contains(reason), "{error}");
    let detail = repo.detail();
    assert_eq!(open_fingerprints(&detail), open_fingerprints(baseline));
    assert_eq!(detail.packages, baseline.packages);
    assert_eq!(
        detail
            .scan_history
            .iter()
            .find(|scan| scan.status == ScanRunStatus::Completed)
            .unwrap()
            .id,
        baseline.latest_scan.as_ref().unwrap().id,
    );
    assert!(detail
        .findings
        .iter()
        .all(|finding| finding.state != RepoFindingState::Resolved));
    let latest = detail.latest_scan.unwrap();
    assert_eq!(
        latest.resolved_medium + latest.resolved_high + latest.resolved_critical,
        0
    );
}

fn assert_partial_scan(
    repo: &TestRepo,
    baseline: &RepoDetail,
    changes: ScanReviewChanges,
    reason: &str,
) -> RepoDetail {
    assert_eq!(changes.resolved_findings, 0);
    let detail = repo.detail();
    assert_eq!(open_fingerprints(&detail), open_fingerprints(baseline));
    let latest = detail.latest_scan.as_ref().unwrap();
    assert_eq!(latest.status, ScanRunStatus::Completed);
    assert!(
        latest
            .coverage_warnings
            .iter()
            .any(|warning| warning.contains(reason)),
        "{:?}",
        latest.coverage_warnings
    );
    if !open_fingerprints(baseline).is_empty() {
        assert!(latest
            .coverage_warnings
            .iter()
            .any(|warning| warning.contains("remain open pending verification")));
    }
    detail
}

// Keep live scanner dependencies and their vulnerability database out of the
// ordinary test suite. The subprocess confines scanner configuration to a
// disposable directory and the supplied cache should be an isolated copy.
#[tokio::test]
#[ignore = "requires Syft, Grype and CVEC_TEST_GRYPE_CACHE_DIR"]
async fn real_scans_preserve_and_reconcile_sqlite_findings() {
    let cache = PathBuf::from(std::env::var_os("CVEC_TEST_GRYPE_CACHE_DIR").unwrap())
        .canonicalize()
        .unwrap();
    assert!(cache.join("6/vulnerability.db").is_file());
    const TEST: &str =
        "commands::real_scan_tests::real_scans_preserve_and_reconcile_sqlite_findings";
    let temp = tempfile::tempdir().unwrap();
    if std::env::var_os("CVEC_TEST_REAL_SCAN_CHILD").is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--ignored", "--nocapture"])
            .current_dir(temp.path())
            .env("CVEC_TEST_REAL_SCAN_CHILD", "1")
            .env("GRYPE_DB_AUTO_UPDATE", "false")
            .env("SYFT_CHECK_FOR_APP_UPDATE", "false")
            .env_remove("SYFT_EXCLUDE")
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let root = temp.path();
    let versions = scanner::versions().unwrap();
    println!("{} / {}", versions.syft, versions.grype);
    check_project_coverage_reconciliation(root, &cache, &versions).await;
    check_ambiguous_lock_history_and_release_inputs(root, &cache, &versions).await;
    check_missing_npm_optional_pin(root, &cache, &versions).await;
    check_transitive_nuget_lock(root, &cache, &versions).await;
    check_project_discovery_and_graph_inputs(root, &cache, &versions).await;
    check_imported_finding_provenance(root, &cache, &versions).await;
    check_shrinkwrap_inventory(root, &cache).await;

    let npm = TestRepo::new(root, "npm");
    let config = std::env::current_dir().unwrap().join(".syft.yaml");
    let manifest = "apps/ä/package.json";
    let lockfile = "apps/ä/package-lock.json";
    let write_npm = |version| {
        npm.write(manifest, &LODASH_MANIFEST.replace("VERSION", version));
        npm.write(lockfile, &NPM_LOCK.replace("VERSION", version));
    };
    write_npm("4.17.20");
    npm.write(
        "README.md",
        "An exclusion here does not affect dependencies.\n",
    );
    git(&npm.path, &["add", "."]);
    npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = npm.detail();
    assert!(open_fingerprints(&baseline).len() >= 4);

    // Reopen an older database with existing findings and no stored scan scope.
    rusqlite::Connection::open(&npm.database)
        .unwrap()
        .execute_batch(
            "ALTER TABLE scan_runs DROP COLUMN scan_scope;
                        ALTER TABLE vulnerabilities DROP COLUMN finding_coverage_json;
                        PRAGMA user_version = 10;",
        )
        .unwrap();

    npm.write(manifest, &LODASH_MANIFEST.replace("VERSION", "4.17.21"));
    fs::write(&config, "exclude: ['./apps/??/**']\n").unwrap();
    let partial = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(&npm, &baseline, partial, "excludes files");

    fs::write(&config, "exclude: ['./apps/?/**']\n").unwrap();
    let report = scanner::scan_repository(&npm.path, RepoSourceType::Local, Some(&cache))
        .await
        .unwrap();
    assert!(report.findings.is_empty());
    let partial = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    let last_complete = assert_partial_scan(&npm, &baseline, partial, "excludes files");
    fs::remove_file(&config).unwrap();

    write_npm("4.17.21");
    let error = npm
        .scan(&cache, &versions, async |prepared| {
            npm.write(
                manifest,
                &(LODASH_MANIFEST.replace("VERSION", "4.17.20") + "\n"),
            );
            npm.write(lockfile, &(NPM_LOCK.replace("VERSION", "4.17.20") + "\n"));
            let PreparedScanRoot::Local { path, source } = prepared else {
                unreachable!()
            };
            // Git still shows the same dirty paths and status codes.
            source.verify(path).await.unwrap();
        })
        .await
        .unwrap_err();
    assert_preserved(
        &npm,
        &last_complete,
        error,
        "Dependency inputs or Syft settings changed",
    );

    let missing_database = root.join("scanner-error/grype/db");
    let error = npm
        .scan(&missing_database, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&npm, &last_complete, error, "grype failed");

    fs::write(&config, "exclude: ['./README.md']\n").unwrap();
    let narrowed = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_eq!(narrowed.resolved_findings, 0);
    assert_eq!(
        open_fingerprints(&npm.detail()),
        open_fingerprints(&baseline)
    );
    fs::remove_file(config).unwrap();

    write_npm("4.17.21");
    let original_project = npm.path.join("apps/ä");
    let other_project = npm.path.join("apps/replacement");
    fs::rename(&original_project, &other_project).unwrap();
    let different_scope = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_eq!(different_scope.resolved_findings, 0);
    let changed = npm.detail();
    let remaining = open_fingerprints(&changed);
    assert!(open_fingerprints(&baseline)
        .iter()
        .all(|fingerprint| remaining.contains(fingerprint)));
    fs::rename(&other_project, &original_project).unwrap();

    let changes = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    let updated = npm.detail();
    assert!(changes.resolved_findings > 0);
    assert!(open_fingerprints(&updated).len() < open_fingerprints(&baseline).len());
    assert!(updated
        .findings
        .iter()
        .any(|finding| finding.state == RepoFindingState::Resolved));
    assert!(updated
        .packages
        .iter()
        .any(|package| package.name == "lodash" && package.version.as_deref() == Some("4.17.21")));

    let cargo = TestRepo::new(root, "cargo");
    cargo.write("Cargo.toml", "[package]\nname = 'fixture'\nversion = '0.1.0'\n[dependencies]\nhyper = '=0.14.1'\nopenssl = '=0.10.30'\ntime = '=0.3.3'\n");
    cargo.write(
        "Cargo.lock",
        r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = ["hyper", "openssl", "time"]

[[package]]
name = "hyper"
version = "0.14.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "openssl"
version = "0.10.30"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "time"
version = "0.3.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    );
    cargo.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = cargo.detail();
    assert!(!open_fingerprints(&baseline).is_empty());
    cargo.write(
        "web/package.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    cargo.write(
        "web/package-lock.json",
        &NPM_LOCK.replace("VERSION", "4.17.20"),
    );
    cargo.write("Cargo.lock", "[[package]]\nname =\n");
    let partial = cargo.scan(&cache, &versions, async |_| {}).await.unwrap();
    let mixed = cargo.detail();
    assert_eq!(partial.resolved_findings, 0);
    assert!(partial.new_findings > 0);
    assert!(mixed
        .packages
        .iter()
        .any(|package| package.name == "lodash"));
    assert!(mixed
        .findings
        .iter()
        .any(|finding| finding.package_name == "lodash"));
    assert!(open_fingerprints(&baseline)
        .iter()
        .all(
            |fingerprint| mixed
                .findings
                .iter()
                .any(|finding| finding.fingerprint == *fingerprint
                    && finding
                        .match_evidence
                        .as_ref()
                        .is_some_and(|evidence| evidence.requires_review())
                    && finding.fix_version.is_none())
        ));
    assert!(mixed
        .latest_scan
        .as_ref()
        .unwrap()
        .coverage_warnings
        .iter()
        .any(|warning| warning.contains("Cargo.lock")));
    fs::remove_file(cargo.path.join("Cargo.lock")).unwrap();
    let partial = cargo.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(&cargo, &mixed, partial, "Cargo.toml");
    cargo.write(
        "Cargo.toml",
        "[package]\nname = 'fixture'\nversion = '0.1.0'\n",
    );
    cargo.write(
        "Cargo.lock",
        "version = 4\n[[package]]\nname = 'fixture'\nversion = '0.1.0'\n",
    );
    let recovered = cargo.scan(&cache, &versions, async |_| {}).await.unwrap();
    let recovered_detail = cargo.detail();
    assert_eq!(
        recovered.resolved_findings as usize,
        open_fingerprints(&baseline).len()
    );
    assert!(recovered_detail
        .findings
        .iter()
        .any(|finding| finding.package_name == "lodash"
            && finding.state != RepoFindingState::Resolved));

    let python = TestRepo::new(root, "python");
    python.write("legacy/requirements.txt", "requests==2.19.1\n");
    python.write("current/requirements.txt", "requests==2.32.5\n");
    python.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = python.detail();
    assert!(!open_fingerprints(&baseline).is_empty());
    python.write("legacy/requirements.txt", "requests>=2.19.1\n");
    let partial = python.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(&python, &baseline, partial, "legacy/requirements.txt");
    python.write(
        "legacy/.venv/lib/python3.13/site-packages/requests-2.32.5.dist-info/METADATA",
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.5\n",
    );
    let resolved = python.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert!(resolved.resolved_findings > 0);

    let linked = TestRepo::new(root, "linked");
    linked.write(
        "declared.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    linked.write(
        "app/package-lock.json",
        &NPM_LOCK.replace("VERSION", "4.17.20"),
    );
    symlink("../declared.json", linked.path.join("app/package.json")).unwrap();
    linked.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = linked.detail();
    assert!(!open_fingerprints(&baseline).is_empty());
    linked.write(
        "declared.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.21"),
    );
    let partial = linked.scan(&cache, &versions, async |_| {}).await.unwrap();
    let last_complete = assert_partial_scan(
        &linked,
        &baseline,
        partial,
        "remain open pending verification",
    );
    fs::remove_file(linked.path.join("app/package.json")).unwrap();
    symlink(
        npm.path.join(manifest),
        linked.path.join("app/package.json"),
    )
    .unwrap();
    let error = linked
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&linked, &last_complete, error, "inside the scan source");

    let pnpm = TestRepo::new(root, "pnpm");
    pnpm.write(
        "package.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    pnpm.write("pnpm-workspace.yaml", "overrides:\n  lodash: 4.17.21\n");
    pnpm.write("pnpm-lock.yaml", r#"lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
overrides:
  lodash: 4.17.21
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.21
        version: 4.17.21
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==}
snapshots:
  lodash@4.17.21: {}
"#);
    pnpm.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = pnpm.detail();
    assert!(baseline
        .packages
        .iter()
        .any(|package| package.name == "lodash" && package.version.as_deref() == Some("4.17.21")));
    pnpm.write("pnpm-workspace.yaml", "overrides:\n  lodash: 4.17.20\n");
    let partial = pnpm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(&pnpm, &baseline, partial, "pnpm-lock.yaml");
    pnpm.write("package.json", r#"{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"4.17.20"},"pnpm":{"overrides":{"lodash":"4.17.21"}}}"#);
    let legacy = pnpm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_eq!(legacy.resolved_findings, 0);
    assert_eq!(pnpm.detail().packages, baseline.packages);
    pnpm.write(
        "package.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    pnpm.write(
        "pnpm-workspace.yaml",
        "catalog:\n  lodash: 4.17.21\noverrides:\n  lodash: 'catalog:'\n",
    );
    pnpm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_eq!(pnpm.detail().packages, baseline.packages);

    let empty = TestRepo::new(root, "empty");
    empty.write("README.md", "No dependencies\n");
    empty.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert!(empty.detail().packages.is_empty());
    assert!(empty.detail().findings.is_empty());

    let dotnet = TestRepo::new(root, "dotnet");
    dotnet.write("Example.csproj", "<Project Sdk='Microsoft.NET.Sdk'/>");
    let resolution = serde_json::json!({
        "version": 3,
        "project": {"restore": {
            "projectPath": dotnet.path.join("Example.csproj"),
            "outputPath": dotnet.path.join("obj"),
            "frameworks": {"net8.0": {}}
        }},
        "libraries": {"Newtonsoft.Json/12.0.3": {"type":"package"}},
        "targets": {"net8.0": {"Newtonsoft.Json/12.0.3": {"type":"package"}}}
    });
    dotnet.write("obj/project.assets.json", &resolution.to_string());
    dotnet.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = dotnet.detail();
    assert!(baseline
        .packages
        .iter()
        .any(|package| package.name == "Newtonsoft.Json"
            && package.version.as_deref() == Some("12.0.3")));
    assert!(baseline
        .findings
        .iter()
        .any(|finding| finding.package_name.eq_ignore_ascii_case("Newtonsoft.Json")));
    fs::File::open(dotnet.path.join("Example.csproj"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .unwrap();
    let partial = dotnet.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(
        &dotnet,
        &baseline,
        partial,
        "remain open pending verification",
    );

    dotnet.write("Example.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[13.0.3]" /></ItemGroup></Project>"#);
    dotnet.write("obj/project.assets.json", &resolution.to_string());
    let partial = dotnet.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_partial_scan(
        &dotnet,
        &baseline,
        partial,
        "remain open pending verification",
    );

    let manifests = TestRepo::new(root, "dotnet-manifest");
    manifests.write("tool/Example.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>"#);
    manifests.write("Directory.Packages.props", r#"<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>"#);
    manifests
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap();
    let db = Database::new(manifests.database.clone()).unwrap();
    let raw = db.repo_overview(manifests.repo.id).unwrap();
    assert!(raw.findings.is_empty());
    let raw_run = raw.overview.latest_completed_scan.as_ref().unwrap().id;
    let raw_projects = db.repo_nuget_projects(manifests.repo.id, raw_run).unwrap();
    assert_eq!(
        raw_projects[0].declarations[0].requirement.as_deref(),
        Some("12.0.3")
    );
    assert!(raw_projects[0].resolution_path.is_none());
    let raw_advisories = raw.nuget_advisories.as_ref().unwrap();
    assert!(raw_advisories.advisory_check_available);
    assert_eq!(raw_advisories.checked_declarations, 1);
    assert_eq!(raw_advisories.declaration_only_projects, 1);
    assert!(raw_advisories.possible_advisory_count >= 1);
    let declared = db
        .list_review_findings(&ReviewQuery {
            filters: ReviewFilters {
                declared_only: Some(true),
                repo_ids: vec![manifests.repo.id],
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert!(declared.items.iter().any(|item| {
        item.finding
            .package_name
            .eq_ignore_ascii_case("Newtonsoft.Json")
            && db
                .review_finding_detail(manifests.repo.id, &item.finding.fingerprint, raw_run)
                .unwrap()
                .finding
                .project_references
                .iter()
                .any(|project| {
                    project.project_path == "tool/Example.csproj"
                        && project.status == crate::core::models::NugetReferenceStatus::Possible
                        && project.overlap
                            == Some(crate::core::models::NugetVersionOverlap::SomePermitted)
                        && project.requirement_path.as_deref() == Some("Directory.Packages.props")
                })
    }));
    assert!(raw
        .overview
        .latest_completed_scan
        .unwrap()
        .coverage_warnings[0]
        .contains("project.assets.json"));

    let lockfile = |net9_version, net9_requested| {
        serde_json::json!({"version": 1, "dependencies": {
            "net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.3", "requested": "[12.0.3, )"}},
            "net9.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": net9_version, "requested": net9_requested}}
        }})
        .to_string()
    };
    for (resolved, requested) in [("12.0.2", "[12.0.2, )"), ("12.0.3", "[12.0.0, )")] {
        manifests.write(
            "tool/packages.Example.lock.json",
            &lockfile(resolved, requested),
        );
        manifests
            .scan(&cache, &versions, async |_| {})
            .await
            .unwrap();
        let stale = db.repo_overview(manifests.repo.id).unwrap();
        assert!(stale.findings.is_empty());
        let stale_run = stale.overview.latest_completed_scan.as_ref().unwrap();
        assert!(stale_run
            .coverage_warnings
            .iter()
            .any(|warning| warning.contains("Newtonsoft.Json for net9.0")));
        assert!(db
            .repo_nuget_projects(manifests.repo.id, stale_run.id)
            .unwrap()[0]
            .resolution_path
            .is_none());
        assert!(
            stale
                .nuget_advisories
                .as_ref()
                .unwrap()
                .possible_advisory_count
                >= 1
        );
    }

    manifests.write(
        "tool/packages.Example.lock.json",
        &lockfile("12.0.3", "[12.0.3, )"),
    );
    manifests
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap();
    let verified = db.repo_overview(manifests.repo.id).unwrap();
    let verified_run = verified.overview.latest_completed_scan.as_ref().unwrap().id;
    let verified_projects = db
        .repo_nuget_projects(manifests.repo.id, verified_run)
        .unwrap();
    assert_eq!(
        verified_projects[0].resolution_path.as_deref(),
        Some("tool/packages.Example.lock.json")
    );
    assert!(verified
        .findings
        .iter()
        .any(|finding| finding.package_name.eq_ignore_ascii_case("Newtonsoft.Json")));
    let verified_advisories = verified.nuget_advisories.as_ref().unwrap();
    assert_eq!(verified_advisories.possible_advisory_count, 0);
    assert!(verified_advisories.confirmed_advisory_count >= 1);
    assert!(verified.findings.iter().any(|finding| {
        finding.package_name.eq_ignore_ascii_case("Newtonsoft.Json")
            && db
                .review_finding_detail(manifests.repo.id, &finding.fingerprint, verified_run)
                .unwrap()
                .finding
                .project_references
                .iter()
                .any(|project| {
                    project.project_path == "tool/Example.csproj"
                        && project.status == crate::core::models::NugetReferenceStatus::Confirmed
                        && project.resolved_version.as_deref() == Some("12.0.3")
                        && project.resolution_path.as_deref()
                            == Some("tool/packages.Example.lock.json")
                })
    }));
    assert!(verified
        .overview
        .latest_completed_scan
        .unwrap()
        .coverage_warnings
        .is_empty());

    let build = root.join("build");
    let installed = build.join("node_modules/lodash");
    fs::create_dir_all(&installed).unwrap();
    fs::write(
        installed.join("package.json"),
        r#"{"name":"lodash","version":"4.17.20"}"#,
    )
    .unwrap();
    let (build_scan, build_findings) =
        scanner::scan_artifact(build.clone(), ArtifactScanKind::BuildFolder, &cache)
            .await
            .unwrap();
    assert_eq!(build_scan.package_count, 1);
    assert!(build_scan.coverage_warnings.is_empty());
    assert!(build_findings.len() >= 4);
    assert!(build_findings
        .iter()
        .all(|finding| finding
            .match_evidence
            .as_ref()
            .is_some_and(|evidence| evidence.kind
                != crate::core::models::FindingMatchKind::LocalInstallation)));
    let saved_db = Database::new(empty.database.clone()).unwrap();
    let saved = saved_db
        .record_artifact_scan(empty.repo.id, build_scan, &build_findings)
        .unwrap();
    assert_eq!(
        saved_db.list_artifact_scans(empty.repo.id).unwrap(),
        vec![saved.clone()]
    );
    assert_eq!(
        saved_db
            .artifact_findings(empty.repo.id, saved.id, 0)
            .unwrap()
            .findings,
        build_findings
    );
    assert!(empty.detail().findings.is_empty());

    let output = Command::new("syft")
        .args([
            "scan",
            "-q",
            "--override-default-catalogers=image",
            "-o",
            "cyclonedx-json",
        ])
        .arg(&build)
        .output()
        .unwrap();
    assert!(output.status.success());
    let sbom = root.join("build.cdx.json");
    fs::write(&sbom, &output.stdout).unwrap();
    let (import, matches) = scanner::scan_artifact(sbom, ArtifactScanKind::Sbom, &cache)
        .await
        .unwrap();
    assert_eq!(import.package_count, 1);
    assert_eq!(
        import.digest,
        crate::core::hashing::sha256_hex(&output.stdout)
    );
    assert_eq!(matches.len(), build_findings.len());

    for repo in [
        &npm, &cargo, &python, &linked, &pnpm, &empty, &dotnet, &manifests,
    ] {
        let db = rusqlite::Connection::open(&repo.database).unwrap();
        let integrity: String = db
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        assert!(!db
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap());
    }
}

async fn check_project_coverage_reconciliation(
    root: &Path,
    cache: &Path,
    versions: &ScannerVersions,
) {
    let bun = TestRepo::new(root, "bun-lost-resolution");
    bun.write(
        "package.json",
        r#"{"name":"fixture","packageManager":"bun@1.4.5","dependencies":{"lodash":"4.17.20"}}"#,
    );
    bun.write("bun.lock", r#"{"lockfileVersion":2,"configVersion":1,"workspaces":{"":{"name":"fixture","dependencies":{"lodash":"4.17.20"}}},"packages":{"lodash":["lodash@4.17.20","",{"os":["darwin"]},""]}}"#);
    bun.scan(cache, versions, async |_| {}).await.unwrap();
    let platform_dependent = bun.detail();
    assert!(open_fingerprints(&platform_dependent).len() >= 4);
    assert_eq!(
        platform_dependent
            .latest_scan
            .as_ref()
            .unwrap()
            .project_coverage_complete,
        Some(cfg!(target_os = "macos"))
    );

    bun.write("bun.lock", "{");
    for pass in 0..2 {
        let changes = bun.scan(cache, versions, async |_| {}).await.unwrap();
        let partial = assert_partial_scan(
            &bun,
            &platform_dependent,
            changes,
            "Dependency resolution could not be verified",
        );
        assert_eq!(partial.latest_scan.as_ref().unwrap().package_count, Some(0));
        assert!(partial.packages.is_empty());
        if pass == 0 {
            rusqlite::Connection::open(&bun.database)
                .unwrap()
                .execute_batch("ALTER TABLE vulnerabilities DROP COLUMN observed_in_scan; PRAGMA user_version = 11;")
                .unwrap();
        }
        let page = Database::new(bun.database.clone())
            .unwrap()
            .dependency_page(bun.repo.id, &DependencyQuery::default())
            .unwrap();
        assert_eq!((page.inventory_count, page.affected_count), (0, 0));
    }

    bun.write(
        "package.json",
        r#"{"name":"fixture","packageManager":"bun@1.4.5"}"#,
    );
    bun.write("bun.lock", r#"{"lockfileVersion":2,"configVersion":1,"workspaces":{"":{"name":"fixture"}},"packages":{}}"#);
    let recovered = bun.scan(cache, versions, async |_| {}).await.unwrap();
    assert_eq!(
        recovered.resolved_findings as usize,
        open_fingerprints(&platform_dependent).len()
    );

    let mixed = TestRepo::new(root, "independent-resolution-scopes");
    for app in ["apps/web", "apps/admin"] {
        mixed.write(
            &format!("{app}/package.json"),
            &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
        );
        mixed.write(
            &format!("{app}/package-lock.json"),
            &NPM_LOCK.replace("VERSION", "4.17.20"),
        );
    }
    mixed.write(
        "tools/rust/Cargo.toml",
        "[package]\nname='fixture'\nversion='0.1.0'\n[dependencies]\nopenssl='=0.10.30'\n",
    );
    mixed.write("tools/rust/Cargo.lock", "version=4\n[[package]]\nname='fixture'\nversion='0.1.0'\ndependencies=['openssl']\n[[package]]\nname='openssl'\nversion='0.10.30'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n");
    mixed.scan(cache, versions, async |_| {}).await.unwrap();
    let baseline = mixed.detail();
    let npm_count = baseline
        .findings
        .iter()
        .filter(|finding| finding.package_name == "lodash")
        .count();
    assert!(npm_count >= 4);
    assert!(baseline
        .findings
        .iter()
        .any(|finding| finding.package_name == "openssl"));

    let replace_lodash = |app: &str| {
        mixed.write(
            &format!("{app}/package.json"),
            &LODASH_MANIFEST
                .replace("lodash", "is-number")
                .replace("VERSION", "7.0.0"),
        );
        mixed.write(
            &format!("{app}/package-lock.json"),
            &NPM_LOCK
                .replace("lodash", "is-number")
                .replace("VERSION", "7.0.0"),
        );
    };
    replace_lodash("apps/web");
    fs::remove_file(mixed.path.join("apps/admin/package-lock.json")).unwrap();
    fs::remove_file(mixed.path.join("tools/rust/Cargo.lock")).unwrap();
    let changes = mixed.scan(cache, versions, async |_| {}).await.unwrap();
    let incomplete = assert_partial_scan(&mixed, &baseline, changes, "apps/admin/package.json");

    replace_lodash("apps/admin");
    let patched = scanner::scan_repository(&mixed.path, RepoSourceType::Local, Some(cache))
        .await
        .unwrap();
    let db = Database::new(mixed.database.clone()).unwrap();
    for run in [
        baseline.latest_scan.as_ref().unwrap().id,
        incomplete.latest_scan.as_ref().unwrap().id,
    ] {
        let comparable = db
            .comparable_findings(mixed.repo.id, run, patched.evidence.as_ref().unwrap())
            .unwrap()
            .unwrap();
        for finding in &baseline.findings {
            assert_eq!(
                comparable.contains(&finding.fingerprint),
                finding.package_name == "lodash"
            );
        }
    }
    let changes = mixed.scan(cache, versions, async |_| {}).await.unwrap();
    assert_eq!(changes.resolved_findings as usize, npm_count);
    let remaining = mixed.detail();
    assert!(remaining
        .findings
        .iter()
        .filter(|finding| finding.package_name == "lodash")
        .all(|finding| finding.state == RepoFindingState::Resolved));
    assert!(remaining.findings.iter().any(
        |finding| finding.package_name == "openssl" && finding.state == RepoFindingState::Open
    ));
}

async fn check_ambiguous_lock_history_and_release_inputs(
    root: &Path,
    cache: &Path,
    versions: &ScannerVersions,
) {
    let repo = TestRepo::new(root, "lock-choice-and-release-inputs");
    repo.write(
        "package.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    repo.write("package-lock.json", &NPM_LOCK.replace("VERSION", "4.17.20"));
    repo.scan(cache, versions, async |_| {}).await.unwrap();
    let baseline = repo.detail();
    assert!(open_fingerprints(&baseline).len() >= 4);

    let manifest = LODASH_MANIFEST
        .replace("lodash", "is-number")
        .replace("VERSION", "7.0.0");
    repo.write("package.json", &manifest);
    repo.write(
        "package-lock.json",
        &NPM_LOCK
            .replace("lodash", "is-number")
            .replace("VERSION", "7.0.0"),
    );
    repo.write("yarn.lock", "# yarn lockfile v1\n\nis-number@7.0.0:\n  version \"7.0.0\"\n  resolved \"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz\"\n");
    let changes = repo.scan(cache, versions, async |_| {}).await.unwrap();
    let partial = assert_partial_scan(&repo, &baseline, changes, "could not be verified");
    let run = partial.latest_scan.unwrap().id;
    let connection = rusqlite::Connection::open(&repo.database).unwrap();
    let carried: i64 = connection
        .query_row(
            "SELECT count(*) FROM vulnerabilities WHERE scan_run_id=?1 AND observed_in_scan=0",
            [run],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(carried as usize, open_fingerprints(&baseline).len());

    let mut manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    manifest["packageManager"] = serde_json::json!("npm@10.9.8");
    let changes = {
        repo.write("package.json", &manifest.to_string());
        repo.scan(cache, versions, async |_| {}).await.unwrap()
    };
    assert_eq!(i64::from(changes.resolved_findings), carried);

    manifest["version"] = serde_json::json!("1.0.0");
    manifest["bin"] = serde_json::json!({"fixture":"run.js"});
    manifest["files"] = serde_json::json!(["run.js"]);
    repo.write("package.json", &manifest.to_string());
    repo.write(".gitignore", "dist/\n");
    repo.write("run.js", "const valid = true;\n");
    manifest.as_object_mut().unwrap().remove("packageManager");
    repo.write("dist/package/package.json", &manifest.to_string());
    repo.write("dist/package/run.js", "const valid = true;\n");
    repo.scan(cache, versions, async |_| {}).await.unwrap();
    let before = repo.detail();
    assert_eq!(
        before
            .latest_scan
            .as_ref()
            .unwrap()
            .project_coverage_complete,
        Some(true)
    );
    let error = repo
        .scan(cache, versions, async |_| {
            repo.write("dist/package/run.js", "const valid = false;\n");
        })
        .await
        .unwrap_err();
    assert_preserved(&repo, &before, error, "changed during the scan");
}

async fn check_missing_npm_optional_pin(root: &Path, cache: &Path, versions: &ScannerVersions) {
    let repo = TestRepo::new(root, "npm-optional");
    let manifest = serde_json::json!({"name":"fixture","version":"1.0.0","optionalDependencies":{"lodash":"4.17.20"}});
    let mut lock = serde_json::json!({"lockfileVersion":3,"packages":{"":manifest,"node_modules/lodash":{"version":"4.17.20","optional":true}}});
    repo.write("package.json", &manifest.to_string());
    repo.write("package-lock.json", &lock.to_string());
    repo.scan(cache, versions, async |_| {}).await.unwrap();
    let baseline = repo.detail();
    assert!(open_fingerprints(&baseline).len() >= 4);

    lock["packages"]
        .as_object_mut()
        .unwrap()
        .remove("node_modules/lodash");
    repo.write("package-lock.json", &lock.to_string());
    let changes = repo.scan(cache, versions, async |_| {}).await.unwrap();
    let partial = assert_partial_scan(
        &repo,
        &baseline,
        changes,
        "Dependency resolution could not be verified",
    );
    assert_eq!(
        partial.latest_scan.unwrap().project_coverage_complete,
        Some(false)
    );

    lock["packages"][""]
        .as_object_mut()
        .unwrap()
        .remove("optionalDependencies");
    repo.write("package.json", &lock["packages"][""].to_string());
    repo.write("package-lock.json", &lock.to_string());
    let changes = repo.scan(cache, versions, async |_| {}).await.unwrap();
    assert_eq!(
        changes.resolved_findings as usize,
        open_fingerprints(&baseline).len()
    );
    assert_eq!(
        repo.detail().latest_scan.unwrap().project_coverage_complete,
        Some(true)
    );
}

async fn check_transitive_nuget_lock(root: &Path, cache: &Path, versions: &ScannerVersions) {
    let repo = TestRepo::new(root, "nuget-transitive-lock");
    repo.write("App.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Fixture.Parent" Version="[1.0.0]" /></ItemGroup></Project>"#);
    let write_lock = |request: &str, resolved: Option<&str>| {
        let mut nodes = serde_json::json!({
            "Fixture.Parent": {"type":"Direct", "requested":"[1.0.0]", "resolved":"1.0.0",
                "dependencies":{"Newtonsoft.Json":format!("[{request}]")}}
        });
        if let Some(version) = resolved {
            nodes["Newtonsoft.Json"] = serde_json::json!({"type":"Transitive", "resolved":version});
        }
        repo.write(
            "packages.lock.json",
            &serde_json::json!({"version":1, "dependencies":{"net10.0":nodes}}).to_string(),
        );
    };
    write_lock("11.0.2", Some("11.0.2"));
    repo.scan(cache, versions, async |_| {}).await.unwrap();
    let baseline = repo.detail();
    assert_eq!(
        baseline
            .latest_scan
            .as_ref()
            .unwrap()
            .project_coverage_complete,
        Some(true)
    );
    let original = baseline
        .findings
        .iter()
        .find(|finding| {
            finding.package_name.eq_ignore_ascii_case("Newtonsoft.Json")
                && matches!(
                    finding.advisory_id.as_str(),
                    "GHSA-5crp-9r3c-p9vr" | "CVE-2024-21907"
                )
                && finding.state != RepoFindingState::Resolved
        })
        .expect("the baseline must contain the Newtonsoft.Json advisory");

    for unresolved in [None, Some("13.0.3")] {
        write_lock("11.0.2", unresolved);
        let changes = repo.scan(cache, versions, async |_| {}).await.unwrap();
        let partial = assert_partial_scan(
            &repo,
            &baseline,
            changes,
            "Could not verify the resolved NuGet packages",
        );
        assert_eq!(
            partial
                .latest_scan
                .as_ref()
                .unwrap()
                .project_coverage_complete,
            Some(false)
        );
    }

    write_lock("13.0.3", Some("13.0.3"));
    let changes = repo.scan(cache, versions, async |_| {}).await.unwrap();
    let patched = repo.detail();
    assert_eq!(
        patched
            .latest_scan
            .as_ref()
            .unwrap()
            .project_coverage_complete,
        Some(true)
    );
    assert!(changes.resolved_findings > 0);
    assert!(!open_fingerprints(&patched).contains(&original.fingerprint.as_str()));
}

async fn check_project_discovery_and_graph_inputs(
    root: &Path,
    cache: &Path,
    versions: &ScannerVersions,
) {
    let dart = TestRepo::new(root, "dart-coverage");
    dart.write("web/package.json", r#"{"name":"web","version":"1.0.0"}"#);
    dart.write("app/pubspec.yaml", "name: example_app\nversion: 1.0.0\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\ndependencies:\n  collection: ^1.19.1\n");
    dart.write("ios/Package.swift", r#"// swift-tools-version:5.7
import PackageDescription
let package = Package(name: "Example", dependencies: [.package(url: "https://github.com/apple/swift-log", exact: "1.6.2")])"#);
    dart.write("ios/Package.resolved", &serde_json::json!({"version":2, "pins":[{"identity":"swift-log","kind":"remoteSourceControl",
        "location":"https://github.com/apple/swift-log","state":{"revision":"a".repeat(40),"version":"1.5.4"}}]}).to_string());
    let terraform = format!("provider \"registry.terraform.io/hashicorp/random\" {{\nversion = \"3.6.0\"\nhashes = [\"zh:{}\"]\n}}", "0".repeat(64));
    dart.write("infra/.terraform.lock.hcl", &terraform);
    dart.write("build/process.lock", "first");
    dart.scan(cache, versions, async |_| {
        dart.write("build/process.lock", "changed");
    })
    .await
    .unwrap();
    let latest = dart.detail().latest_scan.unwrap();
    assert_eq!(latest.project_coverage_complete, Some(false));
    assert!(!latest.coverage_warnings.is_empty());
    let coverage = Database::new(dart.database.clone())
        .unwrap()
        .repo_project_coverage(dart.repo.id, latest.id)
        .unwrap()
        .unwrap();
    assert!(coverage
        .targets
        .iter()
        .any(|target| target.project_path == "app/pubspec.yaml"
            && target.status == DependencyCoverageStatus::TargetListUnknown));

    assert!(coverage
        .targets
        .iter()
        .any(|target| target.project_path == "ios/Package.swift"
            && target.status == DependencyCoverageStatus::TargetListUnknown));
    assert!(dart
        .detail()
        .packages
        .iter()
        .any(|package| package.name == "swift-log" && package.version.as_deref() == Some("1.5.4")));

    assert!(coverage
        .targets
        .iter()
        .any(|target| target.project_path == "infra/.terraform.lock.hcl"
            && target.status == DependencyCoverageStatus::TargetListUnknown));

    let changing = TestRepo::new(root, "changed-terraform-lock");
    changing.write("package.json", r#"{"name":"web","version":"1.0.0"}"#);
    changing.write(".terraform.lock.hcl", "# no providers yet\n");
    changing.scan(cache, versions, async |_| {}).await.unwrap();
    let baseline = changing.detail();
    let error = changing
        .scan(cache, versions, async |_| {
            changing.write(".terraform.lock.hcl", &terraform);
        })
        .await
        .unwrap_err();
    assert_preserved(
        &changing,
        &baseline,
        error,
        "Dependency inputs or Syft settings changed",
    );
    changing.scan(cache, versions, async |_| {}).await.unwrap();
    let current = changing.detail();
    assert!(current
        .packages
        .iter()
        .any(|package| package.name.contains("random")
            && package.version.as_deref() == Some("3.6.0")));
    assert_eq!(
        current.latest_scan.unwrap().project_coverage_complete,
        Some(false)
    );

    let gradle = TestRepo::new(root, "gradle-build-inputs");
    let build = "plugins { java }\ndependencies { implementation(\"test.fixture:component:${providers.gradleProperty(\"componentVersion\").get()}\") }\n";
    let properties = "componentVersion=1.0.0\n";
    gradle.write("build.gradle.kts", build);
    gradle.write("gradle.properties", properties);
    let graph = scanner::build_graph::BuildGraph::parse(&serde_json::json!({
        "version": 1, "revision": "a".repeat(40),
        "inputs": {
            "build.gradle.kts": crate::core::hashing::sha256_hex(build.as_bytes()),
            "gradle.properties": crate::core::hashing::sha256_hex(properties.as_bytes())
        },
        "expectedTargets": [{"project":"build.gradle.kts", "ecosystem":"Gradle", "targets":["runtimeClasspath"]}],
        "targets": [{"project":"build.gradle.kts", "ecosystem":"Gradle", "target":"runtimeClasspath",
            "roots":["component"], "packages":[{"id":"component","purl":"pkg:maven/test.fixture/component@1.0.0","dependencies":[]}]}]
    }).to_string()).unwrap();
    let scan = scanner::scan_repository_with_build_graph(
        &gradle.path,
        RepoSourceType::Local,
        Some(cache),
        Some(graph),
        |_| {},
    )
    .await
    .unwrap();
    assert!(scan
        .packages
        .iter()
        .any(|package| package.package_url.as_deref()
            == Some("pkg:maven/test.fixture/component@1.0.0")));
    let evidence = scan.evidence.unwrap();
    assert_eq!(
        evidence.project_coverage.as_ref().unwrap().verified_targets,
        1
    );
    assert!(evidence.coverage_warnings.is_empty());
    evidence.verify_source(&gradle.path).await.unwrap();
    gradle.write("gradle.properties", "componentVersion=2.0.0\n");
    let error = evidence.verify_source(&gradle.path).await.unwrap_err();
    assert!(error
        .to_string()
        .contains("Dependency inputs or Syft settings changed"));
}

async fn check_imported_finding_provenance(root: &Path, cache: &Path, versions: &ScannerVersions) {
    use crate::core::hashing::sha256_hex;
    let repo = TestRepo::new(root, "imported-runtime");
    let yarn = ("yarn@1.22.22", "yarn.lock", "# yarn lockfile v1\n");
    let npm = (
        "npm@10.9.8",
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{"name":"example","version":"1.0.0"}}}"#,
    );
    let db = Database::new(repo.database.clone()).unwrap();
    let scan_import = async |(manager, lock_name, lock): (&str, &str, &str), purl: &str| {
        let manifest = serde_json::json!({"name":"example","version":"1.0.0","packageManager":manager,"scripts":{"build":"node build.mjs"}}).to_string();
        let config = serde_json::json!({"packaged":purl}).to_string();
        repo.write("package.json", &manifest);
        repo.write("build-config.json", &config);
        repo.write(lock_name, lock);
        let graph = scanner::build_graph::BuildGraph::parse(&serde_json::json!({
            "version":1, "revision":"a".repeat(40), "inputs":{
                "package.json":sha256_hex(manifest.as_bytes()),
                "build-config.json":sha256_hex(config.as_bytes()),
                (lock_name):sha256_hex(lock.as_bytes())},
            "targets":[{"project":"package.json","ecosystem":"JavaScript","target":"Runtime",
                "roots":["package"],"packages":[{"id":"package","purl":purl,"dependencies":[]}]}]
        }).to_string()).unwrap();
        let prepared = prepare_local_scan_root(repo.path.clone()).await.unwrap();
        let run = db.insert_scan_start(repo.repo.id, versions).unwrap();
        let output = scanner::scan_repository_with_build_graph(
            &repo.path,
            RepoSourceType::Local,
            Some(cache),
            Some(graph),
            |_| {},
        )
        .await
        .unwrap();
        persist_prepared_scan(db.clone(), repo.repo.clone(), run, prepared, output)
            .await
            .unwrap()
            .0
    };
    let baseline = scan_import(yarn, "pkg:npm/lodash@4.17.20").await;
    assert!(baseline.new_findings >= 4);
    for _ in 0..2 {
        let static_scan = repo.scan(cache, versions, async |_| {}).await.unwrap();
        assert_eq!(static_scan.resolved_findings, 0);
        assert_eq!(
            open_fingerprints(&repo.detail()).len(),
            baseline.new_findings as usize
        );
    }
    assert_eq!(
        scan_import(npm, "pkg:npm/is-number@7.0.0")
            .await
            .resolved_findings,
        0
    );
    assert_eq!(
        open_fingerprints(&repo.detail()).len(),
        baseline.new_findings as usize
    );
    assert_eq!(
        scan_import(yarn, "pkg:npm/is-number@7.0.0")
            .await
            .resolved_findings,
        baseline.new_findings
    );

    let repo = TestRepo::new(root, "imported-nuget");
    let project = r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
        <ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.3]" /></ItemGroup></Project>"#;
    repo.write("App.csproj", project);
    let graph = scanner::build_graph::BuildGraph::parse(&serde_json::json!({
        "version":1, "revision":"a".repeat(40),"inputs":{"App.csproj":sha256_hex(project.as_bytes())},
        "targets":[{"project":"App.csproj","ecosystem":"NuGet","target":"net8.0",
            "roots":["json"],"packages":[{"id":"json","purl":"pkg:nuget/Newtonsoft.Json@12.0.3","dependencies":[]}]}]
    }).to_string()).unwrap();
    let output = scanner::scan_repository_with_build_graph(
        &repo.path,
        RepoSourceType::Local,
        Some(cache),
        Some(graph),
        |_| {},
    )
    .await
    .unwrap();
    let evidence = output.evidence.unwrap();
    assert!(evidence.default_scope && evidence.coverage_warnings.is_empty());
    assert!(evidence.project_coverage.unwrap().is_complete());
    assert_eq!(
        evidence.nuget_projects[0].declarations[0]
            .resolved_version
            .as_deref(),
        Some("12.0.3")
    );
    let report = evidence.nuget_advisories.unwrap();
    assert!(report
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.projects)
        .any(|reference| reference.finding_fingerprint.is_some()
            && reference.resolution_path.as_deref() == Some("Imported build graph")));
}

async fn check_shrinkwrap_inventory(root: &Path, cache: &Path) {
    let repo = TestRepo::new(root, "npm-shrinkwrap");
    let current = |value: &str| {
        value
            .replace("lodash", "is-number")
            .replace("VERSION", "7.0.0")
    };
    repo.write("package.json", &current(LODASH_MANIFEST));
    repo.write("npm-shrinkwrap.json", &current(NPM_LOCK));
    for shadowed in [false, true] {
        if shadowed {
            repo.write("package-lock.json", &NPM_LOCK.replace("VERSION", "4.17.20"));
        }
        let output = scanner::scan_repository(&repo.path, RepoSourceType::Local, Some(cache))
            .await
            .unwrap();
        assert!(output.evidence.unwrap().default_scope);
        assert!(output
            .packages
            .iter()
            .any(|package| package.name == "is-number"
                && package.version.as_deref() == Some("7.0.0")));
        assert!(!output
            .packages
            .iter()
            .any(|package| package.name == "lodash"));
        assert!(!output
            .findings
            .iter()
            .any(|finding| finding.package_name == "lodash"));
    }
    repo.write(
        "sibling/package.json",
        &LODASH_MANIFEST.replace("VERSION", "4.17.20"),
    );
    repo.write(
        "sibling/package-lock.json",
        &NPM_LOCK.replace("VERSION", "4.17.20"),
    );
    repo.write("npm-shrinkwrap.json", "{");
    let output = scanner::scan_repository(&repo.path, RepoSourceType::Local, Some(cache))
        .await
        .unwrap();
    assert!(!output.evidence.unwrap().default_scope);
    assert!(!output
        .packages
        .iter()
        .any(|package| package.name == "is-number"));
    let matches: Vec<_> = output
        .findings
        .iter()
        .filter(|finding| finding.package_name == "lodash")
        .collect();
    assert!(matches.len() >= 4);
    assert!(matches
        .iter()
        .all(|finding| finding.match_evidence.as_ref().is_some_and(|e| e
            .relative_path
            .as_deref()
            == Some("sibling/package-lock.json")
            && !e.requires_review())));
}
