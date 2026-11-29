use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::models::{
    RepoDetail, RepoFindingState, ReviewFilters, ReviewQuery, ScanRunStatus,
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
        .execute_batch("ALTER TABLE scan_runs DROP COLUMN scan_scope; PRAGMA user_version = 10;")
        .unwrap();

    npm.write(manifest, &LODASH_MANIFEST.replace("VERSION", "4.17.21"));
    fs::write(&config, "exclude: ['./apps/??/**']\n").unwrap();
    let error = npm.scan(&cache, &versions, async |_| {}).await.unwrap_err();
    assert_preserved(&npm, &baseline, error, "Incomplete npm inventory");

    fs::write(&config, "exclude: ['./apps/?/**']\n").unwrap();
    let report = scanner::scan_repository(&npm.path, Some(&cache))
        .await
        .unwrap();
    assert!(report.findings.is_empty());
    let error = npm.scan(&cache, &versions, async |_| {}).await.unwrap_err();
    assert_preserved(&npm, &baseline, error, "scan scope changed");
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
        &baseline,
        error,
        "Dependency inputs or Syft settings changed",
    );

    let missing_database = root.join("scanner-error/grype/db");
    let error = npm
        .scan(&missing_database, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&npm, &baseline, error, "grype failed");

    fs::write(&config, "exclude: ['./README.md']\n").unwrap();
    let narrowed = npm.scan(&cache, &versions, async |_| {}).await.unwrap();
    assert_eq!(narrowed.resolved_findings, 0);
    assert_eq!(
        open_fingerprints(&npm.detail()),
        open_fingerprints(&baseline)
    );
    fs::remove_file(config).unwrap();

    write_npm("4.17.21");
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
    cargo.write("Cargo.lock", "[[package]]\nname =\n");
    let error = cargo
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&cargo, &baseline, error, "Cargo.lock");
    cargo.write("Cargo.lock", "version = 4\n");
    let error = cargo
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&cargo, &baseline, error, "Cargo.toml");

    let python = TestRepo::new(root, "python");
    python.write("legacy/requirements.txt", "requests==2.19.1\n");
    python.write("current/requirements.txt", "requests==2.32.5\n");
    python.scan(&cache, &versions, async |_| {}).await.unwrap();
    let baseline = python.detail();
    assert!(!open_fingerprints(&baseline).is_empty());
    python.write("legacy/requirements.txt", "requests>=2.19.1\n");
    let error = python
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&python, &baseline, error, "legacy/requirements.txt");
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
    let error = linked
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&linked, &baseline, error, "Incomplete npm inventory");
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
    assert_preserved(&linked, &baseline, error, "inside the scan source");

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
    let error = pnpm
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&pnpm, &baseline, error, "pnpm-lock.yaml");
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
    let error = dotnet
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&dotnet, &baseline, error, "scan scope changed");

    dotnet.write("Example.csproj", r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[13.0.3]" /></ItemGroup></Project>"#);
    dotnet.write("obj/project.assets.json", &resolution.to_string());
    let error = dotnet
        .scan(&cache, &versions, async |_| {})
        .await
        .unwrap_err();
    assert_preserved(&dotnet, &baseline, error, "scan scope changed");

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
