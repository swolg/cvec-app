use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::Value;

use super::nuget_coverage::{EvaluatedNugetProject, ResolvedNugetVersion};
use super::nuget_version::{
    evaluate_declared_against_advisory, meets_literal_requirement, parse_nuget_requirement,
    AdvisoryEvaluation, NugetVersion, VersionOverlap,
};
use crate::core::models::{
    FindingMatchKind, NormalizedFinding, NugetAdvisoryMatch, NugetAdvisoryProjectRef,
    NugetAdvisoryReport, NugetDeclaration, NugetDeclarationStatus, NugetProject,
    NugetReferenceStatus, NugetVersionOverlap, Severity,
};

const MAX_REPORTED_ADVISORIES: usize = 500;
const MAX_PROJECT_REFS_PER_ADVISORY: usize = 100;
const MAX_TITLE_CHARS: usize = 400;
const SQLITE_BATCH_SIZE: usize = 200;
const CLI_BATCH_SIZE: usize = 40;
const CLI_SEARCH_TIMEOUT: Duration = Duration::from_secs(30);
const CLI_SEARCH_MAX_BYTES: usize = 32 * 1024 * 1024;
const LOCAL_DB_UNAVAILABLE_MESSAGE: &str =
    "Local Grype vulnerability database could not be read for declared NuGet checks.";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocalNugetAdvisoryRange {
    pub(super) version_type: Option<String>,
    pub(super) constraint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalNugetAdvisory {
    pub(super) advisory_id: String,
    pub(super) package_name: String,
    pub(super) severity: Severity,
    pub(super) title: Option<String>,
    pub(super) source_url: Option<String>,
    pub(super) ranges: Vec<LocalNugetAdvisoryRange>,
    pub(super) unaffected_ranges: Vec<LocalNugetAdvisoryRange>,
    pub(super) fix_versions: Vec<String>,
}

pub(super) trait NugetAdvisoryCatalog {
    fn lookup(
        &self,
        package_names: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, Vec<LocalNugetAdvisory>>, String>;
}

pub(super) struct GrypeLocalAdvisoryCatalog<'a> {
    cache_dir: Option<&'a Path>,
}

impl<'a> GrypeLocalAdvisoryCatalog<'a> {
    pub(super) fn new(cache_dir: Option<&'a Path>) -> Self {
        Self { cache_dir }
    }
}

impl NugetAdvisoryCatalog for GrypeLocalAdvisoryCatalog<'_> {
    fn lookup(
        &self,
        package_names: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, Vec<LocalNugetAdvisory>>, String> {
        if package_names.is_empty() {
            return Ok(BTreeMap::new());
        }
        if let Some(cache_dir) = self.cache_dir {
            let db_path = cache_dir.join("6/vulnerability.db");
            if let Ok(results) = lookup_sqlite_v6(&db_path, package_names) {
                return Ok(results);
            }
        }
        lookup_grype_cli(self.cache_dir, package_names)
            .map_err(|_| LOCAL_DB_UNAVAILABLE_MESSAGE.to_owned())
    }
}

#[derive(Default)]
struct RawAdvisoryAccumulator {
    advisory_id: String,
    package_name: String,
    severity: Option<Severity>,
    title: Option<String>,
    source_url: Option<String>,
    ranges: BTreeSet<LocalNugetAdvisoryRange>,
    unaffected_ranges: BTreeSet<LocalNugetAdvisoryRange>,
    fix_versions: BTreeSet<String>,
}

impl RawAdvisoryAccumulator {
    fn merge_metadata(
        &mut self,
        advisory_id: &str,
        package_name: &str,
        severity: Severity,
        title: Option<String>,
        source_url: Option<String>,
    ) {
        if self.advisory_id.is_empty() {
            self.advisory_id = advisory_id.to_owned();
        }
        if self.package_name.is_empty() {
            self.package_name = package_name.to_owned();
        }
        self.severity = Some(match self.severity {
            Some(existing) => existing.max(severity),
            None => severity,
        });
        if self.title.is_none() {
            self.title = title;
        }
        if self.source_url.is_none() {
            self.source_url = source_url;
        }
    }

    fn into_advisory(self) -> LocalNugetAdvisory {
        LocalNugetAdvisory {
            advisory_id: self.advisory_id,
            package_name: self.package_name,
            severity: self.severity.unwrap_or(Severity::Unknown),
            title: self.title,
            source_url: self.source_url,
            ranges: self.ranges.into_iter().collect(),
            unaffected_ranges: self.unaffected_ranges.into_iter().collect(),
            fix_versions: self.fix_versions.into_iter().collect(),
        }
    }
}

#[derive(Deserialize)]
struct GrypePackageBlob {
    #[serde(default)]
    ranges: Vec<GrypeRangeEntry>,
}

#[derive(Deserialize)]
struct GrypeRangeEntry {
    version: Option<GrypeRangeVersion>,
    fix: Option<GrypeRangeFix>,
}

#[derive(Deserialize)]
struct GrypeRangeVersion {
    #[serde(rename = "type")]
    kind: Option<String>,
    constraint: Option<String>,
}

#[derive(Deserialize)]
struct GrypeRangeFix {
    version: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
struct GrypeVulnerabilityBlob {
    description: Option<String>,
    #[serde(default)]
    refs: Vec<GrypeRef>,
    #[serde(default)]
    severities: Vec<GrypeSeverityEntry>,
    severity: Option<String>,
}

#[derive(Deserialize)]
struct GrypeRef {
    url: Option<String>,
}

#[derive(Deserialize)]
struct GrypeSeverityEntry {
    scheme: Option<String>,
    value: Option<Value>,
}

fn lookup_sqlite_v6(
    db_path: &Path,
    package_names: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<LocalNugetAdvisory>>, ()> {
    if !db_path.is_file() {
        return Err(());
    }
    let connection = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ())?;
    let _ = connection.busy_timeout(Duration::from_secs(2));
    let model: i64 = connection
        .query_row("SELECT model FROM db_metadata LIMIT 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| ())?;
    if model != 6 {
        return Err(());
    }

    let names: Vec<&str> = package_names.iter().map(String::as_str).collect();
    let mut merged: BTreeMap<(String, String), RawAdvisoryAccumulator> = BTreeMap::new();

    for chunk in names.chunks(SQLITE_BATCH_SIZE) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT p.name, v.name, vb.value, ab.value
             FROM packages p
             JOIN affected_package_handles a ON a.package_id = p.id
             JOIN vulnerability_handles v ON v.id = a.vulnerability_id
             LEFT JOIN blobs vb ON vb.id = v.blob_id
             LEFT JOIN blobs ab ON ab.id = a.blob_id
             WHERE p.ecosystem = 'dotnet' COLLATE NOCASE
               AND p.name COLLATE NOCASE IN ({placeholders})
               AND a.operating_system_id IS NULL
               AND lower(COALESCE(v.status, '')) != 'rejected'
               AND v.withdrawn_date IS NULL"
        );
        let mut stmt = connection.prepare(&sql).map_err(|_| ())?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(|_| ())?;
        for row in rows {
            let (pkg_name, vuln_id, vuln_blob, pkg_blob) = row.map_err(|_| ())?;
            let pkg_key = pkg_name.to_ascii_lowercase();
            let vuln_key = vuln_id.to_ascii_lowercase();
            let (severity, title, source_url) = vuln_blob
                .as_deref()
                .and_then(|raw| serde_json::from_str::<GrypeVulnerabilityBlob>(raw).ok())
                .map(extract_vulnerability_metadata)
                .unwrap_or((Severity::Unknown, None, None));
            let acc = merged.entry((pkg_key, vuln_key)).or_default();
            acc.merge_metadata(&vuln_id, &pkg_name, severity, title, source_url);
            if let Some(blob) = pkg_blob
                .as_deref()
                .and_then(|raw| serde_json::from_str::<GrypePackageBlob>(raw).ok())
            {
                append_package_ranges(&blob, &mut acc.ranges, Some(&mut acc.fix_versions));
            }
        }

        let unaffected_sql = format!(
            "SELECT p.name, v.name, ub.value
             FROM packages p
             JOIN unaffected_package_handles u ON u.package_id = p.id
             JOIN vulnerability_handles v ON v.id = u.vulnerability_id
             LEFT JOIN blobs ub ON ub.id = u.blob_id
             WHERE p.ecosystem = 'dotnet' COLLATE NOCASE
               AND p.name COLLATE NOCASE IN ({placeholders})
               AND u.operating_system_id IS NULL
               AND lower(COALESCE(v.status, '')) != 'rejected'
               AND v.withdrawn_date IS NULL"
        );
        if let Ok(mut u_stmt) = connection.prepare(&unaffected_sql) {
            if let Ok(u_rows) = u_stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            }) {
                for row in u_rows.flatten() {
                    let (pkg_name, vuln_id, blob_raw) = row;
                    let key = (pkg_name.to_ascii_lowercase(), vuln_id.to_ascii_lowercase());
                    if let Some(acc) = merged.get_mut(&key) {
                        if let Some(blob) = blob_raw
                            .as_deref()
                            .and_then(|raw| serde_json::from_str::<GrypePackageBlob>(raw).ok())
                        {
                            append_package_ranges(&blob, &mut acc.unaffected_ranges, None);
                        }
                    }
                }
            }
        }
    }

    Ok(group_by_package(merged))
}

#[derive(Deserialize)]
struct GrypeSearchItem {
    vulnerability: GrypeSearchVulnerability,
    #[serde(default)]
    packages: Vec<GrypeSearchPackage>,
}

#[derive(Deserialize)]
struct GrypeSearchVulnerability {
    id: String,
    description: Option<String>,
    #[serde(default)]
    refs: Vec<GrypeRef>,
    #[serde(default)]
    severities: Vec<GrypeSeverityEntry>,
    severity: Option<String>,
    status: Option<String>,
    withdrawn_date: Option<String>,
}

#[derive(Deserialize)]
struct GrypeSearchPackage {
    package: GrypeSearchPackageInfo,
    detail: Option<GrypePackageBlob>,
}

#[derive(Deserialize)]
struct GrypeSearchPackageInfo {
    name: String,
    ecosystem: Option<String>,
}

fn lookup_grype_cli(
    cache_dir: Option<&Path>,
    package_names: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<LocalNugetAdvisory>>, ()> {
    let names: Vec<&str> = package_names.iter().map(String::as_str).collect();
    let mut merged: BTreeMap<(String, String), RawAdvisoryAccumulator> = BTreeMap::new();
    for chunk in names.chunks(CLI_BATCH_SIZE) {
        let mut command = super::command_for("grype", cache_dir).map_err(|_| ())?;
        command
            .args([
                "db",
                "search",
                "--ecosystem",
                "nuget",
                "--limit",
                "0",
                "-o",
                "json",
            ])
            .env("GRYPE_DB_AUTO_UPDATE", "false")
            .env("GRYPE_DB_VALIDATE_AGE", "false");
        for name in chunk {
            command.arg(format!("--pkg={name}"));
        }
        let output = crate::core::process::output_sync(
            &mut command,
            CLI_SEARCH_TIMEOUT,
            CLI_SEARCH_MAX_BYTES,
        )
        .map_err(|_| ())?;
        if !output.status.success() {
            return Err(());
        }
        let trimmed = output
            .stdout
            .iter()
            .position(|byte| !byte.is_ascii_whitespace());
        if trimmed.is_none() {
            continue;
        }
        let items: Vec<GrypeSearchItem> = serde_json::from_slice(&output.stdout).map_err(|_| ())?;
        for item in items {
            let vuln = item.vulnerability;
            if vuln
                .status
                .as_deref()
                .is_some_and(|status| status.eq_ignore_ascii_case("rejected"))
                || vuln
                    .withdrawn_date
                    .as_deref()
                    .is_some_and(|date| !date.trim().is_empty())
            {
                continue;
            }
            let (severity, title, source_url) =
                extract_vulnerability_metadata(GrypeVulnerabilityBlob {
                    description: vuln.description,
                    refs: vuln.refs,
                    severities: vuln.severities,
                    severity: vuln.severity,
                });
            for pkg in item.packages {
                if !pkg.package.ecosystem.as_deref().is_none_or(|eco| {
                    eco.eq_ignore_ascii_case("dotnet") || eco.eq_ignore_ascii_case("nuget")
                }) {
                    continue;
                }
                let pkg_key = pkg.package.name.to_ascii_lowercase();
                if !package_names.contains(&pkg_key) {
                    continue;
                }
                let vuln_key = vuln.id.to_ascii_lowercase();
                let acc = merged.entry((pkg_key, vuln_key)).or_default();
                acc.merge_metadata(
                    &vuln.id,
                    &pkg.package.name,
                    severity,
                    title.clone(),
                    source_url.clone(),
                );
                if let Some(detail) = pkg.detail {
                    append_package_ranges(&detail, &mut acc.ranges, Some(&mut acc.fix_versions));
                }
            }
        }
    }
    Ok(group_by_package(merged))
}

fn group_by_package(
    merged: BTreeMap<(String, String), RawAdvisoryAccumulator>,
) -> BTreeMap<String, Vec<LocalNugetAdvisory>> {
    let mut by_package: BTreeMap<String, Vec<LocalNugetAdvisory>> = BTreeMap::new();
    for ((pkg_key, _), acc) in merged {
        by_package
            .entry(pkg_key)
            .or_default()
            .push(acc.into_advisory());
    }
    by_package
}

fn append_package_ranges(
    blob: &GrypePackageBlob,
    target: &mut BTreeSet<LocalNugetAdvisoryRange>,
    mut fix_versions: Option<&mut BTreeSet<String>>,
) {
    for entry in &blob.ranges {
        if let Some(version) = &entry.version {
            let constraint = version
                .constraint
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            target.insert(LocalNugetAdvisoryRange {
                version_type: version
                    .kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned),
                constraint: constraint.to_owned(),
            });
        }
        if let (Some(fixes), Some(fix)) = (fix_versions.as_deref_mut(), &entry.fix) {
            let state_ok = fix
                .state
                .as_deref()
                .is_none_or(|state| state.eq_ignore_ascii_case("fixed"));
            if state_ok {
                if let Some(version) = fix
                    .version
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    fixes.insert(version.to_owned());
                }
            }
        }
    }
}

fn extract_vulnerability_metadata(
    blob: GrypeVulnerabilityBlob,
) -> (Severity, Option<String>, Option<String>) {
    let severity = extract_severity(blob.severity.as_deref(), &blob.severities);
    let title = blob
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|text| truncate_chars(text, MAX_TITLE_CHARS));
    let source_url = select_source_url(&blob.refs);
    (severity, title, source_url)
}

fn extract_severity(top_level: Option<&str>, entries: &[GrypeSeverityEntry]) -> Severity {
    if let Some(parsed) = top_level.and_then(parse_severity_label) {
        return parsed;
    }
    for entry in entries {
        if entry
            .scheme
            .as_deref()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("CHML"))
        {
            if let Some(parsed) = entry
                .value
                .as_ref()
                .and_then(Value::as_str)
                .and_then(parse_severity_label)
            {
                return parsed;
            }
        }
    }
    let mut best_score: Option<f64> = None;
    for entry in entries {
        if entry
            .scheme
            .as_deref()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("CVSS"))
        {
            let score = entry.value.as_ref().and_then(|value| {
                value
                    .pointer("/metrics/baseScore")
                    .or_else(|| value.get("baseScore"))
                    .and_then(Value::as_f64)
            });
            if let Some(score) = score {
                best_score = Some(best_score.map_or(score, |current| current.max(score)));
            }
        }
    }
    match best_score {
        Some(score) if score >= 9.0 => Severity::Critical,
        Some(score) if score >= 7.0 => Severity::High,
        Some(score) if score >= 4.0 => Severity::Medium,
        Some(score) if score > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}

fn parse_severity_label(raw: &str) -> Option<Severity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" | "moderate" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "negligible" => Some(Severity::Negligible),
        _ => None,
    }
}

fn select_source_url(refs: &[GrypeRef]) -> Option<String> {
    let urls: Vec<&str> = refs
        .iter()
        .filter_map(|item| item.url.as_deref().map(str::trim))
        .filter(|url| url.starts_with("https://") && url.len() <= 512)
        .collect();
    urls.iter()
        .find(|url| {
            url.starts_with("https://github.com/advisories/")
                || url.starts_with("https://nvd.nist.gov/vuln/detail/")
        })
        .or_else(|| urls.first())
        .map(|url| (*url).to_owned())
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn is_nuget_finding(finding: &NormalizedFinding) -> bool {
    finding.package_type.as_deref().is_some_and(|kind| {
        kind.eq_ignore_ascii_case("dotnet") || kind.eq_ignore_ascii_case("nuget")
    }) || finding
        .package_url
        .as_deref()
        .is_some_and(|purl| purl.to_ascii_lowercase().starts_with("pkg:nuget/"))
}

fn is_confirmed_nuget_finding(finding: &NormalizedFinding) -> bool {
    is_nuget_finding(finding)
        && finding.match_evidence.as_ref().is_some_and(|evidence| {
            !evidence.requires_review()
                && matches!(
                    evidence.kind,
                    FindingMatchKind::PackageVersion | FindingMatchKind::Upstream
                )
        })
}

fn nuget_versions_equal(left: &str, right: &str) -> bool {
    match (NugetVersion::parse(left), NugetVersion::parse(right)) {
        (Some(a), Some(b)) => a == b,
        _ => left.trim().eq_ignore_ascii_case(right.trim()),
    }
}

#[derive(Default)]
struct GroupAccumulator {
    advisory_id: String,
    package_name: String,
    severity: Option<Severity>,
    title: Option<String>,
    source_url: Option<String>,
    affected_ranges: BTreeSet<String>,
    fix_versions: BTreeSet<String>,
    projects: Vec<NugetAdvisoryProjectRef>,
}

impl GroupAccumulator {
    fn seed_from_local(&mut self, advisory: &LocalNugetAdvisory, preferred_package: &str) {
        if self.advisory_id.is_empty() {
            self.advisory_id = advisory.advisory_id.clone();
        }
        if self.package_name.is_empty() {
            self.package_name = if preferred_package.is_empty() {
                advisory.package_name.clone()
            } else {
                preferred_package.to_owned()
            };
        }
        self.severity = Some(match self.severity {
            Some(existing) => existing.max(advisory.severity),
            None => advisory.severity,
        });
        if self.title.is_none() {
            self.title = advisory.title.clone();
        }
        if self.source_url.is_none() {
            self.source_url = advisory.source_url.clone();
        }
        for range in &advisory.ranges {
            if !range.constraint.is_empty() {
                self.affected_ranges.insert(range.constraint.clone());
            }
        }
        for fix in &advisory.fix_versions {
            self.fix_versions.insert(fix.clone());
        }
    }

    fn seed_from_finding(&mut self, finding: &NormalizedFinding) {
        if self.advisory_id.is_empty() {
            self.advisory_id = finding.advisory_id.clone();
        }
        if self.package_name.is_empty() {
            self.package_name = finding.package_name.clone();
        }
        self.severity = Some(match self.severity {
            Some(existing) => existing.max(finding.severity),
            None => finding.severity,
        });
        if self.title.is_none() {
            self.title = finding
                .title
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|text| truncate_chars(text, MAX_TITLE_CHARS));
        }
        if self.source_url.is_none() {
            self.source_url = finding.source_url.clone();
        }
        if let Some(fix) = &finding.fix_version {
            if !fix.trim().is_empty() {
                self.fix_versions.insert(fix.trim().to_owned());
            }
        }
    }
}

type DeclarationIdentity = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
);

struct DeclarationEnrichment {
    resolved_version: Option<String>,
    status: NugetDeclarationStatus,
    unevaluated_reason: Option<String>,
}

fn declaration_identity(project_path: &str, declaration: &NugetDeclaration) -> DeclarationIdentity {
    (
        project_path.to_owned(),
        declaration.name.clone(),
        declaration.requirement.clone(),
        declaration.requirement_path.clone(),
        declaration.target_framework.clone(),
        declaration.conditional,
    )
}

pub(super) fn assess_nuget_projects(
    evaluated: &[EvaluatedNugetProject],
    reported_projects: &mut [NugetProject],
    confirmed_findings: &[NormalizedFinding],
    catalog: &dyn NugetAdvisoryCatalog,
    projects_truncated: bool,
) -> Option<NugetAdvisoryReport> {
    if evaluated.is_empty() {
        return None;
    }

    let total_projects = evaluated.len() as u32;
    let resolved_projects = evaluated
        .iter()
        .filter(|entry| entry.project.resolution_path.is_some())
        .count() as u32;
    let declaration_only_projects = total_projects.saturating_sub(resolved_projects);

    let mut packages_to_lookup = BTreeSet::new();
    let mut has_declaration_checks = false;
    for entry in evaluated {
        for declaration in entry
            .project
            .declarations
            .iter()
            .filter(|decl| entry.needs_declaration_check(decl))
        {
            has_declaration_checks = true;
            packages_to_lookup.insert(declaration.name.to_ascii_lowercase());
        }
    }
    for finding in confirmed_findings
        .iter()
        .filter(|item| is_confirmed_nuget_finding(item))
    {
        packages_to_lookup.insert(finding.package_name.to_ascii_lowercase());
    }

    let (advisory_check_available, advisory_check_error, advisories_by_pkg) =
        if packages_to_lookup.is_empty() {
            (true, None, BTreeMap::new())
        } else {
            match catalog.lookup(&packages_to_lookup) {
                Ok(found) => (true, None, found),
                Err(error) if has_declaration_checks => (false, Some(error), BTreeMap::new()),
                Err(_) => (true, None, BTreeMap::new()),
            }
        };

    let mut groups: BTreeMap<(String, String), GroupAccumulator> = BTreeMap::new();
    let mut enrichments: BTreeMap<DeclarationIdentity, DeclarationEnrichment> = BTreeMap::new();

    // 1. Enrich direct declarations on resolved projects with resolved versions.
    for entry in evaluated {
        for declaration in entry
            .project
            .declarations
            .iter()
            .filter(|decl| !entry.needs_declaration_check(decl))
        {
            let pkg_lower = declaration.name.to_ascii_lowercase();
            let resolved_version = entry
                .resolved_packages
                .get(&pkg_lower)
                .into_iter()
                .flatten()
                .filter(|version| declaration_covers_version(declaration, version))
                .map(|version| version.version.as_str())
                .collect::<BTreeSet<_>>();
            let status = if resolved_version.is_empty() {
                NugetDeclarationStatus::Unevaluated
            } else {
                NugetDeclarationStatus::Resolved
            };
            enrichments.insert(
                declaration_identity(&entry.project.path, declaration),
                DeclarationEnrichment {
                    resolved_version: (!resolved_version.is_empty()).then(|| resolved_version.into_iter().collect::<Vec<_>>().join(", ")),
                    status,
                    unevaluated_reason: (status == NugetDeclarationStatus::Unevaluated).then(|| declaration.unevaluated_reason.clone().unwrap_or_else(|| "The restore inventory could not be attributed to this declaration.".into())),
                },
            );
        }
    }

    // 2. Correlate confirmed NuGet findings to resolved projects.
    for finding in confirmed_findings
        .iter()
        .filter(|item| is_confirmed_nuget_finding(item))
    {
        let Some(finding_version) = finding
            .package_version
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let pkg_lower = finding.package_name.to_ascii_lowercase();
        let adv_lower = finding.advisory_id.to_ascii_lowercase();
        let local_advisory = advisories_by_pkg.get(&pkg_lower).and_then(|items| {
            items
                .iter()
                .find(|item| item.advisory_id.eq_ignore_ascii_case(&finding.advisory_id))
        });

        for entry in evaluated {
            let Some(resolved_versions) = entry.resolved_packages.get(&pkg_lower) else {
                continue;
            };
            let matching_versions: Vec<_> = resolved_versions
                .iter()
                .filter(|version| nuget_versions_equal(&version.version, finding_version))
                .collect();
            if matching_versions.is_empty() {
                continue;
            }
            let direct_declarations: Vec<&NugetDeclaration> = entry
                .project
                .declarations
                .iter()
                .filter(|declaration| declaration.name.eq_ignore_ascii_case(&finding.package_name))
                .collect();

            let group = groups
                .entry((pkg_lower.clone(), adv_lower.clone()))
                .or_default();
            group.seed_from_finding(finding);
            if let Some(local) = local_advisory {
                group.seed_from_local(local, &finding.package_name);
            }

            for resolved_ver in matching_versions {
                let matching_decl = select_matching_declaration(&direct_declarations, resolved_ver);
                group.projects.push(NugetAdvisoryProjectRef {
                    project_path: entry.project.path.clone(),
                    status: NugetReferenceStatus::Confirmed,
                    target_framework: resolved_ver.target_framework.clone(),
                    overlap: None,
                    requirement: matching_decl.and_then(|decl| decl.requirement.clone()),
                    requirement_path: matching_decl.and_then(|decl| decl.requirement_path.clone()),
                    conditional: matching_decl.is_some_and(|decl| decl.conditional),
                    resolved_version: Some(resolved_ver.version.clone()),
                    resolution_path: if resolved_ver.imported {
                        Some(super::build_graph::IMPORTED_SOURCE.into())
                    } else {
                        entry.project.resolution_path.clone()
                    },
                    finding_fingerprint: Some(finding.fingerprint.clone()),
                    unevaluated_reason: None,
                });
            }
        }
    }

    // 3. Evaluate direct NuGet declarations on declaration-only projects.
    let mut checked_declarations: u32 = 0;
    let mut unevaluated_declarations: u32 = 0;
    let mut possible_declarations: BTreeSet<(String, String)> = BTreeSet::new();

    for entry in evaluated {
        for declaration in entry
            .project
            .declarations
            .iter()
            .filter(|decl| entry.needs_declaration_check(decl))
        {
            let key = declaration_identity(&entry.project.path, declaration);
            let pkg_lower = declaration.name.to_ascii_lowercase();
            if !advisory_check_available {
                unevaluated_declarations += 1;
                enrichments.insert(
                    key,
                    DeclarationEnrichment {
                        resolved_version: None,
                        status: NugetDeclarationStatus::Unevaluated,
                        unevaluated_reason: advisory_check_error.clone(),
                    },
                );
                continue;
            }
            let advisories = advisories_by_pkg
                .get(&pkg_lower)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            match parse_nuget_requirement(declaration.requirement.as_deref()) {
                Err(reason) => {
                    let reason = declaration.unevaluated_reason.clone().unwrap_or(reason);
                    unevaluated_declarations += 1;
                    enrichments.insert(
                        key,
                        DeclarationEnrichment {
                            resolved_version: None,
                            status: NugetDeclarationStatus::Unevaluated,
                            unevaluated_reason: Some(reason.clone()),
                        },
                    );
                    for advisory in advisories {
                        let adv_lower = advisory.advisory_id.to_ascii_lowercase();
                        let group = groups.entry((pkg_lower.clone(), adv_lower)).or_default();
                        group.seed_from_local(advisory, &declaration.name);
                        group.projects.push(NugetAdvisoryProjectRef {
                            project_path: entry.project.path.clone(),
                            status: NugetReferenceStatus::Unevaluated,
                            target_framework: declaration.target_framework.clone(),
                            overlap: None,
                            requirement: declaration.requirement.clone(),
                            requirement_path: declaration.requirement_path.clone(),
                            conditional: declaration.conditional,
                            resolved_version: None,
                            resolution_path: None,
                            finding_fingerprint: None,
                            unevaluated_reason: Some(reason.clone()),
                        });
                    }
                }
                Ok(declared_range) => {
                    let mut matched_possible = false;
                    let mut first_unevaluated_reason: Option<String> = None;
                    for advisory in advisories {
                        let affected_pairs: Vec<(Option<&str>, &str)> = advisory
                            .ranges
                            .iter()
                            .map(|range| (range.version_type.as_deref(), range.constraint.as_str()))
                            .collect();
                        let unaffected_pairs: Vec<(Option<&str>, &str)> = advisory
                            .unaffected_ranges
                            .iter()
                            .map(|range| (range.version_type.as_deref(), range.constraint.as_str()))
                            .collect();
                        match evaluate_declared_against_advisory(
                            &declared_range,
                            &affected_pairs,
                            &unaffected_pairs,
                        ) {
                            AdvisoryEvaluation::NoMatch => {}
                            AdvisoryEvaluation::Possible {
                                overlap,
                                unevaluated_note,
                            } => {
                                matched_possible = true;
                                if first_unevaluated_reason.is_none() {
                                    first_unevaluated_reason = unevaluated_note.clone();
                                }
                                possible_declarations
                                    .insert((entry.project.path.clone(), pkg_lower.clone()));
                                let adv_lower = advisory.advisory_id.to_ascii_lowercase();
                                let group =
                                    groups.entry((pkg_lower.clone(), adv_lower)).or_default();
                                group.seed_from_local(advisory, &declaration.name);
                                group.projects.push(NugetAdvisoryProjectRef {
                                    project_path: entry.project.path.clone(),
                                    status: NugetReferenceStatus::Possible,
                                    target_framework: declaration.target_framework.clone(),
                                    overlap: Some(match overlap {
                                        VersionOverlap::AllPermitted => {
                                            NugetVersionOverlap::AllPermitted
                                        }
                                        VersionOverlap::SomePermitted => {
                                            NugetVersionOverlap::SomePermitted
                                        }
                                    }),
                                    requirement: declaration.requirement.clone(),
                                    requirement_path: declaration.requirement_path.clone(),
                                    conditional: declaration.conditional,
                                    resolved_version: None,
                                    resolution_path: None,
                                    finding_fingerprint: None,
                                    unevaluated_reason: unevaluated_note,
                                });
                            }
                            AdvisoryEvaluation::Unevaluated(reason) => {
                                if first_unevaluated_reason.is_none() {
                                    first_unevaluated_reason = Some(reason.clone());
                                }
                                let adv_lower = advisory.advisory_id.to_ascii_lowercase();
                                let group =
                                    groups.entry((pkg_lower.clone(), adv_lower)).or_default();
                                group.seed_from_local(advisory, &declaration.name);
                                group.projects.push(NugetAdvisoryProjectRef {
                                    project_path: entry.project.path.clone(),
                                    status: NugetReferenceStatus::Unevaluated,
                                    target_framework: declaration.target_framework.clone(),
                                    overlap: None,
                                    requirement: declaration.requirement.clone(),
                                    requirement_path: declaration.requirement_path.clone(),
                                    conditional: declaration.conditional,
                                    resolved_version: None,
                                    resolution_path: None,
                                    finding_fingerprint: None,
                                    unevaluated_reason: Some(reason),
                                });
                            }
                        }
                    }
                    if matched_possible {
                        checked_declarations += 1;
                        enrichments.insert(
                            key,
                            DeclarationEnrichment {
                                resolved_version: None,
                                status: NugetDeclarationStatus::PossibleMatch,
                                unevaluated_reason: first_unevaluated_reason,
                            },
                        );
                    } else if let Some(reason) = first_unevaluated_reason {
                        unevaluated_declarations += 1;
                        enrichments.insert(
                            key,
                            DeclarationEnrichment {
                                resolved_version: None,
                                status: NugetDeclarationStatus::Unevaluated,
                                unevaluated_reason: Some(reason),
                            },
                        );
                    } else {
                        checked_declarations += 1;
                        enrichments.insert(
                            key,
                            DeclarationEnrichment {
                                resolved_version: None,
                                status: NugetDeclarationStatus::NoAdvisoryMatch,
                                unevaluated_reason: None,
                            },
                        );
                    }
                }
            }
        }
    }

    // Apply per-declaration enrichments back to reported_projects.
    for project in reported_projects.iter_mut() {
        for declaration in &mut project.declarations {
            let key = declaration_identity(&project.path, declaration);
            if let Some(enrichment) = enrichments.get(&key) {
                declaration.resolved_version = enrichment.resolved_version.clone();
                declaration.evaluation_status = Some(enrichment.status);
                declaration.unevaluated_reason = enrichment.unevaluated_reason.clone();
            }
        }
    }

    // Finalize grouped advisories.
    let mut truncated = projects_truncated;
    let mut advisories: Vec<NugetAdvisoryMatch> = groups
        .into_values()
        .filter(|group| !group.projects.is_empty())
        .map(|mut group| {
            group.projects.sort_by(|left, right| {
                (
                    left.status,
                    left.overlap,
                    &left.project_path,
                    &left.target_framework,
                    &left.resolved_version,
                    &left.requirement,
                    &left.requirement_path,
                    left.conditional,
                )
                    .cmp(&(
                        right.status,
                        right.overlap,
                        &right.project_path,
                        &right.target_framework,
                        &right.resolved_version,
                        &right.requirement,
                        &right.requirement_path,
                        right.conditional,
                    ))
            });
            group.projects.dedup();
            let confirmed_projects: BTreeSet<&str> = group
                .projects
                .iter()
                .filter(|item| item.status == NugetReferenceStatus::Confirmed)
                .map(|item| item.project_path.as_str())
                .collect();
            let possible_projects: BTreeSet<&str> = group
                .projects
                .iter()
                .filter(|item| item.status == NugetReferenceStatus::Possible)
                .map(|item| item.project_path.as_str())
                .collect();
            let unevaluated_projects: BTreeSet<&str> = group
                .projects
                .iter()
                .filter(|item| item.status == NugetReferenceStatus::Unevaluated)
                .map(|item| item.project_path.as_str())
                .collect();
            let confirmed_project_count = confirmed_projects.len() as u32;
            let possible_project_count = possible_projects.len() as u32;
            let unevaluated_project_count = unevaluated_projects.len() as u32;
            let project_references_truncated = limit_project_references(&mut group.projects);
            truncated |= project_references_truncated;
            NugetAdvisoryMatch {
                advisory_id: group.advisory_id,
                package_name: group.package_name,
                severity: group.severity.unwrap_or(Severity::Unknown),
                title: group.title,
                source_url: group.source_url,
                affected_ranges: group.affected_ranges.into_iter().collect(),
                fix_versions: group.fix_versions.into_iter().collect(),
                confirmed_project_count,
                possible_project_count,
                unevaluated_project_count,
                projects: group.projects,
                project_references_truncated,
            }
        })
        .collect();

    advisories.sort_by(|left, right| {
        (
            Reverse(left.possible_project_count > 0),
            Reverse(left.severity),
            Reverse(left.confirmed_project_count > 0),
            left.package_name.to_ascii_lowercase(),
            left.advisory_id.to_ascii_lowercase(),
        )
            .cmp(&(
                Reverse(right.possible_project_count > 0),
                Reverse(right.severity),
                Reverse(right.confirmed_project_count > 0),
                right.package_name.to_ascii_lowercase(),
                right.advisory_id.to_ascii_lowercase(),
            ))
    });

    let confirmed_advisory_count = advisories
        .iter()
        .filter(|item| item.confirmed_project_count > 0)
        .count() as u32;
    let possible_advisory_count = advisories
        .iter()
        .filter(|item| item.possible_project_count > 0)
        .count() as u32;
    if advisories.len() > MAX_REPORTED_ADVISORIES {
        truncated = true;
        advisories.truncate(MAX_REPORTED_ADVISORIES);
    }

    Some(NugetAdvisoryReport {
        advisory_check_available,
        advisory_check_error,
        total_projects,
        resolved_projects,
        declaration_only_projects,
        checked_declarations,
        unevaluated_declarations,
        confirmed_advisory_count,
        possible_advisory_count,
        possible_declaration_count: possible_declarations.len() as u32,
        truncated,
        advisories,
    })
}

fn limit_project_references(projects: &mut Vec<NugetAdvisoryProjectRef>) -> bool {
    if projects.len() <= MAX_PROJECT_REFS_PER_ADVISORY {
        return false;
    }
    let mut groups: Vec<_> = projects
        .chunk_by(|left, right| left.status == right.status)
        .collect();
    // Allocate smaller groups first so their unused share remains available to larger groups.
    groups.sort_by_key(|group| group.len());
    let mut remaining = MAX_PROJECT_REFS_PER_ADVISORY;
    let group_count = groups.len();
    for (index, group) in groups.iter_mut().enumerate() {
        let size = group.len().min(remaining / (group_count - index));
        *group = &group[..size];
        remaining -= size;
    }
    groups.sort_by_key(|group| group[0].status);
    *projects = groups.concat();
    true
}

fn select_matching_declaration<'a>(
    declarations: &[&'a NugetDeclaration],
    resolved_version: &ResolvedNugetVersion,
) -> Option<&'a NugetDeclaration> {
    declarations
        .iter()
        .copied()
        .filter(|declaration| declaration_covers_version(declaration, resolved_version))
        .max_by_key(|declaration| declaration.target_framework.is_some())
}

fn declaration_covers_version(
    declaration: &NugetDeclaration,
    resolved: &ResolvedNugetVersion,
) -> bool {
    let target_matches = match declaration.target_framework.as_deref() {
        Some(target) => resolved
            .target_framework
            .as_deref()
            .is_some_and(|framework| {
                framework
                    .split('/')
                    .next()
                    .is_some_and(|framework| framework.eq_ignore_ascii_case(target))
            }),
        None => !declaration.conditional,
    };
    declaration.unevaluated_reason.is_none()
        && target_matches
        && declaration
            .requirement
            .as_deref()
            .and_then(|requirement| meets_literal_requirement(&resolved.version, requirement))
            != Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::delta::build_fingerprint;
    use crate::core::models::{FindingMatchEvidence, FindingMatchKind};
    use crate::core::scanner::inputs::ScanInputs;
    use crate::core::scanner::nuget_coverage::NugetCoverage;
    use serde_json::json;

    struct FixtureCatalog {
        by_package: BTreeMap<String, Vec<LocalNugetAdvisory>>,
        error: Option<String>,
    }

    impl FixtureCatalog {
        fn with_advisories(advisories: Vec<LocalNugetAdvisory>) -> Self {
            let mut by_package: BTreeMap<String, Vec<LocalNugetAdvisory>> = BTreeMap::new();
            for advisory in advisories {
                by_package
                    .entry(advisory.package_name.to_ascii_lowercase())
                    .or_default()
                    .push(advisory);
            }
            Self {
                by_package,
                error: None,
            }
        }

        fn unavailable(message: &str) -> Self {
            Self {
                by_package: BTreeMap::new(),
                error: Some(message.to_owned()),
            }
        }
    }

    impl NugetAdvisoryCatalog for FixtureCatalog {
        fn lookup(
            &self,
            package_names: &BTreeSet<String>,
        ) -> Result<BTreeMap<String, Vec<LocalNugetAdvisory>>, String> {
            if let Some(error) = &self.error {
                return Err(error.clone());
            }
            Ok(package_names
                .iter()
                .filter_map(|name| {
                    self.by_package
                        .get(name)
                        .map(|items| (name.clone(), items.clone()))
                })
                .collect())
        }
    }

    fn input_list(paths: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "files": paths.iter().map(|path| json!({
                "location": { "path": format!("/{path}") },
                "metadata": { "type": "RegularFile" }
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    fn confirmed_nuget_finding(
        advisory_id: &str,
        package_name: &str,
        version: &str,
        lockfile: &str,
    ) -> NormalizedFinding {
        let purl = format!("pkg:nuget/{package_name}@{version}");
        NormalizedFinding {
            fingerprint: build_fingerprint(
                advisory_id,
                Some("dotnet"),
                Some(&purl),
                package_name,
                Some(version),
            ),
            advisory_id: advisory_id.to_owned(),
            package_name: package_name.to_owned(),
            package_version: Some(version.to_owned()),
            package_type: Some("dotnet".to_owned()),
            severity: Severity::High,
            fix_version: Some("1.2.0".to_owned()),
            title: Some("Fixture vulnerability in Example.Library".to_owned()),
            source_url: Some("https://github.com/advisories/GHSA-example-0001".to_owned()),
            package_url: Some(purl),
            advisory_details: None,
            match_evidence: Some(FindingMatchEvidence {
                kind: FindingMatchKind::PackageVersion,
                relative_path: Some(lockfile.to_owned()),
                bundled_tool: None,
            }),
        }
    }

    #[test]
    fn retains_each_project_status_when_capping_references() {
        let reference = |project_path, status| NugetAdvisoryProjectRef {
            project_path,
            status,
            overlap: None,
            requirement: None,
            requirement_path: None,
            conditional: false,
            target_framework: None,
            resolved_version: None,
            resolution_path: None,
            finding_fingerprint: None,
            unevaluated_reason: None,
        };
        let mut projects: Vec<_> = (0..MAX_PROJECT_REFS_PER_ADVISORY)
            .map(|index| {
                reference(
                    format!("App{index}.csproj"),
                    NugetReferenceStatus::Confirmed,
                )
            })
            .collect();
        projects.push(reference(
            "Worker.csproj".into(),
            NugetReferenceStatus::Possible,
        ));
        projects.push(reference(
            "Tools.csproj".into(),
            NugetReferenceStatus::Unevaluated,
        ));

        assert!(limit_project_references(&mut projects));
        assert_eq!(projects.len(), MAX_PROJECT_REFS_PER_ADVISORY);
        assert_eq!(projects[0].project_path, "App0.csproj");
        assert_eq!(
            projects[MAX_PROJECT_REFS_PER_ADVISORY - 2].status,
            NugetReferenceStatus::Possible
        );
        assert_eq!(
            projects[MAX_PROJECT_REFS_PER_ADVISORY - 1].status,
            NugetReferenceStatus::Unevaluated
        );
        assert!(!limit_project_references(&mut projects));
    }

    #[test]
    fn acceptance_example_groups_confirmed_api_and_possible_worker_then_clears_worker_on_safe_resolve(
    ) {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src/Api")).unwrap();
        std::fs::create_dir_all(root.path().join("tools/Worker")).unwrap();
        std::fs::write(
            root.path().join("Directory.Packages.props"),
            r#"<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <ItemGroup><PackageVersion Include="Example.Library" Version="[1.0.0,2.0.0)" /></ItemGroup>
</Project>"#,
        )
        .unwrap();
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Example.Library" /></ItemGroup>
</Project>"#;
        std::fs::write(root.path().join("src/Api/Api.csproj"), csproj).unwrap();
        std::fs::write(root.path().join("tools/Worker/Worker.csproj"), csproj).unwrap();
        std::fs::write(
            root.path().join("src/Api/packages.lock.json"),
            r#"{"version":1,"dependencies":{"net8.0":{"Example.Library":{"type":"Direct","resolved":"1.1.0"}}}}"#,
        )
        .unwrap();

        let catalog = FixtureCatalog::with_advisories(vec![LocalNugetAdvisory {
            advisory_id: "GHSA-example-0001".into(),
            package_name: "Example.Library".into(),
            severity: Severity::High,
            title: Some("Fixture vulnerability in Example.Library".into()),
            source_url: Some("https://github.com/advisories/GHSA-example-0001".into()),
            ranges: vec![LocalNugetAdvisoryRange {
                version_type: Some("nuget".into()),
                constraint: "[1.0.0,1.2.0)".into(),
            }],
            unaffected_ranges: Vec::new(),
            fix_versions: vec!["1.2.0".into()],
        }]);

        // Scan 1: API resolved to vulnerable 1.1.0, Worker declarations-only.
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&[
                "Directory.Packages.props",
                "src/Api/Api.csproj",
                "src/Api/packages.lock.json",
                "tools/Worker/Worker.csproj",
            ]),
        )
        .unwrap();
        let mut coverage = NugetCoverage::default();
        coverage.record(
            "Example.Library",
            "1.1.0",
            &json!({ "properties": [{
                "name": "syft:location:0:path", "value": "/src/Api/packages.lock.json"
            }]}),
        );
        let mut resolution = coverage.resolve(&inputs, true).unwrap();
        let confirmed = vec![confirmed_nuget_finding(
            "GHSA-example-0001",
            "Example.Library",
            "1.1.0",
            "src/Api/packages.lock.json",
        )];
        let report = assess_nuget_projects(
            &resolution.evaluated_projects,
            &mut resolution.projects,
            &confirmed,
            &catalog,
            resolution.report_truncated,
        )
        .unwrap();

        assert!(report.advisory_check_available);
        assert_eq!(report.total_projects, 2);
        assert_eq!(report.resolved_projects, 1);
        assert_eq!(report.declaration_only_projects, 1);
        assert_eq!(report.checked_declarations, 1);
        assert_eq!(report.unevaluated_declarations, 0);
        assert_eq!(report.confirmed_advisory_count, 1);
        assert_eq!(report.possible_advisory_count, 1);
        assert_eq!(report.possible_declaration_count, 1);
        // Exactly one advisory with both project references, and only 1 confirmed finding.
        assert_eq!(confirmed.len(), 1);
        assert_eq!(report.advisories.len(), 1);
        let advisory = &report.advisories[0];
        assert_eq!(advisory.advisory_id, "GHSA-example-0001");
        assert_eq!(advisory.package_name, "Example.Library");
        assert_eq!(advisory.confirmed_project_count, 1);
        assert_eq!(advisory.possible_project_count, 1);
        assert_eq!(advisory.projects.len(), 2);

        let api = &advisory.projects[0];
        assert_eq!(api.project_path, "src/Api/Api.csproj");
        assert_eq!(api.status, NugetReferenceStatus::Confirmed);
        assert_eq!(api.overlap, None);
        assert_eq!(api.requirement.as_deref(), Some("[1.0.0,2.0.0)"));
        assert_eq!(
            api.requirement_path.as_deref(),
            Some("Directory.Packages.props")
        );
        assert_eq!(api.resolved_version.as_deref(), Some("1.1.0"));
        assert_eq!(
            api.resolution_path.as_deref(),
            Some("src/Api/packages.lock.json")
        );
        assert_eq!(
            api.finding_fingerprint.as_deref(),
            Some(confirmed[0].fingerprint.as_str())
        );

        let worker = &advisory.projects[1];
        assert_eq!(worker.project_path, "tools/Worker/Worker.csproj");
        assert_eq!(worker.status, NugetReferenceStatus::Possible);
        assert_eq!(worker.overlap, Some(NugetVersionOverlap::SomePermitted));
        assert_eq!(worker.requirement.as_deref(), Some("[1.0.0,2.0.0)"));
        assert_eq!(
            worker.requirement_path.as_deref(),
            Some("Directory.Packages.props")
        );
        assert_eq!(worker.resolved_version, None);
        assert_eq!(worker.resolution_path, None);
        assert_eq!(worker.finding_fingerprint, None);

        // Scan 2: Worker resolves safely to 1.3.0; its possible match clears while API remains confirmed.
        std::fs::write(
            root.path().join("tools/Worker/packages.lock.json"),
            r#"{"version":1,"dependencies":{"net8.0":{"Example.Library":{"type":"Direct","resolved":"1.3.0"}}}}"#,
        )
        .unwrap();
        let inputs_after = ScanInputs::capture(
            root.path(),
            &input_list(&[
                "Directory.Packages.props",
                "src/Api/Api.csproj",
                "src/Api/packages.lock.json",
                "tools/Worker/Worker.csproj",
                "tools/Worker/packages.lock.json",
            ]),
        )
        .unwrap();
        coverage.record(
            "Example.Library",
            "1.3.0",
            &json!({ "properties": [{
                "name": "syft:location:0:path", "value": "/tools/Worker/packages.lock.json"
            }]}),
        );
        let mut resolution_after = coverage.resolve(&inputs_after, true).unwrap();
        assert!(resolution_after.warnings.is_empty());
        let report_after = assess_nuget_projects(
            &resolution_after.evaluated_projects,
            &mut resolution_after.projects,
            &confirmed,
            &catalog,
            resolution_after.report_truncated,
        )
        .unwrap();

        assert_eq!(report_after.resolved_projects, 2);
        assert_eq!(report_after.declaration_only_projects, 0);
        assert_eq!(report_after.possible_advisory_count, 0);
        assert_eq!(report_after.confirmed_advisory_count, 1);
        assert_eq!(report_after.advisories.len(), 1);
        assert_eq!(report_after.advisories[0].projects.len(), 1);
        assert_eq!(
            report_after.advisories[0].projects[0].project_path,
            "src/Api/Api.csproj"
        );
        assert_eq!(
            report_after.advisories[0].projects[0].status,
            NugetReferenceStatus::Confirmed
        );
        let worker_project = resolution_after
            .projects
            .iter()
            .find(|project| project.path == "tools/Worker/Worker.csproj")
            .unwrap();
        assert_eq!(
            worker_project.declarations[0].resolved_version.as_deref(),
            Some("1.3.0")
        );
        assert_eq!(
            worker_project.declarations[0].evaluation_status,
            Some(NugetDeclarationStatus::Resolved)
        );
    }

    #[test]
    fn sqlite_v6_lookup_filters_rejected_merges_ranges_and_parses_severities() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("6/vulnerability.db");
        std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE db_metadata (build_timestamp TEXT NOT NULL, model INTEGER NOT NULL, revision INTEGER NOT NULL, addition INTEGER NOT NULL);
            CREATE TABLE blobs (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL);
            CREATE TABLE packages (id INTEGER PRIMARY KEY AUTOINCREMENT, ecosystem TEXT, name TEXT);
            CREATE TABLE vulnerability_handles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, status TEXT NOT NULL, published_date TEXT, modified_date TEXT, withdrawn_date TEXT, provider_id TEXT NOT NULL, blob_id INTEGER);
            CREATE TABLE affected_package_handles (id INTEGER PRIMARY KEY AUTOINCREMENT, vulnerability_id INTEGER NOT NULL, operating_system_id INTEGER, package_id INTEGER, blob_id INTEGER);
            CREATE TABLE unaffected_package_handles (id INTEGER PRIMARY KEY AUTOINCREMENT, vulnerability_id INTEGER NOT NULL, operating_system_id INTEGER, package_id INTEGER, blob_id INTEGER);

            INSERT INTO db_metadata VALUES ('2026-11-11T00:00:00Z', 6, 1, 10);
            INSERT INTO packages (id, ecosystem, name) VALUES (1, 'dotnet', 'Example.Library'), (2, 'dotnet', 'ApacheThrift');

            INSERT INTO blobs (id, value) VALUES
              (1, '{"id":"GHSA-active","description":"Active issue","refs":[{"url":"https://github.com/advisories/GHSA-active"}],"severities":[{"scheme":"CHML","value":"high"}]}'),
              (2, '{"ranges":[{"version":{"type":"nuget","constraint":">=1.0.0,<1.2.0"},"fix":{"version":"1.2.0","state":"fixed"}}]}'),
              (3, '{"ranges":[{"version":{"type":"nuget","constraint":">=2.0.0,<=2.0.4"},"fix":{"version":"2.0.5","state":"fixed"}}]}'),
              (4, '{"id":"GHSA-rejected","description":"Duplicate","severities":[{"scheme":"CHML","value":"critical"}]}'),
              (5, '{"ranges":[{"version":{"type":"nuget","constraint":"<9.0.0"}}]}'),
              (6, '{"id":"CVE-2026-66055","description":"NVD thrift issue","refs":[{"url":"https://nvd.nist.gov/vuln/detail/CVE-2026-66055"}],"severities":[{"scheme":"CVSS","value":{"metrics":{"baseScore":7.5}}}]}'),
              (7, '{"ranges":[{"version":{"constraint":"< 0.25.0"},"fix":{"version":"0.25.0","state":"fixed"}}]}');

            INSERT INTO vulnerability_handles (id, name, status, withdrawn_date, provider_id, blob_id) VALUES
              (1, 'GHSA-active', 'active', NULL, 'github', 1),
              (2, 'GHSA-rejected', 'rejected', '2025-01-01T00:00:00Z', 'github', 4),
              (3, 'CVE-2026-66055', '', NULL, 'nvd', 6);

            INSERT INTO affected_package_handles (vulnerability_id, operating_system_id, package_id, blob_id) VALUES
              (1, NULL, 1, 2),
              (1, NULL, 1, 3),
              (2, NULL, 1, 5),
              (3, NULL, 2, 7);
            "#,
        )
        .unwrap();

        let catalog = GrypeLocalAdvisoryCatalog::new(Some(dir.path()));
        let wanted = BTreeSet::from(["example.library".to_owned(), "apachethrift".to_owned()]);
        let found = catalog.lookup(&wanted).unwrap();

        let example = &found["example.library"];
        assert_eq!(example.len(), 1);
        assert_eq!(example[0].advisory_id, "GHSA-active");
        assert_eq!(example[0].severity, Severity::High);
        assert_eq!(example[0].ranges.len(), 2);
        assert_eq!(example[0].fix_versions, vec!["1.2.0", "2.0.5"]);

        let thrift = &found["apachethrift"];
        assert_eq!(thrift.len(), 1);
        assert_eq!(thrift[0].advisory_id, "CVE-2026-66055");
        assert_eq!(thrift[0].severity, Severity::High);
        assert_eq!(thrift[0].ranges[0].version_type, None);
        assert_eq!(thrift[0].ranges[0].constraint, "< 0.25.0");
    }

    #[test]
    fn checks_shared_references_and_updates_in_each_declared_framework() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("App.csproj"),
            r#"<Project Sdk="Microsoft.NET.Sdk">
            <PropertyGroup><TargetFrameworks>net8.0;net9.0;netstandard2.0</TargetFrameworks></PropertyGroup>
            <ItemGroup>
                <PackageReference Include="Example.Library" VersionOverride="[2.0.0]" />
                <PackageReference Update="Example.Library" VersionOverride="[1.0.0]" />
                <PackageReference Update="Example.Library" VersionOverride="[3.0.0]" Condition="'$(TargetFramework)' == 'net9.0'" />
                <PackageReference Include="Central.Library" />
            </ItemGroup>
        </Project>"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("Directory.Packages.props"),
            r#"<Project>
            <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
            <ItemGroup>
                <PackageVersion Include="Central.Library" Version="[2.0.0]" Condition="'$(TargetFramework)' == 'net8.0' Or '$(TargetFramework)' == 'netstandard2.0'" />
                <PackageVersion Include="Central.Library" Version="[3.0.0]" Condition="'$(TargetFramework)' == 'net9.0'" />
            </ItemGroup>
        </Project>"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("Directory.Build.targets"),
            r#"<Project>
            <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
                <PackageVersion Update="Central.Library" Version="[1.0.0]" />
            </ItemGroup>
        </Project>"#,
        )
        .unwrap();
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&[
                "App.csproj",
                "Directory.Packages.props",
                "Directory.Build.targets",
            ]),
        )
        .unwrap();
        let mut resolution = NugetCoverage::default().resolve(&inputs, true).unwrap();
        let advisory = |name: &str| LocalNugetAdvisory {
            advisory_id: "GHSA-update".into(),
            package_name: name.into(),
            severity: Severity::High,
            title: None,
            source_url: None,
            ranges: vec![LocalNugetAdvisoryRange {
                version_type: Some("nuget".into()),
                constraint: "<2.0.0".into(),
            }],
            unaffected_ranges: Vec::new(),
            fix_versions: Vec::new(),
        };
        let catalog = FixtureCatalog::with_advisories(vec![
            advisory("Example.Library"),
            advisory("Central.Library"),
        ]);
        let report = assess_nuget_projects(
            &resolution.evaluated_projects,
            &mut resolution.projects,
            &[],
            &catalog,
            false,
        )
        .unwrap();
        assert_eq!(report.possible_advisory_count, 2);
        for (name, frameworks) in [
            ("Central.Library", &["net8.0"][..]),
            ("Example.Library", &["net8.0", "netstandard2.0"][..]),
        ] {
            let advisory = report
                .advisories
                .iter()
                .find(|item| item.package_name == name)
                .unwrap();
            let actual: Vec<_> = advisory
                .projects
                .iter()
                .map(|reference| {
                    assert_eq!(reference.status, NugetReferenceStatus::Possible);
                    reference.target_framework.as_deref().unwrap()
                })
                .collect();
            assert_eq!(actual, frameworks);
        }
        let declarations = &resolution.projects[0].declarations;
        assert_eq!(declarations.len(), 6);
        for (name, target, requirement, source, possible) in [
            (
                "Central.Library",
                "net8.0",
                "[1.0.0]",
                "Directory.Build.targets",
                true,
            ),
            (
                "Central.Library",
                "net9.0",
                "[3.0.0]",
                "Directory.Packages.props",
                false,
            ),
            (
                "Central.Library",
                "netstandard2.0",
                "[2.0.0]",
                "Directory.Packages.props",
                false,
            ),
            ("Example.Library", "net8.0", "[1.0.0]", "App.csproj", true),
            ("Example.Library", "net9.0", "[3.0.0]", "App.csproj", false),
            (
                "Example.Library",
                "netstandard2.0",
                "[1.0.0]",
                "App.csproj",
                true,
            ),
        ] {
            let declaration = declarations
                .iter()
                .find(|entry| {
                    entry.name == name && entry.target_framework.as_deref() == Some(target)
                })
                .unwrap_or_else(|| panic!("missing {name} for {target}"));
            assert_eq!(declaration.requirement.as_deref(), Some(requirement));
            assert_eq!(declaration.requirement_path.as_deref(), Some(source));
            let status = if possible {
                NugetDeclarationStatus::PossibleMatch
            } else {
                NugetDeclarationStatus::NoAdvisoryMatch
            };
            assert_eq!(declaration.evaluation_status, Some(status));
        }
    }

    #[test]
    fn multi_target_restore_keeps_framework_versions_and_excludes_cpe_evidence() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("App.csproj"), r#"<Project>
            <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
            <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'"><PackageReference Include="Example.Library" Version="[1.0.0]" /></ItemGroup>
            <ItemGroup Condition="'$(TargetFramework)' == 'net9.0'"><PackageReference Include="Example.Library" Version="[3.0.0]" /></ItemGroup>
        </Project>"#).unwrap();
        std::fs::write(root.path().join("packages.App.lock.json"), r#"{"version":1,"dependencies":{"net8.0":{"Example.Library":{"type":"Direct","resolved":"1.0.0"}},"net9.0":{"Example.Library":{"type":"Direct","resolved":"3.0.0"}}}}"#).unwrap();
        let inputs = ScanInputs::capture(
            root.path(),
            &input_list(&["App.csproj", "packages.App.lock.json"]),
        )
        .unwrap();
        let mut resolution = NugetCoverage::default().resolve(&inputs, true).unwrap();
        let exact = confirmed_nuget_finding(
            "GHSA-exact",
            "Example.Library",
            "1.0.0",
            "packages.App.lock.json",
        );
        let mut cpe = confirmed_nuget_finding(
            "GHSA-cpe",
            "Example.Library",
            "3.0.0",
            "packages.App.lock.json",
        );
        cpe.match_evidence.as_mut().unwrap().kind = FindingMatchKind::Cpe;
        let report = assess_nuget_projects(
            &resolution.evaluated_projects,
            &mut resolution.projects,
            &[exact, cpe],
            &FixtureCatalog::with_advisories(Vec::new()),
            false,
        )
        .unwrap();
        assert_eq!(report.confirmed_advisory_count, 1);
        assert_eq!(report.advisories[0].advisory_id, "GHSA-exact");
        assert_eq!(
            report.advisories[0].projects[0].target_framework.as_deref(),
            Some("net8.0")
        );
        let observed = resolution.projects[0]
            .declarations
            .iter()
            .map(|item| {
                (
                    item.target_framework.as_deref(),
                    item.resolved_version.as_deref(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            observed,
            [
                (Some("net8.0"), Some("1.0.0")),
                (Some("net9.0"), Some("3.0.0"))
            ]
        );
    }

    #[test]
    fn conflicting_nuget_restore_falls_back_to_scoped_declarations() {
        let root = tempfile::tempdir().unwrap();
        let project = "App.csproj";
        let lock = "packages.App.lock.json";
        std::fs::write(
            root.path().join(project),
            r#"<Project>
            <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
            <ItemGroup Condition="'$(TargetFramework)' == 'net9.0'">
                <PackageReference Include="Example.Library" Version="[1.0.0]" />
            </ItemGroup>
        </Project>"#,
        )
        .unwrap();
        let resolve = |net9_version: &str| {
            std::fs::write(
                root.path().join(lock),
                json!({"version": 1, "dependencies": {
                    "net8.0": {"Example.Library": {"type": "Transitive", "resolved": "1.0.0"}},
                    "net9.0": {"Example.Library": {"type": "Direct", "resolved": net9_version}}
                }})
                .to_string(),
            )
            .unwrap();
            let inputs = ScanInputs::capture(root.path(), &input_list(&[project, lock])).unwrap();
            NugetCoverage::default().resolve(&inputs, true).unwrap()
        };
        let mut stale = resolve("2.0.0");
        assert!(stale.projects[0].resolution_path.is_none());
        assert!(stale.evaluated_projects[0].resolved_packages.is_empty());
        assert!(stale.artifacts.is_empty());
        assert!(stale.warnings[0].contains("Example.Library for net9.0"));

        let catalog = FixtureCatalog::with_advisories(vec![LocalNugetAdvisory {
            advisory_id: "GHSA-stale".into(),
            package_name: "Example.Library".into(),
            severity: Severity::High,
            title: None,
            source_url: None,
            ranges: vec![LocalNugetAdvisoryRange {
                version_type: Some("nuget".into()),
                constraint: "<2.0.0".into(),
            }],
            unaffected_ranges: Vec::new(),
            fix_versions: Vec::new(),
        }]);
        let report = assess_nuget_projects(
            &stale.evaluated_projects,
            &mut stale.projects,
            &[],
            &catalog,
            false,
        )
        .unwrap();
        assert_eq!(report.possible_advisory_count, 1);
        assert_eq!(
            report.advisories[0].projects[0].target_framework.as_deref(),
            Some("net9.0")
        );
        assert_eq!(
            report.advisories[0].projects[0].status,
            NugetReferenceStatus::Possible
        );

        let current = resolve("1.0.0");
        assert_eq!(current.projects[0].resolution_path.as_deref(), Some(lock));
        assert_eq!(current.artifacts.len(), 1);
        assert!(current.warnings.is_empty());
    }

    #[test]
    fn surfaces_unevaluated_declarations_and_unavailable_advisory_db() {
        let project = NugetProject {
            path: "src/App/App.csproj".into(),
            frameworks: vec!["net8.0".into()],
            declarations: vec![
                NugetDeclaration {
                    name: "Dynamic.Lib".into(),
                    requirement: Some("$(LibVersion)".into()),
                    requirement_path: Some("src/App/App.csproj".into()),
                    conditional: false,
                    target_framework: None,
                    resolved_version: None,
                    evaluation_status: None,
                    unevaluated_reason: None,
                },
                NugetDeclaration {
                    name: "Exact.Lib".into(),
                    requirement: Some("[1.0.0]".into()),
                    requirement_path: Some("src/App/App.csproj".into()),
                    conditional: false,
                    target_framework: None,
                    resolved_version: None,
                    evaluation_status: None,
                    unevaluated_reason: None,
                },
            ],
            resolution_path: None,
        };
        let evaluated = vec![EvaluatedNugetProject {
            verified_imported_frameworks: BTreeSet::new(),
            project: project.clone(),
            resolved_packages: BTreeMap::new(),
        }];
        let catalog = FixtureCatalog::with_advisories(vec![
            LocalNugetAdvisory {
                advisory_id: "GHSA-dyn-1".into(),
                package_name: "Dynamic.Lib".into(),
                severity: Severity::Critical,
                title: None,
                source_url: None,
                ranges: vec![LocalNugetAdvisoryRange {
                    version_type: Some("nuget".into()),
                    constraint: "<2.0.0".into(),
                }],
                unaffected_ranges: Vec::new(),
                fix_versions: Vec::new(),
            },
            LocalNugetAdvisory {
                advisory_id: "GHSA-exact-1".into(),
                package_name: "Exact.Lib".into(),
                severity: Severity::Medium,
                title: None,
                source_url: None,
                ranges: vec![LocalNugetAdvisoryRange {
                    version_type: Some("nuget".into()),
                    constraint: "<2.0.0".into(),
                }],
                unaffected_ranges: Vec::new(),
                fix_versions: vec!["2.0.0".into()],
            },
        ]);
        let mut reported = vec![project.clone()];
        let report =
            assess_nuget_projects(&evaluated, &mut reported, &[], &catalog, false).unwrap();
        assert_eq!(report.checked_declarations, 1);
        assert_eq!(report.unevaluated_declarations, 1);
        assert_eq!(report.possible_advisory_count, 1);
        assert_eq!(report.advisories.len(), 2);
        let crowded_catalog = FixtureCatalog::with_advisories(
            (0..MAX_REPORTED_ADVISORIES)
                .map(|index| LocalNugetAdvisory {
                    advisory_id: format!("GHSA-dynamic-{index}"),
                    ..catalog.by_package["dynamic.lib"][0].clone()
                })
                .chain(catalog.by_package["exact.lib"].iter().cloned())
                .collect(),
        );
        let capped =
            assess_nuget_projects(&evaluated, &mut reported, &[], &crowded_catalog, false).unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.advisories.len(), MAX_REPORTED_ADVISORIES);
        assert_eq!(capped.possible_advisory_count, 1);
        assert_eq!(capped.omitted_possible_count(), 0);
        assert_eq!(capped.advisories[0].advisory_id, "GHSA-exact-1");
        assert_eq!(report.advisories[1].advisory_id, "GHSA-dyn-1");
        assert_eq!(
            report.advisories[1].projects[0].status,
            NugetReferenceStatus::Unevaluated
        );
        assert_eq!(report.advisories[0].advisory_id, "GHSA-exact-1");
        assert_eq!(
            report.advisories[0].projects[0].overlap,
            Some(NugetVersionOverlap::AllPermitted)
        );
        assert_eq!(
            reported[0].declarations[0].evaluation_status,
            Some(NugetDeclarationStatus::Unevaluated)
        );
        assert_eq!(
            reported[0].declarations[1].evaluation_status,
            Some(NugetDeclarationStatus::PossibleMatch)
        );

        let mut reported_unavailable = vec![project];
        let unavailable = assess_nuget_projects(
            &evaluated,
            &mut reported_unavailable,
            &[],
            &FixtureCatalog::unavailable("Database missing"),
            false,
        )
        .unwrap();
        assert!(!unavailable.advisory_check_available);
        assert_eq!(
            unavailable.advisory_check_error.as_deref(),
            Some("Database missing")
        );
        assert_eq!(unavailable.checked_declarations, 0);
        assert_eq!(unavailable.unevaluated_declarations, 2);

        // A fully resolved project with a confirmed finding must not surface a declaration-check error
        // when the optional local advisory metadata lookup is unavailable.
        let resolved_project = NugetProject {
            path: "src/Api/Api.csproj".into(),
            frameworks: vec!["net8.0".into()],
            declarations: vec![NugetDeclaration {
                name: "Example.Library".into(),
                requirement: Some("[1.0.0,2.0.0)".into()),
                requirement_path: Some("Directory.Packages.props".into()),
                conditional: false,
                target_framework: None,
                resolved_version: None,
                evaluation_status: None,
                unevaluated_reason: None,
            }],
            resolution_path: Some("src/Api/packages.lock.json".into()),
        };
        let resolved_eval = vec![EvaluatedNugetProject {
            verified_imported_frameworks: BTreeSet::new(),
            project: resolved_project.clone(),
            resolved_packages: BTreeMap::from([(
                "example.library".into(),
                BTreeSet::from([ResolvedNugetVersion {
                    imported: false,
                    version: "1.1.0".into(),
                    target_framework: Some("net8.0".into()),
                }]),
            )]),
        }];
        let mut resolved_reported = vec![resolved_project];
        let confirmed = vec![confirmed_nuget_finding(
            "GHSA-example-0001",
            "Example.Library",
            "1.1.0",
            "src/Api/packages.lock.json",
        )];
        let resolved_report = assess_nuget_projects(
            &resolved_eval,
            &mut resolved_reported,
            &confirmed,
            &FixtureCatalog::unavailable("Database missing"),
            false,
        )
        .unwrap();
        assert!(resolved_report.advisory_check_available);
        assert!(resolved_report.advisory_check_error.is_none());
        assert_eq!(resolved_report.confirmed_advisory_count, 1);
        assert_eq!(resolved_report.advisories[0].projects.len(), 1);
    }
}
