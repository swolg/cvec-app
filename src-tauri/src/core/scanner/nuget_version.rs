use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleasePart {
    Numeric(i32),
    Text(String),
}

impl Ord for PrereleasePart {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(left), Self::Numeric(right)) => left.cmp(right),
            (Self::Numeric(_), Self::Text(_)) => Ordering::Less,
            (Self::Text(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Text(left), Self::Text(right)) => left.cmp(right),
        }
    }
}

impl PartialOrd for PrereleasePart {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NugetVersion {
    release: [i32; 4],
    prerelease: Vec<PrereleasePart>,
}

impl NugetVersion {
    pub(super) fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return None;
        }
        let (without_build, build) = trimmed
            .split_once('+')
            .map_or((trimmed, None), |(base, meta)| (base, Some(meta)));
        if let Some(meta) = build {
            if !valid_dot_separated_tokens(meta) {
                return None;
            }
        }
        let (numeric, prerelease_raw) = without_build
            .split_once('-')
            .map_or((without_build, None), |(num, pre)| (num, Some(pre)));
        let release = parse_numeric_release(numeric)?;
        let prerelease = match prerelease_raw {
            None => Vec::new(),
            Some(pre) => parse_prerelease(pre)?,
        };
        Some(Self {
            release,
            prerelease,
        })
    }

    pub(super) fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    fn new_release(release: [i32; 4], include_prerelease: bool) -> Self {
        // NuGet compares labels parseable as Int32 numerically, including signed labels.
        let prerelease = if include_prerelease {
            vec![PrereleasePart::Numeric(i32::MIN)]
        } else {
            Vec::new()
        };
        Self {
            release,
            prerelease,
        }
    }
}

impl Ord for NugetVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.release.cmp(&other.release).then_with(|| {
            match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            }
        })
    }
}

impl PartialOrd for NugetVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_numeric_release(version: &str) -> Option<[i32; 4]> {
    let mut release = [0; 4];
    let mut count = 0;
    for part in version.split('.').map(str::trim) {
        if count >= 4 || part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        release[count] = part.parse().ok()?;
        count += 1;
    }
    (count >= 1).then_some(release)
}

fn valid_dot_separated_tokens(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn parse_prerelease(value: &str) -> Option<Vec<PrereleasePart>> {
    if !valid_dot_separated_tokens(value) {
        return None;
    }
    let mut parts = Vec::new();
    for part in value.split('.') {
        if part.len() > 1 && part.starts_with('0') && part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        parts.push(match part.parse() {
            Ok(number) => PrereleasePart::Numeric(number),
            Err(_) => PrereleasePart::Text(part.to_ascii_lowercase()),
        });
    }
    Some(parts)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum VersionBound {
    Unbounded,
    Included(NugetVersion),
    Excluded(NugetVersion),
}

impl VersionBound {
    fn is_prerelease(&self) -> bool {
        match self {
            Self::Unbounded => false,
            Self::Included(version) | Self::Excluded(version) => version.is_prerelease(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VersionInterval {
    pub(super) lower: VersionBound,
    pub(super) upper: VersionBound,
}

impl VersionInterval {
    fn all() -> Self {
        Self {
            lower: VersionBound::Unbounded,
            upper: VersionBound::Unbounded,
        }
    }

    fn exact(version: NugetVersion) -> Self {
        Self {
            lower: VersionBound::Included(version.clone()),
            upper: VersionBound::Included(version),
        }
    }

    fn is_raw_empty(&self) -> bool {
        match (&self.lower, &self.upper) {
            (VersionBound::Included(low), VersionBound::Included(high)) => low > high,
            (
                VersionBound::Included(low) | VersionBound::Excluded(low),
                VersionBound::Included(high) | VersionBound::Excluded(high),
            ) => low >= high,
            _ => false,
        }
    }

    pub(super) fn contains(&self, version: &NugetVersion) -> bool {
        let lower_ok = match &self.lower {
            VersionBound::Unbounded => true,
            VersionBound::Included(min) => version >= min,
            VersionBound::Excluded(min) => version > min,
        };
        let upper_ok = match &self.upper {
            VersionBound::Unbounded => true,
            VersionBound::Included(max) => version <= max,
            VersionBound::Excluded(max) => version < max,
        };
        lower_ok && upper_ok
    }

    fn intersect(&self, other: &Self) -> Self {
        Self {
            lower: tighten_lower(&self.lower, &other.lower),
            upper: tighten_upper(&self.upper, &other.upper),
        }
    }

    fn subtract(&self, other: &Self) -> Vec<Self> {
        if self.intersect(other).is_raw_empty() {
            return vec![self.clone()];
        }
        let mut pieces = Vec::new();
        let left_upper = match &other.lower {
            VersionBound::Unbounded => None,
            VersionBound::Included(version) => Some(VersionBound::Excluded(version.clone())),
            VersionBound::Excluded(version) => Some(VersionBound::Included(version.clone())),
        };
        if let Some(left_upper) = left_upper {
            let left = Self {
                lower: self.lower.clone(),
                upper: tighten_upper(&self.upper, &left_upper),
            };
            if !left.is_raw_empty() {
                pieces.push(left);
            }
        }
        let right_lower = match &other.upper {
            VersionBound::Unbounded => None,
            VersionBound::Included(version) => Some(VersionBound::Excluded(version.clone())),
            VersionBound::Excluded(version) => Some(VersionBound::Included(version.clone())),
        };
        if let Some(right_lower) = right_lower {
            let right = Self {
                lower: tighten_lower(&self.lower, &right_lower),
                upper: self.upper.clone(),
            };
            if !right.is_raw_empty() {
                pieces.push(right);
            }
        }
        pieces
    }

    fn has_permitted_version(&self, include_prerelease: bool) -> bool {
        let first = match &self.lower {
            VersionBound::Unbounded => NugetVersion::new_release([0; 4], include_prerelease),
            VersionBound::Included(version) if include_prerelease => version.clone(),
            VersionBound::Included(version) => NugetVersion::new_release(version.release, false),
            VersionBound::Excluded(version) if version.is_prerelease() => {
                if include_prerelease {
                    // Appending the smallest identifier gives the immediate successor.
                    let mut successor = version.clone();
                    successor.prerelease.push(PrereleasePart::Numeric(i32::MIN));
                    successor
                } else {
                    NugetVersion::new_release(version.release, false)
                }
            }
            VersionBound::Excluded(version) => {
                let Some(release) = next_release(version.release) else {
                    return false;
                };
                NugetVersion::new_release(release, include_prerelease)
            }
        };
        self.contains(&first)
    }
}

fn next_release(mut release: [i32; 4]) -> Option<[i32; 4]> {
    for part in release.iter_mut().rev() {
        if *part < i32::MAX {
            *part += 1;
            return Some(release);
        }
        *part = 0;
    }
    None
}

fn tighten_lower(left: &VersionBound, right: &VersionBound) -> VersionBound {
    match (left, right) {
        (VersionBound::Unbounded, other) | (other, VersionBound::Unbounded) => other.clone(),
        (VersionBound::Included(a), VersionBound::Included(b)) => {
            VersionBound::Included(a.max(b).clone())
        }
        (VersionBound::Excluded(a), VersionBound::Excluded(b)) => {
            VersionBound::Excluded(a.max(b).clone())
        }
        (VersionBound::Included(inc), VersionBound::Excluded(exc))
        | (VersionBound::Excluded(exc), VersionBound::Included(inc)) => {
            if inc > exc {
                VersionBound::Included(inc.clone())
            } else {
                VersionBound::Excluded(exc.clone())
            }
        }
    }
}

fn tighten_upper(left: &VersionBound, right: &VersionBound) -> VersionBound {
    match (left, right) {
        (VersionBound::Unbounded, other) | (other, VersionBound::Unbounded) => other.clone(),
        (VersionBound::Included(a), VersionBound::Included(b)) => {
            VersionBound::Included(a.min(b).clone())
        }
        (VersionBound::Excluded(a), VersionBound::Excluded(b)) => {
            VersionBound::Excluded(a.min(b).clone())
        }
        (VersionBound::Included(inc), VersionBound::Excluded(exc))
        | (VersionBound::Excluded(exc), VersionBound::Included(inc)) => {
            if inc < exc {
                VersionBound::Included(inc.clone())
            } else {
                VersionBound::Excluded(exc.clone())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NugetDeclaredRange {
    pub(super) interval: VersionInterval,
    pub(super) include_prerelease: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VersionOverlap {
    AllPermitted,
    SomePermitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AdvisoryEvaluation {
    NoMatch,
    Possible {
        overlap: VersionOverlap,
        unevaluated_note: Option<String>,
    },
    Unevaluated(String),
}

pub(super) fn parse_nuget_requirement(
    requirement: Option<&str>,
) -> Result<NugetDeclaredRange, String> {
    let Some(raw) = requirement.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(
            "Version is determined during restore or conditional project evaluation.".into(),
        );
    };
    if raw.contains('$') {
        return Err("MSBuild property expression cannot be evaluated without restore.".into());
    }
    if raw.contains('*') {
        return Err("Floating NuGet version syntax requires restore to resolve.".into());
    }
    let interval = parse_literal_requirement(raw).ok_or_else(|| {
        if raw.starts_with(['[', '(']) {
            "Declared NuGet version range syntax could not be evaluated.".to_owned()
        } else {
            "Declared NuGet version requirement could not be evaluated.".to_owned()
        }
    })?;
    let include_prerelease = interval.lower.is_prerelease() || interval.upper.is_prerelease();
    if !interval.has_permitted_version(include_prerelease) {
        return Err("Declared NuGet version range permits no valid versions.".into());
    }
    Ok(NugetDeclaredRange {
        interval,
        include_prerelease,
    })
}

fn parse_nuget_bracket_interval(raw: &str) -> Option<VersionInterval> {
    let raw = raw.trim();
    if raw.len() < 3 || !raw.starts_with(['[', '(']) || !raw.ends_with([']', ')']) {
        return None;
    }
    let lower_inclusive = raw.starts_with('[');
    let upper_inclusive = raw.ends_with(']');
    let inner = raw.get(1..raw.len() - 1)?.trim();
    if !inner.contains(',') {
        if !(lower_inclusive && upper_inclusive) {
            return None;
        }
        let version = NugetVersion::parse(inner)?;
        return Some(VersionInterval::exact(version));
    }
    let mut parts = inner.split(',');
    let lower_raw = parts.next()?.trim();
    let upper_raw = parts.next()?.trim();
    if parts.next().is_some() || (lower_raw.is_empty() && upper_raw.is_empty()) {
        return None;
    }
    let lower = if lower_raw.is_empty() {
        VersionBound::Unbounded
    } else {
        let version = NugetVersion::parse(lower_raw)?;
        if lower_inclusive {
            VersionBound::Included(version)
        } else {
            VersionBound::Excluded(version)
        }
    };
    let upper = if upper_raw.is_empty() {
        VersionBound::Unbounded
    } else {
        let version = NugetVersion::parse(upper_raw)?;
        if upper_inclusive {
            VersionBound::Included(version)
        } else {
            VersionBound::Excluded(version)
        }
    };
    let interval = VersionInterval { lower, upper };
    (!interval.is_raw_empty()).then_some(interval)
}

pub(super) fn parse_literal_requirement(requirement: &str) -> Option<VersionInterval> {
    let requirement = requirement.trim();
    if requirement.is_empty() || requirement.contains(['$', '*']) {
        return None;
    }
    if requirement.starts_with(['[', '(']) {
        parse_nuget_bracket_interval(requirement)
    } else {
        Some(VersionInterval {
            lower: VersionBound::Included(NugetVersion::parse(requirement)?),
            upper: VersionBound::Unbounded,
        })
    }
}

pub(super) fn meets_literal_requirement(version: &str, requirement: &str) -> Option<bool> {
    let version = NugetVersion::parse(version)?;
    let interval = parse_literal_requirement(requirement)?;
    Some(interval.contains(&version))
}

pub(super) fn parse_advisory_constraint(
    version_type: Option<&str>,
    constraint: &str,
) -> Result<Vec<VersionInterval>, String> {
    if let Some(kind) = version_type
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !kind.eq_ignore_ascii_case("nuget") && !kind.eq_ignore_ascii_case("dotnet") {
            return Err("Advisory uses a non-NuGet version scheme.".into());
        }
    }
    let constraint = constraint.trim();
    if constraint.is_empty() {
        return Err("Advisory version range is missing.".into());
    }
    let mut intervals = Vec::new();
    for clause in constraint.split("||") {
        let clause = clause.trim();
        if clause.is_empty() {
            return Err("Advisory version range could not be evaluated.".into());
        }
        let interval = if clause.starts_with(['[', '(']) {
            parse_nuget_bracket_interval(clause)
                .ok_or_else(|| "Advisory version range could not be evaluated.".to_owned())?
        } else {
            parse_comparator_conjunction(clause)?
        };
        intervals.push(interval);
    }
    if intervals.is_empty() {
        return Err("Advisory version range is missing.".into());
    }
    Ok(intervals)
}

fn parse_comparator_conjunction(clause: &str) -> Result<VersionInterval, String> {
    let mut combined = VersionInterval::all();
    let mut count = 0;
    for part in clause.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err("Advisory version range could not be evaluated.".into());
        }
        let next = if let Some(rest) = token.strip_prefix(">=") {
            VersionInterval {
                lower: VersionBound::Included(parse_advisory_version(rest)?),
                upper: VersionBound::Unbounded,
            }
        } else if let Some(rest) = token.strip_prefix("<=") {
            VersionInterval {
                lower: VersionBound::Unbounded,
                upper: VersionBound::Included(parse_advisory_version(rest)?),
            }
        } else if let Some(rest) = token.strip_prefix("==") {
            VersionInterval::exact(parse_advisory_version(rest)?)
        } else if let Some(rest) = token.strip_prefix('>') {
            VersionInterval {
                lower: VersionBound::Excluded(parse_advisory_version(rest)?),
                upper: VersionBound::Unbounded,
            }
        } else if let Some(rest) = token.strip_prefix('<') {
            VersionInterval {
                lower: VersionBound::Unbounded,
                upper: VersionBound::Excluded(parse_advisory_version(rest)?),
            }
        } else if let Some(rest) = token.strip_prefix('=') {
            VersionInterval::exact(parse_advisory_version(rest)?)
        } else {
            VersionInterval::exact(parse_advisory_version(token)?)
        };
        combined = combined.intersect(&next);
        count += 1;
    }
    if count == 0 || combined.is_raw_empty() {
        return Err("Advisory version range could not be evaluated.".into());
    }
    Ok(combined)
}

fn parse_advisory_version(raw: &str) -> Result<NugetVersion, String> {
    NugetVersion::parse(raw)
        .ok_or_else(|| "Advisory version range could not be evaluated.".to_owned())
}

pub(super) fn evaluate_declared_against_advisory(
    declared: &NugetDeclaredRange,
    advisory_ranges: &[(Option<&str>, &str)],
    unaffected_ranges: &[(Option<&str>, &str)],
) -> AdvisoryEvaluation {
    if advisory_ranges.is_empty() {
        return AdvisoryEvaluation::Unevaluated("Advisory version range is missing.".into());
    }
    let mut parsed_intervals = Vec::new();
    let mut unevaluated_reason: Option<String> = None;
    for (version_type, constraint) in advisory_ranges {
        match parse_advisory_constraint(*version_type, constraint) {
            Ok(intervals) => parsed_intervals.extend(intervals),
            Err(reason) => {
                if unevaluated_reason.is_none() {
                    unevaluated_reason = Some(reason);
                }
            }
        }
    }
    if parsed_intervals.is_empty() {
        return AdvisoryEvaluation::Unevaluated(
            unevaluated_reason
                .unwrap_or_else(|| "Advisory version range could not be evaluated.".into()),
        );
    }
    let mut parsed_unaffected = Vec::new();
    let mut had_unevaluated_unaffected = false;
    for (version_type, constraint) in unaffected_ranges {
        match parse_advisory_constraint(*version_type, constraint) {
            Ok(intervals) => parsed_unaffected.extend(intervals),
            Err(_) => had_unevaluated_unaffected = true,
        }
    }
    for unaffected in &parsed_unaffected {
        parsed_intervals = parsed_intervals
            .into_iter()
            .flat_map(|piece| piece.subtract(unaffected))
            .collect();
    }
    let any_overlap = parsed_intervals.iter().any(|affected| {
        declared
            .interval
            .intersect(affected)
            .has_permitted_version(declared.include_prerelease)
    });
    if !any_overlap {
        return match unevaluated_reason {
            Some(reason) => AdvisoryEvaluation::Unevaluated(reason),
            None => AdvisoryEvaluation::NoMatch,
        };
    }
    if had_unevaluated_unaffected {
        return AdvisoryEvaluation::Unevaluated(
            "Advisory unaffected version range could not be evaluated.".into(),
        );
    }
    let mut remaining = vec![declared.interval.clone()];
    for affected in &parsed_intervals {
        remaining = remaining
            .into_iter()
            .flat_map(|piece| piece.subtract(affected))
            .collect();
        if remaining.is_empty() {
            break;
        }
    }
    let any_unaffected = remaining
        .iter()
        .any(|piece| piece.has_permitted_version(declared.include_prerelease));
    if any_unaffected {
        AdvisoryEvaluation::Possible {
            overlap: VersionOverlap::SomePermitted,
            unevaluated_note: unevaluated_reason,
        }
    } else {
        AdvisoryEvaluation::Possible {
            overlap: VersionOverlap::AllPermitted,
            unevaluated_note: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(req: Option<&str>, ranges: &[&str]) -> AdvisoryEvaluation {
        let declared = parse_nuget_requirement(req).unwrap();
        let pairs: Vec<(Option<&str>, &str)> = ranges
            .iter()
            .map(|constraint| (Some("nuget"), *constraint))
            .collect();
        evaluate_declared_against_advisory(&declared, &pairs, &[])
    }

    fn possible(overlap: VersionOverlap) -> AdvisoryEvaluation {
        AdvisoryEvaluation::Possible {
            overlap,
            unevaluated_note: None,
        }
    }

    #[test]
    fn distinguishes_nuget_minimum_from_exact_pin() {
        // Bare 1.2.3 is [1.2.3, inf): allows 1.2.3 (vulnerable) AND 1.3.0 (safe)
        assert_eq!(
            eval(Some("1.2.3"), &["<1.3.0"]),
            possible(VersionOverlap::SomePermitted)
        );
        // Exact [1.2.3] only permits 1.2.3, which is entirely within <1.3.0
        assert_eq!(
            eval(Some("[1.2.3]"), &["<1.3.0"]),
            possible(VersionOverlap::AllPermitted)
        );
        // Bare 1.2.3 against an unfixed >=1.0.0 advisory affects all permitted versions
        assert_eq!(
            eval(Some("1.2.3"), &[">=1.0.0"]),
            possible(VersionOverlap::AllPermitted)
        );
        // Bare 1.3.0 is >= 1.3.0, completely outside <1.3.0
        assert_eq!(
            eval(Some("1.3.0"), &["<1.3.0"]),
            AdvisoryEvaluation::NoMatch
        );
    }

    #[test]
    fn evaluates_acceptance_example_and_bounded_nuget_ranges() {
        assert_eq!(
            eval(Some("[1.0.0,2.0.0)"), &["[1.0.0,1.2.0)"]),
            possible(VersionOverlap::SomePermitted)
        );
        assert_eq!(
            eval(Some("[1.0.0,1.2.0)"), &["[1.0.0,1.2.0)"]),
            possible(VersionOverlap::AllPermitted)
        );
        assert_eq!(
            eval(Some("[1.2.0,2.0.0)"), &["[1.0.0,1.2.0)"]),
            AdvisoryEvaluation::NoMatch
        );
        assert_eq!(
            eval(Some("(1.2.0,2.0.0]"), &["<=1.2.0"]),
            AdvisoryEvaluation::NoMatch
        );
        assert_eq!(
            eval(Some("[1.0.0,2.0.0)"), &["=1.1.0"]),
            possible(VersionOverlap::SomePermitted)
        );
        assert_eq!(
            eval(Some("[1.1.0]"), &["=1.1.0"]),
            possible(VersionOverlap::AllPermitted)
        );
    }

    #[test]
    fn evaluates_union_of_multiple_disjoint_advisory_ranges() {
        // System.Text.Json style multi-branch advisory
        assert_eq!(
            eval(
                Some("[6.0.0,6.0.10)"),
                &[">=6.0.0,<=6.0.9", ">=8.0.0,<=8.0.4"]
            ),
            possible(VersionOverlap::SomePermitted)
        );
        // Contiguous union covers the entire declared interval
        assert_eq!(
            eval(Some("[1.0.0,2.0.0)"), &["[1.0.0,1.5.0)", "[1.5.0,2.0.0)"]),
            possible(VersionOverlap::AllPermitted)
        );
        assert_eq!(
            eval(
                Some("[7.0.0,8.0.0)"),
                &[">=6.0.0,<=6.0.9", ">=8.0.0,<=8.0.4"]
            ),
            AdvisoryEvaluation::NoMatch
        );
    }

    #[test]
    fn respects_nuget_prerelease_rules_and_four_part_versions() {
        // Stable requirement does not match a prerelease-only advisory range
        assert_eq!(
            eval(
                Some("10.0.0"),
                &[">=11.0.0-preview.1.26104.118,<=11.0.0-rc.3.26522.148"]
            ),
            AdvisoryEvaluation::NoMatch
        );
        // Explicit prerelease requirement DOES match
        assert_eq!(
            eval(
                Some("11.0.0-preview.1.26104.118"),
                &[">=11.0.0-preview.1.26104.118,<=11.0.0-rc.3.26522.148"]
            ),
            possible(VersionOverlap::SomePermitted)
        );
        // Stable [1.0.0, 1.2.0) has no stable versions between 1.2.0-rc.1 and 1.2.0
        assert_eq!(
            eval(Some("[1.0.0,1.2.0)"), &["<1.2.0-rc.1"]),
            possible(VersionOverlap::AllPermitted)
        );
        // 4-part equivalence and case-insensitive prerelease ordering
        assert_eq!(
            NugetVersion::parse("1.2").unwrap(),
            NugetVersion::parse("1.2.0.0").unwrap()
        );
        assert_eq!(
            NugetVersion::parse("1.0.0-RC.2+build.1").unwrap(),
            NugetVersion::parse("1.0.0-rc.2+other").unwrap()
        );
        assert!(NugetVersion::parse("1.0.0-rc.02").is_none());
        assert!(NugetVersion::parse("2147483648.0.0").is_none());
        assert!(
            NugetVersion::parse("1.0.0-alpha.2").unwrap()
                < NugetVersion::parse("1.0.0-alpha.10").unwrap()
        );
    }

    #[test]
    fn reports_unevaluated_requirements_and_advisory_ranges() {
        assert!(parse_nuget_requirement(None).is_err());
        assert!(parse_nuget_requirement(Some("$(JsonVersion)")).is_err());
        assert!(parse_nuget_requirement(Some("1.*")).is_err());
        assert!(parse_nuget_requirement(Some("(1.0.0)")).is_err());
        assert!(parse_nuget_requirement(Some("[2.0.0,1.0.0]")).is_err());
        assert!(parse_nuget_requirement(Some("(,)")).is_err());

        let declared = parse_nuget_requirement(Some("[1.0.0,2.0.0)")).unwrap();
        // NVD null version_type with whitespace is supported
        assert_eq!(
            evaluate_declared_against_advisory(&declared, &[(None, "< 1.5.0")], &[]),
            possible(VersionOverlap::SomePermitted)
        );
        // Non-NuGet version scheme is unevaluated
        assert!(matches!(
            evaluate_declared_against_advisory(&declared, &[(Some("rpm"), "<1.5.0")], &[]),
            AdvisoryEvaluation::Unevaluated(_)
        ));
        // Unparseable range prevents claiming safe when no other range overlaps
        assert!(matches!(
            evaluate_declared_against_advisory(
                &declared,
                &[(Some("nuget"), "<0.5.0"), (Some("nuget"), "!=1.2.0")],
                &[]
            ),
            AdvisoryEvaluation::Unevaluated(_)
        ));
        // Unparseable secondary range still reports possible match AND preserves unevaluated note
        assert!(matches!(
            evaluate_declared_against_advisory(
                &declared,
                &[(Some("nuget"), "<1.5.0"), (Some("nuget"), "!=1.2.0")],
                &[]
            ),
            AdvisoryEvaluation::Possible {
                overlap: VersionOverlap::SomePermitted,
                unevaluated_note: Some(_)
            }
        ));
        // Unaffected sub-range removes overlap when it covers the affected part
        assert_eq!(
            evaluate_declared_against_advisory(
                &declared,
                &[(Some("nuget"), "<1.5.0")],
                &[(Some("nuget"), ">=1.0.0,<1.5.0")]
            ),
            AdvisoryEvaluation::NoMatch
        );
        // Unparseable unaffected range reports unevaluated rather than guessing
        assert!(matches!(
            evaluate_declared_against_advisory(
                &declared,
                &[(Some("nuget"), "<1.5.0")],
                &[(Some("nuget"), "!=1.2.0")]
            ),
            AdvisoryEvaluation::Unevaluated(_)
        ));
    }

    #[test]
    fn requires_an_actual_version_between_prerelease_bounds() {
        assert!(parse_nuget_requirement(Some("(1.0.0-alpha,1.0.0-alpha.-2147483648)")).is_err());
        assert!(parse_nuget_requirement(Some("(1.0.0,1.0.0.1--2147483648)")).is_err());
        assert!(parse_nuget_requirement(Some("(1.0.0.2147483647,1.0.1)")).is_err());
        assert_eq!(
            eval(Some("(1.0.0-alpha,1.0.0-alpha.0]"), &["=1.0.0-alpha.0"]),
            possible(VersionOverlap::SomePermitted)
        );
        assert_eq!(
            eval(
                Some("[1.0.0-alpha,1.0.0-alpha.-2147483648]"),
                &["=1.0.0-alpha", "=1.0.0-alpha.-2147483648"]
            ),
            possible(VersionOverlap::AllPermitted)
        );
    }

    #[test]
    fn meets_literal_requirement_matches_existing_nuget_coverage_rules() {
        assert_eq!(
            meets_literal_requirement("1.0.0", "[1.0.0.0,2.0.0)"),
            Some(true)
        );
        assert_eq!(meets_literal_requirement("1.0.0", "[2.0.0]"), Some(false));
        assert_eq!(
            meets_literal_requirement("1.0.0", "(1.0.0,2.0.0]"),
            Some(false)
        );
        assert_eq!(meets_literal_requirement("2.1.0", "2.0"), Some(true));
        assert_eq!(meets_literal_requirement("2.1.0", "$(Ver)"), None);
    }
}
