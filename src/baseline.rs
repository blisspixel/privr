//! Opt-in privacy-preserving check baselines and unified comparison loading.
//!
//! Per `docs/PRIVACY.md`, `privr` does not maintain a separate baseline store
//! beside its transaction journal. A baseline is written only when the operator
//! explicitly passes `privr check --save-baseline <FILE>` and lives solely at
//! the path they name. Deleting that file removes all baseline state.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::evaluate::Mode;
use crate::model::host::ManagementSource;
use crate::model::outcome::{
    ControlResult, Effect, Exception, Maturity, ObservationBasis, Outcome, Remediation,
    RemediationReason, Reversibility, Summary, Support,
};
use crate::model::posture::{FrictionTier, PostureDimension, PostureVector};
use crate::report::{ManagementSummary, Report, SCHEMA, is_supported_compare_schema};

/// Wire marker identifying a reduced opt-in baseline export.
pub const BASELINE_KIND: &str = "privr_baseline";

/// Schema version for reduced opt-in baseline files.
pub const BASELINE_SCHEMA: u8 = 1;

/// Reduced, privacy-preserving representation of a single control in a baseline.
///
/// Carries only compiled control identifiers/labels, the evaluation outcome,
/// and the established semantic state (if any). Omits source tables, raw
/// observations, usernames, SIDs, machine IDs, and unredacted local paths.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineControl {
    pub id: String,
    pub title: String,
    pub section: String,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
}

/// Reduced, privacy-preserving baseline saved by `privr check --save-baseline`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineReport {
    pub kind: String,
    pub schema: u8,
    pub timestamp: String,
    pub tool_version: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    pub profile: String,
    pub complete: bool,
    pub controls: Vec<BaselineControl>,
}

impl BaselineReport {
    /// Reduce a full check [`Report`] into a minimal, privacy-preserving baseline.
    pub fn from_report(report: &Report) -> Self {
        let controls = report
            .results
            .iter()
            .map(|r| BaselineControl {
                id: r.id.clone(),
                title: r.title.clone(),
                section: r.section.clone(),
                outcome: r.outcome,
                observed: r.observed.clone(),
            })
            .collect();

        Self {
            kind: BASELINE_KIND.to_owned(),
            schema: BASELINE_SCHEMA,
            timestamp: report.timestamp.clone(),
            tool_version: report.tool_version.clone(),
            platform: report.platform.clone(),
            os_version: report.os_version.clone(),
            edition: report.edition.clone(),
            profile: report.profile.clone(),
            complete: report.complete,
            controls,
        }
    }

    /// Convert a validated reduced baseline into a [`Report`] suitable for
    /// [`crate::report::compare_reports`] and [`crate::report::compare_since_baseline`].
    pub fn into_report(self) -> Report {
        let results: Vec<ControlResult> = self
            .controls
            .into_iter()
            .map(|c| {
                let observation_basis = match c.outcome {
                    Outcome::Pass | Outcome::Drift | Outcome::Review => {
                        ObservationBasis::Established
                    }
                    Outcome::NotSelected => ObservationBasis::NotSelected,
                    Outcome::NotApplicable => ObservationBasis::NotApplicable,
                    Outcome::Unknown | Outcome::NotChecked | Outcome::Error => {
                        ObservationBasis::Inconclusive
                    }
                };
                let confident =
                    matches!(c.outcome, Outcome::Pass | Outcome::Drift | Outcome::Review);
                ControlResult {
                    id: c.id,
                    title: c.title,
                    section: c.section,
                    dimension: PostureDimension::DiagnosticCrash,
                    friction: FrictionTier::Tier0Transparent,
                    outcome: c.outcome,
                    management_source: ManagementSource::Unknown,
                    remediation: Remediation::None,
                    remediation_reason: Some(RemediationReason::PlatformLimitation),
                    support: Support::Verified,
                    reversibility: Reversibility::Exact,
                    maturity: Maturity::Automated,
                    effect: Effect::Active,
                    exception: Exception::None,
                    note: None,
                    ineffective: None,
                    policy_mode: Mode::Enforce,
                    desired: String::new(),
                    observed: c.observed,
                    observation_reason: None,
                    observation_basis,
                    confident,
                    source_refs: Vec::new(),
                }
            })
            .collect();

        let summary = Summary::of(&results);
        let mut posture = PostureVector::new();
        for r in &results {
            posture.record(r.dimension, r.outcome);
        }
        let carried = results.len();
        let mut report = Report {
            schema: SCHEMA,
            complete: self.complete,
            status: crate::report::ReportStatus::Incomplete,
            statement: String::new(),
            next: String::new(),
            truncated: false,
            profile: self.profile,
            platform: self.platform,
            timestamp: self.timestamp,
            tool_version: self.tool_version,
            os_version: self.os_version,
            edition: self.edition,
            carried,
            management: ManagementSummary::default(),
            summary,
            posture,
            sources: Vec::new(),
            results,
        };
        report.refresh_verdict();
        report
    }
}

/// What kind of file or inline JSON supplied the prior comparison state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComparisonSourceKind {
    /// Reduced baseline exported via `privr check --save-baseline`.
    Baseline,
    /// Full saved check report (schema 2 or schema 3).
    FullReport,
}

/// A validated prior comparison source normalized into a [`Report`].
#[derive(Clone, Debug)]
pub struct ParsedComparisonInput {
    pub report: Report,
    pub source_kind: ComparisonSourceKind,
}

/// Failure modes when parsing a prior baseline or saved check report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ComparisonLoadError {
    /// Malformed or truncated JSON syntax.
    MalformedJson { message: String, line: usize },
    /// Saved full report carried an unsupported schema version.
    UnsupportedReportSchema(u8),
    /// Reduced baseline carried an unsupported schema version.
    UnsupportedBaselineSchema(u8),
    /// Reduced baseline failed strict structural or field validation.
    InvalidBaseline { message: String, line: usize },
    /// Full report failed structural validation.
    InvalidReport { message: String, line: usize },
}

/// Parse either a reduced [`BaselineReport`] (schema 1) or a full saved check
/// [`Report`] (schema 2 or schema 3) into a validated comparison source.
///
/// Rejects malformed JSON, tampered/unknown fields in baseline files,
/// duplicate control IDs, missing metadata, and unsupported schema versions.
pub fn parse_comparison_input(raw: &str) -> Result<ParsedComparisonInput, ComparisonLoadError> {
    let value: Value =
        serde_json::from_str(raw).map_err(|e| ComparisonLoadError::MalformedJson {
            message: e.to_string(),
            line: e.line(),
        })?;

    let Some(obj) = value.as_object() else {
        return Err(ComparisonLoadError::InvalidReport {
            message: "expected a JSON object".to_owned(),
            line: 1,
        });
    };

    if obj.contains_key("kind") {
        let Some(kind) = obj.get("kind").and_then(Value::as_str) else {
            return Err(ComparisonLoadError::InvalidBaseline {
                message: "baseline 'kind' must be a string".to_owned(),
                line: 1,
            });
        };
        if kind != BASELINE_KIND {
            return Err(ComparisonLoadError::InvalidBaseline {
                message: format!("unsupported baseline kind '{kind}' (expected '{BASELINE_KIND}')"),
                line: 1,
            });
        }
        if let Some(schema_val) = obj.get("schema").and_then(Value::as_u64) {
            let schema_u8 = u8::try_from(schema_val).unwrap_or(u8::MAX);
            if schema_u8 != BASELINE_SCHEMA {
                return Err(ComparisonLoadError::UnsupportedBaselineSchema(schema_u8));
            }
        }
        let baseline: BaselineReport =
            serde_json::from_str(raw).map_err(|e| ComparisonLoadError::InvalidBaseline {
                message: e.to_string(),
                line: e.line(),
            })?;
        validate_baseline(&baseline)?;
        return Ok(ParsedComparisonInput {
            report: baseline.into_report(),
            source_kind: ComparisonSourceKind::Baseline,
        });
    }

    if let Some(schema_val) = obj.get("schema").and_then(Value::as_u64) {
        let schema_u8 = u8::try_from(schema_val).unwrap_or(u8::MAX);
        if !is_supported_compare_schema(schema_u8) {
            return Err(ComparisonLoadError::UnsupportedReportSchema(schema_u8));
        }
    }

    let mut report: Report =
        serde_json::from_str(raw).map_err(|e| ComparisonLoadError::InvalidReport {
            message: e.to_string(),
            line: e.line(),
        })?;
    if !is_supported_compare_schema(report.schema) {
        return Err(ComparisonLoadError::UnsupportedReportSchema(report.schema));
    }
    if report.platform.trim().is_empty() {
        return Err(ComparisonLoadError::InvalidReport {
            message: "comparison report is missing a platform name".to_owned(),
            line: 1,
        });
    }
    if report.profile.trim().is_empty() {
        return Err(ComparisonLoadError::InvalidReport {
            message: "comparison report is missing a profile name".to_owned(),
            line: 1,
        });
    }
    if report.schema < SCHEMA {
        report.refresh_verdict();
    }
    Ok(ParsedComparisonInput {
        report,
        source_kind: ComparisonSourceKind::FullReport,
    })
}

fn validate_baseline(baseline: &BaselineReport) -> Result<(), ComparisonLoadError> {
    if baseline.kind != BASELINE_KIND {
        return Err(ComparisonLoadError::InvalidBaseline {
            message: format!(
                "unsupported baseline kind '{}' (expected '{BASELINE_KIND}')",
                baseline.kind
            ),
            line: 1,
        });
    }
    if baseline.schema != BASELINE_SCHEMA {
        return Err(ComparisonLoadError::UnsupportedBaselineSchema(
            baseline.schema,
        ));
    }
    if baseline.platform.trim().is_empty() {
        return Err(ComparisonLoadError::InvalidBaseline {
            message: "baseline is missing a platform name".to_owned(),
            line: 1,
        });
    }
    if baseline.profile.trim().is_empty() {
        return Err(ComparisonLoadError::InvalidBaseline {
            message: "baseline is missing a profile name".to_owned(),
            line: 1,
        });
    }
    if baseline.tool_version.trim().is_empty() {
        return Err(ComparisonLoadError::InvalidBaseline {
            message: "baseline is missing a tool_version".to_owned(),
            line: 1,
        });
    }
    if crate::report::try_parse_timestamp_order(&baseline.timestamp).is_none() {
        return Err(ComparisonLoadError::InvalidBaseline {
            message: "baseline carries an invalid timestamp".to_owned(),
            line: 1,
        });
    }
    let mut seen_ids = HashSet::with_capacity(baseline.controls.len());
    for control in &baseline.controls {
        if control.id.trim().is_empty() {
            return Err(ComparisonLoadError::InvalidBaseline {
                message: "baseline contains a control with an empty id".to_owned(),
                line: 1,
            });
        }
        if !seen_ids.insert(control.id.as_str()) {
            return Err(ComparisonLoadError::InvalidBaseline {
                message: format!("baseline contains duplicate control id '{}'", control.id),
                line: 1,
            });
        }
    }
    Ok(())
}

/// Fail closed when comparing reports or baselines captured on different
/// operating-system families (for example a Linux baseline on Windows).
pub fn validate_compatible_platform(prior: &Report, current: &Report) -> Result<(), String> {
    let prior_plat = prior.platform.trim();
    let curr_plat = current.platform.trim();
    if !prior_plat.eq_ignore_ascii_case(curr_plat) {
        return Err(format!(
            "comparison baseline platform '{prior_plat}' does not match current host platform '{curr_plat}'"
        ));
    }
    Ok(())
}

/// Compute elapsed seconds between `prior_ts` and `current_ts` using the
/// existing RFC 3339 / epoch parser, returning `None` if either timestamp is
/// unparseable or the prior timestamp is in the future relative to current.
pub fn compute_baseline_age_secs(prior_ts: &str, current_ts: &str) -> Option<u64> {
    let (prior_secs, _) = crate::report::try_parse_timestamp_order(prior_ts)?;
    let (curr_secs, _) = crate::report::try_parse_timestamp_order(current_ts)?;
    curr_secs.checked_sub(prior_secs)
}

/// Format an elapsed baseline age in seconds as concise deterministic text.
pub fn format_baseline_age(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    if hours < 24 {
        return if rem_mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_mins}m")
        };
    }
    let days = hours / 24;
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem_hours}h")
    }
}

/// Validate a user-specified destination path for `--save-baseline`.
///
/// Refuses empty paths, network/UNC/device paths, directories, symbolic links,
/// and non-existent or symlinked parent directories.
pub fn validate_save_baseline_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err("baseline path must not be empty".to_owned());
    }
    if let Some(text) = path.to_str() {
        let bytes = text.as_bytes();
        if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/')
        {
            return Err(
                "baseline path must be a local path, not a network or device path".to_owned(),
            );
        }
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = path.components().next()
            && !matches!(prefix.kind(), Prefix::Disk(_))
        {
            return Err(
                "baseline path must be a local path, not a network or device path".to_owned(),
            );
        }
    }
    let Some(file_name) = path.file_name() else {
        return Err("baseline path must name a file, not a directory".to_owned());
    };
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err("baseline path must name a regular file".to_owned());
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("baseline path must not be a symbolic link".to_owned());
        }
        Ok(meta) if meta.is_dir() => {
            return Err("baseline path is a directory, expected a file path".to_owned());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("cannot inspect baseline path: {err}"));
        }
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("baseline parent directory must not be a symbolic link".to_owned());
        }
        Ok(meta) if !meta.is_dir() => {
            return Err("baseline parent path is not a directory".to_owned());
        }
        Ok(_) => {}
        Err(err) => {
            return Err(format!("cannot access baseline parent directory: {err}"));
        }
    }
    Ok(parent.to_path_buf())
}

fn unique_baseline_tmp_path(parent: &Path, target: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("baseline");
    parent.join(format!(".{stem}.{pid}.{nanos}.{seq}.tmp"))
}

/// Write a reduced [`BaselineReport`] atomically to `path`, replacing any
/// existing regular file at `path`.
pub fn write_baseline_atomic(path: &Path, baseline: &BaselineReport) -> Result<(), String> {
    let parent = validate_save_baseline_path(path)?;
    let mut content = serde_json::to_string_pretty(baseline)
        .map_err(|e| format!("failed to serialize baseline JSON: {e}"))?;
    content.push('\n');

    let tmp_path = unique_baseline_tmp_path(&parent, path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            if let Ok(dir_handle) = fs::File::open(&parent) {
                let _ = dir_handle.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write baseline atomically: {err}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{MIN_COMPARE_SCHEMA, Report};

    fn sample_report() -> Report {
        let host = crate::platform::discover();
        let mut report = Report::build_filtered(&host, "strict", &[], &[]);
        report.timestamp = "2026-11-01T10:00:00Z".to_owned();
        report.os_version = Some("10.0.22631".to_owned());
        report.edition = Some("Windows 11 Pro".to_owned());
        report
    }

    #[test]
    fn baseline_roundtrip_reduces_fields_and_preserves_diff_state() {
        let report = sample_report();
        let baseline = BaselineReport::from_report(&report);
        assert_eq!(baseline.kind, BASELINE_KIND);
        assert_eq!(baseline.schema, BASELINE_SCHEMA);
        assert_eq!(baseline.controls.len(), report.results.len());

        let json = serde_json::to_string_pretty(&baseline).expect("serialize baseline");
        // Reduced format must not carry full-report source tables or raw command output.
        assert!(!json.contains("\"sources\""));
        assert!(!json.contains("\"management\""));
        assert!(!json.contains("\"posture\""));

        let parsed = parse_comparison_input(&json).expect("parse reduced baseline");
        assert_eq!(parsed.source_kind, ComparisonSourceKind::Baseline);
        assert_eq!(parsed.report.platform, report.platform);
        assert_eq!(parsed.report.profile, report.profile);
        assert_eq!(parsed.report.os_version, report.os_version);
        assert_eq!(parsed.report.edition, report.edition);
        assert_eq!(parsed.report.results.len(), report.results.len());
    }

    #[test]
    fn parse_comparison_input_rejects_tampered_corrupt_and_unsupported_inputs() {
        let report = sample_report();
        let baseline = BaselineReport::from_report(&report);
        let mut val = serde_json::to_value(&baseline).expect("to value");

        // Planted negative control 1: injected unknown field fails closed.
        val.as_object_mut()
            .unwrap()
            .insert("injected".to_owned(), serde_json::json!("tampered"));
        let err = parse_comparison_input(&val.to_string()).expect_err("unknown field");
        assert!(matches!(err, ComparisonLoadError::InvalidBaseline { .. }));

        // Planted negative control 2: unsupported baseline schema fails closed.
        let mut bad_schema = serde_json::to_value(&baseline).expect("to value");
        bad_schema["schema"] = serde_json::json!(99);
        let err = parse_comparison_input(&bad_schema.to_string()).expect_err("schema 99");
        assert_eq!(err, ComparisonLoadError::UnsupportedBaselineSchema(99));

        // Planted negative control 3: duplicate control IDs fail closed.
        let mut dup = baseline.clone();
        dup.controls = vec![
            BaselineControl {
                id: "windows.advertising.id".to_owned(),
                title: "Advertising ID".to_owned(),
                section: "advertising".to_owned(),
                outcome: Outcome::Pass,
                observed: Some("disabled".to_owned()),
            },
            BaselineControl {
                id: "windows.advertising.id".to_owned(),
                title: "Advertising ID".to_owned(),
                section: "advertising".to_owned(),
                outcome: Outcome::Drift,
                observed: Some("enabled".to_owned()),
            },
        ];
        let err = parse_comparison_input(&serde_json::to_string(&dup).unwrap())
            .expect_err("duplicate control id");
        assert!(matches!(err, ComparisonLoadError::InvalidBaseline { .. }));

        // Planted negative control 4: truncated JSON fails closed.
        let err = parse_comparison_input("{\"kind\":\"privr_baseline\"").expect_err("truncated");
        assert!(matches!(err, ComparisonLoadError::MalformedJson { .. }));

        // Planted negative control 5: unsupported full report schema 1 and 99 fail closed.
        let mut old_report = serde_json::to_value(&report).expect("to value");
        old_report["schema"] = serde_json::json!(MIN_COMPARE_SCHEMA - 1);
        let err = parse_comparison_input(&old_report.to_string()).expect_err("schema 1");
        assert_eq!(
            err,
            ComparisonLoadError::UnsupportedReportSchema(MIN_COMPARE_SCHEMA - 1)
        );
    }

    #[test]
    fn cross_platform_check_fails_closed() {
        let mut prior = sample_report();
        prior.platform = "linux".to_owned();
        let mut current = sample_report();
        current.platform = "windows".to_owned();

        let err = validate_compatible_platform(&prior, &current)
            .expect_err("linux baseline on windows must fail closed");
        assert!(err.contains("linux"));
        assert!(err.contains("windows"));
    }

    #[test]
    fn baseline_age_calculation_and_formatting() {
        assert_eq!(
            compute_baseline_age_secs("2026-11-01T10:00:00Z", "2026-11-01T10:00:45Z"),
            Some(45)
        );
        assert_eq!(
            compute_baseline_age_secs("2026-11-01T10:00:00Z", "2026-11-04T12:00:00Z"),
            Some(3 * 86400 + 2 * 3600)
        );
        // Backwards clock skew returns None rather than wrapping.
        assert_eq!(
            compute_baseline_age_secs("2026-11-05T10:00:00Z", "2026-11-01T10:00:00Z"),
            None
        );

        assert_eq!(format_baseline_age(0), "0s");
        assert_eq!(format_baseline_age(45), "45s");
        assert_eq!(format_baseline_age(120), "2m");
        assert_eq!(format_baseline_age(3600), "1h");
        assert_eq!(format_baseline_age(3600 + 900), "1h 15m");
        assert_eq!(format_baseline_age(86400), "1d");
        assert_eq!(format_baseline_age(3 * 86400 + 2 * 3600), "3d 2h");
    }

    #[test]
    fn atomic_write_creates_replaces_and_refuses_unsafe_targets() {
        let dir = crate::journal::TestDirectory::new();
        let file = dir.0.join("baseline.json");
        let report = sample_report();
        let mut baseline = BaselineReport::from_report(&report);

        write_baseline_atomic(&file, &baseline).expect("initial save");
        let first = fs::read_to_string(&file).expect("read first");
        assert!(first.contains("\"privr_baseline\""));

        // Overwrite atomically with updated timestamp.
        baseline.timestamp = "2026-11-02T12:00:00Z".to_owned();
        write_baseline_atomic(&file, &baseline).expect("overwrite save");
        let second = fs::read_to_string(&file).expect("read second");
        assert!(second.contains("2026-11-02T12:00:00Z"));
        assert!(!second.contains("2026-11-01T10:00:00Z"));

        // No stray temp files remain in the directory.
        let entries: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);

        // Refuses writing onto an existing directory.
        let err = write_baseline_atomic(&dir.0, &baseline).expect_err("directory rejected");
        assert!(err.contains("directory"));

        // Refuses UNC/network paths.
        let err = write_baseline_atomic(Path::new(r"\\server\share\baseline.json"), &baseline)
            .expect_err("UNC rejected");
        assert!(err.contains("network or device"));

        // Refuses missing parent directory.
        let missing = dir.0.join("nonexistent-subdir").join("baseline.json");
        let err = write_baseline_atomic(&missing, &baseline).expect_err("missing parent rejected");
        assert!(err.contains("parent directory"));
    }
}
