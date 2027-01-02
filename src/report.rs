//! Building and rendering a check report.

mod compact;
mod verdict;

pub use verdict::{ReportStatus, Verdict};

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::catalog;
use crate::engine::evaluate::{Mode, Resolution, evaluate};
use crate::model::Profile;
use crate::model::applicability::Applies;
use crate::model::host::{Fact, HostFacts, ManagementAuthority};
use crate::model::outcome::{ControlResult, Exception, Outcome, Summary};
use crate::model::posture::{FrictionTier, PostureVector};
use crate::model::residue::{LINKED_ROOT_SKIPPED, NATIVE_HANDOFF_SKIPPED};
use crate::ui::{Ui, style};

/// Evidence completeness for the controls selected by a plan.
#[derive(Default)]
pub(crate) struct PlanScope {
    pub summary: Summary,
    pub unresolved_controls: Vec<String>,
}

impl PlanScope {
    pub fn record(&mut self, result: &ControlResult) {
        self.summary.record(result);
        if result.outcome.conceals_state() {
            self.unresolved_controls.push(result.id.clone());
        }
    }
}

fn source_refs(sources: &mut Vec<SourceEntry>, compiled: &[catalog::Source]) -> Vec<u32> {
    compiled
        .iter()
        .map(|source| {
            let entry = SourceEntry {
                url: source.url.to_owned(),
                claim: source
                    .claim
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                reviewed: source.reviewed.to_owned(),
            };
            if let Some(index) = sources.iter().position(|existing| existing == &entry) {
                index as u32
            } else {
                sources.push(entry);
                (sources.len() - 1) as u32
            }
        })
        .collect()
}

/// Minimum report schema version accepted by `--compare` and MCP `compare`.
pub const MIN_COMPARE_SCHEMA: u8 = 2;

/// The report schema version. Any change to the shape of this output is a
/// change to a published contract and must bump this.
///
/// Schema 2 adds the source table and, on each result, the policy mode,
/// desired state, observed state, observation reason, observation basis, and
/// confidence flag. Schema 3 adds explicit top-level `status`, `statement`,
/// and `next` fields derived from the same summary as `exit_code()` and text
/// rendering. `--compare` accepts both schema 2 and schema 3 saved reports.
pub const SCHEMA: u8 = 3;

/// Whether `schema` is accepted as a prior baseline for report comparisons.
pub const fn is_supported_compare_schema(schema: u8) -> bool {
    schema >= MIN_COMPARE_SCHEMA && schema <= SCHEMA
}

/// Civil date and time in UTC: year, month, day, hour, minute, second.
pub fn civil_from_seconds(total_secs: u64) -> (i64, u8, u8, u8, u8, u8) {
    let day_secs = total_secs % 86400;
    let hour = (day_secs / 3600) as u8;
    let min = ((day_secs % 3600) / 60) as u8;
    let sec = (day_secs % 60) as u8;

    let z = (total_secs / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let year = if m <= 2 { y + 1 } else { y };

    (year, m, d, hour, min, sec)
}

/// Seconds since 1970-01-01 00:00:00 UTC for civil date and time.
pub fn seconds_from_civil(y: i64, m: u8, d: u8, h: u8, min: u8, s: u8) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u32;
    let doy = ((153 * mp + 2) / 5 + d as u32).saturating_sub(1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    (days.max(0) as u64) * 86400 + (h as u64) * 3600 + (min as u64) * 60 + (s as u64)
}

/// Format a SystemTime as an RFC 3339 UTC string (e.g. 2026-11-08T15:24:30Z).
pub fn format_rfc3339_utc(time: std::time::SystemTime) -> String {
    let duration = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let (year, month, day, hour, min, sec) = civil_from_seconds(duration.as_secs());
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Format any stored timestamp (RFC 3339 or legacy float epoch) as human-readable UTC text.
pub fn format_timestamp_display(raw: &str) -> String {
    let raw = raw.trim();
    if let Some((secs, _)) = try_parse_timestamp_order(raw) {
        let (year, m, d, hour, min, sec) = civil_from_seconds(secs);
        return format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC");
    }
    raw.to_string()
}

/// Parse a timestamp string into sortable `(seconds, nanoseconds)` components,
/// returning `None` for out-of-range dates, malformed timestamps, non-finite or
/// negative floats, or unrecognized timezone offsets.
pub fn try_parse_timestamp_order(ts: &str) -> Option<(u64, u32)> {
    let ts = ts.trim();
    if ts.is_empty() {
        return None;
    }
    if let Ok(epoch_f) = ts.parse::<f64>() {
        if !epoch_f.is_finite() || epoch_f < 0.0 || epoch_f >= u64::MAX as f64 {
            return None;
        }
        let secs = epoch_f.trunc() as u64;
        let nanos = (epoch_f.fract() * 1_000_000_000.0).round() as u32;
        if nanos >= 1_000_000_000 {
            return Some((secs.checked_add(1)?, nanos - 1_000_000_000));
        }
        return Some((secs, nanos));
    }
    let (date, rest) = ts.split_once('T')?;
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let m: u8 = parts[1].parse().ok()?;
    let d: u8 = parts[2].parse().ok()?;
    if y < 1970 || !(1..=12).contains(&m) {
        return None;
    }
    let is_leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max_days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_days).contains(&d) {
        return None;
    }

    // Parse required RFC 3339 timezone designator (`Z`/`z` or `±HH:MM`).
    let (time_and_frac, offset_secs): (&str, i64) =
        if let Some(stripped) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            (stripped, 0)
        } else if rest.len() >= 6 {
            let split_at = rest.len() - 6;
            let sign_byte = rest.as_bytes()[split_at];
            if (sign_byte == b'+' || sign_byte == b'-') && rest.as_bytes()[split_at + 3] == b':' {
                let oh_str = &rest[split_at + 1..split_at + 3];
                let om_str = &rest[split_at + 4..split_at + 6];
                if !oh_str.bytes().all(|b| b.is_ascii_digit())
                    || !om_str.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let oh: i64 = oh_str.parse().ok()?;
                let om: i64 = om_str.parse().ok()?;
                if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                    return None;
                }
                let mag = oh * 3600 + om * 60;
                let signed = if sign_byte == b'+' { mag } else { -mag };
                (&rest[..split_at], signed)
            } else {
                return None;
            }
        } else {
            return None;
        };

    let (time_str, subsec_str) = match time_and_frac.split_once('.') {
        Some((t, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (t, Some(frac))
        }
        None => (time_and_frac, None),
    };
    let time_parts: Vec<&str> = time_str.split(':').collect();
    if time_parts.len() != 3
        || !time_parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let h: u8 = time_parts[0].parse().ok()?;
    let min: u8 = time_parts[1].parse().ok()?;
    let s: u8 = time_parts[2].parse().ok()?;
    if h >= 24 || min >= 60 || s > 60 {
        return None;
    }

    let local_secs = i128::from(seconds_from_civil(y, m, d, h, min, s));
    let utc_secs = local_secs - i128::from(offset_secs);
    if utc_secs < 0 || utc_secs > i128::from(u64::MAX) {
        return None;
    }

    // Right-pad fractional seconds to 9 digits (nanoseconds) so `.5` = 500_000_000 ns
    // and `.05` = 50_000_000 ns.
    let nanos = if let Some(frac) = subsec_str {
        let mut padded = [b'0'; 9];
        for (slot, byte) in padded.iter_mut().zip(frac.bytes().take(9)) {
            *slot = byte;
        }
        std::str::from_utf8(&padded).ok()?.parse::<u32>().ok()?
    } else {
        0
    };
    Some((utc_secs as u64, nanos))
}

/// Parse a timestamp string into sortable (seconds, nanoseconds) components.
pub fn parse_timestamp_order(ts: &str) -> (u64, u32) {
    try_parse_timestamp_order(ts).unwrap_or((0, 0))
}

/// Default timestamp provider for backward-compatible deserialization of historical reports.
fn default_timestamp() -> String {
    format_rfc3339_utc(std::time::SystemTime::now())
}

/// Default tool version provider for backward-compatible deserialization of historical reports.
fn default_tool_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// One compiled primary source, shared by every result that cites it.
///
/// Claims and URLs are compiled public text. The table does not carry raw
/// observations, paths, or command output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceEntry {
    pub url: String,
    pub claim: String,
    pub reviewed: String,
}

/// Whether an organization manages this host, as far as `privr` can tell.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementState {
    Managed,
    Unmanaged,
    #[default]
    Unknown,
}

/// Host management, reduced to a state and the kinds of evidence found.
///
/// Carries no identifier: no tenant, domain, enrollment, or policy object
/// name ever reaches a report.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManagementSummary {
    pub state: ManagementState,
    /// The kinds of authority found, when managed: `mdm`, `group_policy`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ManagementAuthority>,
}

impl ManagementSummary {
    pub fn from_host(host: &HostFacts) -> Self {
        match &host.managed {
            Fact::Known(management) if management.is_managed() => Self {
                state: ManagementState::Managed,
                evidence: management.authorities().to_vec(),
            },
            Fact::Known(_) => Self {
                state: ManagementState::Unmanaged,
                evidence: Vec::new(),
            },
            Fact::NotPresent | Fact::Unknown => Self::default(),
        }
    }

    /// The operator-facing lines for this state, if any.
    ///
    /// A managed host gets a plain warning in the caveat style. An unknown
    /// state gets a muted note that claims nothing. An unmanaged host gets
    /// nothing, because that is the ordinary case.
    pub fn render(&self, ui: &Ui) -> Option<String> {
        match self.state {
            ManagementState::Managed => {
                let kinds = self
                    .evidence
                    .iter()
                    .map(|kind| kind.display_name())
                    .collect::<Vec<_>>()
                    .join(", ");
                let headline = if kinds.is_empty() {
                    "Warning: this device is managed by an organization.".to_owned()
                } else {
                    format!("Warning: this device is managed by an organization ({kinds}).")
                };
                let body = "The organization can set policies, collect diagnostics, and may \
                            monitor this device. privr cannot make a managed device private, \
                            so do not assume privacy on it. Settings in policy stores are \
                            reported but never changed.";
                Some(format!(
                    "{}\n{}\n",
                    ui.paint(style::CAVEAT, &ui.wrap(&headline, 0)),
                    ui.paint_lines(style::CAVEAT, &ui.wrap(body, 0))
                ))
            }
            ManagementState::Unknown => Some(format!(
                "{}\n",
                ui.paint_lines(
                    style::MUTED,
                    &ui.wrap(
                        "Note: whether an organization manages this device could not be \
                         established, so privr will not change machine policy.",
                        0,
                    )
                )
            )),
            ManagementState::Unmanaged => None,
        }
    }
}

/// Whether a drifting control's remediation was withheld because an
/// organization manages the host. Plan and apply, in the CLI and over MCP,
/// count these as `managed_withheld`.
pub fn withheld_by_management(result: &ControlResult) -> bool {
    result.remediation_reason == Some(crate::model::outcome::RemediationReason::ManagedExternally)
}

/// The `management` and `managed_withheld` fields of plan and apply JSON, for
/// reports assembled as JSON values. They match the CLI report fields.
pub fn management_fields(
    host: &HostFacts,
    withheld: usize,
) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "management".to_owned(),
        serde_json::to_value(ManagementSummary::from_host(host)).unwrap_or_default(),
    );
    fields.insert("managed_withheld".to_owned(), withheld.into());
    fields
}

/// The management lines for plan and apply output.
///
/// `withheld` counts drifting controls whose remediation was refused because
/// an organization manages the host.
pub fn management_notice(ui: &Ui, management: &ManagementSummary, withheld: usize) -> String {
    let mut out = management.render(ui).unwrap_or_default();
    if withheld > 0 {
        let line = format!(
            "{withheld} {} withheld: this device is managed, and privr does not override Group \
             Policy or MDM.",
            count_label(withheld, "change", "changes")
        );
        out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&line, 0)));
        out.push('\n');
    }
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema: u8,
    pub complete: bool,
    /// Machine-readable report status (`ok`, `drift`, or `incomplete`).
    #[serde(default)]
    pub status: ReportStatus,
    /// Grounded summary sentence derived from the full-scope summary.
    #[serde(default)]
    pub statement: String,
    /// Concise next-step guidance derived from the full-scope summary.
    #[serde(default)]
    pub next: String,
    pub truncated: bool,
    pub profile: String,
    pub platform: String,
    /// Timestamp when observation took place (UTC seconds.millis).
    #[serde(default = "default_timestamp")]
    pub timestamp: String,
    /// The privr binary version producing this report.
    #[serde(default = "default_tool_version")]
    pub tool_version: String,
    /// The vendor's own version string. Carries no machine identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// How many controls this build carries.
    ///
    /// Emitted alongside the summary because completeness and coverage are
    /// different claims, and a consumer that sees only the first will overstate
    /// what the report established.
    pub carried: usize,
    /// Whether an organization manages this host. Shown with every summary,
    /// because no posture on a managed device amounts to privacy.
    #[serde(default)]
    pub management: ManagementSummary,
    pub summary: Summary,
    pub posture: PostureVector,
    /// Compiled source metadata cited by `results`, in first-seen catalogue order.
    pub sources: Vec<SourceEntry>,
    pub results: Vec<ControlResult>,
}

fn render_meter(ui: &Ui, compliant: usize, total: usize, width: usize) -> String {
    if total == 0 {
        let empty_char = if ui.unicode() { "·" } else { "." };
        let bar = empty_char.repeat(width);
        return format!("[{}]", ui.paint(style::MUTED, &bar));
    }

    // Floor rather than round so a full bar only appears when every evaluated
    // control passes, matching the floored compliance percentage beside it.
    let filled_count = (compliant * width) / total;
    let filled_count = filled_count.min(width);
    let empty_count = width.saturating_sub(filled_count);

    let (fill_char, empty_char) = if ui.unicode() {
        ("█", "░")
    } else {
        ("=", ".")
    };

    let filled_str = fill_char.repeat(filled_count);
    let empty_str = empty_char.repeat(empty_count);

    let colored_fill = if filled_count > 0 {
        ui.paint(style::outcome_style(Outcome::Pass), &filled_str)
    } else {
        String::new()
    };

    let colored_empty = if empty_count > 0 {
        ui.paint(style::outcome_style(Outcome::Drift), &empty_str)
    } else {
        String::new()
    };

    format!("[{colored_fill}{colored_empty}]")
}

impl Report {
    /// Evaluate every applicable control against this host.
    #[cfg(test)]
    pub fn build(host: &HostFacts, profile: &str) -> Self {
        Self::build_filtered(host, profile, &[], &[])
    }

    /// Evaluate filtered controls against this host.
    pub fn build_filtered(
        host: &HostFacts,
        profile: &str,
        control_filter: &[String],
        section_filter: &[String],
    ) -> Self {
        Self::build_filtered_workload(host, Some(profile), None, control_filter, section_filter)
    }

    /// Evaluate filtered controls against this host with optional workload persona.
    pub fn build_filtered_workload(
        host: &HostFacts,
        profile: Option<&str>,
        workload: Option<crate::model::posture::WorkloadPersona>,
        control_filter: &[String],
        section_filter: &[String],
    ) -> Self {
        Self::build_with_context(
            &catalog::Context::live(host),
            profile,
            workload,
            control_filter,
            section_filter,
        )
    }

    pub(crate) fn build_with_context(
        context: &catalog::Context,
        profile: Option<&str>,
        workload: Option<crate::model::posture::WorkloadPersona>,
        control_filter: &[String],
        section_filter: &[String],
    ) -> Self {
        let host = context.host;
        let selected_profile = profile
            .and_then(|p| p.parse::<Profile>().ok())
            .unwrap_or_default();
        let all_controls = catalog::all();
        let recommended_ids: Option<std::collections::BTreeSet<String>> = workload.map(|w| {
            all_controls
                .iter()
                .filter(|c| {
                    crate::engine::recommend::is_control_recommended_for_workload(&c.spec, w, None)
                })
                .map(|c| c.spec.id.clone())
                .collect()
        });

        let mut sources = Vec::new();
        let mut results: Vec<ControlResult> = all_controls
            .iter()
            .filter(|c| {
                let matches_control = control_filter.is_empty()
                    || control_filter
                        .iter()
                        .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                let matches_section = section_filter.is_empty()
                    || section_filter.iter().any(|sec| {
                        c.spec.section.eq_ignore_ascii_case(sec)
                            || c.spec
                                .section
                                .to_ascii_lowercase()
                                .starts_with(&sec.to_ascii_lowercase())
                    });
                matches_control && matches_section
            })
            .map(|control| {
                let mode = if !control_filter.is_empty() {
                    Mode::Enforce
                } else if let Some(ids) = recommended_ids.as_ref() {
                    if ids.contains(&control.spec.id) {
                        Mode::Enforce
                    } else if control.spec.min_profile == Profile::Restrictive {
                        Mode::Review
                    } else {
                        Mode::Ignore
                    }
                } else if control.spec.min_profile <= selected_profile {
                    Mode::Enforce
                } else {
                    Mode::Ignore
                };
                // Keep observation in this adapter layer. The pure evaluator
                // owns outcome precedence, including Ignore before applicability.
                // Not-selected and not-applicable controls do not run a probe.
                // The skipped placeholder is not a failed observation.
                let resolution = if mode == Mode::Ignore
                    || control.spec.applicability.resolve(host).applies != Applies::Yes
                {
                    Resolution::skipped()
                } else {
                    control.observe(context)
                };
                let mut result = evaluate(&control.spec, mode, &resolution, host, Exception::None);
                result.source_refs = source_refs(&mut sources, control.sources);
                result
            })
            .collect();

        // Deterministic order, so two runs are diffable without normalisation.
        results.sort_by(|a, b| (&a.section, &a.id).cmp(&(&b.section, &b.id)));

        let summary = Summary::of(&results);
        let mut posture = PostureVector::new();
        for r in &results {
            posture.record(r.dimension, r.outcome);
        }

        let profile_str = if let Some(w) = workload {
            format!("workload:{}", w.as_str())
        } else {
            profile.unwrap_or("baseline").to_owned()
        };

        let timestamp = format_rfc3339_utc(std::time::SystemTime::now());
        let complete = summary.is_complete();
        let carried = all_controls.len();
        let verdict = Verdict::for_check(&summary, complete, carried);

        Self {
            schema: SCHEMA,
            complete,
            status: verdict.status,
            statement: verdict.statement.to_owned(),
            next: verdict.next.to_owned(),
            truncated: false,
            profile: profile_str,
            platform: host.platform.as_str().to_owned(),
            timestamp,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            os_version: host.version.known().map(|v| v.display.clone()),
            edition: host.edition.known().cloned(),
            management: ManagementSummary::from_host(host),
            carried,
            summary,
            posture,
            sources,
            results,
        }
    }

    pub fn build_with_policy(
        context: &catalog::Context,
        policy: &crate::policy::CustomPolicy,
        control_filter: &[String],
        section_filter: &[String],
    ) -> Self {
        let host = context.host;
        let selected_profile = policy.extends;
        let all_controls = catalog::all();
        let today = crate::policy::today_iso();

        let mut sources = Vec::new();
        let mut results: Vec<ControlResult> = all_controls
            .into_iter()
            .filter(|c| {
                let matches_control = control_filter.is_empty()
                    || control_filter
                        .iter()
                        .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                let matches_section = section_filter.is_empty()
                    || section_filter.iter().any(|sec| {
                        c.spec.section.eq_ignore_ascii_case(sec)
                            || c.spec
                                .section
                                .to_ascii_lowercase()
                                .starts_with(&sec.to_ascii_lowercase())
                    });
                matches_control && matches_section
            })
            .map(|mut control| {
                let override_opt = policy.controls.get(&control.spec.id);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if !control_filter.is_empty() || control.spec.min_profile <= selected_profile
                {
                    Mode::Enforce
                } else {
                    Mode::Ignore
                };

                crate::policy::apply_desired_override(&mut control.spec, override_opt);

                let resolution = if mode == Mode::Ignore
                    || control.spec.applicability.resolve(host).applies != Applies::Yes
                {
                    Resolution::skipped()
                } else {
                    control.observe(context)
                };

                let exception = policy
                    .exceptions
                    .iter()
                    .filter(|e| {
                        e.control == control.spec.id
                            && resolution.state.as_ref().map(|s| s.0.as_str())
                                == Some(e.accepted.as_str())
                    })
                    .map(|e| e.status(&today))
                    .fold(Exception::None, |best, status| match (best, status) {
                        (Exception::Active, _) | (_, Exception::Active) => Exception::Active,
                        (Exception::Expired, _) | (_, Exception::Expired) => Exception::Expired,
                        _ => Exception::None,
                    });

                let mut result = evaluate(&control.spec, mode, &resolution, host, exception);
                result.source_refs = source_refs(&mut sources, control.sources);
                result
            })
            .collect();

        results.sort_by(|a, b| (&a.section, &a.id).cmp(&(&b.section, &b.id)));

        let summary = Summary::of(&results);
        let mut posture = PostureVector::new();
        for r in &results {
            posture.record(r.dimension, r.outcome);
        }

        let profile_str = format!("custom (extends {})", selected_profile.as_str());

        let timestamp = format_rfc3339_utc(std::time::SystemTime::now());
        let complete = summary.is_complete();
        let carried = catalog::all().len();
        let verdict = Verdict::for_check(&summary, complete, carried);

        Self {
            schema: SCHEMA,
            complete,
            status: verdict.status,
            statement: verdict.statement.to_owned(),
            next: verdict.next.to_owned(),
            truncated: false,
            profile: profile_str,
            platform: host.platform.as_str().to_owned(),
            timestamp,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            os_version: host.version.known().map(|v| v.display.clone()),
            edition: host.edition.known().cloned(),
            management: ManagementSummary::from_host(host),
            summary,
            posture,
            carried,
            sources,
            results,
        }
    }

    /// Derive the canonical status, sentence, and next step from this report's summary.
    pub fn verdict(&self) -> Verdict {
        Verdict::for_check(&self.summary, self.complete, self.carried)
    }

    /// Synchronize stored `status`, `statement`, and `next` with `self.verdict()`.
    pub fn refresh_verdict(&mut self) {
        let verdict = self.verdict();
        self.status = verdict.status;
        self.statement = verdict.statement.to_owned();
        self.next = verdict.next.to_owned();
    }

    /// The process exit code this report implies.
    pub fn exit_code(&self) -> i32 {
        self.verdict().status.exit_code()
    }

    pub fn to_text(&self, ui: &Ui, show_all: bool) -> String {
        let mut out = String::new();
        let labels = ["Profile", "Platform", "Coverage", "Posture"];
        let label_width = Ui::label_width(&labels);

        let push_field = |out: &mut String, label: &str, value: &str| {
            out.push_str(&ui.field(label, label_width));
            out.push(' ');
            out.push_str(&ui.wrap_after(value, label_width + 1));
            out.push('\n');
        };

        push_field(&mut out, "Profile", &self.profile);

        let platform = match (&self.edition, &self.os_version) {
            (Some(edition), Some(version)) => {
                format!(
                    "{} {edition}, {version}",
                    crate::ui::platform_name(&self.platform)
                )
            }
            _ => crate::ui::platform_name(&self.platform).to_owned(),
        };
        push_field(&mut out, "Platform", &platform);

        // Before any count or meter, so no posture reads as privacy on a
        // device an organization controls.
        if let Some(lines) = self.management.render(ui) {
            out.push_str(&lines);
        }

        // Completeness and coverage are separate claims, and only showing the
        // first lets a thin catalogue read as a clean machine.
        let evaluated = self.summary.evaluated();
        let coverage = if self.complete {
            format!(
                "{evaluated} of {} controls in this build (not a full picture of this machine)",
                self.carried
            )
        } else {
            format!(
                "{evaluated} of {} controls, {} could not be established (not a full picture of this machine)",
                self.carried,
                self.summary.concealed()
            )
        };
        push_field(&mut out, "Coverage", &coverage);

        // Keep unavailable and excluded outcomes visible even when nothing
        // enters the evaluated denominator.
        let mut counts = vec![format!("{} pass", self.summary.pass)];
        for (count, label) in [
            (self.summary.drift, "drift"),
            (self.summary.review, "review"),
            (self.summary.unknown, "unknown"),
            (self.summary.error, "error"),
            (self.summary.not_checked, "not checked"),
            (self.summary.not_applicable, "not applicable"),
            (self.summary.not_selected, "not selected"),
        ] {
            if count > 0 {
                counts.push(format!("{count} {label}"));
            }
        }
        if self.summary.active_exceptions > 0 {
            let noun = if self.summary.active_exceptions == 1 {
                "active exception"
            } else {
                "active exceptions"
            };
            counts.push(format!("{} {noun}", self.summary.active_exceptions));
        }
        let breakdown = format!("({})", counts.join(", "));

        let not_evaluated = self.summary.unknown
            + self.summary.error
            + self.summary.not_checked
            + self.summary.not_applicable
            + self.summary.not_selected;
        let mut posture_bits = Vec::new();
        if self.summary.unknown > 0 {
            posture_bits.push(format!("{} unknown", self.summary.unknown));
        }
        if self.summary.not_checked > 0 {
            posture_bits.push(format!("{} not checked", self.summary.not_checked));
        }
        if self.summary.error > 0 {
            posture_bits.push(format!("{} error", self.summary.error));
        }
        let posture_value = if evaluated == 0 {
            let lead = if posture_bits.is_empty() {
                String::new()
            } else {
                format!("{} · ", posture_bits.join(", "))
            };
            if not_evaluated == 0 {
                format!("{lead}no evaluated controls")
            } else {
                format!("{lead}no evaluated controls ({not_evaluated} not evaluated)")
            }
        } else if posture_bits.is_empty() {
            format!(
                "{} of {evaluated} evaluated controls pass",
                self.summary.pass
            )
        } else {
            format!(
                "{} · {} of {evaluated} evaluated controls pass ({not_evaluated} not evaluated)",
                posture_bits.join(", "),
                self.summary.pass
            )
        };
        let posture_style =
            if self.summary.is_complete() && self.summary.drift == 0 && self.summary.review == 0 {
                style::outcome_style(Outcome::Pass)
            } else {
                style::VALUE
            };
        let meter = render_scope_meter(
            ui,
            self.summary.pass,
            self.summary.drift + self.summary.review,
            not_evaluated,
            10,
        );
        out.push_str(&ui.field("Posture", label_width));
        out.push(' ');
        out.push_str(&ui.paint_lines(
            posture_style,
            &ui.wrap_after(&posture_value, label_width + 1),
        ));
        out.push('\n');
        let meter_visual = 12;
        let breakdown_used = label_width + 1 + meter_visual + 1;
        let wrapped_breakdown = ui.wrap_after(&breakdown, breakdown_used);
        out.push_str(&" ".repeat(label_width + 1));
        out.push_str(&meter);
        out.push(' ');
        out.push_str(&ui.paint_lines(style::MUTED, &wrapped_breakdown));
        out.push('\n');

        let active_dimensions: Vec<_> = self
            .posture
            .dimensions
            .iter()
            .filter(|(_, metrics)| show_all || (metrics.evaluated() + metrics.concealed > 0))
            .collect();

        if !active_dimensions.is_empty() {
            out.push_str(&format!(
                "\n{}\n",
                ui.paint(style::HEADING, "Posture Dimensions")
            ));
            for (dim, metrics) in active_dimensions {
                // The denominator is evaluated controls only. Unknowns stay
                // beside the percentage so they cannot look like failures or
                // disappear from the line.
                let evaluated_here = metrics.evaluated();
                let (meter, status_col, details) =
                    if let Some(pct) = (metrics.compliant * 100).checked_div(evaluated_here) {
                        let meter = render_meter(ui, metrics.compliant, evaluated_here, 8);
                        let pct_str = format!("{pct:>3}% compliant");
                        let pct_style = if metrics.drift > 0 {
                            style::outcome_style(Outcome::Drift)
                        } else if metrics.concealed > 0 || metrics.review > 0 {
                            style::VALUE
                        } else {
                            style::outcome_style(Outcome::Pass)
                        };
                        let styled_pct = ui.paint(pct_style, &format!("{pct_str:<15}"));
                        let mut detail_str =
                            format!("({}/{} evaluated pass", metrics.compliant, evaluated_here);
                        if metrics.drift > 0 {
                            detail_str.push_str(&format!(", {} drifted", metrics.drift));
                        }
                        if metrics.review > 0 {
                            detail_str.push_str(&format!(", {} review", metrics.review));
                        }
                        if metrics.concealed > 0 {
                            detail_str.push_str(&format!(", {} unknown", metrics.concealed));
                        }
                        detail_str.push(')');
                        (meter, styled_pct, ui.paint(style::MUTED, &detail_str))
                    } else if metrics.concealed > 0 {
                        let meter = render_meter(ui, 0, 0, 8);
                        (
                            meter,
                            ui.paint(style::VALUE, &format!("{:<15}", "unverified")),
                            ui.paint(style::MUTED, &format!("({} unknown)", metrics.concealed)),
                        )
                    } else {
                        let meter = render_meter(ui, 0, 0, 8);
                        (
                            meter,
                            ui.paint(style::MUTED, &format!("{:<15}", "not in profile")),
                            String::new(),
                        )
                    };

                if details.is_empty() {
                    out.push_str(&format!(
                        "  {:<26} {}  {}\n",
                        dim.display_name(),
                        meter,
                        status_col
                    ));
                } else {
                    out.push_str(&format!(
                        "  {:<26} {}  {} {}\n",
                        dim.display_name(),
                        meter,
                        status_col,
                        details
                    ));
                }
            }
        }

        let control_map: BTreeMap<String, catalog::Control> = catalog::all()
            .into_iter()
            .map(|c| (c.spec.id.clone(), c))
            .collect();

        let mut ordered: Vec<&ControlResult> = self.results.iter().collect();
        ordered.sort_by(|left, right| {
            action_rank(left.outcome)
                .cmp(&action_rank(right.outcome))
                .then_with(|| left.id.cmp(&right.id))
        });

        let mut current_group = None;
        for result in &ordered {
            let folded = !show_all
                && matches!(
                    result.outcome,
                    Outcome::Pass | Outcome::NotApplicable | Outcome::NotSelected
                );
            if folded {
                continue;
            }
            let group = action_group(result.outcome);
            if current_group != Some(group) {
                current_group = Some(group);
                out.push_str(&format!("\n{}\n", ui.paint(style::HEADING, group)));
            }
            write_result_row(&mut out, ui, result, control_map.get(&result.id));
        }

        if !show_all {
            if self.summary.pass > 0 {
                let sentence = format!("{} passing", self.summary.pass);
                out.push('\n');
                out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&sentence, 0)));
                out.push('\n');
            }
            let folded = self.summary.not_applicable + self.summary.not_selected;
            if folded > 0 {
                let noun = if folded == 1 {
                    "control is"
                } else {
                    "controls are"
                };
                let sentence =
                    format!("{folded} {noun} not applicable or not selected on this host");
                out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&sentence, 0)));
                out.push('\n');
            }
        }

        if self.summary.concealed() > 0 {
            out.push_str(&format!(
                "\n{}\n",
                ui.wrap(
                    "Unknown means privr could not tell. It is never counted as passing.",
                    0
                )
            ));
        }
        if self.carried == 0 {
            out.push_str(&format!(
                "\n{}\n",
                ui.wrap(
                    "No controls are implemented for this platform yet, so this says nothing \
                     about the machine.",
                    0,
                )
            ));
        } else if self.summary.evaluated() == 0 {
            out.push_str(&ui.wrap(
                "\nNo controls were evaluated in the selected scope. This check establishes no \
                 policy compliance. Inspect 'privr list' and choose an applicable control \
                 with 'privr check --control <id>' or an appropriate profile explicitly.\n",
                0,
            ));
        } else if self.summary.drift > 0 {
            out.push('\n');
            let has_auto = self.results.iter().any(|r| {
                r.outcome == Outcome::Drift
                    && r.remediation == crate::model::outcome::Remediation::Automatic
            });
            let next = if has_auto {
                "Next: 'privr apply' shows the fixes and applies the ones you approve, with one admin prompt for those that need it (undo with 'privr undo'). 'privr clean --quick' previews everyday cleanup. For manual settings, run 'privr explain privacy'."
            } else {
                "Next: privr reports these findings but will not change them. Run 'privr explain <id>' for details or 'privr explain privacy' for manual steps. 'privr clean --quick' previews caches."
            };
            out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(next, 0)));
            out.push('\n');
        } else if self.complete {
            out.push_str(&format!("\nStatus: {}\n", self.verdict().statement));
        }
        out.push('\n');

        out
    }
}

fn action_rank(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Drift | Outcome::Review => 0,
        Outcome::Unknown | Outcome::NotChecked | Outcome::Error => 1,
        Outcome::Pass => 2,
        Outcome::NotApplicable | Outcome::NotSelected => 3,
    }
}

fn action_group(outcome: Outcome) -> &'static str {
    match action_rank(outcome) {
        0 => "Needs you",
        1 => "Could not tell",
        2 => "Passing",
        _ => "Not applicable or not selected",
    }
}

fn render_scope_meter(
    ui: &Ui,
    pass: usize,
    other_evaluated: usize,
    unevaluated: usize,
    width: usize,
) -> String {
    let parts = [pass, other_evaluated, unevaluated];
    let cells = apportion(&parts, width);
    let (pass_char, other_char, rest_char) = if ui.unicode() {
        ("█", "█", "░")
    } else {
        ("=", "!", ".")
    };
    let pass_bar = ui.paint(
        style::outcome_style(Outcome::Pass),
        &pass_char.repeat(cells[0]),
    );
    let other_bar = ui.paint(
        style::outcome_style(Outcome::Drift),
        &other_char.repeat(cells[1]),
    );
    let rest_bar = ui.paint(style::MUTED, &rest_char.repeat(cells[2]));
    format!("[{pass_bar}{other_bar}{rest_bar}]")
}

fn apportion(parts: &[usize; 3], width: usize) -> [usize; 3] {
    let total: usize = parts.iter().sum();
    if total == 0 {
        return [0, 0, width];
    }
    // Reserve one cell for every nonzero part when the bar is wide enough, so a
    // single drift or unknown is never hidden behind zero cells, then apportion
    // the remaining width by largest remainder.
    let mut base = [0usize; 3];
    let nonzero_count = parts.iter().filter(|&&p| p > 0).count();
    let rem_width = if width >= nonzero_count {
        for (slot, &part) in base.iter_mut().zip(parts.iter()) {
            if part > 0 {
                *slot = 1;
            }
        }
        width - nonzero_count
    } else {
        width
    };
    let mut floors = [0usize; 3];
    let mut fractions = [0f64; 3];
    for (index, part) in parts.iter().enumerate() {
        let exact = *part as f64 * rem_width as f64 / total as f64;
        floors[index] = exact.floor() as usize;
        fractions[index] = exact - floors[index] as f64;
    }
    let mut leftover = rem_width.saturating_sub(floors.iter().sum());
    let mut order = [0usize, 1, 2];
    order.sort_by(|left, right| {
        fractions[*right]
            .partial_cmp(&fractions[*left])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for index in order {
        if leftover == 0 {
            break;
        }
        if parts[index] > 0 {
            floors[index] += 1;
            leftover -= 1;
        }
    }
    if leftover > 0 {
        floors[2] += leftover;
    }
    for index in 0..3 {
        floors[index] += base[index];
    }
    floors
}

fn write_result_row(
    out: &mut String,
    ui: &Ui,
    result: &ControlResult,
    control: Option<&catalog::Control>,
) {
    let word = style::outcome_label(result.outcome).trim();
    let marker = match result.outcome {
        Outcome::Drift => "!",
        Outcome::Pass => "+",
        Outcome::Review | Outcome::Unknown | Outcome::NotChecked => "?",
        Outcome::Error => "x",
        Outcome::NotApplicable => "-",
        Outcome::NotSelected => "-",
    };
    let badge = format!("{marker} {word}");
    let label = ui.paint(
        style::outcome_style(result.outcome),
        &format!("{badge:<12}"),
    );
    out.push_str("  ");
    out.push_str(&label);
    out.push(' ');
    out.push_str(&ui.wrap_after(&result.title, 15));
    out.push('\n');
    out.push_str(&format!(
        "               {}\n",
        ui.paint(style::MUTED, &result.id)
    ));

    if result.outcome == Outcome::Drift {
        let friction_badge = match result.friction {
            FrictionTier::Tier0Transparent => {
                ui.paint(style::outcome_style(Outcome::Pass), "no visible impact")
            }
            FrictionTier::Tier1Cosmetic => ui.paint(style::INFO, "cosmetic"),
            FrictionTier::Tier2WorkflowAltering => ui.paint(style::CAVEAT, "workflow-altering"),
            FrictionTier::Tier3IncompatibleOrTradeoff => {
                ui.paint(style::outcome_style(Outcome::Error), "compatibility risk")
            }
        };
        out.push_str(&format!("               {friction_badge}"));
        if control.is_some_and(|item| item.spec.requires_elevation) {
            out.push_str(if ui.unicode() { " · " } else { ", " });
            out.push_str(&ui.paint(style::CAVEAT, "needs admin"));
        }
        out.push('\n');
    }

    if let Some(note) = &result.note {
        let note_style = match result.outcome {
            Outcome::NotApplicable | Outcome::NotSelected => style::MUTED,
            Outcome::Drift | Outcome::Review => style::CAVEAT,
            _ => style::VALUE,
        };
        let wrapped = ui.wrap(note, 15);
        out.push_str(&ui.paint_lines(note_style, &wrapped));
        out.push('\n');
    }
    if result.exception == Exception::Active {
        out.push_str(&format!(
            "               {}\n",
            ui.paint(style::INFO, "accepted policy exception active")
        ));
    } else if result.exception == Exception::Expired {
        out.push_str(&format!(
            "               {}\n",
            ui.paint(style::CAVEAT, "policy exception expired")
        ));
    }
    if let Some(reason) = result.observation_reason {
        let reason_line = ui.wrap(&format!("reason: {}", uncertainty_word(reason)), 15);
        out.push_str(&ui.paint_lines(style::VALUE, &reason_line));
        out.push('\n');
    }
}

fn uncertainty_word(reason: crate::engine::evaluate::Uncertainty) -> &'static str {
    match reason {
        crate::engine::evaluate::Uncertainty::Denied => "denied",
        crate::engine::evaluate::Uncertainty::Malformed => "malformed",
        crate::engine::evaluate::Uncertainty::Unsupported => "unsupported",
        crate::engine::evaluate::Uncertainty::Undetermined => "undetermined",
        crate::engine::evaluate::Uncertainty::EnforcementMechanismOnly => {
            "enforcement mechanism only"
        }
    }
}

/// Translate an internal section key into a polished, human-facing category title.
pub fn humanize_section(section: &str) -> &str {
    match section {
        "delivery-optimization" => "Delivery Optimization",
        "diagnostics" => "Diagnostics & Crash Telemetry",
        "security" => "Network & Perimeter Security",
        "advertising" => "Advertising & Commercial Tracking",
        "personalization" => "Input & Personalization",
        "location" => "Location & Sensors",
        "search" => "Search & Web Results",
        "activity" => "Activity History & Cloud Sync",
        "clipboard" => "Clipboard history and sync",
        "explorer" => "File Explorer privacy",
        "sensory" => "Sensors & Biometrics",
        "storage" => "Storage & Retention",
        "recall" => "Windows Recall & AI Analysis",
        _ => section,
    }
}

/// Format raw byte sizes into IEC 80000-13 binary units (B, KiB, MiB, GiB).
pub fn format_byte_size(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_owned();
    }
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

/// Whether a selected target had locations skipped because they are reached
/// through a symlink or junction.
fn linked_root_skipped(item: &crate::model::residue::ResiduePreviewItem) -> bool {
    item.selected && item.retained_reason.as_deref() == Some(LINKED_ROOT_SKIPPED)
}

/// Render the preview table and summary for disposable residue cleanup.
pub fn render_purge_preview(
    ui: &Ui,
    mode: crate::model::residue::PurgeMode,
    items: &[crate::model::residue::ResiduePreviewItem],
    trim: Option<&crate::model::residue::TrimStatus>,
    elevated: bool,
) -> String {
    render_cleanup_preview(ui, mode, items, trim, elevated, true)
}

pub(crate) fn render_cleanup_preview(
    ui: &Ui,
    mode: crate::model::residue::PurgeMode,
    items: &[crate::model::residue::ResiduePreviewItem],
    trim: Option<&crate::model::residue::TrimStatus>,
    elevated: bool,
    details: bool,
) -> String {
    use crate::model::residue::ResidueCategory::*;
    let mut out = String::new();
    let scope = if items
        .iter()
        .any(|item| item.retained_reason.as_deref() == Some("not selected by filters"))
    {
        "selected targets"
    } else {
        mode.display_name()
    };
    let header = format!("privr clean (preview, {scope})\n\n");
    out.push_str(&ui.paint(style::HEADING, &header));

    let mut selected_files = 0;
    let mut selected_bytes = 0;
    let mut selected_count: usize = 0;
    let mut retained_count = 0;

    let mut group_map: std::collections::BTreeMap<
        (u8, &'static str),
        Vec<&crate::model::residue::ResiduePreviewItem>,
    > = std::collections::BTreeMap::new();
    for item in items {
        let key = (item.category.group_rank(), item.category.group_title());
        group_map.entry(key).or_default().push(item);
    }

    let max_title_len = items
        .iter()
        .map(|i| i.title.len())
        .chain(trim.map(|t| format!("Free space TRIM ({})", t.volume).len()))
        .max()
        .unwrap_or(42)
        .max(42);

    // Selected targets with nothing in them are listed once at the end, so the
    // preview spends its lines on what will actually be removed.
    // Unselected targets are summarized once as well: polite-mode retentions by
    // name, filtered-out targets by count.
    let mut already_empty: Vec<&str> = Vec::new();
    let mut only_recent: Vec<&str> = Vec::new();
    let mut no_eligible_temp = false;
    let mut linked_only: Vec<&str> = Vec::new();
    let mut kept_polite: Vec<&str> = Vec::new();
    let mut filtered_out = 0usize;
    let mut caches = false;
    let mut packages = false;
    for ((_, group_title), group_items) in group_map {
        let size_hidden =
            |item: &crate::model::residue::ResiduePreviewItem| item.requires_elevation && !elevated;
        let is_empty = |item: &crate::model::residue::ResiduePreviewItem| {
            item.selected
                && item.file_count == 0
                && item.size_bytes == 0
                && !size_hidden(item)
                && item.native_handoff.is_none()
        };
        let mut shown = Vec::new();
        let mut routine = Vec::new();
        for item in group_items {
            if !details
                && item.selected
                && !item.requires_elevation
                && !item.requires_risk_ack
                && item.native_handoff.is_none()
                && !linked_root_skipped(item)
                && matches!(
                    item.category,
                    TemporaryFiles
                        | BrowserCache
                        | PackageCache
                        | AppCache
                        | ThumbnailCache
                        | ShaderCache
                )
            {
                selected_count += 1;
                selected_files += item.file_count;
                selected_bytes += item.size_bytes;
                caches |= item.category != TemporaryFiles;
                packages |= item.category == PackageCache;
                routine.push(item);
            } else if is_empty(item) && linked_root_skipped(item) {
                selected_count += 1;
                linked_only.push(&item.title);
            } else if is_empty(item) && !item.requires_elevation && !item.requires_risk_ack {
                selected_count += 1;
                if item.id == "windows.residue.temp" {
                    no_eligible_temp = true;
                } else if crate::model::residue::keeps_recent_crash_files(&item.id) {
                    only_recent.push(&item.title);
                } else {
                    already_empty.push(&item.title);
                }
            } else if !item.selected {
                retained_count += 1;
                if item
                    .retained_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("polite"))
                {
                    kept_polite.push(&item.title);
                } else {
                    filtered_out += 1;
                }
            } else {
                shown.push(item);
            }
        }
        if !routine.is_empty() {
            routine.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
            let size = format_byte_size(routine.iter().map(|i| i.size_bytes).sum());
            let names = routine
                .iter()
                .map(|i| match i.id.as_str() {
                    "windows.residue.temp" => "user Temp",
                    "windows.residue.delivery-optimization" => "Delivery Optimization",
                    "windows.residue.thumbnail-cache" => "thumbnails",
                    "windows.residue.icon-cache" => "icons",
                    "windows.residue.directx-shader" => "shaders",
                    "windows.residue.inetcache" => "temporary internet files",
                    "browser.residue.chromium-cache" => "Chromium",
                    "browser.residue.chrome-cache" => "Chrome",
                    "browser.residue.firefox-cache" => "Firefox",
                    "browser.residue.edge-cache" => "Edge",
                    "browser.residue.brave-cache" => "Brave",
                    "dev.residue.go-cache" => "Go builds",
                    "dev.residue.cargo-cache" => "Cargo packages",
                    "dev.residue.nuget-cache" => "NuGet",
                    "dev.residue.npm-cache" => "npm",
                    "dev.residue.pip-cache" => "pip",
                    _ => i.title.trim_end_matches(" cache"),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let label = match routine[0].category {
                TemporaryFiles | ThumbnailCache | ShaderCache => "Local",
                PackageCache => "Developer caches",
                AppCache => "App caches",
                BrowserCache => "Browser caches",
                _ => group_title,
            };
            let line = format!("{label} ({names})");
            out.push_str(&format!(
                "  {}  {}\n",
                ui.paint(style::VALUE, &format!("{size:>10}")),
                ui.wrap_after(&line, 14)
            ));
        }
        if shown.is_empty() {
            continue;
        }
        out.push_str(&format!("  {}\n", ui.paint(style::HEADING, group_title)));
        for item in shown {
            let size_str = format_byte_size(item.size_bytes);
            let count_str = format!(
                "{} {}",
                item.file_count,
                count_label(item.file_count, "file", "files")
            );
            let scope_str = format!("{size_str:>10}  {count_str:>11}");

            selected_count += 1;
            selected_files += item.file_count;
            selected_bytes += item.size_bytes;

            let bullet = if ui.unicode() { "•" } else { "*" };
            let tag = ui.paint(style::outcome_style(Outcome::Drift), bullet);
            let scope = if item.native_handoff.is_some() {
                ui.paint(style::CAVEAT, "[native handoff only; no direct DB edits]")
            } else if size_hidden(item) && item.size_bytes == 0 {
                ui.paint(style::MUTED, "size known after elevation")
            } else {
                ui.paint(style::VALUE, &scope_str)
            };
            out.push_str(&format!(
                "    {tag} {:<width$} {scope}\n",
                item.title,
                width = max_title_len
            ));
            let detail = if item.trade_off.is_empty() {
                item.id.clone()
            } else {
                format!("{}: {}", item.id, item.trade_off)
            };
            out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&detail, 6)));
            out.push('\n');
            if item.native_handoff.is_some() {
                let risk_line = format!("Risk: {}", item.risk.display_label());
                out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&risk_line, 6)));
                out.push('\n');
                if let Some(sync) = &item.sync_warning {
                    let sync_line = format!("Sync warning: {sync}");
                    out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&sync_line, 6)));
                    out.push('\n');
                }
                if let Some(handoff) = &item.native_handoff {
                    let handoff_line = format!("Native handoff: {handoff}");
                    out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&handoff_line, 6)));
                    out.push('\n');
                }
            }
            if linked_root_skipped(item) {
                let note = format!("Some locations {LINKED_ROOT_SKIPPED}.");
                out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&note, 6)));
                out.push('\n');
            }
        }
        out.push('\n');
    }

    if let Some(trim) = trim {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(style::HEADING, "Hardware Storage Maintenance")
        ));
        let bullet = if ui.unicode() { "•" } else { "*" };
        if trim.supported {
            let tag = ui.paint(style::outcome_style(Outcome::Drift), bullet);
            out.push_str(&format!(
                "    {tag} {:<width$} {}\n\n",
                format!("Free space TRIM ({})", trim.volume),
                ui.paint(style::VALUE, "[eligible to request, erasure unverified]"),
                width = max_title_len
            ));
        } else {
            let bullet_muted = if ui.unicode() { "•" } else { "-" };
            let tag = ui.paint(style::MUTED, bullet_muted);
            let skip_desc = if trim.media_type == "HDD" {
                "[skipped: rotational magnetic media, TRIM not applicable]"
            } else {
                "[skipped: media type unverified, TRIM skipped for safety]"
            };
            out.push_str(&format!(
                "    {tag} {:<width$} {}\n\n",
                format!("Free space TRIM ({})", trim.volume),
                ui.paint(style::MUTED, skip_desc),
                width = max_title_len
            ));
        }
    }

    if no_eligible_temp {
        out.push_str("No eligible user temp files found. Files modified within the last week stay in place.\n");
    }
    if !only_recent.is_empty() {
        let line = format!(
            "Nothing at least a week old: {}. Recent files stay in place.",
            only_recent.join(", ")
        );
        out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&line, 0)));
        out.push('\n');
    }
    if !already_empty.is_empty() {
        let line = format!(
            "Already empty, nothing to remove: {}.",
            already_empty.join(", ")
        );
        out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&line, 0)));
        out.push('\n');
    }
    if !linked_only.is_empty() {
        let line = format!(
            "Not cleaned, {LINKED_ROOT_SKIPPED}: {}.",
            linked_only.join(", ")
        );
        out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&line, 0)));
        out.push('\n');
    }
    if !kept_polite.is_empty() {
        let line = format!("Kept by --polite: {}.", kept_polite.join(", "));
        out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&line, 0)));
        out.push('\n');
    }
    if details && filtered_out > 0 {
        out.push_str(&ui.paint(
            style::MUTED,
            &format!(
                "Not in this selection: {filtered_out} other {}.",
                count_label(filtered_out, "target", "targets")
            ),
        ));
        out.push('\n');
    }
    if !already_empty.is_empty()
        || !linked_only.is_empty()
        || !kept_polite.is_empty()
        || filtered_out > 0
    {
        out.push('\n');
    }

    let any_cache_selected = items.iter().any(|item| {
        item.selected
            && item.native_handoff.is_none()
            && (matches!(
                item.category,
                BrowserCache | PackageCache | AppCache | ThumbnailCache | ShaderCache
            ) || item.id == "windows.residue.delivery-optimization")
    });
    let mut notes = vec!["Deletion is permanent.".to_owned()];
    if !details {
        if items
            .iter()
            .any(|i| i.selected && i.id == "windows.residue.temp")
        {
            notes.push(
                "Close apps and finish installs. User Temp files must be at least 7 days old."
                    .to_owned(),
            );
        }
        if items
            .iter()
            .any(|i| i.selected && i.id == "windows.residue.delivery-optimization")
        {
            caches = true;
        }
        if packages {
            notes.push(
                "Caches rebuild on next launch or build, so lasting free space can be smaller than this preview. Packages may need downloading again. Use --polite to keep them."
                    .to_owned(),
            );
        } else if caches {
            notes.push(
                "Caches rebuild on next launch, so lasting free space can be smaller than this preview and resources may need downloads."
                    .to_owned(),
            );
        }
    } else if any_cache_selected {
        notes.push(
            "Caches rebuild on next launch or build, so lasting free space can be smaller than this preview."
                .to_owned(),
        );
    }
    if items.iter().any(|item| {
        item.selected && item.category == crate::model::residue::ResidueCategory::RecentActivity
    }) {
        notes.push("History and recent activity will be removed. Close affected applications first; open applications can recreate records.".to_owned());
    }
    if items
        .iter()
        .any(|item| item.selected && item.native_handoff.is_some())
    {
        notes.push("Browser history and site-data targets use native browser UI handoff only; privr does not edit browser databases or encrypted stores directly.".to_owned());
    }
    let machine = items
        .iter()
        .filter(|item| item.selected && item.requires_elevation)
        .count();
    if machine > 0 && !elevated {
        notes.push(format!(
            "{machine} system {} run as administrator after you confirm (one UAC prompt). Disk Cleanup sizes are a lower bound; Windows measures update cleanup itself.",
            count_label(machine, "target", "targets")
        ));
    }
    out.push_str(&ui.wrap(&notes.join(" "), 0));
    out.push('\n');
    let handoff_count = items
        .iter()
        .filter(|item| item.selected && item.native_handoff.is_some())
        .count();
    let automated_count = selected_count.saturating_sub(handoff_count);
    let plan = if handoff_count > 0 && automated_count == 0 {
        format!(
            "Plan: native browser UI handoff only for {handoff_count} {} (0 files deleted by privr)",
            count_label(handoff_count, "target", "targets"),
        )
    } else if handoff_count > 0 {
        format!(
            "Plan: clean an estimated {} in {automated_count} {} ({} {} found now); native browser UI handoff for {handoff_count} {}",
            format_byte_size(selected_bytes),
            count_label(automated_count, "target", "targets"),
            selected_files,
            count_label(selected_files, "file", "files"),
            count_label(handoff_count, "target", "targets"),
        )
    } else {
        format!(
            "Plan: clean an estimated {} in {} {} ({} {} found now)",
            format_byte_size(selected_bytes),
            selected_count,
            count_label(selected_count, "target", "targets"),
            selected_files,
            count_label(selected_files, "file", "files"),
        )
    };
    let retained = if details && retained_count > 0 {
        format!(
            ", skip {retained_count} {} without inspection",
            count_label(retained_count, "target", "targets")
        )
    } else {
        String::new()
    };
    out.push_str(&ui.paint_lines(style::HEADING, &ui.wrap(&format!("{plan}{retained}."), 0)));
    out.push('\n');

    out
}

/// Build the shared schema 1 preview. The removal names remain as legacy aliases.
pub(crate) fn purge_preview_report(
    mode: crate::model::residue::PurgeMode,
    preview: &[crate::model::residue::ResiduePreviewItem],
    trim: Option<crate::model::residue::TrimStatus>,
) -> impl Serialize + '_ {
    use crate::model::residue::{PurgeMode, ResidueCategory, ResidueRisk, TrimStatus};

    #[derive(Serialize)]
    struct PreviewItem<'a> {
        id: &'a str,
        title: &'a str,
        category: ResidueCategory,
        trade_off: &'a str,
        files_affected: usize,
        bytes_affected: u64,
        files_removed: usize,
        bytes_reclaimed: u64,
        files_retained: usize,
        files_denied: usize,
        error: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        skipped_reason: Option<&'a str>,
        risk: ResidueRisk,
        #[serde(skip_serializing_if = "Option::is_none")]
        sync_warning: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        native_handoff: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct Preview<'a> {
        schema: u8,
        mode: PurgeMode,
        dry_run: bool,
        total_files_affected: usize,
        total_bytes_affected: u64,
        items: Vec<PreviewItem<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        trim: Option<TrimStatus>,
    }

    let items: Vec<_> = preview
        .iter()
        .filter(|item| item.selected)
        .map(|item| PreviewItem {
            id: &item.id,
            title: &item.title,
            category: item.category,
            trade_off: &item.trade_off,
            files_affected: item.file_count,
            bytes_affected: item.size_bytes,
            files_removed: item.file_count,
            bytes_reclaimed: item.size_bytes,
            files_retained: 0,
            files_denied: 0,
            error: None,
            skipped_reason: if item.native_handoff.is_some() {
                Some(NATIVE_HANDOFF_SKIPPED)
            } else {
                linked_root_skipped(item).then_some(LINKED_ROOT_SKIPPED)
            },
            risk: item.risk,
            sync_warning: item.sync_warning.as_deref(),
            native_handoff: item.native_handoff.as_deref(),
        })
        .collect();

    Preview {
        schema: 1,
        mode,
        dry_run: true,
        total_files_affected: items.iter().map(|item| item.files_affected).sum(),
        total_bytes_affected: items.iter().map(|item| item.bytes_affected).sum(),
        items,
        trim,
    }
}

/// Whether the retained count of a target includes whole folders that cleanup
/// left alone, rather than only files in use.
fn left_folders_alone(item: &crate::model::residue::ResiduePurgeItem) -> bool {
    item.files_retained > 0
        && item
            .skipped_reason
            .as_deref()
            .is_some_and(|reason| reason != LINKED_ROOT_SKIPPED)
}

pub(crate) fn count_label<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

/// Render the completion report for executed residue purge transactions.
pub(crate) fn render_purge_report(
    ui: &Ui,
    report: &crate::model::residue::PurgeReport,
    tx_id: Option<&str>,
    details: bool,
) -> String {
    use crate::model::residue::CleanupStatus;
    let mut out = String::new();
    let skips = !report.not_run_requires_elevation.is_empty()
        || report
            .items
            .iter()
            .any(|i| i.files_denied > 0 || i.files_retained > 0 || i.skipped_reason.is_some());
    let has_handoff = !report.not_run_native_handoff.is_empty()
        || report.items.iter().any(|i| i.native_handoff.is_some());
    let verdict = match report.status {
        Some(CleanupStatus::Interrupted) => "Interrupted",
        Some(CleanupStatus::Failed) => "Failed",
        Some(CleanupStatus::HandoffRequired) => "Native handoff required (nothing deleted)",
        _ if report.journal_error.is_some() || report.items.iter().any(|i| i.error.is_some()) => {
            "Failed"
        }
        Some(CleanupStatus::Completed) if has_handoff => "Completed with native handoff required",
        Some(CleanupStatus::Completed) if skips => "Completed with skips",
        Some(CleanupStatus::Completed)
            if report.total_files_affected == 0
                && report.total_bytes_affected == 0
                && report.trim.is_none()
                && !report
                    .items
                    .iter()
                    .any(|i| i.id == "windows.system.disk-cleanup") =>
        {
            "Nothing to clean"
        }
        Some(CleanupStatus::Completed) => "Completed",
        _ => "Completion unverified",
    };
    out.push_str(&ui.paint(style::HEADING, verdict));
    out.push('\n');

    let mut group_map: std::collections::BTreeMap<
        (u8, &'static str),
        Vec<&crate::model::residue::ResiduePurgeItem>,
    > = std::collections::BTreeMap::new();
    for item in &report.items {
        if (details && (item.files_removed > 0 || item.bytes_reclaimed > 0))
            || item.files_retained > 0
            || item.files_denied > 0
            || item.error.is_some()
            || item.skipped_reason.is_some()
            || item.category == crate::model::residue::ResidueCategory::SystemMaintenance
        {
            let key = (item.category.group_rank(), item.category.group_title());
            group_map.entry(key).or_default().push(item);
        }
    }

    for ((_, group_title), group_items) in group_map {
        out.push_str(&format!("  {}\n", ui.paint(style::HEADING, group_title)));
        for item in group_items {
            let bullet = if ui.unicode() { "•" } else { "*" };
            let skipped = item.files_retained > 0 || item.files_denied > 0;
            let tag = if item.error.is_some() {
                ui.paint(style::outcome_style(Outcome::Error), bullet)
            } else if skipped || item.skipped_reason.is_some() {
                ui.paint(style::CAVEAT, bullet)
            } else {
                ui.paint(style::outcome_style(Outcome::Pass), bullet)
            };
            if let Some(error) = &item.error {
                out.push_str(&format!("    {tag} {}: {error}\n", item.title));
            }
            if skipped {
                let mut reasons = Vec::new();
                if item.files_retained > 0 {
                    let label = if left_folders_alone(item) {
                        "locked or left alone"
                    } else {
                        "locked"
                    };
                    reasons.push(format!("{} {label}", item.files_retained));
                }
                if item.files_denied > 0 {
                    reasons.push(format!("{} access denied", item.files_denied));
                }
                out.push_str(&format!(
                    "    {tag} {}: {} reclaimed ({} {} removed, skipped {})\n",
                    item.title,
                    format_byte_size(item.bytes_reclaimed),
                    item.files_removed,
                    count_label(item.files_removed, "file", "files"),
                    reasons.join(", ")
                ));
            } else if item.error.is_some() {
                // The error line above already reports this target.
            } else if item.native_handoff.is_some() {
                out.push_str(&format!(
                    "    {tag} {}: not deleted by privr (native browser UI handoff required)\n",
                    item.title
                ));
                let risk_line = format!("Risk: {}", item.risk.display_label());
                out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&risk_line, 6)));
                out.push('\n');
                if let Some(sync) = &item.sync_warning {
                    let sync_line = format!("Sync warning: {sync}");
                    out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&sync_line, 6)));
                    out.push('\n');
                }
                if let Some(handoff) = &item.native_handoff {
                    let handoff_line = format!("Native handoff: {handoff}");
                    out.push_str(&ui.paint_lines(style::MUTED, &ui.wrap(&handoff_line, 6)));
                    out.push('\n');
                }
                continue;
            } else if item.files_removed == 0
                && item.bytes_reclaimed == 0
                && let Some(reason) = &item.skipped_reason
            {
                out.push_str(&format!(
                    "    {tag} {}: not cleaned, {reason}\n",
                    item.title
                ));
                continue;
            } else if item.id == "windows.system.disk-cleanup" {
                out.push_str(&format!("    {tag} {}: {} measured free-space gain. Individual removals are unverified.\n", item.title, format_byte_size(item.bytes_reclaimed)));
            } else if item.files_removed == 0 && item.bytes_reclaimed == 0 {
                out.push_str(&format!("    {tag} {}: nothing to remove\n", item.title));
            } else if item.files_removed == 0 {
                // Disk Cleanup reports no file counts; the size is the
                // measured free-space gain on the system volume.
                out.push_str(&format!(
                    "    {tag} {}: {} freed (free-space gain on the system volume)\n",
                    item.title,
                    format_byte_size(item.bytes_reclaimed),
                ));
            } else {
                out.push_str(&format!(
                    "    {tag} {}: {} reclaimed ({} {} removed)\n",
                    item.title,
                    format_byte_size(item.bytes_reclaimed),
                    item.files_removed,
                    count_label(item.files_removed, "file", "files")
                ));
            }
            if let Some(reason) = &item.skipped_reason {
                let note = format!("Some locations {reason}.");
                out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(&note, 6)));
                out.push('\n');
            }
        }
        out.push('\n');
    }

    if let Some(trim) = &report.trim {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(style::HEADING, "Hardware Storage Maintenance")
        ));
        let bullet = if ui.unicode() { "•" } else { "*" };
        if trim.executed {
            let tag = ui.paint(style::outcome_style(Outcome::Pass), bullet);
            out.push_str(&format!(
                "    {tag} Free space TRIM ({}): {}\n\n",
                trim.volume, trim.message
            ));
        } else {
            let bullet_muted = if ui.unicode() { "•" } else { "-" };
            let tag = ui.paint(style::MUTED, bullet_muted);
            out.push_str(&format!(
                "    {tag} Free space TRIM ({}): {}\n\n",
                trim.volume, trim.message
            ));
        }
    }

    let attempted = report.items.len();
    let changed = report
        .items
        .iter()
        .filter(|item| item.files_removed > 0 || item.bytes_reclaimed > 0)
        .count();
    let measured: u64 = report
        .items
        .iter()
        .filter(|i| i.id == "windows.system.disk-cleanup")
        .map(|i| i.bytes_reclaimed)
        .sum();
    let direct = report.total_bytes_affected.saturating_sub(measured);
    out.push_str(&ui.wrap(
        &format!(
            "{} {} removed across {changed} of {attempted} attempted {} ({}).",
            report.total_files_affected,
            count_label(report.total_files_affected, "file", "files"),
            count_label(attempted, "target", "targets"),
            format_byte_size(direct),
        ),
        0,
    ));
    out.push('\n');
    let locked: usize = report.items.iter().map(|item| item.files_retained).sum();
    let denied: usize = report.items.iter().map(|item| item.files_denied).sum();
    if locked > 0 || denied > 0 {
        let label = if report.items.iter().any(left_folders_alone) {
            "locked or left alone"
        } else {
            "locked (in use)"
        };
        let counts = match (locked, denied) {
            (0, _) => format!("{denied} access denied"),
            (_, 0) => format!("{locked} {label}"),
            _ => format!("{locked} {label}, {denied} access denied"),
        };
        let mut line = format!("Skipped: {counts}.");
        if locked > 0 {
            line.push_str(" Close affected apps before retrying.");
        }
        if denied > 0 {
            line.push_str(" Leave restricted items in place.");
        }
        out.push_str(&ui.wrap(&line, 0));
        out.push('\n');
    }

    if let Some(error) = &report.journal_error {
        out.push_str(&format!("Journal error: {error}\n"));
    }
    if !report.not_run_requires_elevation.is_empty() {
        out.push_str(&format!(
            "System cleanup did not run (administrator rights required): {}.\n",
            report.not_run_requires_elevation.join(", ")
        ));
    }
    if !report.not_run_native_handoff.is_empty() {
        out.push_str(&format!(
            "Native browser UI handoff required (not deleted by privr): {}.\n",
            report.not_run_native_handoff.join(", ")
        ));
    }
    if let Some(tx) = tx_id
        && (details || report.status != Some(CleanupStatus::Completed))
    {
        out.push_str(&format!("Transaction: {}\n", tx));
    }
    if let Some(tx) = &report.elevated_transaction_id {
        out.push_str(&format!("Elevated transaction: {}\n", tx));
    }

    out
}

/// Metadata identifying an observation's provenance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComparisonMeta {
    pub timestamp: String,
    pub tool_version: String,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    pub profile: String,
}

/// A delta between prior observation and current observation for one control.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ControlDelta {
    pub id: String,
    pub title: String,
    pub section: String,
    pub prior_outcome: Outcome,
    pub current_outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_observed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_observed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Mode that produced a [`ReportComparison`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonMode {
    /// Standard `--compare` comparison (exits 1 on any standing or regressed drift).
    Compare,
    /// Opt-in `--since-baseline` comparison (change-only exit codes).
    SinceBaseline,
}

/// Comparison between a historical check report or baseline and current live evaluation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportComparison {
    pub schema: u8,
    pub complete: bool,
    /// Comparison mode (`since_baseline` when produced by `--since-baseline`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ComparisonMode>,
    /// Machine-readable comparison status (`ok`, `drift`, or `incomplete`).
    #[serde(default)]
    pub status: ReportStatus,
    /// Grounded summary sentence derived from comparison completeness and deltas.
    #[serde(default)]
    pub statement: String,
    /// Concise next-step guidance derived from the comparison verdict.
    #[serde(default)]
    pub next: String,
    /// Elapsed seconds between `prior.timestamp` and `current.timestamp`, when parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_age_secs: Option<u64>,
    /// Current machine check status (`ok`, `drift`, or `incomplete`), shown even on quiet exit 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_status: Option<ReportStatus>,
    /// Total enforce-mode drift currently present on the machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_drift: Option<usize>,
    pub prior: ComparisonMeta,
    pub current: ComparisonMeta,
    pub platform_upgraded: bool,
    pub profile_mismatch: bool,
    /// Controls that were Pass previously but regressed to Drift.
    pub regressions: Vec<ControlDelta>,
    /// Controls that were Drift previously and now Pass.
    pub remediations: Vec<ControlDelta>,
    /// Controls that were not applicable or absent previously, now evaluated.
    pub newly_applicable: Vec<ControlDelta>,
    /// Controls that were established (Pass, Drift, or Review) previously and
    /// became concealed (Unknown, NotChecked, or Error).
    pub lost_visibility: Vec<ControlDelta>,
    /// Controls present in the prior report and absent from the current report.
    pub removed: Vec<ControlDelta>,
    /// Count of controls that passed previously and continue passing.
    pub unchanged_pass: usize,
    /// Count of controls that drifted previously and continue drifting.
    pub unchanged_drift: usize,
    /// Other outcome transitions.
    pub other_changes: Vec<ControlDelta>,
}

impl ReportComparison {
    /// Change-only exit code for `privr check --since-baseline`:
    /// - `3` when incomplete, visibility was lost, or prior controls were removed
    /// - `1` when a control drifts that did not drift in the baseline
    /// - `0` when complete with no such control (even if standing drift exists)
    pub fn since_baseline_exit_code(&self) -> i32 {
        if !self.complete || !self.lost_visibility.is_empty() || !self.removed.is_empty() {
            3
        } else if !self.regressions.is_empty() || self.new_drift() > 0 {
            1
        } else {
            0
        }
    }

    /// Controls that drift now and were neither passing nor drifting before,
    /// such as unknown, review, not applicable or absent ones.
    fn new_drift(&self) -> usize {
        self.newly_applicable
            .iter()
            .chain(&self.other_changes)
            .filter(|delta| delta.current_outcome == Outcome::Drift)
            .count()
    }
}

fn is_established_outcome(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::Pass | Outcome::Drift | Outcome::Review)
}

fn is_concealed_outcome(outcome: Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Unknown | Outcome::NotChecked | Outcome::Error
    )
}

pub fn compare_reports(prior: &Report, current: &Report) -> ReportComparison {
    let platform_upgraded =
        prior.os_version != current.os_version || prior.edition != current.edition;
    let profile_mismatch = prior.profile != current.profile;

    let mut regressions = Vec::new();
    let mut remediations = Vec::new();
    let mut newly_applicable = Vec::new();
    let mut lost_visibility = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged_pass = 0;
    let mut unchanged_drift = 0;
    let mut other_changes = Vec::new();

    let prior_by_id: std::collections::HashMap<&str, &ControlResult> =
        prior.results.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut seen_prior = std::collections::HashSet::with_capacity(current.results.len());

    for curr in &current.results {
        if let Some(&prev) = prior_by_id.get(curr.id.as_str()) {
            seen_prior.insert(prev.id.as_str());
            match (prev.outcome, curr.outcome) {
                (Outcome::Pass, Outcome::Drift) => {
                    regressions.push(ControlDelta {
                        id: curr.id.clone(),
                        title: curr.title.clone(),
                        section: curr.section.clone(),
                        prior_outcome: prev.outcome,
                        current_outcome: curr.outcome,
                        prior_observed: prev.observed.clone(),
                        current_observed: curr.observed.clone(),
                        note: curr.note.clone(),
                    });
                }
                (Outcome::Drift, Outcome::Pass) => {
                    remediations.push(ControlDelta {
                        id: curr.id.clone(),
                        title: curr.title.clone(),
                        section: curr.section.clone(),
                        prior_outcome: prev.outcome,
                        current_outcome: curr.outcome,
                        prior_observed: prev.observed.clone(),
                        current_observed: curr.observed.clone(),
                        note: curr.note.clone(),
                    });
                }
                (Outcome::Pass, Outcome::Pass) => {
                    unchanged_pass += 1;
                }
                (Outcome::Drift, Outcome::Drift) => {
                    unchanged_drift += 1;
                }
                (prev_out, curr_out)
                    if is_established_outcome(prev_out) && is_concealed_outcome(curr_out) =>
                {
                    lost_visibility.push(ControlDelta {
                        id: curr.id.clone(),
                        title: curr.title.clone(),
                        section: curr.section.clone(),
                        prior_outcome: prev.outcome,
                        current_outcome: curr.outcome,
                        prior_observed: prev.observed.clone(),
                        current_observed: curr.observed.clone(),
                        note: curr.note.clone(),
                    });
                }
                (prev_out, curr_out)
                    if (prev_out == Outcome::NotApplicable || prev_out == Outcome::NotSelected)
                        && (curr_out == Outcome::Pass || curr_out == Outcome::Drift) =>
                {
                    newly_applicable.push(ControlDelta {
                        id: curr.id.clone(),
                        title: curr.title.clone(),
                        section: curr.section.clone(),
                        prior_outcome: prev.outcome,
                        current_outcome: curr.outcome,
                        prior_observed: prev.observed.clone(),
                        current_observed: curr.observed.clone(),
                        note: curr.note.clone(),
                    });
                }
                (prev_out, curr_out) if prev_out != curr_out => {
                    other_changes.push(ControlDelta {
                        id: curr.id.clone(),
                        title: curr.title.clone(),
                        section: curr.section.clone(),
                        prior_outcome: prev.outcome,
                        current_outcome: curr.outcome,
                        prior_observed: prev.observed.clone(),
                        current_observed: curr.observed.clone(),
                        note: curr.note.clone(),
                    });
                }
                _ => {}
            }
        } else if curr.outcome == Outcome::Pass || curr.outcome == Outcome::Drift {
            newly_applicable.push(ControlDelta {
                id: curr.id.clone(),
                title: curr.title.clone(),
                section: curr.section.clone(),
                prior_outcome: Outcome::NotChecked,
                current_outcome: curr.outcome,
                prior_observed: None,
                current_observed: curr.observed.clone(),
                note: curr.note.clone(),
            });
        }
    }

    for prev in &prior.results {
        if !seen_prior.contains(prev.id.as_str()) {
            removed.push(ControlDelta {
                id: prev.id.clone(),
                title: prev.title.clone(),
                section: prev.section.clone(),
                prior_outcome: prev.outcome,
                current_outcome: Outcome::NotChecked,
                prior_observed: prev.observed.clone(),
                current_observed: None,
                note: prev.note.clone(),
            });
        }
    }

    let complete = current.complete && lost_visibility.is_empty() && removed.is_empty();
    let baseline_age_secs =
        crate::baseline::compute_baseline_age_secs(&prior.timestamp, &current.timestamp);

    let mut comparison = ReportComparison {
        schema: SCHEMA,
        complete,
        mode: None,
        status: ReportStatus::Incomplete,
        statement: String::new(),
        next: String::new(),
        baseline_age_secs,
        current_status: Some(current.status),
        current_drift: Some(current.summary.drift),
        prior: ComparisonMeta {
            timestamp: prior.timestamp.clone(),
            tool_version: prior.tool_version.clone(),
            platform: prior.platform.clone(),
            os_version: prior.os_version.clone(),
            edition: prior.edition.clone(),
            profile: prior.profile.clone(),
        },
        current: ComparisonMeta {
            timestamp: current.timestamp.clone(),
            tool_version: current.tool_version.clone(),
            platform: current.platform.clone(),
            os_version: current.os_version.clone(),
            edition: current.edition.clone(),
            profile: current.profile.clone(),
        },
        platform_upgraded,
        profile_mismatch,
        regressions,
        remediations,
        newly_applicable,
        lost_visibility,
        removed,
        unchanged_pass,
        unchanged_drift,
        other_changes,
    };
    let verdict = Verdict::for_comparison(
        comparison.complete,
        comparison.lost_visibility.len(),
        comparison.removed.len(),
        comparison.regressions.len(),
        comparison.new_drift(),
        comparison.unchanged_drift,
    );
    comparison.status = verdict.status;
    comparison.statement = verdict.statement.to_owned();
    comparison.next = verdict.next.to_owned();
    comparison
}

/// Compare a current check report against a saved opt-in baseline using
/// `--since-baseline` verdict phrasing and metadata.
pub fn compare_since_baseline(prior: &Report, current: &Report) -> ReportComparison {
    let mut comparison = compare_reports(prior, current);
    comparison.mode = Some(ComparisonMode::SinceBaseline);
    let verdict = Verdict::for_since_baseline(
        comparison.complete,
        comparison.lost_visibility.len(),
        comparison.removed.len(),
        comparison.regressions.len(),
        comparison.new_drift(),
        comparison.unchanged_drift,
    );
    comparison.status = verdict.status;
    comparison.statement = verdict.statement.to_owned();
    comparison.next = verdict.next.to_owned();
    comparison
}

pub fn render_comparison(ui: &Ui, comparison: &ReportComparison) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n\n",
        ui.paint(style::HEADING, "privr check (post-update comparison)")
    ));

    if comparison.platform_upgraded {
        let prior_ver = comparison.prior.os_version.as_deref().unwrap_or("unknown");
        let curr_ver = comparison
            .current
            .os_version
            .as_deref()
            .unwrap_or("unknown");
        let edition_suffix = if comparison.prior.edition != comparison.current.edition {
            format!(
                " ({} -> {})",
                comparison
                    .prior
                    .edition
                    .as_deref()
                    .unwrap_or(&comparison.prior.platform),
                comparison
                    .current
                    .edition
                    .as_deref()
                    .unwrap_or(&comparison.current.platform),
            )
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  {}\n\n",
            ui.paint(
                style::outcome_style(Outcome::Drift),
                &format!("Platform change detected: {prior_ver} -> {curr_ver}{edition_suffix}")
            )
        ));
    }

    out.push_str(&format!(
        "  {}\n",
        ui.paint(style::HEADING, "Observation Provenance")
    ));
    out.push_str(&format!(
        "    Prior check:   {} (tool v{}) on {} {}\n",
        comparison.prior.timestamp,
        comparison.prior.tool_version,
        comparison
            .prior
            .edition
            .as_deref()
            .unwrap_or(&comparison.prior.platform),
        comparison.prior.os_version.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!(
        "    Current check: {} (tool v{}) on {} {}\n",
        comparison.current.timestamp,
        comparison.current.tool_version,
        comparison
            .current
            .edition
            .as_deref()
            .unwrap_or(&comparison.current.platform),
        comparison
            .current
            .os_version
            .as_deref()
            .unwrap_or("unknown")
    ));
    if let Some(age_secs) = comparison.baseline_age_secs {
        out.push_str(&format!(
            "    Baseline age:  {}\n",
            crate::baseline::format_baseline_age(age_secs)
        ));
    } else if comparison.mode == Some(ComparisonMode::SinceBaseline) {
        out.push_str("    Baseline age:  unknown\n");
    }
    if let Some(curr_status) = comparison.current_status {
        let standing = comparison.unchanged_drift;
        let total_drift = comparison
            .current_drift
            .unwrap_or(standing + comparison.regressions.len());
        out.push_str(&format!(
            "    Current status: {} ({} current drift, {} standing drift)\n",
            curr_status.as_str(),
            total_drift,
            standing
        ));
    }
    if comparison.profile_mismatch {
        out.push_str(&format!(
            "    {}\n",
            ui.paint(
                style::MUTED,
                &format!(
                    "Note: comparison profiles differ ('{}' vs '{}')",
                    comparison.prior.profile, comparison.current.profile
                )
            )
        ));
    }
    out.push('\n');

    let bullet = if ui.unicode() { "•" } else { "*" };

    if !comparison.regressions.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::outcome_style(Outcome::Drift),
                &format!(
                    "Regression Drift ({} protections lost after update)",
                    comparison.regressions.len()
                )
            )
        ));
        for delta in &comparison.regressions {
            let tag = ui.paint(style::outcome_style(Outcome::Drift), bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            let prior_val = delta.prior_observed.as_deref().unwrap_or("pass");
            let curr_val = delta.current_observed.as_deref().unwrap_or("drift");
            out.push_str(&format!(
                "        Prior: {} [{}] -> Current: {} [{}]\n",
                delta.prior_outcome.as_str(),
                prior_val,
                ui.paint(
                    style::outcome_style(delta.current_outcome),
                    delta.current_outcome.as_str()
                ),
                curr_val
            ));
            if let Some(note) = &delta.note {
                out.push_str(&format!("        Note: {}\n", ui.paint(style::MUTED, note)));
            }
            out.push('\n');
        }
    }

    if !comparison.newly_applicable.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::HEADING,
                &format!(
                    "Newly Applicable Controls ({} introduced in current platform build)",
                    comparison.newly_applicable.len()
                )
            )
        ));
        for delta in &comparison.newly_applicable {
            let tag = ui.paint(style::outcome_style(delta.current_outcome), bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            let curr_val = delta
                .current_observed
                .as_deref()
                .unwrap_or(delta.current_outcome.as_str());
            out.push_str(&format!(
                "        Current state: {} [{}]\n",
                ui.paint(
                    style::outcome_style(delta.current_outcome),
                    delta.current_outcome.as_str()
                ),
                curr_val
            ));
            if let Some(note) = &delta.note {
                out.push_str(&format!("        Note: {}\n", ui.paint(style::MUTED, note)));
            }
            out.push('\n');
        }
    }

    if !comparison.remediations.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::outcome_style(Outcome::Pass),
                &format!(
                    "Remediated ({} controls now matching policy)",
                    comparison.remediations.len()
                )
            )
        ));
        for delta in &comparison.remediations {
            let tag = ui.paint(style::outcome_style(Outcome::Pass), bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            let curr_val = delta.current_observed.as_deref().unwrap_or("pass");
            out.push_str(&format!(
                "        Current state: {} [{}]\n",
                ui.paint(style::outcome_style(Outcome::Pass), "pass"),
                curr_val
            ));
            out.push('\n');
        }
    }

    if !comparison.lost_visibility.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::CAVEAT,
                &format!(
                    "Lost Visibility ({} previously established controls could not be verified)",
                    comparison.lost_visibility.len()
                )
            )
        ));
        for delta in &comparison.lost_visibility {
            let tag = ui.paint(style::outcome_style(delta.current_outcome), bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            out.push_str(&format!(
                "        Prior: {} -> Current: {}\n",
                delta.prior_outcome.as_str(),
                ui.paint(
                    style::outcome_style(delta.current_outcome),
                    delta.current_outcome.as_str()
                )
            ));
            if let Some(note) = &delta.note {
                out.push_str(&format!("        Note: {}\n", ui.paint(style::MUTED, note)));
            }
            out.push('\n');
        }
    }

    if !comparison.removed.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::HEADING,
                &format!(
                    "Removed Controls ({} absent from current report)",
                    comparison.removed.len()
                )
            )
        ));
        for delta in &comparison.removed {
            let tag = ui.paint(style::MUTED, bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            out.push_str(&format!(
                "        Prior: {} -> Absent in current report\n",
                delta.prior_outcome.as_str()
            ));
            out.push('\n');
        }
    }

    if !comparison.other_changes.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ui.paint(
                style::HEADING,
                &format!(
                    "Other Changes ({} outcome transitions)",
                    comparison.other_changes.len()
                )
            )
        ));
        for delta in &comparison.other_changes {
            let tag = ui.paint(style::outcome_style(delta.current_outcome), bullet);
            out.push_str(&format!("    {tag} {}\n", delta.title));
            out.push_str(&format!("        {}\n", ui.paint(style::IDENT, &delta.id)));
            out.push_str(&format!(
                "        Prior: {} -> Current: {}\n",
                delta.prior_outcome.as_str(),
                ui.paint(
                    style::outcome_style(delta.current_outcome),
                    delta.current_outcome.as_str()
                )
            ));
            if let Some(note) = &delta.note {
                out.push_str(&format!("        Note: {}\n", ui.paint(style::MUTED, note)));
            }
            out.push('\n');
        }
    }

    out.push_str(&format!(
        "Summary: {} regressed drift, {} remediated, {} newly applicable, {} lost visibility, {} removed, {} other changes, {} unchanged pass, {} unchanged drift.\n",
        comparison.regressions.len(),
        comparison.remediations.len(),
        comparison.newly_applicable.len(),
        comparison.lost_visibility.len(),
        comparison.removed.len(),
        comparison.other_changes.len(),
        comparison.unchanged_pass,
        comparison.unchanged_drift
    ));
    let statement = if !comparison.statement.is_empty() {
        comparison.statement.as_str()
    } else {
        Verdict::for_comparison(
            comparison.complete,
            comparison.lost_visibility.len(),
            comparison.removed.len(),
            comparison.regressions.len(),
            comparison.new_drift(),
            comparison.unchanged_drift,
        )
        .statement
    };
    out.push_str(&format!("Status: {statement}\n"));

    out
}

pub(crate) fn render_inventory(
    report: &crate::model::inventory::Inventory,
    format: crate::OutputFormat,
    ui: &Ui,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    if format == crate::OutputFormat::Json {
        serde_json::to_writer_pretty(&mut *out, report)?;
        return writeln!(out);
    }
    writeln!(out, "Storage estimate  |  read only")?;
    let width = report
        .locations
        .iter()
        .map(|item| item.title.len())
        .max()
        .unwrap_or(0);
    for item in &report.locations {
        match (item.files, item.bytes) {
            (Some(files), Some(bytes)) => writeln!(
                out,
                "  {:<width$}   {}  |  {files} {}",
                item.title,
                format_byte_size(bytes),
                if files == 1 { "file" } else { "files" }
            )?,
            _ => {
                let state = match item.state {
                    crate::model::inventory::State::Missing => "not found",
                    state => state.description(),
                };
                writeln!(out, "  {:<width$}   {state}", item.title)?;
            }
        }
    }
    writeln!(out, "{}", ui.wrap(report.measurement, 0))?;
    writeln!(out, "{}", ui.wrap(report.guidance, 0))
}

pub(crate) fn render_scratch(
    report: &crate::model::scratch::ScratchInventory,
    format: crate::OutputFormat,
    ui: &Ui,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    if format == crate::OutputFormat::Json {
        serde_json::to_writer_pretty(&mut *out, report)?;
        return writeln!(out);
    }
    writeln!(out, "Job scratch estimate  |  read only")?;
    match &report.disposable {
        Some(closed) => {
            writeln!(
                out,
                "  Closed jobs   {}  |  {} {}, {} {}",
                format_byte_size(closed.logical_bytes),
                closed.jobs,
                if closed.jobs == 1 { "job" } else { "jobs" },
                closed.files,
                if closed.files == 1 { "file" } else { "files" }
            )?;
            writeln!(
                out,
                "  Reclaimable   {}",
                closed.reclaimable_bytes.map_or_else(
                    || "not available, allocated size is not read on this platform".to_owned(),
                    format_byte_size
                )
            )?;
        }
        None => writeln!(out, "  Scratch root   {}", report.state.description())?,
    }
    for item in report.kept.iter().flatten() {
        writeln!(
            out,
            "  Kept   {}  |  {}",
            item.entries,
            item.reason.description()
        )?;
    }
    writeln!(out, "{}", ui.wrap(report.measurement, 0))?;
    writeln!(out, "{}", ui.wrap(report.guidance, 0))
}

#[cfg(test)]
mod tests {
    mod clarity;
    mod narration;

    #[cfg(target_os = "linux")]
    #[test]
    fn issue18_file_configuration_never_attests_loaded_storage() {
        use crate::model::outcome::Outcome;
        use crate::platform::linux::systemd::ConfigurationFamily;
        for (family, selector, bytes) in [
            (
                ConfigurationFamily::Coredump,
                "systemd.coredump",
                b"[Coredump]\nStorage=none\nStorage=external\n".as_slice(),
            ),
            (
                ConfigurationFamily::Journald,
                "systemd.journald",
                b"[Journal]\nStorage=volatile\nStorage=persistent\n".as_slice(),
            ),
        ] {
            let host = crate::test_context::host("arch", "hyprland");
            let reader = crate::test_context::configuration_reader(family, bytes);
            let context = crate::test_context::context(&host, &reader);
            let report = super::Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &[selector.to_owned()],
                &[],
            );
            assert_eq!(report.results[0].outcome, Outcome::Unknown);
            assert!(report.results[0].note.as_ref().unwrap().contains(
                if family == ConfigurationFamily::Coredump {
                    "Storage=external"
                } else {
                    "Storage=persistent"
                }
            ));
            assert_eq!(reader.requested_configurations(), vec![family]);
            assert!(reader.requested().is_empty());
            assert_eq!(report.summary.pass, 0);
            assert_eq!(report.summary.drift, 0);
            assert!(!report.complete);
            assert_eq!(report.exit_code(), 3);
        }
    }
    use super::*;
    use crate::model::host::Platform;
    use crate::platform;

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_unevaluated_compiled_scope_is_incomplete() {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(&context, Some("baseline"), None, &[], &[]);
        assert_eq!(report.results.len(), 17);
        assert_eq!(report.summary.not_applicable, 7);
        assert_eq!(report.summary.not_selected, 7);
        assert_eq!(report.summary.unknown, 3);
        assert_eq!(report.summary.evaluated(), 0);
        assert!(reader.requested().is_empty());
        assert!(reader.requested_configurations().is_empty());
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 3);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema"], SCHEMA);
        assert_eq!(json["complete"], false);
        assert_eq!(json["status"], "incomplete");
        let text = report.to_text(&Ui::plain(), false);
        assert!(!text.contains("Machine is compliant"));
        assert!(text.contains("No controls were evaluated"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_filters_define_scope_but_not_carried_catalogue() {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        for (controls, sections, expected, not_selected, not_applicable) in [
            (vec![], vec!["SyStEmD".to_owned()], 5, 3, 0),
            (vec![], vec!["ubuntu".to_owned()], 2, 0, 2),
            (vec!["missing".to_owned()], vec![], 0, 0, 0),
            (
                vec!["debian".to_owned()],
                vec!["systemd".to_owned()],
                0,
                0,
                0,
            ),
        ] {
            let report =
                Report::build_with_context(&context, Some("baseline"), None, &controls, &sections);
            assert_eq!(report.results.len(), expected);
            assert_eq!(report.summary.not_selected, not_selected);
            assert_eq!(report.summary.not_applicable, not_applicable);
            assert_eq!(report.summary.evaluated(), 0);
            assert_eq!(report.carried, 17);
            assert!(!report.complete);
            assert_eq!(report.exit_code(), 3);
            assert!(
                !report
                    .to_text(&Ui::plain(), true)
                    .contains("No controls are implemented")
            );
        }
        assert!(reader.requested().is_empty());
        assert!(reader.requested_configurations().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_real_probe_pass_drift_and_review_remain_distinct() {
        use crate::platform::linux::evidence::Target;
        for (entries, outcome, exit, requested) in [
            (
                crate::test_context::fstrim_enabled(),
                Outcome::Pass,
                0,
                vec![
                    Target::FstrimUnitEtc,
                    Target::FstrimUnitRun,
                    Target::FstrimUnitLocal,
                    Target::FstrimUnitUsr,
                    Target::FstrimAdmin,
                    Target::FstrimLib,
                    Target::FstrimVendor,
                    Target::SystemdRuntime,
                    Target::FstrimServiceEtc,
                    Target::FstrimServiceRun,
                    Target::FstrimServiceLocal,
                    Target::FstrimServiceUsr,
                    Target::FstrimDropinEtc,
                    Target::FstrimDropinRun,
                    Target::FstrimDropinLocal,
                    Target::FstrimDropinUsr,
                    Target::FstrimDropinLib,
                    Target::TimerDropinEtc,
                    Target::TimerDropinRun,
                    Target::TimerDropinLocal,
                    Target::TimerDropinUsr,
                    Target::TimerDropinLib,
                ],
            ),
            (
                crate::test_context::fstrim_disabled(),
                Outcome::Drift,
                1,
                vec![
                    Target::FstrimUnitEtc,
                    Target::FstrimUnitRun,
                    Target::FstrimUnitLocal,
                    Target::FstrimUnitUsr,
                    Target::FstrimAdmin,
                    Target::FstrimLib,
                    Target::FstrimVendor,
                ],
            ),
        ] {
            let host = crate::test_context::host("arch", "hyprland");
            let reader = crate::test_context::reader(entries);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["systemd.fstrim".to_owned()],
                &[],
            );
            assert_eq!(report.results.len(), 1);
            assert_eq!(report.results[0].outcome, outcome);
            assert!(report.complete);
            assert_eq!(report.exit_code(), exit);
            assert_eq!(report.carried, 17);
            assert_eq!(reader.requested(), requested);
            let control = catalog::all()
                .into_iter()
                .find(|c| c.spec.id == "systemd.fstrim.timer")
                .unwrap();
            let review = evaluate(
                &control.spec,
                Mode::Review,
                &control.observe(&context),
                &host,
                Exception::None,
            );
            assert_eq!(review.outcome, Outcome::Review);
            let summary = Summary::of([&review]);
            assert!(summary.is_complete());
            assert_eq!(summary.evaluated(), 1);
            let verdict = Verdict::for_check(&summary, true, report.carried);
            assert!(verdict.statement.contains("operator judgment"));
            assert!(!verdict.statement.contains("match policy"));
            assert!(
                !report
                    .to_text(&Ui::plain(), true)
                    .contains("Machine is compliant")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_failed_raw_observations_never_become_a_default_pass() {
        use crate::model::evidence::{
            DenialReason, Evidence, RawValue, UndeterminedReason, ValueKind,
        };
        use crate::model::host::ManagementSource;
        use crate::platform::linux::evidence::{MAX_FILE_BYTES, Target};
        let source = ManagementSource::Unknown;
        let mut reasons = Vec::new();
        for evidence in [
            None,
            Some(Evidence::Denied {
                source,
                reason: DenialReason::Permission,
            }),
            Some(Evidence::Undetermined {
                source,
                reason: UndeterminedReason::ProbeFailed,
            }),
            Some(Evidence::Unsupported { source }),
            Some(Evidence::Malformed {
                source,
                expected: ValueKind::String,
                found: ValueKind::Binary,
            }),
            Some(crate::test_context::text(&[0xff])),
            Some(crate::test_context::text(&vec![b'x'; MAX_FILE_BYTES + 1])),
            Some(Evidence::Present {
                source,
                value: RawValue::u32(0),
            }),
            Some(Evidence::Present {
                source,
                value: RawValue::new(ValueKind::Bool, vec![1]),
            }),
        ] {
            let host = crate::test_context::host("debian", "hyprland");
            let reader = crate::test_context::reader(evidence.map(|e| (Target::DebianPopcon, e)));
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["debian".to_owned()],
                &[],
            );
            assert_eq!(report.results[0].outcome, Outcome::Unknown);
            assert_eq!(report.summary.pass, 0);
            assert!(!report.complete);
            assert_eq!(report.exit_code(), 3);
            assert_eq!(reader.requested(), vec![Target::DebianPopcon]);
            assert!(report.results[0].observed.is_none());
            assert!(!report.results[0].confident);
            assert_eq!(
                report.results[0].observation_basis,
                crate::model::outcome::ObservationBasis::Inconclusive
            );
            let reason = report.results[0].observation_reason;
            assert!(reason.is_some(), "inconclusive result without a reason");
            let json = serde_json::to_string(&report).expect("json");
            assert!(!json.contains("\"bytes\""));
            reasons.push(reason);
        }
        use crate::engine::evaluate::Uncertainty;
        for expected in [
            Uncertainty::Denied,
            Uncertainty::Malformed,
            Uncertainty::Unsupported,
            Uncertainty::Undetermined,
        ] {
            assert!(
                reasons.contains(&Some(expected)),
                "missing {expected:?} in {reasons:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_unknown_applicability_and_ignored_controls_are_not_observed() {
        let host = HostFacts::unknown(Platform::Linux);
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &["debian".to_owned()],
            &[],
        );
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert!(!report.complete);
        let report = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &[],
            &["gnome".to_owned()],
        );
        assert_eq!(report.summary.not_selected, 2);
        assert_eq!(report.summary.unknown, 2);
        assert!(reader.requested().is_empty());
        assert!(reader.requested_configurations().is_empty());
        for result in report.results {
            assert_eq!(
                result.management_source,
                crate::model::host::ManagementSource::Unknown
            );
            assert!(result.note.is_none());
            assert!(result.observed.is_none());
            assert!(result.observation_reason.is_none());
            assert_ne!(
                result.observation_basis,
                crate::model::outcome::ObservationBasis::Inconclusive
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_drift_with_unknown_remains_incomplete() {
        use crate::platform::linux::evidence::Target;
        use crate::platform::linux::exposure::{self, ExposureRecords};
        let host = crate::test_context::host("debian", "gnome");
        let mut files = exposure::absent_files();
        files.vendor_dropin = exposure::dropin(
            "20-connectivity.conf",
            b"[connectivity]\nuri=http://example.invalid/nm-check.txt\n",
        );
        let reader = crate::test_context::reader_with_exposure(
            [(
                Target::DebianPopcon,
                crate::test_context::text(b"PARTICIPATE=\"yes\"\n"),
            )],
            ExposureRecords {
                network_manager: Some(files),
                ..ExposureRecords::default()
            },
        );
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(&context, Some("baseline"), None, &[], &[]);
        assert_eq!(report.summary.drift, 1);
        assert_eq!(report.summary.unknown, 5);
        assert_eq!(report.summary.pass, 0);
        assert_eq!(report.summary.evaluated(), 1);
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 3);
        assert!(report.results.iter().any(|result| {
            result.id == "debian.popularity-contest.participation"
                && result.outcome == Outcome::Unknown
        }));
        assert!(
            report
                .results
                .iter()
                .any(|result| result.id == "networkmanager.connectivity.check"
                    && result.outcome == Outcome::Drift)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_repeated_selectors_keep_prefix_case_and_and_or_semantics() {
        use crate::platform::linux::evidence::Reader;
        use crate::platform::linux::systemd::ConfigurationFamily;
        let host = crate::test_context::host("debian", "hyprland");
        let reader = Reader::recorded_with_configurations(
            crate::test_context::fstrim_enabled().into_iter().collect(),
            std::collections::BTreeMap::from([(
                ConfigurationFamily::Journald,
                crate::test_context::configuration(b"[Journal]\nStorage=volatile\n"),
            )]),
        );
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &[
                "systemd.fstrim".to_owned(),
                "systemd.journald".to_owned(),
                "systemd.fstrim".to_owned(),
            ],
            &["SYS".to_owned(), "SyS".to_owned()],
        );
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.summary.pass, 1);
        assert_eq!(report.summary.unknown, 1);
        assert!(!report.complete);
        assert!(report.results.iter().any(|r| {
            r.note
                .as_ref()
                .is_some_and(|note| note.contains("Storage=volatile"))
        }));
        let wrong_case = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &["Systemd".to_owned()],
            &[],
        );
        assert!(wrong_case.results.is_empty());
        assert!(!wrong_case.complete);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_compiled_linux_targets_use_only_the_recorded_reader() {
        use crate::platform::linux::evidence::Target;
        for (distribution, desktop, selector, entries, expected, requested) in [
            (
                "fedora",
                "hyprland",
                "fedora",
                vec![(
                    Target::FedoraAbrt,
                    crate::test_context::text(b"AutoreportingEnabled = yes\n"),
                )],
                Outcome::Drift,
                vec![Target::FedoraAbrt],
            ),
            (
                "arch",
                "hyprland",
                "systemd.fstrim",
                crate::test_context::fstrim_enabled(),
                Outcome::Pass,
                vec![
                    Target::FstrimUnitEtc,
                    Target::FstrimUnitRun,
                    Target::FstrimUnitLocal,
                    Target::FstrimUnitUsr,
                    Target::FstrimAdmin,
                    Target::FstrimLib,
                    Target::FstrimVendor,
                    Target::SystemdRuntime,
                    Target::FstrimServiceEtc,
                    Target::FstrimServiceRun,
                    Target::FstrimServiceLocal,
                    Target::FstrimServiceUsr,
                    Target::FstrimDropinEtc,
                    Target::FstrimDropinRun,
                    Target::FstrimDropinLocal,
                    Target::FstrimDropinUsr,
                    Target::FstrimDropinLib,
                    Target::TimerDropinEtc,
                    Target::TimerDropinRun,
                    Target::TimerDropinLocal,
                    Target::TimerDropinUsr,
                    Target::TimerDropinLib,
                ],
            ),
        ] {
            let host = crate::test_context::host(distribution, desktop);
            let reader = crate::test_context::reader(entries);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &[selector.to_owned()],
                &[],
            );
            assert_eq!(report.results.len(), 1, "{selector}");
            assert_eq!(report.results[0].outcome, expected, "{selector}");
            assert!(report.complete, "{selector}");
            assert_eq!(reader.requested(), requested);
            // An omitted recording must not silently read a real host value.
            let missing = crate::test_context::reader([]);
            let context = crate::test_context::context(&host, &missing);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &[selector.to_owned()],
                &[],
            );
            assert_eq!(report.results[0].outcome, Outcome::Unknown, "{selector}");
            assert_eq!(report.exit_code(), 3);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ubuntu_and_abrt_files_do_not_turn_absence_into_a_pass() {
        use crate::model::evidence::{Evidence, RawValue, ValueKind};
        use crate::model::host::ManagementSource;
        use crate::platform::linux::evidence::Target;

        let source = ManagementSource::Unknown;
        let present = Evidence::Present {
            source,
            value: RawValue::new(ValueKind::Bool, vec![1]),
        };
        let absent = Evidence::Absent { source };
        let host = crate::test_context::host("ubuntu", "hyprland");
        for (selector, target, evidence) in [
            ("ubuntu.insights", Target::UbuntuInsights, present.clone()),
            ("ubuntu.insights", Target::UbuntuInsights, absent.clone()),
            ("ubuntu.report", Target::UbuntuReport, present),
            ("ubuntu.report", Target::UbuntuReport, absent.clone()),
        ] {
            let reader = crate::test_context::reader([(target, evidence)]);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &[selector.to_owned()],
                &[],
            );
            assert_eq!(report.results[0].outcome, Outcome::Unknown, "{selector}");
            assert_eq!(report.summary.pass, 0, "{selector}");
            assert!(!report.complete, "{selector}");
            assert!(report.results[0].observed.is_none(), "{selector}");
            assert_eq!(reader.requested(), vec![target]);
        }

        let host = crate::test_context::host("fedora", "hyprland");
        for bytes in [
            b"AutoreportingEvent=none\n".as_slice(),
            b"AutoreportingEnabled = no\n".as_slice(),
            b"AutoreportingEnabled no\n".as_slice(),
            b"# AutoreportingEnabled = yes\n".as_slice(),
            b"".as_slice(),
        ] {
            let reader = crate::test_context::reader([(
                Target::FedoraAbrt,
                crate::test_context::text(bytes),
            )]);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["fedora".to_owned()],
                &[],
            );
            assert_eq!(report.results[0].outcome, Outcome::Unknown);
            assert_eq!(report.summary.pass, 0);
            assert!(!report.complete);
        }
        let reader = crate::test_context::reader([(Target::FedoraAbrt, absent)]);
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &["fedora".to_owned()],
            &[],
        );
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kde_userfeedback_file_does_not_establish_telemetry_is_off() {
        use crate::engine::evaluate::Uncertainty;
        use crate::model::evidence::{DenialReason, Evidence};
        use crate::model::host::ManagementSource;
        use crate::model::outcome::ObservationBasis;
        use crate::platform::linux::evidence::Target;

        let host = crate::test_context::host("arch", "kde");
        for bytes in [
            b"FeedbackLevel=0\n# CANARY-SECRET-USER\n".as_slice(),
            b"FeedbackLevel=100\n".as_slice(),
            b"# FeedbackLevel=0\n".as_slice(),
            b"".as_slice(),
        ] {
            let reader = crate::test_context::reader([(
                Target::KdeFeedback,
                crate::test_context::text(bytes),
            )]);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["kde".to_owned()],
                &[],
            );
            let result = &report.results[0];
            assert_eq!(result.outcome, Outcome::Unknown);
            assert_ne!(result.outcome, Outcome::Pass);
            assert_eq!(report.summary.pass, 0);
            assert!(!report.complete);
            assert!(result.observed.is_none());
            assert!(!result.confident);
            assert_eq!(result.observation_basis, ObservationBasis::Inconclusive);
            assert_eq!(result.observation_reason, Some(Uncertainty::Undetermined));
            let note = result.note.as_deref().unwrap();
            assert!(note.contains("does not establish"));
            assert!(!note.contains('/'));
            assert!(!note.contains("CANARY-SECRET-USER"));
            let json = serde_json::to_string(&report).expect("json");
            assert!(!json.contains("CANARY-SECRET-USER"));
            assert_eq!(reader.requested(), vec![Target::KdeFeedback]);
        }

        let reader = crate::test_context::reader([(
            Target::KdeFeedback,
            Evidence::Absent {
                source: ManagementSource::Unknown,
            },
        )]);
        let context = crate::test_context::context(&host, &reader);
        let report =
            Report::build_with_context(&context, Some("baseline"), None, &["kde".to_owned()], &[]);
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);
        assert!(!report.complete);

        let reader = crate::test_context::reader([(
            Target::KdeFeedback,
            Evidence::Denied {
                source: ManagementSource::User,
                reason: DenialReason::Permission,
            },
        )]);
        let context = crate::test_context::context(&host, &reader);
        let report =
            Report::build_with_context(&context, Some("baseline"), None, &["kde".to_owned()], &[]);
        let result = &report.results[0];
        assert_eq!(result.outcome, Outcome::Unknown);
        assert_ne!(result.outcome, Outcome::Pass);
        assert_eq!(result.observation_reason, Some(Uncertainty::Denied));
        assert!(result.note.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn popularity_contest_file_alone_does_not_establish_participation() {
        use crate::engine::evaluate::Uncertainty;
        use crate::model::evidence::{DenialReason, Evidence};
        use crate::model::host::ManagementSource;
        use crate::model::outcome::ObservationBasis;
        use crate::platform::linux::evidence::Target;

        let host = crate::test_context::host("debian", "hyprland");
        for bytes in [
            b"PARTICIPATE=\"no\"\n# /home/secret-user\n".as_slice(),
            b"PARTICIPATE=no\n".as_slice(),
            b"PARTICIPATE=\"NO\"\n".as_slice(),
            b"PARTICIPATE=\"yes\"\n".as_slice(),
            b"PARTICIPATE=yes\n".as_slice(),
            b"PARTICIPATE=\n".as_slice(),
            b"PARTICIPATE=\"maybe\"\n".as_slice(),
            b"# PARTICIPATE=yes\n".as_slice(),
            b"PARTICIPATE = \"no\"\n".as_slice(),
            b"".as_slice(),
        ] {
            let reader = crate::test_context::reader([(
                Target::DebianPopcon,
                crate::test_context::text(bytes),
            )]);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["debian".to_owned()],
                &[],
            );
            let result = &report.results[0];
            assert_eq!(result.outcome, Outcome::Unknown);
            assert_ne!(result.outcome, Outcome::Pass);
            assert_ne!(result.outcome, Outcome::Drift);
            assert_eq!(report.summary.pass, 0);
            assert_eq!(report.summary.drift, 0);
            assert!(!report.complete);
            assert_eq!(report.exit_code(), 3);
            assert!(result.observed.is_none());
            assert!(!result.confident);
            assert_eq!(result.observation_basis, ObservationBasis::Inconclusive);
            assert_eq!(result.observation_reason, Some(Uncertainty::Undetermined));
            assert_eq!(
                result.management_source,
                crate::model::host::ManagementSource::Unknown
            );
            let note = result.note.as_deref().unwrap();
            assert!(note.contains("does not establish"));
            assert!(!note.contains('/'));
            assert!(!note.contains("secret-user"));
            let json = serde_json::to_string(&report).expect("json");
            let text = report.to_text(&Ui::plain(), true);
            for rendered in [&json, &text] {
                assert!(
                    !rendered.contains("/home/secret-user"),
                    "canary leaked: {rendered}"
                );
            }
            assert_eq!(reader.requested(), vec![Target::DebianPopcon]);
        }

        let reader = crate::test_context::reader([(
            Target::DebianPopcon,
            Evidence::Absent {
                source: ManagementSource::Unknown,
            },
        )]);
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &["debian".to_owned()],
            &[],
        );
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);
        assert!(!report.complete);

        for (evidence, reason) in [
            (
                Evidence::Denied {
                    source: ManagementSource::User,
                    reason: DenialReason::Permission,
                },
                Uncertainty::Denied,
            ),
            (
                Evidence::Malformed {
                    source: ManagementSource::Unknown,
                    expected: crate::model::evidence::ValueKind::String,
                    found: crate::model::evidence::ValueKind::Binary,
                },
                Uncertainty::Malformed,
            ),
            (
                Evidence::Unsupported {
                    source: ManagementSource::Unknown,
                },
                Uncertainty::Unsupported,
            ),
        ] {
            let reader = crate::test_context::reader([(Target::DebianPopcon, evidence)]);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["debian".to_owned()],
                &[],
            );
            let result = &report.results[0];
            assert_eq!(result.outcome, Outcome::Unknown);
            assert_ne!(result.outcome, Outcome::Pass);
            assert_eq!(result.observation_reason, Some(reason));
            assert!(result.note.is_none());
            assert_eq!(report.summary.pass, 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fstrim_wants_symlink_does_not_pass_when_the_unit_is_masked() {
        use crate::engine::evaluate::Uncertainty;
        use crate::model::evidence::{DenialReason, Evidence};
        use crate::model::host::ManagementSource;
        use crate::platform::linux::evidence::Target;

        let host = crate::test_context::host("arch", "hyprland");
        let check = |entries: Vec<(Target, Evidence)>| {
            let reader = crate::test_context::reader(entries);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["systemd.fstrim".to_owned()],
                &[],
            );
            (reader, report)
        };

        let (reader, report) = check(crate::test_context::fstrim_masked());
        let result = &report.results[0];
        assert_eq!(result.outcome, Outcome::Drift);
        assert_ne!(result.outcome, Outcome::Pass);
        assert_eq!(result.observed.as_deref(), Some("disabled"));
        assert!(result.confident);
        assert_eq!(report.summary.pass, 0);
        assert!(report.complete);
        assert_eq!(report.exit_code(), 1);
        let note = result.note.as_deref().unwrap();
        assert!(note.contains("masked"));
        assert!(!note.contains('/'));
        assert!(!note.contains("secret-user"));
        let json = serde_json::to_string(&report).expect("json");
        assert!(!json.contains("/home/secret-user"));
        assert_eq!(reader.requested(), vec![Target::FstrimUnitEtc]);

        let mut runtime = crate::test_context::fstrim_enabled();
        for (target, evidence) in &mut runtime {
            if *target == Target::FstrimUnitRun {
                *evidence = crate::test_context::text(b"");
            }
        }
        let (reader, report) = check(runtime);
        assert_eq!(report.results[0].outcome, Outcome::Drift);
        assert_ne!(report.results[0].outcome, Outcome::Pass);
        assert_eq!(
            reader.requested(),
            vec![Target::FstrimUnitEtc, Target::FstrimUnitRun]
        );

        let vendor_empty = crate::test_context::fstrim(
            Some((Target::FstrimUnitUsr, b"".as_slice())),
            &[Target::FstrimVendor],
        );
        let (reader, report) = check(vendor_empty);
        assert_eq!(report.results[0].outcome, Outcome::Drift);
        assert_ne!(report.results[0].outcome, Outcome::Pass);
        assert!(!reader.requested().contains(&Target::FstrimVendor));

        let missing = crate::test_context::fstrim(None, &[Target::FstrimVendor]);
        let (reader, report) = check(missing);
        assert_eq!(report.results[0].outcome, Outcome::Drift);
        assert_ne!(report.results[0].outcome, Outcome::Pass);
        assert!(reader.requested().contains(&Target::FstrimUnitLib));
        assert!(!reader.requested().contains(&Target::FstrimVendor));

        let mut etc_wins = crate::test_context::fstrim(
            Some((
                Target::FstrimUnitEtc,
                b"[Timer]\nOnCalendar=weekly\n".as_slice(),
            )),
            &[Target::FstrimVendor],
        );
        for (target, evidence) in &mut etc_wins {
            if *target == Target::FstrimUnitRun {
                *evidence = crate::test_context::text(b"");
            }
        }
        let (reader, report) = check(etc_wins);
        assert_eq!(report.results[0].outcome, Outcome::Pass);
        assert_eq!(reader.requested()[0], Target::FstrimUnitEtc);
        assert!(!reader.requested().contains(&Target::FstrimUnitRun));

        let mut denied = crate::test_context::fstrim_enabled();
        for (target, evidence) in &mut denied {
            if *target == Target::FstrimUnitEtc {
                *evidence = Evidence::Denied {
                    source: ManagementSource::LocalPolicy,
                    reason: DenialReason::Permission,
                };
            }
        }
        let (reader, report) = check(denied);
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_ne!(report.results[0].outcome, Outcome::Pass);
        assert_eq!(
            report.results[0].observation_reason,
            Some(Uncertainty::Denied)
        );
        assert!(report.results[0].note.is_none());
        assert_eq!(report.summary.pass, 0);
        assert!(!report.complete);
        assert_eq!(reader.requested(), vec![Target::FstrimUnitEtc]);

        let mut bytes = crate::test_context::fstrim_enabled();
        for (target, evidence) in &mut bytes {
            if *target == Target::FstrimUnitEtc {
                *evidence = crate::test_context::text(&[0xff]);
            }
        }
        let (_, report) = check(bytes);
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(
            report.results[0].observation_reason,
            Some(Uncertainty::Malformed)
        );
        assert_eq!(report.summary.pass, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fstrim_enabled_timer_does_not_pass_without_systemd_or_a_runnable_service() {
        use crate::engine::evaluate::Uncertainty;
        use crate::model::evidence::{DenialReason, Evidence};
        use crate::model::host::ManagementSource;
        use crate::platform::linux::evidence::Target;
        use crate::test_context::{fstrim_enabled, fstrim_runtime, text, with_entries};

        let host = crate::test_context::host("arch", "hyprland");
        let check = |entries: Vec<(Target, Evidence)>| {
            let reader = crate::test_context::reader(entries);
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["systemd.fstrim".to_owned()],
                &[],
            );
            (reader, report)
        };
        const SERVICE: &[u8] = b"[Service]\nExecStart=fstrim -a\n# /home/secret-user\n";

        // Container, chroot, or WSL without systemd: the wants symlink and
        // both unit files are present, and the timer never starts.
        let (reader, report) = check(with_entries(
            fstrim_enabled(),
            fstrim_runtime(false, Some((Target::FstrimServiceUsr, SERVICE))),
        ));
        let result = &report.results[0];
        assert_eq!(result.outcome, Outcome::Unknown);
        assert_ne!(result.outcome, Outcome::Pass);
        assert_eq!(result.observation_reason, Some(Uncertainty::Unsupported));
        assert_eq!(report.summary.pass, 0);
        assert!(!report.complete);
        let note = result.note.as_deref().expect("note");
        assert!(note.contains("systemd is not the running init system"));
        assert!(!note.contains('/'));
        assert!(reader.requested().contains(&Target::SystemdRuntime));
        assert!(!reader.requested().contains(&Target::FstrimServiceEtc));

        // The runtime marker cannot be read: never a pass.
        let (_, report) = check(with_entries(
            fstrim_enabled(),
            [(
                Target::SystemdRuntime,
                Evidence::Denied {
                    source: ManagementSource::LocalPolicy,
                    reason: DenialReason::Permission,
                },
            )],
        ));
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);

        // fstrim.service masked by an empty admin or runtime unit file.
        for masked_at in [Target::FstrimServiceEtc, Target::FstrimServiceRun] {
            let (_, report) = check(with_entries(fstrim_enabled(), [(masked_at, text(b""))]));
            let result = &report.results[0];
            assert_eq!(result.outcome, Outcome::Drift, "{masked_at:?}");
            assert_ne!(result.outcome, Outcome::Pass);
            assert_eq!(result.observed.as_deref(), Some("disabled"));
            let note = result.note.as_deref().expect("note");
            assert!(note.contains("masked"));
            assert!(!note.contains('/'));
        }

        // No fstrim.service anywhere: the timer has nothing to start.
        let (_, report) = check(with_entries(fstrim_enabled(), fstrim_runtime(true, None)));
        assert_eq!(report.results[0].outcome, Outcome::Drift);
        assert_eq!(report.summary.pass, 0);

        // An unreadable service unit file stops the conclusion.
        let (_, report) = check(with_entries(
            fstrim_enabled(),
            [(
                Target::FstrimServiceEtc,
                Evidence::Denied {
                    source: ManagementSource::LocalPolicy,
                    reason: DenialReason::Permission,
                },
            )],
        ));
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);

        // Running systemd and a loadable service in the admin directory:
        // the admin file wins over a masked lower layer and passes.
        let (_, report) = check(with_entries(
            fstrim_enabled(),
            [
                (Target::FstrimServiceEtc, text(SERVICE)),
                (Target::FstrimServiceUsr, text(b"")),
            ],
        ));
        assert_eq!(report.results[0].outcome, Outcome::Pass);
        let json = serde_json::to_string(&report).expect("json");
        assert!(!json.contains("secret-user"));

        // Any timer drop-in directory could clear OnCalendar, so the same
        // otherwise passing recording is never a pass with one present.
        for dropin in Target::TIMER_DROPINS {
            let (_, report) = check(with_entries(
                fstrim_enabled(),
                [(dropin, crate::test_context::present_flag())],
            ));
            let result = &report.results[0];
            assert_eq!(result.outcome, Outcome::Unknown, "{dropin:?}");
            assert_eq!(report.summary.pass, 0);
            let note = result.note.as_deref().expect("note");
            assert!(note.contains("drop-in"));
            assert!(!note.contains('/'));
        }
        // An unreadable drop-in directory stops the conclusion as well.
        let (_, report) = check(with_entries(
            fstrim_enabled(),
            [(
                Target::FstrimDropinEtc,
                Evidence::Denied {
                    source: ManagementSource::LocalPolicy,
                    reason: DenialReason::Permission,
                },
            )],
        ));
        assert_eq!(report.results[0].outcome, Outcome::Unknown);
        assert_eq!(report.summary.pass, 0);
    }

    fn host_with(managed: Fact<crate::model::host::Management>) -> HostFacts {
        let mut host = HostFacts::unknown(Platform::Windows);
        host.managed = managed;
        host
    }

    #[test]
    fn a_managed_host_is_warned_about_in_text_and_json() {
        let host = host_with(Fact::Known(crate::model::host::Management::Managed(vec![
            ManagementAuthority::Mdm,
            ManagementAuthority::GroupPolicy,
        ])));
        let mut report = empty_report();
        report.management = ManagementSummary::from_host(&host);

        let text = report.to_text(&Ui::plain(), false);
        let warning = text.find("Warning: this device is managed by an organization");
        let posture = text.find("Posture");
        assert!(warning.is_some(), "missing warning: {text}");
        assert!(
            warning < posture,
            "the warning must precede any posture claim: {text}"
        );
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains("cannot make a managed device private"),
            "{flat}"
        );
        assert!(flat.contains("may monitor this device"), "{flat}");
        assert!(flat.contains("do not assume privacy"), "{flat}");

        let json = serde_json::to_value(&report).expect("report serializes");
        assert_eq!(json["management"]["state"], "managed");
        assert_eq!(
            json["management"]["evidence"],
            serde_json::json!(["mdm", "group_policy"])
        );
    }

    #[test]
    fn an_unmanaged_host_carries_no_warning() {
        let host = host_with(Fact::Known(crate::model::host::Management::Unmanaged));
        let mut report = empty_report();
        report.management = ManagementSummary::from_host(&host);
        let text = report.to_text(&Ui::plain(), false);
        assert!(!text.contains("managed by an organization"), "{text}");
        assert!(!text.contains("could not be established, so privr"));
        let json = serde_json::to_value(&report).expect("report serializes");
        assert_eq!(json["management"]["state"], "unmanaged");
        assert!(json["management"].get("evidence").is_none());
    }

    #[test]
    fn unknown_management_is_never_stated_as_fact() {
        let host = host_with(Fact::Unknown);
        let mut report = empty_report();
        report.management = ManagementSummary::from_host(&host);
        let text = report.to_text(&Ui::plain(), false);
        assert!(!text.contains("Warning"), "{text}");
        assert!(!text.contains("is managed by an organization"), "{text}");
        assert!(text.contains("could not be established"));
        let json = serde_json::to_value(&report).expect("report serializes");
        assert_eq!(json["management"]["state"], "unknown");

        // A report written before this field existed reads as unknown.
        let mut legacy = json.clone();
        legacy.as_object_mut().expect("object").remove("management");
        let parsed: Report = serde_json::from_value(legacy).expect("legacy report parses");
        assert_eq!(parsed.management.state, ManagementState::Unknown);
    }

    #[test]
    fn plan_and_apply_say_when_management_withholds_changes() {
        let managed = ManagementSummary::from_host(&host_with(Fact::Known(
            crate::model::host::Management::Managed(vec![ManagementAuthority::GroupPolicy]),
        )));
        let notice = management_notice(&Ui::plain(), &managed, 2);
        let flat = notice.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("managed by an organization (directory Group Policy)"));
        assert!(flat.contains("2 changes withheld"), "{flat}");

        let unmanaged = ManagementSummary::from_host(&host_with(Fact::Known(
            crate::model::host::Management::Unmanaged,
        )));
        assert!(management_notice(&Ui::plain(), &unmanaged, 0).is_empty());
    }

    #[test]
    fn management_fields_match_the_cli_plan_and_apply_json() {
        for managed in [
            Fact::Known(crate::model::host::Management::Managed(vec![
                ManagementAuthority::Mdm,
            ])),
            Fact::Known(crate::model::host::Management::Unmanaged),
            Fact::Unknown,
        ] {
            let host = host_with(managed);
            let fields = management_fields(&host, 3);
            assert_eq!(fields.len(), 2);
            assert_eq!(
                fields["management"],
                serde_json::to_value(ManagementSummary::from_host(&host)).unwrap()
            );
            assert_eq!(fields["managed_withheld"], 3);
        }
        let host = host_with(Fact::Known(crate::model::host::Management::Managed(vec![
            ManagementAuthority::Mdm,
        ])));
        assert_eq!(
            management_fields(&host, 0)["management"],
            serde_json::json!({"state": "managed", "evidence": ["mdm"]})
        );
    }

    fn empty_report() -> Report {
        let mut report = Report {
            schema: SCHEMA,
            complete: true,
            status: ReportStatus::Incomplete,
            statement: String::new(),
            next: String::new(),
            truncated: false,
            profile: "baseline".to_owned(),
            platform: "linux".to_owned(),
            timestamp: "2026-10-20.000".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            os_version: None,
            edition: None,
            carried: 0,
            management: ManagementSummary::default(),
            summary: Summary::default(),
            posture: PostureVector::new(),
            sources: Vec::new(),
            results: Vec::new(),
        };
        report.refresh_verdict();
        report
    }

    #[test]
    fn a_report_with_no_controls_is_never_complete() {
        // Observing nothing is not the same as finding nothing wrong. A clean
        // summary over an empty result set would be the emptiest possible false
        // pass, so completeness requires that something was evaluated.
        assert!(!Summary::default().is_complete());

        let host = HostFacts::unknown(Platform::Linux);
        let built = Report::build(&host, "baseline");
        if built.results.is_empty() {
            assert!(!built.complete);
            assert_eq!(built.exit_code(), 3);
        }
    }

    /// Collapse whitespace so an assertion is not coupled to wrapping or
    /// column padding, which are presentation choices that may change.
    fn flat(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn an_empty_report_says_it_establishes_nothing() {
        let text = empty_report().to_text(&Ui::plain(), true);
        assert!(flat(&text).contains("says nothing about the machine"));
    }

    #[test]
    fn headline_preserves_every_outcome_and_qualifies_the_evaluated_percentage() {
        let mut report = empty_report();
        report.summary = Summary {
            pass: 1,
            drift: 2,
            review: 3,
            unknown: 4,
            error: 5,
            not_checked: 6,
            not_applicable: 7,
            not_selected: 8,
            ..Summary::default()
        };
        report.complete = false;
        let text = report.to_text(&Ui::plain(), false);
        let headline = text
            .lines()
            .find(|line| line.starts_with("Posture "))
            .expect("headline");
        assert!(headline.starts_with("Posture"));
        assert!(
            flat(headline).contains("4 unknown, 6 not checked, 5 error"),
            "{headline}"
        );
        assert!(flat(headline).contains("1 of 6 evaluated controls pass"));
        assert!(!headline.contains('%'));
        assert!(!text.contains("Hardened"));
        let flat_text = flat(&text);
        for count in [
            "1 pass",
            "2 drift",
            "3 review",
            "4 unknown",
            "5 error",
            "6 not checked",
            "7 not applicable",
            "8 not selected",
        ] {
            assert!(flat_text.contains(count), "missing {count}: {flat_text}");
        }
        assert_eq!(
            text.matches("Unknown means privr could not tell").count(),
            1
        );
    }

    #[test]
    fn zero_evaluated_headline_keeps_unknown_and_excluded_counts_without_a_percentage() {
        let mut report = empty_report();
        report.summary.unknown = 2;
        report.summary.not_selected = 11;
        report.complete = false;
        let text = report.to_text(&Ui::plain(), false);
        let headline = text
            .lines()
            .find(|line| line.starts_with("Posture "))
            .expect("headline");
        assert!(flat(headline).contains("2 unknown"));
        assert!(flat(headline).contains("no evaluated controls"));
        assert!(flat(&text).contains("11 not selected"));
        assert!(!headline.contains('%'));
        assert!(!headline.contains("unavailable"));
        assert_eq!(report.exit_code(), 3);
    }

    #[test]
    fn coverage_is_reported_alongside_completeness() {
        // The failure this prevents: a one-control build reporting "complete"
        // and reading as a clean bill of health for the whole machine.
        let host = platform::discover();
        let report = Report::build(&host, "baseline");
        let text = report.to_text(&Ui::plain(), true);

        assert!(text.contains("Coverage"), "coverage line missing");
        if !report.results.is_empty() {
            assert!(
                flat(&text).contains("not a full picture of this machine"),
                "report does not disclaim its own coverage"
            );
        }
    }

    #[test]
    fn incomplete_outranks_drift_in_the_exit_code() {
        let host = platform::discover();
        let mut report = Report::build(&host, "baseline");
        report.carried = report.carried.max(1);
        report.summary = Summary {
            pass: 1,
            drift: 1,
            ..Summary::default()
        };

        report.complete = false;
        assert_eq!(report.exit_code(), 3);

        report.complete = true;
        assert_eq!(report.exit_code(), 1);

        report.summary.drift = 0;
        assert_eq!(report.exit_code(), 0);

        report.summary.unknown = 1;
        assert_eq!(report.exit_code(), 3);
    }

    #[test]
    fn results_are_ordered_deterministically() {
        let host = platform::discover();
        let first = Report::build(&host, "baseline");
        let second = Report::build(&host, "baseline");

        let ids = |r: &Report| -> Vec<String> { r.results.iter().map(|x| x.id.clone()).collect() };
        assert_eq!(ids(&first), ids(&second));
    }

    #[test]
    fn plain_output_contains_no_escape_sequences() {
        // The property that keeps a pipe, a log, and an agent parse clean.
        let host = platform::discover();
        let text = Report::build(&host, "baseline").to_text(&Ui::plain(), true);
        assert!(!text.contains('\u{1b}'), "escape sequence in plain output");
    }

    #[test]
    fn the_report_carries_no_machine_identifier() {
        let host = platform::discover();
        let report = Report::build(&host, "baseline");
        let rendered = serde_json::to_string(&report).expect("report serialises");

        for forbidden in ["S-1-5", "-1-5-21", "EnrollmentState"] {
            assert!(!rendered.contains(forbidden), "leaked {forbidden}");
        }
        assert!(!rendered.contains("Users\\"), "leaked a profile path");
    }

    #[cfg(windows)]
    #[test]
    fn this_machine_produces_real_findings() {
        // Deliberately host-independent. What must hold on any Windows host is
        // that controls are evaluated, results are coherent, and completeness
        // agrees with whether anything was concealed. What this particular
        // machine holds is not asserted, because a test that depends on the
        // developer's registry state is a test that fails on someone else's.
        let host = platform::discover();
        let report = Report::build(&host, "baseline");

        assert!(!report.results.is_empty(), "no controls evaluated");
        for result in &report.results {
            assert!(result.is_coherent(), "incoherent result: {result:?}");
        }
        assert_eq!(report.complete, report.summary.concealed() == 0);

        let text = report.to_text(&Ui::plain(), true);
        assert!(text.contains("windows.advertising.id"));
        assert!(text.contains("Advertising identifier"));
        assert!(flat(&text).contains("Profile baseline"));
        assert!(flat(&text).contains("Coverage"));
    }

    #[test]
    fn profile_ladder_escalates_evaluated_controls_monotonically() {
        let host = platform::discover();
        let baseline = Report::build(&host, "baseline");
        let strict = Report::build(&host, "strict");
        let restrictive = Report::build(&host, "restrictive");

        assert_eq!(baseline.profile, "baseline");
        assert_eq!(strict.profile, "strict");
        assert_eq!(restrictive.profile, "restrictive");

        // Total carried controls is identical across profiles.
        assert_eq!(baseline.carried, strict.carried);
        assert_eq!(strict.carried, restrictive.carried);

        // NotSelected strictly decreases as profile level escalates.
        assert!(baseline.summary.not_selected >= strict.summary.not_selected);
        assert!(strict.summary.not_selected >= restrictive.summary.not_selected);
        assert_eq!(restrictive.summary.not_selected, 0);

        // Evaluated controls (pass + drift + review) grow monotonically.
        assert!(baseline.summary.evaluated() <= strict.summary.evaluated());
        assert!(strict.summary.evaluated() <= restrictive.summary.evaluated());
    }

    #[test]
    fn test_render_meter_modes() {
        let plain = Ui::plain();
        assert_eq!(render_meter(&plain, 0, 0, 8), "[........]");
        assert_eq!(render_meter(&plain, 8, 8, 8), "[========]");
        assert_eq!(render_meter(&plain, 4, 8, 8), "[====....]");
        assert_eq!(render_meter(&plain, 0, 8, 8), "[........]");
    }

    #[test]
    fn test_to_text_renders_posture_and_dimensions() {
        let mut report = empty_report();
        report.carried = 2;
        report.summary.pass = 1;
        report.summary.drift = 1;
        report.posture.record(
            crate::model::posture::PostureDimension::BehavioralCommercial,
            Outcome::Pass,
        );
        report.posture.record(
            crate::model::posture::PostureDimension::BehavioralCommercial,
            Outcome::Drift,
        );
        let plain = Ui::plain();
        let text = report.to_text(&plain, true);

        assert!(text.contains("Posture"));
        assert!(!text.contains("Hardened"));
        assert!(text.contains("evaluated controls pass"));
        assert!(text.contains("Posture Dimensions"));
        assert!(text.contains("Behavioral & Commercial"));
        assert!(flat(&text).contains("50% compliant"));
        assert!(flat(&text).contains("(1/2 evaluated pass, 1 drifted)"));
    }

    fn synthetic_result(
        id: &str,
        outcome: Outcome,
        note: Option<&str>,
        basis: crate::model::outcome::ObservationBasis,
        observed: Option<&str>,
        reason: Option<crate::engine::evaluate::Uncertainty>,
        confident: bool,
    ) -> ControlResult {
        use crate::model::outcome::*;
        ControlResult {
            id: id.to_owned(),
            title: "Synthetic finding with a long title that must wrap on a narrow terminal"
                .to_owned(),
            section: "diagnostics".to_owned(),
            dimension: crate::model::posture::PostureDimension::DiagnosticCrash,
            friction: crate::model::posture::FrictionTier::Tier0Transparent,
            outcome,
            management_source: crate::model::host::ManagementSource::User,
            remediation: Remediation::AuditOnly,
            remediation_reason: None,
            support: Support::Verified,
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            effect: Effect::Active,
            exception: Exception::None,
            note: note.map(str::to_owned),
            ineffective: None,
            policy_mode: crate::engine::evaluate::Mode::Enforce,
            desired: "disabled".to_owned(),
            observed: observed.map(str::to_owned),
            observation_reason: reason,
            observation_basis: basis,
            confident,
            source_refs: vec![0],
        }
    }

    #[test]
    fn guided_checks_only_group_open_items_for_the_current_platform() {
        use crate::model::outcome::{Exception, ObservationBasis};
        let mut report = empty_report();
        report.platform = "macos".into();
        report.os_version = Some("26.1 (test)".into());
        for id in [
            "macos.analytics.share-mac",
            "macos.analytics.share-with-developers",
            "macos.siri.improvement",
            "macos.advertising.personalized",
            "macos.storage.quicklook-cache",
            "ubuntu.insights.consent",
            "gnome.history.recent-files",
            "kde.user-feedback.global",
        ] {
            report.results.push(synthetic_result(
                id,
                Outcome::Unknown,
                None,
                ObservationBasis::Inconclusive,
                None,
                Some(crate::engine::evaluate::Uncertainty::Undetermined),
                false,
            ));
        }
        report.summary.unknown = report.results.len();
        let view = |report: &Report| flat(&report.overview(&Ui::plain(), false));
        let text = view(&report);
        assert_eq!(text.matches("Analytics & Improvements").count(), 1);
        assert!(text.contains("Share Mac Analytics") && text.contains("Share with app developers"));
        assert!(text.contains("System Settings") && text.contains("Personalized Ads"));
        assert!(text.contains("macos.residue.quicklook"));
        assert!(!text.contains("Ubuntu Insights"));
        assert!(!report.overview(&Ui::plain(), true).contains("[ ]"));
        report.os_version = Some("12.5".into());
        report.results[0].outcome = Outcome::Pass;
        report.results[1].outcome = Outcome::NotSelected;
        report.results[3].exception = Exception::Active;
        let old = view(&report);
        assert!(old.contains("System Preferences") && old.contains("Improve Siri"));
        assert!(
            !old.contains("Share Mac Analytics")
                && !old.contains("Share with app developers")
                && !old.contains("Personalized Ads")
        );
        report.platform = "linux".into();
        let linux = view(&report);
        assert!(
            linux.contains("Ubuntu Insights")
                && linux.contains("Plasma")
                && linux.contains("GNOME")
        );
        assert!(!linux.contains("Improve Siri"));
        report.results[5].management_source = crate::model::host::ManagementSource::GroupPolicy;
        assert!(!view(&report).contains("Ubuntu Insights"));
    }

    #[test]
    fn check_text_wraps_at_forty_sixty_and_eighty_eight_columns() {
        use crate::engine::evaluate::Uncertainty;
        use crate::model::outcome::ObservationBasis;
        let mut report = empty_report();
        report.carried = 3;
        report.complete = false;
        report.summary.drift = 1;
        report.summary.unknown = 1;
        report.summary.not_selected = 1;
        report.results = vec![
            synthetic_result(
                "example.drift",
                Outcome::Drift,
                Some(
                    "This note explains a real difference and must stay inside the terminal width.",
                ),
                ObservationBasis::Established,
                Some("enabled"),
                None,
                true,
            ),
            synthetic_result(
                "example.unknown",
                Outcome::Unknown,
                Some("The probe could not tell, so this row is never a pass."),
                ObservationBasis::Inconclusive,
                None,
                Some(Uncertainty::Denied),
                false,
            ),
            synthetic_result(
                "example.skipped",
                Outcome::NotSelected,
                None,
                ObservationBasis::NotSelected,
                None,
                None,
                false,
            ),
        ];
        for width in [40, 60, 88] {
            let text = report.to_text(&Ui::render(false, false, width), false);
            let flat_text = flat(&text);
            assert!(
                flat_text.contains("1 unknown · 0 of 1 evaluated controls pass"),
                "{flat_text}"
            );
            assert_eq!(
                flat_text.matches("It is never counted as passing").count(),
                1
            );
            assert!(!text.contains("example.skipped"));
            assert!(flat_text.contains("1 control is not applicable or not selected"));
            for line in text.lines() {
                assert!(
                    line.chars().count() <= width,
                    "width {width} overflow: {line}"
                );
            }
        }
        let listed = report.to_text(&Ui::render(false, false, 60), true);
        assert!(listed.contains("example.skipped"));
        assert!(listed.contains("Not applicable or not selected"));
        assert!(
            !report
                .to_text(&Ui::render(false, false, 60), false)
                .contains("example.skipped")
        );
    }

    #[test]
    fn concealed_dimension_percentage_is_not_painted_as_a_pass() {
        let mut report = empty_report();
        report.summary.pass = 1;
        report.summary.unknown = 1;
        report.posture.record(
            crate::model::posture::PostureDimension::BehavioralCommercial,
            Outcome::Pass,
        );
        report.posture.record(
            crate::model::posture::PostureDimension::BehavioralCommercial,
            Outcome::Unknown,
        );
        let text = report.to_text(&Ui::plain(), false);
        assert!(text.contains("100% compliant"));
        assert!(flat(&text).contains("(1/1 evaluated pass, 1 unknown)"));
        let coloured = report.to_text(&Ui::render(true, false, 88), false);
        let pct = coloured.find("100% compliant").expect("percentage");
        let prefix = &coloured[..pct];
        assert!(
            !prefix.ends_with("32m"),
            "concealed percentage used pass green: {prefix}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_saved_report_keeps_the_reduced_observation_after_evidence_changes() {
        use crate::model::outcome::ObservationBasis;
        use crate::platform::linux::evidence::Target;
        let host = crate::test_context::host("fedora", "hyprland");
        let mut reader = crate::test_context::reader([(
            Target::FedoraAbrt,
            crate::test_context::text(b"AutoreportingEnabled = yes\n# /home/secret-user\n"),
        )]);
        let report = {
            let context = crate::test_context::context(&host, &reader);
            Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["fedora".to_owned()],
                &[],
            )
        };
        let reads = reader.requested().len();
        reader.rewrite(
            Target::FedoraAbrt,
            crate::test_context::text(b"AutoreportingEnabled = no\n/home/secret-user\n"),
        );
        assert_eq!(reader.requested().len(), reads);
        let result = &report.results[0];
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.observed.as_deref(), Some("enabled"));
        assert_eq!(result.desired, "disabled");
        assert_eq!(result.observation_basis, ObservationBasis::Established);
        assert!(result.observation_reason.is_none());
        assert!(result.confident);
        assert!(result.is_coherent());
        let json = serde_json::to_string(&report).expect("json");
        let text = report.to_text(&Ui::plain(), true);
        for rendered in [&json, &text] {
            assert!(
                !rendered.contains("/home/secret-user"),
                "canary leaked: {rendered}"
            );
            assert!(!rendered.contains("PARTICIPATE"));
        }
        assert!(
            json.contains("\"observed\":\"enabled\"") || json.contains("\"observed\": \"enabled\"")
        );
        assert_eq!(report.schema, SCHEMA);
        assert!(!report.sources.is_empty());
        assert!(
            report.sources[result.source_refs[0] as usize]
                .url
                .contains("abrt")
        );
    }

    #[test]
    fn compare_reports_detects_regressions_and_upgrades() {
        use crate::engine::evaluate::Mode;
        use crate::model::host::ManagementSource;
        use crate::model::outcome::{
            Effect, Exception, Maturity, ObservationBasis, Remediation, Reversibility, Support,
        };
        use crate::model::posture::PostureDimension;

        let mut prior = empty_report();
        prior.os_version = Some("10.0.22631".to_owned());
        prior.edition = Some("Windows 11 Pro".to_owned());
        prior.timestamp = "2026-10-20.100".to_owned();

        let mut current = empty_report();
        current.os_version = Some("10.0.26100".to_owned());
        current.edition = Some("Windows 11 Pro".to_owned());
        current.timestamp = "2026-11-02.200".to_owned();

        // Control 1: was Pass, now Drift (regressed!)
        let c1_prev = ControlResult {
            id: "windows.storage.bitlocker-cipher".to_owned(),
            title: "BitLocker encryption cipher strength".to_owned(),
            section: "storage".to_owned(),
            dimension: PostureDimension::ForensicResidue,
            friction: FrictionTier::Tier0Transparent,
            outcome: Outcome::Pass,
            management_source: ManagementSource::LocalPolicy,
            remediation: Remediation::Automatic,
            remediation_reason: None,
            support: Support::Verified,
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            effect: Effect::Active,
            exception: Exception::None,
            note: None,
            ineffective: None,
            policy_mode: Mode::Enforce,
            desired: "enabled".to_owned(),
            observed: Some("enabled".to_owned()),
            observation_reason: None,
            observation_basis: ObservationBasis::Established,
            confident: true,
            source_refs: Vec::new(),
        };
        let mut c1_curr = c1_prev.clone();
        c1_curr.outcome = Outcome::Drift;
        c1_curr.observed = Some("disabled".to_owned());

        // Control 2: was NotApplicable on 22631, now Drift on 26100 (newly applicable!)
        let mut c2_prev = c1_prev.clone();
        c2_prev.id = "windows.ai.recall-snapshot".to_owned();
        c2_prev.title = "Recall screen snapshots".to_owned();
        c2_prev.section = "ai".to_owned();
        c2_prev.outcome = Outcome::NotApplicable;

        let mut c2_curr = c2_prev.clone();
        c2_curr.outcome = Outcome::Drift;
        c2_curr.observed = Some("enabled".to_owned());

        // Control 3: was Pass, remains Pass
        let mut c3 = c1_prev.clone();
        c3.id = "windows.advertising.id".to_owned();
        c3.title = "Advertising ID".to_owned();
        c3.section = "advertising".to_owned();

        prior.results = vec![c1_prev, c2_prev, c3.clone()];
        current.results = vec![c1_curr, c2_curr, c3];

        let comparison = compare_reports(&prior, &current);
        assert!(comparison.platform_upgraded);
        assert!(!comparison.profile_mismatch);
        assert_eq!(comparison.regressions.len(), 1);
        assert_eq!(
            comparison.regressions[0].id,
            "windows.storage.bitlocker-cipher"
        );
        assert_eq!(comparison.newly_applicable.len(), 1);
        assert_eq!(
            comparison.newly_applicable[0].id,
            "windows.ai.recall-snapshot"
        );
        assert_eq!(comparison.unchanged_pass, 1);

        let rendered = render_comparison(&Ui::plain(), &comparison);
        assert!(rendered.contains("privr check (post-update comparison)"));
        assert!(rendered.contains("Platform change detected: 10.0.22631 -> 10.0.26100"));
        assert!(rendered.contains("Regression Drift (1 protections lost after update)"));
        assert!(rendered.contains("windows.storage.bitlocker-cipher"));
        assert!(
            rendered.contains("Newly Applicable Controls (1 introduced in current platform build)")
        );
        assert!(rendered.contains("windows.ai.recall-snapshot"));
        assert!(rendered.contains("Summary: 1 regressed drift, 0 remediated, 1 newly applicable, 0 lost visibility, 0 removed, 0 other changes, 1 unchanged pass, 0 unchanged drift."));
    }

    #[test]
    fn compare_reports_tracks_lost_visibility_and_removed_controls() {
        use crate::model::outcome::ObservationBasis;
        let mut prior = empty_report();
        let mut current = empty_report();

        let mut c_pass = synthetic_result(
            "windows.advertising.id",
            Outcome::Pass,
            None,
            ObservationBasis::Established,
            Some("disabled"),
            None,
            true,
        );
        c_pass.title = "Advertising ID".to_owned();
        let mut c_unknown = synthetic_result(
            "windows.advertising.id",
            Outcome::Unknown,
            None,
            ObservationBasis::Inconclusive,
            None,
            Some(crate::engine::evaluate::Uncertainty::Undetermined),
            false,
        );
        c_unknown.title = "Advertising ID".to_owned();

        let mut c_removed = synthetic_result(
            "windows.diagnostics.level",
            Outcome::Drift,
            None,
            ObservationBasis::Established,
            Some("full"),
            None,
            true,
        );
        c_removed.title = "Diagnostic Data".to_owned();

        prior.results = vec![c_pass, c_removed];
        current.results = vec![c_unknown];

        let comparison = compare_reports(&prior, &current);
        assert!(comparison.regressions.is_empty());
        assert!(comparison.other_changes.is_empty());
        assert_eq!(comparison.lost_visibility.len(), 1);
        assert_eq!(comparison.lost_visibility[0].id, "windows.advertising.id");
        assert_eq!(comparison.removed.len(), 1);
        assert_eq!(comparison.removed[0].id, "windows.diagnostics.level");

        let rendered = render_comparison(&Ui::plain(), &comparison);
        assert!(rendered.contains("Lost Visibility (1 previously established controls"));
        assert!(rendered.contains("Removed Controls (1 absent from current report)"));
        assert!(rendered.contains("1 lost visibility, 1 removed"));
    }

    #[test]
    fn drift_the_prior_report_had_not_established_never_reads_as_matching_policy() {
        use crate::model::outcome::ObservationBasis;
        let result = |outcome| {
            synthetic_result(
                "windows.advertising.id",
                outcome,
                None,
                ObservationBasis::Established,
                None,
                None,
                true,
            )
        };
        let mut current = empty_report();
        current.complete = true;
        current.results = vec![result(Outcome::Drift)];
        current.summary = Summary::of(&current.results);
        for before in [
            None,
            Some(Outcome::Unknown),
            Some(Outcome::NotChecked),
            Some(Outcome::Error),
            Some(Outcome::Review),
            Some(Outcome::NotApplicable),
            Some(Outcome::NotSelected),
        ] {
            let mut prior = empty_report();
            prior.results = before.map(result).into_iter().collect();
            for comparison in [
                compare_reports(&prior, &current),
                compare_since_baseline(&prior, &current),
            ] {
                assert_eq!(comparison.status, ReportStatus::Drift, "{before:?}");
                assert!(
                    comparison.statement.contains("had not established"),
                    "{before:?}: {}",
                    comparison.statement
                );
                assert_eq!(comparison.since_baseline_exit_code(), 1, "{before:?}");
            }
        }
    }

    #[test]
    fn compare_since_baseline_exits_0_with_standing_drift_and_leads_with_upgrade_and_age() {
        use crate::model::outcome::ObservationBasis;

        let mut prior = empty_report();
        prior.platform = "windows".to_owned();
        prior.timestamp = "2026-11-01T10:00:00Z".to_owned();
        prior.os_version = Some("10.0.22631".to_owned());
        prior.edition = Some("Windows 11 Home".to_owned());
        prior.complete = true;

        let mut current = empty_report();
        current.platform = "windows".to_owned();
        current.timestamp = "2026-11-04T12:00:00Z".to_owned();
        current.os_version = Some("10.0.22631".to_owned());
        current.edition = Some("Windows 11 Home".to_owned());
        current.complete = true;

        let mut standing_drift = synthetic_result(
            "windows.advertising.id",
            Outcome::Drift,
            None,
            ObservationBasis::Established,
            Some("enabled"),
            None,
            true,
        );
        standing_drift.title = "Advertising ID".to_owned();

        let mut passing = synthetic_result(
            "windows.security.llmnr",
            Outcome::Pass,
            None,
            ObservationBasis::Established,
            Some("disabled"),
            None,
            true,
        );
        passing.title = "LLMNR".to_owned();

        prior.results = vec![standing_drift.clone(), passing.clone()];
        prior.summary = Summary::of(&prior.results);
        prior.refresh_verdict();

        current.results = vec![standing_drift.clone(), passing.clone()];
        current.summary = Summary::of(&current.results);
        current.refresh_verdict();

        // Case 1: Standing drift with zero regressions exits 0, while honestly reporting
        // current drift status, standing drift count, and baseline age.
        let quiet = compare_since_baseline(&prior, &current);
        assert_eq!(quiet.mode, Some(ComparisonMode::SinceBaseline));
        assert_eq!(quiet.since_baseline_exit_code(), 0);
        assert_eq!(quiet.status, ReportStatus::Drift);
        assert_eq!(quiet.current_status, Some(ReportStatus::Drift));
        assert_eq!(quiet.current_drift, Some(1));
        assert_eq!(quiet.unchanged_drift, 1);
        assert_eq!(quiet.baseline_age_secs, Some(3 * 86400 + 2 * 3600));
        let quiet_text = render_comparison(&Ui::plain(), &quiet);
        assert!(quiet_text.contains("Baseline age:  3d 2h"), "{quiet_text}");
        assert!(
            quiet_text.contains("Current status: drift (1 current drift, 1 standing drift)"),
            "{quiet_text}"
        );
        assert!(
            quiet_text.contains(
                "No new regressions since the saved baseline, but standing policy drift remains"
            ),
            "{quiet_text}"
        );

        // Case 2: Regression + OS/edition upgrade exits 1 and leads output with upgrade banner.
        let mut regressed = passing.clone();
        regressed.outcome = Outcome::Drift;
        regressed.observed = Some("enabled".to_owned());
        current.os_version = Some("10.0.26100".to_owned());
        current.edition = Some("Windows 11 Pro".to_owned());
        current.results = vec![standing_drift.clone(), regressed];
        current.summary = Summary::of(&current.results);
        current.refresh_verdict();

        let regressed_cmp = compare_since_baseline(&prior, &current);
        assert_eq!(regressed_cmp.since_baseline_exit_code(), 1);
        let regressed_text = render_comparison(&Ui::plain(), &regressed_cmp);
        let upgrade_pos = regressed_text
            .find("Platform change detected: 10.0.22631 -> 10.0.26100 (Windows 11 Home -> Windows 11 Pro)")
            .expect("upgrade banner present");
        let provenance_pos = regressed_text
            .find("Observation Provenance")
            .expect("provenance present");
        assert!(
            upgrade_pos < provenance_pos,
            "upgrade banner must lead before provenance:\n{regressed_text}"
        );

        // Case 3: Lost visibility exits 3 (incomplete).
        let mut unknown = passing;
        unknown.outcome = Outcome::Unknown;
        unknown.observed = None;
        unknown.observation_basis = ObservationBasis::Inconclusive;
        unknown.confident = false;
        current.results = vec![standing_drift, unknown];
        current.summary = Summary::of(&current.results);
        current.complete = current.summary.is_complete();
        current.refresh_verdict();

        let incomplete_cmp = compare_since_baseline(&prior, &current);
        assert_eq!(incomplete_cmp.since_baseline_exit_code(), 3);
        assert!(!incomplete_cmp.complete);
        assert_eq!(incomplete_cmp.status, ReportStatus::Incomplete);
    }

    #[test]
    fn meters_reserve_nonzero_cells_floor_dimension_bars_and_show_review_only_dimensions() {
        // N = 31 with one drift must never hide the drift behind zero cells.
        for p in 0..=30 {
            let u = 30 - p;
            let cells = apportion(&[p, 1, u], 10);
            assert_eq!(cells.iter().sum::<usize>(), 10);
            assert!(
                cells[1] >= 1,
                "drift hidden at split ({p}, 1, {u}): {cells:?}"
            );
            if p > 0 {
                assert!(cells[0] >= 1);
            }
            if u > 0 {
                assert!(cells[2] >= 1);
            }
        }

        // Dimension meter uses floor, so 15/16 never renders a full 8-cell bar.
        assert_eq!(render_meter(&Ui::plain(), 15, 16, 8), "[=======.]");
        assert_eq!(render_meter(&Ui::plain(), 16, 16, 8), "[========]");

        // A dimension whose only evaluated controls are Review is still displayed.
        let mut report = empty_report();
        report.posture.record(
            crate::model::posture::PostureDimension::AmbientSensor,
            Outcome::Review,
        );
        let text = report.to_text(&Ui::plain(), false);
        assert!(
            text.contains(crate::model::posture::PostureDimension::AmbientSensor.display_name())
        );
    }

    #[test]
    fn byte_size_uses_iec_binary_units() {
        assert_eq!(format_byte_size(0), "0 B");
        assert_eq!(format_byte_size(1_000_000), "976.56 KiB");
        assert_eq!(format_byte_size(1_000_000_000), "953.67 MiB");
        assert_eq!(format_byte_size(1024 * 1024 * 1024), "1.00 GiB");
    }

    #[test]
    fn render_purge_report_distinguishes_in_use_and_permission_denied() {
        use crate::model::residue::*;
        let report = PurgeReport {
            schema: 1,
            mode: PurgeMode::Aggressive,
            items: vec![
                ResiduePurgeItem {
                    id: "target.retained".to_owned(),
                    title: "In-use target".to_owned(),
                    category: ResidueCategory::TemporaryFiles,
                    trade_off: "none".to_owned(),
                    files_removed: 2,
                    bytes_reclaimed: 1024,
                    files_retained: 1,
                    files_denied: 0,
                    error: None,
                    skipped_reason: None,
                    risk: ResidueRisk::SafeCache,
                    sync_warning: None,
                    native_handoff: None,
                },
                ResiduePurgeItem {
                    id: "target.denied".to_owned(),
                    title: "Permission-denied target".to_owned(),
                    category: ResidueCategory::TemporaryFiles,
                    trade_off: "none".to_owned(),
                    files_removed: 1,
                    bytes_reclaimed: 512,
                    files_retained: 0,
                    files_denied: 2,
                    error: None,
                    skipped_reason: None,
                    risk: ResidueRisk::SafeCache,
                    sync_warning: None,
                    native_handoff: None,
                },
            ],
            total_files_affected: 3,
            total_bytes_affected: 1536,
            dry_run: false,
            trim: None,
            status: None,
            journal_error: None,
            transaction_id: None,
            elevated_transaction_id: None,
            not_run_requires_elevation: Vec::new(),
            not_run_native_handoff: Vec::new(),
        };

        let rendered = render_purge_report(&Ui::plain(), &report, None, true);
        assert!(
            rendered
                .contains("In-use target: 1.00 KiB reclaimed (2 files removed, skipped 1 locked)")
        );
        assert!(rendered.contains(
            "Permission-denied target: 512 B reclaimed (1 file removed, skipped 2 access denied)"
        ));
        assert!(rendered.contains("Skipped: 1 locked (in use), 2 access denied."));
        assert!(!rendered.contains("run elevated"));
        for (index, expected, absent) in [
            (
                0,
                "Skipped: 1 locked (in use). Close affected apps",
                "access denied",
            ),
            (
                1,
                "Skipped: 2 access denied. Leave restricted items",
                "Close affected apps",
            ),
        ] {
            let mut single = report.clone();
            single.items = vec![report.items[index].clone()];
            single.total_files_affected = single.items[0].files_removed;
            single.total_bytes_affected = single.items[0].bytes_reclaimed;
            single.status = Some(CleanupStatus::Completed);
            for details in [true, false] {
                let text = render_purge_report(&Ui::plain(), &single, None, details);
                assert!(
                    text.contains("Completed with skips") && text.contains(expected),
                    "{text}"
                );
                assert!(
                    !text.contains(absent) && !text.contains("elevated"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn a_location_skipped_for_a_link_is_shown_in_preview_and_results() {
        use crate::model::residue::*;
        let preview = |id: &str, files: usize, reason: Option<&str>| ResiduePreviewItem {
            id: id.to_owned(),
            title: format!("Title {id}"),
            category: ResidueCategory::AppCache,
            trade_off: String::new(),
            path_display: String::new(),
            file_count: files,
            size_bytes: files as u64 * 10,
            selected: true,
            retained_reason: reason.map(str::to_owned),
            requires_risk_ack: false,
            requires_elevation: false,
            risk: ResidueRisk::SafeCache,
            sync_warning: None,
            native_handoff: None,
        };
        let items = vec![
            preview("t.linked", 0, Some(LINKED_ROOT_SKIPPED)),
            preview("t.partly", 2, Some(LINKED_ROOT_SKIPPED)),
            preview("t.empty", 0, None),
            preview("windows.residue.crash-dumps", 0, None),
        ];
        let text = render_purge_preview(&Ui::plain(), PurgeMode::Aggressive, &items, None, true);
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains(&format!(
                "Not cleaned, {LINKED_ROOT_SKIPPED}: Title t.linked."
            )),
            "{text}"
        );
        assert!(flat.contains(&format!("Some locations {LINKED_ROOT_SKIPPED}.")));
        assert!(flat.contains("Already empty, nothing to remove: Title t.empty."));
        assert!(flat.contains(
            "Nothing at least a week old: Title windows.residue.crash-dumps. Recent files stay"
        ));
        assert!(!flat.contains("nothing to remove: Title t.linked"));

        let json = serde_json::to_value(purge_preview_report(PurgeMode::Aggressive, &items, None))
            .unwrap();
        assert_eq!(json["items"][0]["skipped_reason"], LINKED_ROOT_SKIPPED);
        assert_eq!(json["items"][1]["skipped_reason"], LINKED_ROOT_SKIPPED);
        assert!(json["items"][2].get("skipped_reason").is_none());

        let result = |id: &str, removed: usize, reason: Option<&str>| ResiduePurgeItem {
            id: id.to_owned(),
            title: format!("Title {id}"),
            category: ResidueCategory::AppCache,
            trade_off: String::new(),
            files_removed: removed,
            bytes_reclaimed: removed as u64 * 10,
            files_retained: 0,
            files_denied: 0,
            error: None,
            skipped_reason: reason.map(str::to_owned),
            risk: ResidueRisk::SafeCache,
            sync_warning: None,
            native_handoff: None,
        };
        let report = PurgeReport {
            schema: 1,
            mode: PurgeMode::Aggressive,
            items: vec![
                result("t.linked", 0, Some(LINKED_ROOT_SKIPPED)),
                result("t.partly", 2, Some(LINKED_ROOT_SKIPPED)),
            ],
            total_files_affected: 2,
            total_bytes_affected: 20,
            dry_run: false,
            trim: None,
            status: None,
            journal_error: None,
            transaction_id: None,
            elevated_transaction_id: None,
            not_run_requires_elevation: Vec::new(),
            not_run_native_handoff: Vec::new(),
        };
        let rendered = render_purge_report(&Ui::plain(), &report, None, true);
        let flat = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains(&format!(
                "Title t.linked: not cleaned, {LINKED_ROOT_SKIPPED}"
            )),
            "{rendered}"
        );
        assert!(flat.contains("Title t.partly: 20 B reclaimed (2 files removed)"));
        assert!(flat.contains(&format!("Some locations {LINKED_ROOT_SKIPPED}.")));
        assert!(!flat.contains("Title t.linked: nothing to remove"));
        // A skip is reported, and an item without one serializes as before.
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["items"][0]["skipped_reason"], LINKED_ROOT_SKIPPED);
        // A folder that was left alone is not described as a locked file.
        let reason = "skipped: a folder could not be held safely in place, so it was left alone";
        let mut alone = result("t.alone", 0, Some(reason));
        alone.files_retained = 1;
        let report = PurgeReport {
            items: vec![alone],
            ..report
        };
        let rendered = render_purge_report(&Ui::plain(), &report, None, false);
        let flat = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("skipped 1 locked or left alone"), "{flat}");
        assert!(flat.contains(&format!("Some locations {reason}.")));
        assert!(!flat.contains("locked (in use)"));
        let plain = result("t.plain", 1, None);
        assert!(
            serde_json::to_value(&plain)
                .unwrap()
                .get("skipped_reason")
                .is_none()
        );
    }

    #[test]
    fn civil_calendar_and_timestamp_formatting_roundtrips() {
        let (y, m, d, h, min, s) = civil_from_seconds(0);
        assert_eq!((y, m, d, h, min, s), (1970, 1, 1, 0, 0, 0));
        assert_eq!(seconds_from_civil(1970, 1, 1, 0, 0, 0), 0);

        let (y, m, d, h, min, s) = civil_from_seconds(1793715027);
        assert_eq!((y, m, d, h, min, s), (2026, 11, 3, 14, 10, 27));
        assert_eq!(seconds_from_civil(2026, 11, 3, 14, 10, 27), 1793715027);

        assert_eq!(
            format_timestamp_display("1793715027.096"),
            "2026-11-03 14:10:27 UTC"
        );
        assert_eq!(
            format_timestamp_display("2026-11-03T14:10:27Z"),
            "2026-11-03 14:10:27 UTC"
        );
        assert_eq!(
            format_timestamp_display("2026-11-03T14:10:27.096Z"),
            "2026-11-03 14:10:27 UTC"
        );

        let (secs_a, _) = parse_timestamp_order("1793715027.096");
        let (secs_b, _) = parse_timestamp_order("2026-11-03T14:10:27.096Z");
        assert_eq!(secs_a, 1793715027);
        assert_eq!(secs_b, 1793715027);
    }

    #[test]
    fn civil_calendar_roundtrips_every_day_including_late_february() {
        fn is_leap(y: i64) -> bool {
            (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
        }
        fn days_in_month(y: i64, m: u8) -> u8 {
            match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 => {
                    if is_leap(y) {
                        29
                    } else {
                        28
                    }
                }
                _ => unreachable!(),
            }
        }

        let mut expected_day: u64 = 0;
        for y in 1970..=2105 {
            for m in 1..=12 {
                for d in 1..=days_in_month(y, m) {
                    let secs = seconds_from_civil(y, m, d, 0, 0, 0);
                    assert_eq!(secs, expected_day * 86400, "mismatch at {y}-{m:02}-{d:02}");
                    assert_eq!(
                        civil_from_seconds(secs),
                        (y, m, d, 0, 0, 0),
                        "roundtrip mismatch at {y}-{m:02}-{d:02}"
                    );
                    expected_day += 1;
                }
            }
        }

        // Malformed timestamps must not panic or underflow.
        assert_eq!(parse_timestamp_order("2026-03-00T00:00:00Z"), (0, 0));
        assert_eq!(parse_timestamp_order("2026-00-15T00:00:00Z"), (0, 0));
        assert_eq!(parse_timestamp_order("2026-13-01T00:00:00Z"), (0, 0));

        // Fractional seconds are right-padded to nanoseconds.
        assert_eq!(
            try_parse_timestamp_order("2026-11-03T10:00:00.5Z"),
            Some((seconds_from_civil(2026, 11, 3, 10, 0, 0), 500_000_000))
        );
        assert_eq!(
            try_parse_timestamp_order("2026-11-03T10:00:00.05Z"),
            Some((seconds_from_civil(2026, 11, 3, 10, 0, 0), 50_000_000))
        );
        // RFC 3339 offsets convert to UTC.
        assert_eq!(
            try_parse_timestamp_order("2026-11-03T12:00:00+02:00"),
            try_parse_timestamp_order("2026-11-03T10:00:00Z")
        );
        // Out-of-range dates, pre-1970, and non-finite/negative floats are rejected.
        assert_eq!(try_parse_timestamp_order("2026-02-31T00:00:00Z"), None);
        assert_eq!(try_parse_timestamp_order("1969-12-31T12:00:00Z"), None);
        assert_eq!(try_parse_timestamp_order("NaN"), None);
        assert_eq!(try_parse_timestamp_order("inf"), None);
        assert_eq!(try_parse_timestamp_order("-5.0"), None);
    }

    #[test]
    fn render_comparison_includes_other_changes_section_and_summary() {
        use crate::engine::evaluate::Mode;
        use crate::model::host::ManagementSource;
        use crate::model::outcome::{
            ControlResult, Effect, Exception, Maturity, ObservationBasis, Outcome, Remediation,
            Reversibility, Support,
        };
        use crate::model::posture::PostureDimension;
        use crate::ui::Ui;

        let make_result = |id: &str, title: &str, outcome: Outcome| ControlResult {
            id: id.to_owned(),
            title: title.to_owned(),
            section: "diagnostics".to_owned(),
            dimension: PostureDimension::DiagnosticCrash,
            friction: FrictionTier::Tier0Transparent,
            outcome,
            management_source: ManagementSource::LocalPolicy,
            remediation: Remediation::None,
            remediation_reason: None,
            support: Support::Verified,
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            effect: Effect::Active,
            exception: Exception::None,
            note: None,
            ineffective: None,
            policy_mode: Mode::Enforce,
            desired: "disabled".to_owned(),
            observed: Some(outcome.as_str().to_owned()),
            observation_reason: None,
            observation_basis: ObservationBasis::Established,
            confident: true,
            source_refs: Vec::new(),
        };

        let prior_results = vec![
            make_result(
                "test.diag.unknown_to_drift",
                "Telemetry A",
                Outcome::Unknown,
            ),
            make_result("test.diag.pass_to_na", "Telemetry B", Outcome::Pass),
        ];
        let current_results = vec![
            make_result("test.diag.unknown_to_drift", "Telemetry A", Outcome::Drift),
            make_result(
                "test.diag.pass_to_na",
                "Telemetry B",
                Outcome::NotApplicable,
            ),
        ];

        let build = |results: Vec<ControlResult>| {
            let summary = crate::model::outcome::Summary::of(&results);
            let mut posture = crate::model::posture::PostureVector::new();
            for r in &results {
                posture.record(r.dimension, r.outcome);
            }
            let mut report = super::Report {
                schema: super::SCHEMA,
                complete: summary.is_complete(),
                status: super::ReportStatus::Incomplete,
                statement: String::new(),
                next: String::new(),
                truncated: false,
                profile: "strict".to_owned(),
                platform: "linux".to_owned(),
                timestamp: "2026-11-01T00:00:00Z".to_owned(),
                tool_version: "0.9.0".to_owned(),
                os_version: Some("1.0".to_owned()),
                edition: None,
                carried: results.len(),
                management: super::ManagementSummary::default(),
                summary,
                posture,
                sources: Vec::new(),
                results,
            };
            report.refresh_verdict();
            report
        };

        let prior = build(prior_results);
        let current = build(current_results);
        let comparison = super::compare_reports(&prior, &current);
        assert_eq!(comparison.other_changes.len(), 2);

        let rendered = super::render_comparison(&Ui::plain(), &comparison);
        assert!(
            rendered.contains("Other Changes (2 outcome transitions)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("test.diag.unknown_to_drift"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Prior: unknown -> Current: drift"),
            "{rendered}"
        );
        assert!(rendered.contains("test.diag.pass_to_na"), "{rendered}");
        assert!(
            rendered.contains("Prior: pass -> Current: not_applicable"),
            "{rendered}"
        );
        assert!(rendered.contains("2 other changes"), "{rendered}");
    }

    #[test]
    fn dimension_with_only_concealed_controls_renders_unverified_not_in_profile() {
        use crate::engine::evaluate::Mode;
        use crate::model::host::ManagementSource;
        use crate::model::outcome::{
            ControlResult, Effect, Exception, Maturity, ObservationBasis, Outcome, Remediation,
            Reversibility, Support,
        };
        use crate::model::posture::PostureDimension;
        use crate::ui::Ui;

        let make_unknown = |id: &str| ControlResult {
            id: id.to_owned(),
            title: "Unreadable setting".to_owned(),
            section: "diagnostics".to_owned(),
            dimension: PostureDimension::DiagnosticCrash,
            friction: FrictionTier::Tier0Transparent,
            outcome: Outcome::Unknown,
            management_source: ManagementSource::LocalPolicy,
            remediation: Remediation::None,
            remediation_reason: None,
            support: Support::Verified,
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            effect: Effect::Active,
            exception: Exception::None,
            note: None,
            ineffective: None,
            policy_mode: Mode::Enforce,
            desired: "disabled".to_owned(),
            observed: None,
            observation_reason: None,
            observation_basis: ObservationBasis::Established,
            confident: false,
            source_refs: Vec::new(),
        };

        let results = vec![make_unknown("test.diag.one"), make_unknown("test.diag.two")];
        let summary = crate::model::outcome::Summary::of(&results);
        let mut posture = crate::model::posture::PostureVector::new();
        for r in &results {
            posture.record(r.dimension, r.outcome);
        }
        let metrics = posture
            .dimensions
            .get(&PostureDimension::DiagnosticCrash)
            .expect("diagnostic crash dimension");
        assert_eq!(metrics.evaluated(), 0);
        assert_eq!(metrics.concealed, 2);

        let mut report = super::Report {
            schema: super::SCHEMA,
            complete: false,
            status: super::ReportStatus::Incomplete,
            statement: String::new(),
            next: String::new(),
            truncated: false,
            profile: "strict".to_owned(),
            platform: "linux".to_owned(),
            timestamp: "2026-11-01T00:00:00Z".to_owned(),
            tool_version: "0.9.0".to_owned(),
            os_version: None,
            edition: None,
            carried: 2,
            management: super::ManagementSummary::default(),
            summary,
            posture,
            sources: Vec::new(),
            results,
        };
        report.refresh_verdict();

        let rendered = report.to_text(&Ui::plain(), false);
        assert!(rendered.contains("unverified"), "{rendered}");
        assert!(rendered.contains("(2 unknown)"), "{rendered}");
        assert!(!rendered.contains("not in profile"), "{rendered}");
    }

    #[test]
    fn browser_handoff_targets_render_risk_sync_warning_and_native_handoff_in_preview_and_report() {
        use crate::model::residue::*;
        let preview_items = vec![
            ResiduePreviewItem {
                id: "browser.history.firefox".to_owned(),
                title: "Firefox browsing and download history".to_owned(),
                category: ResidueCategory::BrowserHistory,
                trade_off: "Removes visited URL history.".to_owned(),
                path_display: "(native browser UI handoff only)".to_owned(),
                file_count: 0,
                size_bytes: 0,
                selected: true,
                retained_reason: Some(NATIVE_HANDOFF_SKIPPED.to_owned()),
                requires_risk_ack: true,
                requires_elevation: false,
                risk: ResidueRisk::BrowserHistorySyncRisk,
                sync_warning: Some("Firefox Sync may propagate history deletion.".to_owned()),
                native_handoff: Some("Open Firefox > History > Clear History.".to_owned()),
            },
            ResiduePreviewItem {
                id: "browser.site-data.firefox".to_owned(),
                title: "Firefox cookies and site data".to_owned(),
                category: ResidueCategory::BrowserSiteData,
                trade_off: "Signs you out of websites.".to_owned(),
                path_display: "(native browser UI handoff only)".to_owned(),
                file_count: 0,
                size_bytes: 0,
                selected: true,
                retained_reason: Some(NATIVE_HANDOFF_SKIPPED.to_owned()),
                requires_risk_ack: true,
                requires_elevation: false,
                risk: ResidueRisk::SiteDataSignOutRisk,
                sync_warning: Some("Clearing cookies signs out active web sessions.".to_owned()),
                native_handoff: Some(
                    "Open Firefox > Settings > Cookies and Site Data > Clear Data.".to_owned(),
                ),
            },
        ];

        let preview_text = render_cleanup_preview(
            &Ui::plain(),
            PurgeMode::Aggressive,
            &preview_items,
            None,
            false,
            false,
        );
        assert!(preview_text.contains("[native handoff only; no direct DB edits]"));
        assert!(preview_text.contains("Firefox Sync may propagate history deletion."));
        assert!(preview_text.contains("Open Firefox > History > Clear History."));
        assert!(preview_text.contains("signs you out"));
        assert!(preview_text.contains(
            "Plan: native browser UI handoff only for 2 targets (0 files deleted by privr)"
        ));
        assert!(!preview_text.contains("Already empty, nothing to remove"));

        let preview_json = serde_json::to_value(purge_preview_report(
            PurgeMode::Aggressive,
            &preview_items,
            None,
        ))
        .expect("preview json");
        assert_eq!(
            preview_json["items"][0]["risk"],
            "browser_history_sync_risk"
        );
        assert_eq!(
            preview_json["items"][0]["skipped_reason"],
            NATIVE_HANDOFF_SKIPPED
        );
        assert!(preview_json["items"][0]["sync_warning"].is_string());
        assert!(preview_json["items"][0]["native_handoff"].is_string());
        assert_eq!(preview_json["items"][1]["risk"], "site_data_sign_out_risk");

        let handoff_report = PurgeReport {
            schema: 1,
            mode: PurgeMode::Aggressive,
            dry_run: false,
            status: Some(CleanupStatus::HandoffRequired),
            transaction_id: None,
            journal_error: None,
            total_files_affected: 0,
            total_bytes_affected: 0,
            items: vec![ResiduePurgeItem {
                id: "browser.history.firefox".to_owned(),
                title: "Firefox browsing and download history".to_owned(),
                category: ResidueCategory::BrowserHistory,
                trade_off: "Removes visited URL history.".to_owned(),
                files_removed: 0,
                bytes_reclaimed: 0,
                files_retained: 0,
                files_denied: 0,
                error: None,
                skipped_reason: Some(NATIVE_HANDOFF_SKIPPED.to_owned()),
                risk: ResidueRisk::BrowserHistorySyncRisk,
                sync_warning: Some("Firefox Sync may propagate history deletion.".to_owned()),
                native_handoff: Some("Open Firefox > History > Clear History.".to_owned()),
            }],
            trim: None,
            elevated_transaction_id: None,
            not_run_requires_elevation: Vec::new(),
            not_run_native_handoff: vec!["browser.history.firefox".to_owned()],
        };
        let rendered_handoff = render_purge_report(&Ui::plain(), &handoff_report, None, false);
        assert!(rendered_handoff.starts_with("Native handoff required (nothing deleted)"));
        assert!(
            rendered_handoff.contains("not deleted by privr (native browser UI handoff required)")
        );
        assert!(rendered_handoff.contains(
            "Native browser UI handoff required (not deleted by privr): browser.history.firefox."
        ));
    }

    #[test]
    fn cleanup_preview_explains_cache_regrowth_in_brief_and_detailed_views() {
        use crate::model::residue::{PurgeMode, ResidueCategory, ResiduePreviewItem, ResidueRisk};
        let items = vec![
            ResiduePreviewItem {
                id: "dev.residue.cargo-cache".to_owned(),
                title: "Cargo package cache".to_owned(),
                category: ResidueCategory::PackageCache,
                trade_off: "Cargo will download crates again when needed.".to_owned(),
                path_display: "~/.cargo/registry/cache".to_owned(),
                file_count: 10,
                size_bytes: 163_840,
                selected: true,
                retained_reason: None,
                requires_risk_ack: false,
                requires_elevation: false,
                risk: ResidueRisk::SafeCache,
                sync_warning: None,
                native_handoff: None,
            },
            ResiduePreviewItem {
                id: "browser.residue.firefox-cache".to_owned(),
                title: "Firefox web cache".to_owned(),
                category: ResidueCategory::BrowserCache,
                trade_off: "Pages will reload cached assets.".to_owned(),
                path_display: "Firefox cache2".to_owned(),
                file_count: 5,
                size_bytes: 81_920,
                selected: true,
                retained_reason: None,
                requires_risk_ack: false,
                requires_elevation: false,
                risk: ResidueRisk::SafeCache,
                sync_warning: None,
                native_handoff: None,
            },
        ];

        let brief = render_cleanup_preview(
            &Ui::plain(),
            PurgeMode::Aggressive,
            &items,
            None,
            true,
            false,
        );
        let brief_norm: String = brief.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(brief_norm.contains("Deletion is permanent."));
        assert!(brief_norm.contains("lasting free space can be smaller than this preview"));
        assert!(brief_norm.contains("Packages may need downloading again."));

        let detailed = render_cleanup_preview(
            &Ui::plain(),
            PurgeMode::Aggressive,
            &items,
            None,
            true,
            true,
        );
        let detailed_norm: String = detailed.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(detailed_norm.contains("Deletion is permanent."));
        assert!(detailed_norm.contains("lasting free space can be smaller than this preview"));
    }
}
