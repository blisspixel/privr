//! Canonical status and grounded summary sentences for CLI text, JSON, and MCP results.
//!
//! One source of truth (Decision 6 and Decision 16): every status, sentence, and
//! next-step hint is derived deterministically from observed summary counts so
//! text output, piped CLI JSON, and MCP tool payloads cannot disagree.

use serde::{Deserialize, Serialize};

use crate::model::outcome::Summary;

/// Machine-readable report status mirroring privr's exit codes (`0`, `1`, `3`).
///
/// Defaults to [`ReportStatus::Incomplete`] so deserializing legacy schema 2
/// reports without a `status` field fails closed rather than implying all-clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    /// Complete evaluation with zero enforce-mode drift (exit code 0).
    Ok,
    /// Complete evaluation with enforce-mode drift or regressions (exit code 1).
    Drift,
    /// Incomplete, unverified, zero-evaluated, or degraded result (exit code 3).
    #[default]
    Incomplete,
}

impl ReportStatus {
    /// Canonical lowercase status token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Drift => "drift",
            Self::Incomplete => "incomplete",
        }
    }

    /// Exit code implied by this status (`0`, `1`, or `3`).
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::Drift => 1,
            Self::Incomplete => 3,
        }
    }
}

/// Canonical status, grounded sentence to state, and concise next-step guidance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub status: ReportStatus,
    pub statement: &'static str,
    pub next: &'static str,
}

impl Verdict {
    /// Derive the canonical verdict for a check report from its full-scope summary.
    ///
    /// Incomplete always wins over drift: if any control could not be established
    /// or zero controls were evaluated, the status is `Incomplete`.
    pub fn for_check(summary: &Summary, complete: bool, carried: usize) -> Self {
        if !complete || summary.evaluated() == 0 || summary.concealed() > 0 {
            let (statement, next) = if carried == 0 {
                (
                    "No controls are implemented for this platform yet; this check establishes nothing about the machine.",
                    "No actions are available for this platform build.",
                )
            } else if summary.evaluated() == 0 {
                (
                    "No controls were evaluated in the selected scope; this check establishes no policy compliance.",
                    "Run 'privr list' to inspect available controls and select an applicable scope.",
                )
            } else if summary.drift > 0 {
                (
                    "The check is incomplete: some evaluated settings differ from policy and others could not be checked.",
                    "Inspect unknown controls with 'privr explain <id>' and review proposed changes with 'privr plan'.",
                )
            } else {
                (
                    "The check is incomplete: some selected settings could not be checked.",
                    "Inspect unknown or unchecked controls with 'privr explain <id>' before drawing conclusions.",
                )
            };
            return Self {
                status: ReportStatus::Incomplete,
                statement,
                next,
            };
        }

        if summary.drift > 0 {
            let statement = if summary.review > 0 {
                "Some evaluated settings differ from policy, and review items require operator judgment."
            } else {
                "Some evaluated settings in the selected scope differ from policy."
            };
            return Self {
                status: ReportStatus::Drift,
                statement,
                next: "Review proposed changes with 'privr plan' or inspect findings with 'privr explain <id>'.",
            };
        }

        if summary.review > 0 {
            Self {
                status: ReportStatus::Ok,
                statement: "Selected controls were evaluated; review items require operator judgment.",
                next: "Inspect review items with 'privr explain <id>'.",
            }
        } else {
            Self {
                status: ReportStatus::Ok,
                statement: "All evaluated controls in the selected scope match policy.",
                next: "Run 'privr check --all' after system or application updates to re-verify.",
            }
        }
    }

    /// Derive the canonical verdict for a comparison between a prior and current check report.
    pub fn for_comparison(
        complete: bool,
        lost_visibility: usize,
        removed: usize,
        regressions: usize,
        new_drift: usize,
        unchanged_drift: usize,
    ) -> Self {
        if !complete || lost_visibility > 0 || removed > 0 {
            let statement = if lost_visibility > 0 && regressions + new_drift + unchanged_drift > 0
            {
                "The comparison is incomplete: visibility was lost for previously evaluated controls and drift remains."
            } else if lost_visibility > 0 {
                "The comparison is incomplete: visibility was lost for previously evaluated controls."
            } else if removed > 0 {
                "The comparison is incomplete: controls present in the prior report are absent from the current report."
            } else {
                "The comparison is incomplete: some controls in the current check could not be checked."
            };
            return Self {
                status: ReportStatus::Incomplete,
                statement,
                next: "Inspect lost-visibility and unknown controls with 'privr explain <id>' before drawing conclusions.",
            };
        }

        if regressions + new_drift + unchanged_drift > 0 {
            let statement = if regressions > 0 {
                "The comparison found policy regressions in evaluated controls."
            } else if new_drift > 0 {
                "The comparison found policy drift in controls the prior report had not established."
            } else {
                "The comparison found ongoing policy drift in evaluated controls."
            };
            return Self {
                status: ReportStatus::Drift,
                statement,
                next: "Review proposed changes with 'privr plan' or inspect findings with 'privr explain <id>'.",
            };
        }

        Self {
            status: ReportStatus::Ok,
            statement: "Compared evaluated controls match policy with no regressions or lost visibility.",
            next: "Run 'privr check --compare <baseline>' after future updates to detect drift.",
        }
    }

    /// Derive the canonical verdict for `privr check --since-baseline`.
    ///
    /// Even when `--since-baseline` exits `0` because nothing regressed,
    /// `status` and `statement` still reflect any standing drift so the result
    /// never reads as "private".
    pub fn for_since_baseline(
        complete: bool,
        lost_visibility: usize,
        removed: usize,
        regressions: usize,
        new_drift: usize,
        unchanged_drift: usize,
    ) -> Self {
        if !complete || lost_visibility > 0 || removed > 0 {
            let statement = if lost_visibility > 0 && regressions + new_drift + unchanged_drift > 0
            {
                "The baseline comparison is incomplete: visibility was lost for previously evaluated controls and drift remains."
            } else if lost_visibility > 0 {
                "The baseline comparison is incomplete: visibility was lost for previously evaluated controls."
            } else if removed > 0 {
                "The baseline comparison is incomplete: controls present in the baseline are absent from the current report."
            } else {
                "The baseline comparison is incomplete: some controls in the current check could not be checked."
            };
            return Self {
                status: ReportStatus::Incomplete,
                statement,
                next: "Inspect lost-visibility and unknown controls with 'privr explain <id>' before drawing conclusions.",
            };
        }

        if regressions > 0 {
            return Self {
                status: ReportStatus::Drift,
                statement: "The check found new policy regressions since the saved baseline.",
                next: "Review proposed changes with 'privr plan' or inspect regressed controls with 'privr explain <id>'.",
            };
        }

        if new_drift > 0 {
            return Self {
                status: ReportStatus::Drift,
                statement: "The check found policy drift in controls the saved baseline had not established.",
                next: "Review proposed changes with 'privr plan' or inspect findings with 'privr explain <id>'.",
            };
        }

        if unchanged_drift > 0 {
            return Self {
                status: ReportStatus::Drift,
                statement: "No new regressions since the saved baseline, but standing policy drift remains in evaluated controls.",
                next: "Review standing drift with 'privr plan' or inspect findings with 'privr explain <id>'.",
            };
        }

        Self {
            status: ReportStatus::Ok,
            statement: "No regressions since the saved baseline; evaluated controls match policy.",
            next: "Re-run 'privr check --since-baseline <file>' after future updates to detect drift.",
        }
    }

    /// Derive the canonical verdict for a read-only remediation plan.
    pub fn for_plan(summary: &Summary, planned_changes: usize, unautomated_drift: usize) -> Self {
        if !summary.is_complete() {
            let statement = if summary.evaluated() == 0 {
                "The plan is incomplete: no controls were evaluated in the selected scope."
            } else if planned_changes > 0 || unautomated_drift > 0 {
                "The plan is incomplete: some drift was found, but other selected controls could not be checked."
            } else {
                "The plan is incomplete: some selected controls could not be checked."
            };
            return Self {
                status: ReportStatus::Incomplete,
                statement,
                next: "Inspect unresolved controls with 'privr explain <id>' before applying changes.",
            };
        }

        if planned_changes > 0 {
            Self {
                status: ReportStatus::Drift,
                statement: "Evaluated drift was found with supported changes ready to review.",
                next: "Review the proposed changes and approve them with 'privr apply' when ready.",
            }
        } else if unautomated_drift > 0 {
            Self {
                status: ReportStatus::Drift,
                statement: "Evaluated drift was found, but the remaining items require manual steps or are withheld by policy.",
                next: "Inspect findings with 'privr explain <id>' or 'privr explain privacy'.",
            }
        } else if summary.review > 0 {
            Self {
                status: ReportStatus::Ok,
                statement: "No automatic changes are planned; review items still require operator judgment.",
                next: "Inspect review items with 'privr explain <id>'.",
            }
        } else {
            Self {
                status: ReportStatus::Ok,
                statement: "No changes are planned; all evaluated controls in the selected scope match policy.",
                next: "Run 'privr check --all' after system or application updates to re-verify.",
            }
        }
    }

    /// Derive the canonical verdict for `privr doctor` environment diagnostics.
    pub fn for_doctor(
        healthy: bool,
        storage_writable: bool,
        reparse_point: bool,
        stale_sources: usize,
    ) -> Self {
        if !healthy || !storage_writable || reparse_point {
            let statement = if reparse_point {
                "Environment check is incomplete: transaction storage points through a symbolic link or junction."
            } else {
                "Environment check is incomplete: transaction storage is not writable."
            };
            return Self {
                status: ReportStatus::Incomplete,
                statement,
                next: "Fix local storage permissions or path safety before running mutations.",
            };
        }

        if stale_sources > 0 {
            Self {
                status: ReportStatus::Ok,
                statement: "Environment storage checks passed, but some compiled control sources are stale.",
                next: "Run 'privr check --all' to evaluate controls or update privr for refreshed source reviews.",
            }
        } else {
            Self {
                status: ReportStatus::Ok,
                statement: "Environment storage and schema checks passed; this check does not evaluate privacy controls.",
                next: "Run 'privr check' to evaluate privacy controls on this host.",
            }
        }
    }
}
