//! A short-lived, foreground review. No saved preferences, scheduler or background cleaner.
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::catalog::{self, Context, Control, residue};
use crate::journal::{self, TransactionJournal};
use crate::model::residue::PurgeReport;
use crate::model::{
    host::{Fact, HostFacts, Management, ManagementSource},
    outcome::{ControlResult, Exception, Outcome, Remediation, Reversibility, Summary, Support},
    posture::{FrictionTier, WorkloadPersona},
    residue::{CleanupStatus, PurgeMode, ResidueSpec},
};
use crate::platform::cancellation::{Cancellation, SignalGuard};
use crate::report::{Report, count_label, format_byte_size};
use crate::{OutputFormat, platform, ui::Ui};

const WRITE_ERROR: &str = "Cannot display review or result.";
const RETAINED: &str = "Could not retire the completed record. Check 'privr history'.";
const CHANGED: &str = "Nothing changed: files and settings untouched. The privacy settings changed since the review. Review again with 'privr tidy'.";
const ROOTS_CHANGED: &str = "Nothing changed: files and settings untouched. A cache location could not be confirmed. Review again with 'privr tidy'.";
const STOPPED_BEFORE: &str =
    "Nothing changed: files and settings untouched. Stopped before cleanup.";
const SETTINGS_CHANGED_AFTER_CLEANUP: &str = "Cleanup finished. Settings not applied: they changed since the review. Review again with 'privr tidy'.";
const NO_HANDLER: &str =
    "Nothing changed: files and settings untouched. Cannot install the interruption handler.";
const JOURNAL_START: &str =
    "Nothing changed: files and settings untouched. Cannot start a settings journal.";
const SETTINGS_FAILED: &str =
    "Settings incomplete. Recovery record kept. Review 'privr history' and 'privr undo'.";
const SETTINGS_INTERRUPTED: &str =
    "Settings interrupted. Recovery record kept. Review 'privr history' and 'privr undo'.";
/// Exit status when files or settings may already have changed.
const PARTIAL: i32 = 4;
/// The conventional exit status for a run stopped by Ctrl-C before any change.
const INTERRUPTED: i32 = 130;
const FIXES: [&str; 5] = [
    "windows.advertising.id",
    catalog::EDGE_ID,
    "gnome.crash-reporting.technical-problems",
    "gnome.telemetry.software-usage",
    "kde.user-feedback.global",
];
const UNDO: Duration = Duration::from_secs(300);

pub(crate) struct Options {
    pub files_only: bool,
    pub settings_only: bool,
    pub exclude: Vec<String>,
    pub only: Vec<String>,
    pub details: bool,
    pub format: OutputFormat,
    /// Approve the reviewed selection without a prompt.
    pub yes: bool,
    /// A person is at the terminal to answer the undo offer.
    pub undo: bool,
}

#[derive(Debug, PartialEq, Serialize)]
struct Space {
    id: String,
    title: String,
    files: usize,
    bytes: u64,
    tradeoff: String,
    skipped: bool,
}

#[derive(Debug, PartialEq, Serialize)]
struct Fix {
    id: String,
    title: String,
    from: String,
    to: String,
    source: ManagementSource,
    tradeoff: &'static str,
    note: Option<String>,
}

#[derive(Debug, Default, PartialEq, Serialize)]
struct Review {
    files: Option<Vec<Space>>,
    privacy: Option<Summary>,
    fixes: Vec<Fix>,
}

fn targets(options: &Options) -> Result<Vec<ResidueSpec>, &'static str> {
    if !options.only.is_empty()
        && (options.files_only || options.settings_only || !options.exclude.is_empty())
    {
        return Err("Use --only without other selection flags.");
    }
    if options.settings_only {
        return Ok(vec![]);
    }
    let mut specs = residue::select_residue_targets(PurgeMode::Aggressive, &[], &["quick".into()]);
    specs.retain(|(s, selected, _)| {
        *selected
            && !s.requires_risk_ack
            && !s.requires_elevation
            && !s.explicit_only
            && !s.is_native_handoff()
    });
    for (i, id) in options.only.iter().enumerate() {
        let file = specs.iter().any(|(s, _, _)| s.id == *id);
        let fix = FIXES.contains(&id.as_str()) && catalog::all().iter().any(|c| c.spec.id == *id);
        if (!file && !fix) || options.only[..i].contains(id) {
            return Err("Unknown or repeated tidy ID. See 'privr tidy --preview --details'.");
        }
    }
    specs.retain(|(s, _, _)| options.only.is_empty() || options.only.contains(&s.id));
    let matches = |s: &ResidueSpec, name: &String| {
        s.id == *name || residue::matches_category_filter(s.category, name)
    };
    if options
        .exclude
        .iter()
        .any(|name| !specs.iter().any(|(s, _, _)| matches(s, name)))
    {
        return Err(
            "Unknown exclusion for quick cleanup. See 'privr clean --help' or 'privr tidy --preview --details'.",
        );
    }
    specs.retain(|(s, _, _)| !options.exclude.iter().any(|name| matches(s, name)));
    platform::validate_residue_roots(&specs)
        .map_err(|_| "Cannot establish selected cache roots.")?;
    Ok(specs.into_iter().map(|(s, _, _)| s).collect())
}

/// A hint for a target known to take a long time to scan.
pub(crate) fn slow_hint(id: &str) -> Option<&'static str> {
    (id == "windows.residue.temp")
        .then_some("Large Temp folders are slow. Skip with --exclude temp.")
}

fn inventory(
    specs: &[ResidueSpec],
    mut update: impl FnMut(String, Option<&'static str>, (usize, usize)),
) -> Vec<Space> {
    let mut rows = Vec::new();
    let selected: Vec<_> = specs.iter().map(|s| (s.clone(), true, None)).collect();
    let items = platform::inspect_residue_targets(&selected, |done, total, spec| {
        update(
            format!("Scanning {done}/{total} | {}", spec.title),
            slow_hint(&spec.id),
            (done, total),
        );
    });
    for item in items {
        let skipped = item.retained_reason.is_some() || !item.selected;
        if item.file_count > 0 || skipped {
            rows.push(Space {
                id: item.id,
                title: item.title,
                files: item.file_count,
                bytes: item.size_bytes,
                tradeoff: item.trade_off,
                skipped,
            });
        }
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row.bytes));
    rows
}

fn unmanaged_for_tidy(host: &HostFacts) -> bool {
    match host.platform {
        crate::model::host::Platform::Linux => {
            !matches!(host.managed, Fact::Known(Management::Managed(_)))
        }
        _ => matches!(host.managed, Fact::Known(Management::Unmanaged)),
    }
}

pub(crate) fn eligible(host: &HostFacts, c: &Control, r: &ControlResult) -> bool {
    unmanaged_for_tidy(host)
        && FIXES.contains(&c.spec.id.as_str())
        && c.spec.id == r.id
        && !c.requires_elevation()
        && c.apply.is_some()
        && c.rollback.is_some()
        && r.outcome == Outcome::Drift
        && r.confident
        && r.observed.is_some()
        && r.exception == Exception::None
        && r.remediation == Remediation::Automatic
        && r.reversibility == Reversibility::Exact
        && r.support == Support::Verified
        && matches!(
            r.management_source,
            ManagementSource::User | ManagementSource::Default
        )
        && crate::engine::recommend::is_control_recommended_for_workload(
            &c.spec,
            WorkloadPersona::General,
            Some(FrictionTier::Tier0Transparent),
        )
}

fn settings(ctx: &Context, ids: &[String]) -> (Summary, Vec<Fix>) {
    let report = Report::build_with_context(ctx, Some("strict"), None, ids, &[]);
    let controls = catalog::all();
    let fixes = report
        .results
        .into_iter()
        .filter(|r| ids.is_empty() || ids.contains(&r.id))
        .filter_map(|r| {
            let c = controls.iter().find(|c| eligible(ctx.host, c, &r))?;
            Some(Fix {
                id: r.id,
                title: r.title,
                from: r.observed?,
                to: r.desired,
                source: r.management_source,
                tradeoff: c.tradeoff.unwrap_or(c.summary),
                note: r.note,
            })
        })
        .collect();
    (report.summary, fixes)
}

impl Review {
    fn selected(&self) -> impl Iterator<Item = &Space> {
        self.files.iter().flatten().filter(|r| !r.skipped)
    }
    fn empty(&self) -> bool {
        self.selected().next().is_none() && self.fixes.is_empty()
    }
    fn describe(&self, out: &mut impl Write, details: bool) -> io::Result<()> {
        if let Some(rows) = &self.files {
            let bytes = self
                .selected()
                .map(|r| r.bytes)
                .fold(0u64, u64::saturating_add);
            let count: usize = self.selected().map(|r| r.files).sum();
            writeln!(
                out,
                "Quick cleanup   {} estimated  |  {count} {}",
                format_byte_size(bytes),
                count_label(count, "file", "files")
            )?;
            for row in rows {
                let size = if row.skipped {
                    "skipped".into()
                } else {
                    format_byte_size(row.bytes)
                };
                writeln!(out, "  {size:>12}  {}", row.title)?;
                if details {
                    writeln!(out, "    {}  {}", row.id, row.tradeoff)?;
                }
            }
            if count > 0 {
                writeln!(
                    out,
                    "Caches may rebuild or download again. Logins and history stay."
                )?;
            }
        }
        if let Some(s) = self.privacy {
            let n = self.fixes.len();
            let mut counts = vec![format!("{} {}", n, count_label(n, "fix", "fixes"))];
            for (count, label) in [
                (s.pass, "passing"),
                (s.drift.saturating_sub(n), "other drift"),
                (s.review, "review"),
                (s.concealed(), "unknown"),
            ] {
                if count > 0 {
                    counts.push(format!("{count} {label}"));
                }
            }
            writeln!(out, "Privacy   {}", counts.join("  |  "))?;
            if s.drift > n || s.review + s.concealed() > 0 {
                writeln!(
                    out,
                    "  tidy makes only low-impact fixes. See the rest with 'privr check'."
                )?;
            }
            for fix in &self.fixes {
                writeln!(out, "  {}  ({} -> {})", fix.title, fix.from, fix.to)?;
                if fix.id == catalog::EDGE_ID && !details {
                    writeln!(out, "    Restart Edge after changing this policy.")?;
                }
                if details {
                    writeln!(out, "    {}  {}", fix.id, fix.tradeoff)?;
                    if let Some(note) = &fix.note {
                        writeln!(out, "    {note}")?;
                    }
                }
            }
        }
        Ok(())
    }
    fn prompt(&self) -> &'static str {
        match (self.selected().next().is_some(), !self.fixes.is_empty()) {
            (true, true) => "Permanently delete these files and apply these settings? [y/N] ",
            (true, false) => "Permanently delete these files? [y/N] ",
            (false, true) => "Apply these settings? [y/N] ",
            _ => "",
        }
    }
}

fn confirm(out: &mut impl Write, review: &Review, mut input: impl io::BufRead) -> io::Result<bool> {
    if review.empty() {
        return Ok(false);
    }
    if !review.fixes.is_empty() {
        writeln!(
            out,
            "Undo settings here for 5 minutes or until exit. Successful runs leave no history."
        )?;
    }
    write!(out, "{}", review.prompt())?;
    out.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn for_approval(specs: Vec<ResidueSpec>, review: &Review) -> Vec<ResidueSpec> {
    specs
        .into_iter()
        .filter(|s| review.selected().any(|r| r.id == s.id))
        .collect()
}

/// Why an approved run stopped, and the exit code that reports it.
#[derive(Debug, PartialEq)]
pub(crate) struct Stop {
    pub code: i32,
    pub message: &'static str,
}

impl From<&'static str> for Stop {
    fn from(message: &'static str) -> Self {
        Self { code: 5, message }
    }
}

/// What an approved run did. Serialized as `result` in JSON output.
#[derive(Debug, Default, PartialEq, Serialize)]
struct Done {
    /// Null when no cleanup was approved.
    cleanup: Option<CleanupStatus>,
    files_removed: usize,
    bytes_removed: u64,
    files_estimated: usize,
    bytes_estimated: u64,
    files_retained: usize,
    files_denied: usize,
    targets_skipped: usize,
    settings_verified: usize,
    /// True when the settings journal stays on disk for `privr undo`.
    settings_journal_kept: bool,
    /// Why the run stopped early, when it did.
    stopped: Option<&'static str>,
}

impl Done {
    fn estimate(review: &Review) -> Self {
        Self {
            files_estimated: review.selected().map(|r| r.files).sum(),
            bytes_estimated: review
                .selected()
                .map(|r| r.bytes)
                .fold(0u64, u64::saturating_add),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ApplyError {
    message: &'static str,
    verified: usize,
    journal_kept: bool,
}

impl From<&'static str> for ApplyError {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            verified: 0,
            journal_kept: false,
        }
    }
}

/// The mutating steps of an approved run, separated so stop paths are testable
/// without touching the machine.
trait Steps {
    /// Whether every approved cache root still resolves to its expected place.
    fn roots_ready(&mut self, approved: &[ResidueSpec]) -> bool;
    /// Whether the reviewed fixes still match the settings in effect.
    fn fixes_current(&mut self, fixes: &[Fix]) -> bool;
    /// Run the recorded cleanup and retire its journal when it completes.
    fn clean(
        &mut self,
        approved: &[ResidueSpec],
        cancellation: &Cancellation,
    ) -> Result<PurgeReport, &'static str>;
    /// Apply and verify the fixes. `retain` keeps the journal for `privr undo`.
    fn apply(
        &mut self,
        fixes: &[Fix],
        retain: bool,
        cancellation: &Cancellation,
    ) -> Result<usize, ApplyError>;
}

fn say(out: &mut impl Write, text: bool, line: &str) -> Result<(), Stop> {
    if text {
        writeln!(out, "{line}").map_err(|_| Stop::from(WRITE_ERROR))?;
    }
    Ok(())
}

/// Report progress after a change. A closed or full output stream must not
/// stop the approved work or turn a partial change into a refusal.
fn note(out: &mut impl Write, text: bool, line: &str) {
    if text {
        let _ = writeln!(out, "{line}");
    }
}

/// How an approved run reports and whether it keeps the settings journal.
#[derive(Clone, Copy)]
struct Mode {
    retain: bool,
    text: bool,
}

/// Carry out an approved review. Nothing is deleted or written until the roots
/// and settings are confirmed and no interruption has been requested.
fn approve(
    review: &Review,
    approved: &[ResidueSpec],
    steps: &mut impl Steps,
    cancellation: &Cancellation,
    mode: Mode,
    out: &mut impl Write,
    done: &mut Done,
) -> Result<(), Stop> {
    if !approved.is_empty() && !steps.roots_ready(approved) {
        return Err(ROOTS_CHANGED.into());
    }
    if !review.fixes.is_empty() && !steps.fixes_current(&review.fixes) {
        return Err(CHANGED.into());
    }
    if cancellation.requested() {
        return Err(Stop {
            code: INTERRUPTED,
            message: STOPPED_BEFORE,
        });
    }
    if !approved.is_empty() {
        let report = steps.clean(approved, cancellation)?;
        done.cleanup = report.status;
        done.files_removed = report.total_files_affected;
        done.bytes_removed = report.total_bytes_affected;
        done.files_retained = report.items.iter().map(|r| r.files_retained).sum();
        done.files_denied = report.items.iter().map(|r| r.files_denied).sum();
        done.targets_skipped = report
            .items
            .iter()
            .filter(|r| r.skipped_reason.is_some())
            .count();
        let left = if done.files_retained + done.files_denied + done.targets_skipped > 0 {
            format!(
                " Locked or retained {}, denied {}, skipped targets {}.",
                done.files_retained, done.files_denied, done.targets_skipped
            )
        } else {
            String::new()
        };
        note(
            out,
            mode.text,
            &format!(
                "Removed {} in {} {} (estimated {}).{left}",
                format_byte_size(done.bytes_removed),
                done.files_removed,
                count_label(done.files_removed, "file", "files"),
                format_byte_size(done.bytes_estimated),
            ),
        );
        for item in &report.items {
            if let Some(reason) = &item.skipped_reason {
                note(out, mode.text, &format!("{}: {reason}.", item.title));
            }
        }
        if report.status == Some(CleanupStatus::Completed) && report.journal_error.is_some() {
            return Err(Stop {
                code: PARTIAL,
                message: "Cleanup completed, but its record could not be saved or retired. Check 'privr history'. No settings changed.",
            });
        }
        if report.status != Some(CleanupStatus::Completed) || report.journal_error.is_some() {
            note(
                out,
                mode.text,
                "Cleanup incomplete. Recovery record kept. No settings changed.",
            );
            return Err(Stop {
                code: PARTIAL,
                message: if report.status == Some(CleanupStatus::Interrupted) {
                    "Cleanup interrupted. Settings not applied."
                } else {
                    "Cleanup incomplete. Settings not applied."
                },
            });
        }
    }
    if review.fixes.is_empty() {
        return Ok(());
    }
    let cleaned = !approved.is_empty();
    let result = if cancellation.requested() {
        Err(ApplyError::from(STOPPED_BEFORE))
    } else {
        steps.apply(&review.fixes, mode.retain, cancellation)
    };
    match result {
        Ok(count) => done.settings_verified = count,
        Err(err) => {
            done.settings_verified = err.verified;
            done.settings_journal_kept = err.journal_kept;
            return Err(settings_stop(err.message, cleaned));
        }
    }
    done.settings_journal_kept = mode.retain;
    note(
        out,
        mode.text,
        &format!(
            "Verified {} {}.",
            done.settings_verified,
            count_label(done.settings_verified, "setting", "settings")
        ),
    );
    if review.fixes.iter().any(|f| f.id == catalog::EDGE_ID) {
        note(out, mode.text, catalog::EDGE_RESTART);
    }
    if mode.retain {
        note(
            out,
            mode.text,
            "Settings journal kept. Reverse with 'privr undo'.",
        );
    }
    Ok(())
}

/// Exit status and wording for a settings step that did not finish. Only a
/// run that changed nothing may say so; anything after cleanup exits 4.
fn settings_stop(message: &'static str, cleaned: bool) -> Stop {
    let untouched = matches!(message, CHANGED | JOURNAL_START | STOPPED_BEFORE);
    match (untouched, cleaned) {
        (true, false) if message == STOPPED_BEFORE => Stop {
            code: INTERRUPTED,
            message,
        },
        (true, false) => Stop { code: 5, message },
        (true, true) => Stop {
            code: PARTIAL,
            message: match message {
                CHANGED => SETTINGS_CHANGED_AFTER_CLEANUP,
                STOPPED_BEFORE => {
                    "Cleanup finished. Settings not applied: stopped before the settings step."
                }
                _ => "Cleanup finished. Settings not applied: cannot start a settings journal.",
            },
        },
        (false, _) => Stop {
            code: PARTIAL,
            message,
        },
    }
}

/// Live steps: the real machine, the journal directory and terminal progress.
struct Live<'a> {
    dir: &'a Path,
    ui: &'a Ui,
    text: bool,
    tx: Option<TransactionJournal>,
}

impl Steps for Live<'_> {
    fn roots_ready(&mut self, approved: &[ResidueSpec]) -> bool {
        let selected: Vec<_> = approved.iter().map(|s| (s.clone(), true, None)).collect();
        platform::validate_residue_roots(&selected).is_ok()
    }

    fn fixes_current(&mut self, fixes: &[Fix]) -> bool {
        let host = platform::discover();
        validate_fixes(&Context::live(&host), fixes).is_ok()
    }

    fn clean(
        &mut self,
        approved: &[ResidueSpec],
        cancellation: &Cancellation,
    ) -> Result<PurgeReport, &'static str> {
        let mut progress = if self.text {
            self.ui.spinner("Starting cleanup...")
        } else {
            crate::ui::progress::Spinner::inert()
        };
        let mut last = None;
        let report = crate::cleanup::execute_recorded_until(
            cancellation,
            PurgeMode::Aggressive,
            approved,
            false,
            self.dir,
            |tx| {
                if let Some(snapshot) = tx.cleanup.as_ref()
                    && let Some(text) = crate::app::cleanup_progress(snapshot, approved)
                {
                    progress.update_step(text, None, Some(crate::app::cleanup_fraction(snapshot)));
                }
                last = Some(tx.clone());
            },
        )
        .map_err(|_| "Nothing changed: files and settings untouched. Could not start cleanup.")?;
        progress.finish();
        let mut report = report;
        if report.status == Some(CleanupStatus::Completed)
            && report.journal_error.is_none()
            && last
                .as_ref()
                .is_none_or(|tx| journal::forget_completed(self.dir, tx).is_err())
        {
            // Keep the report of what was removed; only the record stayed.
            report.journal_error = Some(RETAINED.to_owned());
        }
        Ok(report)
    }

    fn apply(
        &mut self,
        fixes: &[Fix],
        retain: bool,
        cancellation: &Cancellation,
    ) -> Result<usize, ApplyError> {
        let host = platform::discover();
        let tx = apply(&Context::live(&host), self.dir, fixes, retain, cancellation)?;
        let count = tx.operations.len();
        self.tx = Some(tx);
        Ok(count)
    }
}

pub(crate) fn run(
    options: Options,
    dir: Option<&Path>,
    out: &mut impl Write,
    ui: &Ui,
) -> Result<i32, Stop> {
    let specs = targets(&options)?;
    let text = options.format == OutputFormat::Text;
    let mut progress = ui.spinner_for("Checking this device...", options.format);
    let mut review = Review::default();
    let ids: Vec<_> = options
        .only
        .iter()
        .filter(|id| FIXES.contains(&id.as_str()))
        .cloned()
        .collect();
    if !options.files_only && (options.only.is_empty() || !ids.is_empty()) {
        let host = platform::discover();
        let (summary, fixes) = settings(&Context::live(&host), &ids);
        review.privacy = Some(summary);
        review.fixes = fixes;
    }
    if !options.settings_only && (options.only.is_empty() || !specs.is_empty()) {
        review.files = Some(inventory(&specs, |text, hint, fraction| {
            progress.update_step(text, hint, Some(fraction));
        }));
    }
    progress.finish();
    let Some(dir) = dir else {
        if text {
            review
                .describe(out, options.details)
                .map_err(|_| WRITE_ERROR)?;
            writeln!(out, "Preview only. Nothing changed.").map_err(|_| WRITE_ERROR)?;
            if !review.empty() {
                writeln!(
                    out,
                    "To approve this, run it in a terminal without --preview."
                )
                .map_err(|_| WRITE_ERROR)?;
            }
        } else {
            writeln!(
                out,
                "{}",
                serde_json::json!({"schema":1,"preview":true,"review":review})
            )
            .map_err(|_| WRITE_ERROR)?;
        }
        return Ok(0);
    };
    let json = |out: &mut dyn Write, done: Option<&Done>| -> Result<(), Stop> {
        writeln!(
            out,
            "{}",
            serde_json::json!({"schema":1,"preview":false,"review":review,"result":done})
        )
        .map_err(|_| Stop::from(WRITE_ERROR))
    };
    if text {
        review
            .describe(out, options.details)
            .map_err(|_| WRITE_ERROR)?;
    }
    if review.empty() {
        say(out, text, "Nothing selected for automatic changes.")?;
        if !text {
            json(out, None)?;
        }
        return Ok(0);
    }
    if options.yes {
        say(out, text, "Approved with --yes.")?;
    } else if !confirm(out, &review, io::stdin().lock()).map_err(|_| WRITE_ERROR)? {
        writeln!(out, "Nothing changed.").map_err(|_| WRITE_ERROR)?;
        return Ok(0);
    }
    // Ctrl-C from approval to the end of the settings step is cooperative:
    // work stops at the next safe point and the result says what happened.
    let (signals, cancellation) = SignalGuard::begin().map_err(|_| Stop::from(NO_HANDLER))?;
    let approved = for_approval(specs, &review);
    let retain = !options.undo && !review.fixes.is_empty();
    let mut live = Live {
        dir,
        ui,
        text,
        tx: None,
    };
    let mut done = Done::estimate(&review);
    let outcome = approve(
        &review,
        &approved,
        &mut live,
        &cancellation,
        Mode { retain, text },
        out,
        &mut done,
    );
    let changed = done.cleanup.is_some() || done.settings_verified > 0;
    if !text {
        done.stopped = outcome.as_ref().err().map(|stop| stop.message);
        if json(out, Some(&done)).is_err() && outcome.is_ok() {
            // The work finished but its result could not be delivered.
            return Err(if changed {
                Stop {
                    code: PARTIAL,
                    message: WRITE_ERROR,
                }
            } else {
                WRITE_ERROR.into()
            });
        }
    }
    outcome?;
    // The guard stays installed through the undo window, so Ctrl-C there
    // closes undo instead of ending the process with the pre-change status.
    if let Some(tx) = live.tx.filter(|_| options.undo)
        && wait_for_undo(out, &cancellation)
    {
        let host = platform::discover();
        let restored = restore(&Context::live(&host), dir, &tx).map_err(|message| Stop {
            code: PARTIAL,
            message,
        })?;
        note(out, text, &format!("Restored {restored} settings."));
    }
    drop(signals);
    Ok(0)
}

fn validate_fixes(ctx: &Context, fixes: &[Fix]) -> Result<(), &'static str> {
    let ids: Vec<_> = fixes.iter().map(|f| f.id.clone()).collect();
    if fixes.is_empty() || settings(ctx, &ids).1 != fixes {
        return Err(CHANGED);
    }
    Ok(())
}

fn apply(
    ctx: &Context,
    dir: &Path,
    fixes: &[Fix],
    retain: bool,
    cancellation: &Cancellation,
) -> Result<TransactionJournal, ApplyError> {
    validate_fixes(ctx, fixes).map_err(ApplyError::from)?;
    if cancellation.requested() {
        return Err(ApplyError::from(STOPPED_BEFORE));
    }
    let now = SystemTime::now();
    let mut tx = TransactionJournal {
        schema: journal::JOURNAL_SCHEMA,
        transaction_id: journal::new_transaction_id(
            "tidy",
            now.duration_since(UNIX_EPOCH).unwrap_or_default(),
            std::process::id(),
        ),
        timestamp: crate::report::format_rfc3339_utc(now),
        platform: ctx.host.platform.as_str().to_owned(),
        profile: "strict".into(),
        operations: vec![],
        cleanup: None,
    };
    journal::initialize_transaction(dir, &tx).map_err(|_| ApplyError::from(JOURNAL_START))?;
    let controls = catalog::all();
    let mut verified = 0usize;
    let fail = |message: &'static str, verified: usize| ApplyError {
        message,
        verified,
        journal_kept: true,
    };
    for fix in fixes {
        if cancellation.requested() {
            // Nothing was written yet: retire the empty record so it cannot
            // become the newest target of 'privr undo'.
            if tx.operations.is_empty() && journal::forget_completed(dir, &tx).is_ok() {
                return Err(ApplyError::from(STOPPED_BEFORE));
            }
            return Err(fail(SETTINGS_INTERRUPTED, verified));
        }
        validate_fixes(ctx, std::slice::from_ref(fix))
            .map_err(|_| fail(SETTINGS_FAILED, verified))?;
        let c = controls
            .iter()
            .find(|c| c.spec.id == fix.id)
            .ok_or_else(|| fail(SETTINGS_FAILED, verified))?;
        tx.apply_operation(
            &fix.id,
            |tx| journal::save_transaction_in(dir, tx),
            |prepare| c.apply_verified(ctx, prepare),
        )
        .map_err(|_| fail(SETTINGS_FAILED, verified))?;
        let result = Report::build_with_context(
            ctx,
            Some("strict"),
            None,
            std::slice::from_ref(&fix.id),
            &[],
        );
        if !result
            .results
            .iter()
            .any(|r| r.id == fix.id && r.outcome == Outcome::Pass && r.confident)
        {
            return Err(fail(SETTINGS_FAILED, verified));
        }
        verified += 1;
    }
    if !retain {
        journal::forget_completed(dir, &tx).map_err(|_| fail(RETAINED, verified))?;
    }
    Ok(tx)
}

fn restore(ctx: &Context, dir: &Path, tx: &TransactionJournal) -> Result<usize, &'static str> {
    if !unmanaged_for_tidy(ctx.host) {
        return Err("Management is unclear or changed. Undo refused.");
    }
    journal::initialize_transaction(dir, tx)
        .map_err(|_| "Could not start the recovery journal. Undo refused.")?;
    let controls = catalog::all();
    let mut restored = 0;
    for op in tx.operations.iter().rev() {
        let failed = "Undo incomplete. A conflict or unreadable setting stopped restore. Recovery record kept.";
        let c = controls
            .iter()
            .find(|c| c.spec.id == op.control_id)
            .ok_or(failed)?;
        let result = Report::build_with_context(
            ctx,
            Some("strict"),
            None,
            std::slice::from_ref(&op.control_id),
            &[],
        );
        if !result.results.iter().any(|r| {
            r.id == op.control_id
                && r.outcome == Outcome::Pass
                && r.confident
                && matches!(
                    r.management_source,
                    ManagementSource::Default
                        | ManagementSource::User
                        | ManagementSource::LocalPolicy
                )
        }) {
            return Err(failed);
        }
        restored += usize::from(c.rollback(ctx, op).ok_or(failed)?.map_err(|_| failed)?);
    }
    journal::forget_completed(dir, tx).map_err(|_| RETAINED)?;
    Ok(restored)
}

fn undo_requested(line: &str, elapsed: Duration, wall: Duration) -> bool {
    elapsed < UNDO
        && wall < UNDO
        && matches!(line.trim().to_ascii_lowercase().as_str(), "u" | "undo")
}

/// Offer undo in the terminal. A write failure or Ctrl-C closes the offer;
/// the settings stay applied and verified either way.
fn wait_for_undo(out: &mut impl Write, cancellation: &Cancellation) -> bool {
    let start = Instant::now();
    let wall = SystemTime::now();
    if write!(
        out,
        "[u] Undo settings within 5 minutes  [Enter] Forget now  "
    )
    .and_then(|()| out.flush())
    .is_err()
    {
        return false;
    }
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let _ = send.send(line);
        }
    });
    let undo = await_undo(&receive, cancellation, start, wall);
    if !undo {
        let _ = writeln!(out, "Undo closed.");
    }
    undo
}

/// Wait for the undo answer in short slices so an interruption is noticed.
fn await_undo(
    receive: &std::sync::mpsc::Receiver<String>,
    cancellation: &Cancellation,
    start: Instant,
    wall: SystemTime,
) -> bool {
    use std::sync::mpsc::RecvTimeoutError;
    const SLICE: Duration = Duration::from_millis(100);
    loop {
        let remaining = UNDO.saturating_sub(start.elapsed());
        if cancellation.requested() || remaining.is_zero() {
            return false;
        }
        match receive.recv_timeout(remaining.min(SLICE)) {
            Ok(line) => {
                return !cancellation.requested()
                    && undo_requested(&line, start.elapsed(), wall.elapsed().unwrap_or(UNDO));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Review {
        Review {
            files: Some(vec![
                Space {
                    id: "cache".into(),
                    title: "Cache".into(),
                    files: 2,
                    bytes: 90,
                    tradeoff: "reload".into(),
                    skipped: false,
                },
                Space {
                    id: "skip".into(),
                    title: "Skip".into(),
                    files: 1,
                    bytes: 20,
                    tradeoff: "kept".into(),
                    skipped: true,
                },
            ]),
            privacy: Some(Summary {
                drift: 1,
                review: 2,
                unknown: 3,
                ..Summary::default()
            }),
            fixes: vec![Fix {
                id: "example".into(),
                title: "Optional reports".into(),
                from: "enabled".into(),
                to: "disabled".into(),
                source: ManagementSource::User,
                tradeoff: "less diagnostics",
                note: Some("required data remains".into()),
            }],
        }
    }

    #[test]
    fn approval_is_scoped_and_declines_by_default() {
        let mut review = sample();
        assert!(review.prompt().contains("Permanently delete"));
        assert!(review.prompt().contains("apply"));
        for response in ["", "\n", "n", "yes later", "y y"] {
            assert!(!confirm(&mut vec![], &review, response.as_bytes()).unwrap());
        }
        assert!(confirm(&mut vec![], &review, "YES\n".as_bytes()).unwrap());
        review.describe(&mut vec![], false).unwrap();
        let mut out = vec![];
        review.describe(&mut out, true).unwrap();
        let text = String::from_utf8(out).unwrap();
        for part in [
            "90 B",
            "2 files",
            "skipped",
            "3 unknown",
            "required data remains",
        ] {
            assert!(text.contains(part));
        }
        review.files = None;
        assert!(!review.prompt().contains("delete"));
        review.fixes.clear();
        assert!(review.empty());
        assert!(!confirm(&mut vec![], &review, "y".as_bytes()).unwrap());
        let mut review = sample();
        review.fixes.clear();
        assert!(!review.prompt().contains("apply"));
    }

    struct Fake {
        roots: bool,
        fixes: bool,
        status: CleanupStatus,
        removed: usize,
        apply: Result<usize, &'static str>,
        cancel_during_clean: bool,
        calls: Vec<&'static str>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                roots: true,
                fixes: true,
                status: CleanupStatus::Completed,
                removed: 2,
                apply: Ok(1),
                cancel_during_clean: false,
                calls: vec![],
            }
        }
    }

    impl Steps for Fake {
        fn roots_ready(&mut self, _: &[ResidueSpec]) -> bool {
            self.calls.push("roots");
            self.roots
        }
        fn fixes_current(&mut self, _: &[Fix]) -> bool {
            self.calls.push("fixes");
            self.fixes
        }
        fn clean(
            &mut self,
            approved: &[ResidueSpec],
            cancellation: &Cancellation,
        ) -> Result<PurgeReport, &'static str> {
            self.calls.push("clean");
            if self.cancel_during_clean {
                cancellation.cancel();
            }
            Ok(PurgeReport {
                status: Some(self.status),
                transaction_id: None,
                journal_error: None,
                schema: 1,
                mode: PurgeMode::Aggressive,
                dry_run: false,
                total_files_affected: self.removed,
                total_bytes_affected: self.removed as u64 * 45,
                items: approved
                    .iter()
                    .map(|spec| crate::model::residue::ResiduePurgeItem {
                        id: spec.id.clone(),
                        title: spec.title.clone(),
                        category: spec.category,
                        trade_off: spec.trade_off.clone(),
                        files_removed: self.removed,
                        bytes_reclaimed: self.removed as u64 * 45,
                        files_retained: 1,
                        files_denied: 0,
                        error: None,
                        skipped_reason: None,
                        risk: spec.risk,
                        sync_warning: spec.sync_warning.clone(),
                        native_handoff: spec.native_handoff.clone(),
                    })
                    .collect(),
                trim: None,
                elevated_transaction_id: None,
                not_run_requires_elevation: vec![],
                not_run_native_handoff: vec![],
            })
        }
        fn apply(&mut self, _: &[Fix], _: bool, _: &Cancellation) -> Result<usize, ApplyError> {
            self.calls.push("apply");
            self.apply.map_err(ApplyError::from)
        }
    }

    fn cache_spec() -> Vec<ResidueSpec> {
        vec![ResidueSpec {
            id: "cache".into(),
            title: "Cache".into(),
            category: crate::model::residue::ResidueCategory::AppCache,
            description: "fixture".into(),
            trade_off: "reload".into(),
            polite_retained: false,
            requires_risk_ack: false,
            requires_elevation: false,
            risk: crate::model::residue::ResidueRisk::SafeCache,
            explicit_only: false,
            sync_warning: None,
            native_handoff: None,
        }]
    }

    fn run_fake(
        fake: &mut Fake,
        review: &Review,
        approved: &[ResidueSpec],
        cancellation: &Cancellation,
        retain: bool,
    ) -> (Result<(), Stop>, Done, String) {
        let mut out = vec![];
        let mut done = Done::estimate(review);
        let result = approve(
            review,
            approved,
            fake,
            cancellation,
            Mode { retain, text: true },
            &mut out,
            &mut done,
        );
        (result, done, String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_refusal_before_cleanup_changes_nothing_and_says_so() {
        let review = sample();
        let specs = cache_spec();
        for (fake, message) in [
            (
                Fake {
                    roots: false,
                    ..Fake::default()
                },
                ROOTS_CHANGED,
            ),
            (
                Fake {
                    fixes: false,
                    ..Fake::default()
                },
                CHANGED,
            ),
        ] {
            let mut fake = fake;
            let (result, done, text) =
                run_fake(&mut fake, &review, &specs, &Cancellation::default(), false);
            assert_eq!(result, Err(Stop { code: 5, message }));
            assert!(message.starts_with("Nothing changed: files and settings untouched."));
            assert!(!fake.calls.contains(&"clean") && !fake.calls.contains(&"apply"));
            assert_eq!((done.files_removed, done.settings_verified), (0, 0));
            assert!(text.is_empty());
        }
    }

    #[test]
    fn an_interrupt_before_cleanup_changes_nothing() {
        let review = sample();
        let cancellation = Cancellation::default();
        cancellation.cancel();
        let mut fake = Fake::default();
        let (result, done, _) = run_fake(&mut fake, &review, &cache_spec(), &cancellation, false);
        assert_eq!(
            result,
            Err(Stop {
                code: INTERRUPTED,
                message: STOPPED_BEFORE
            })
        );
        assert_eq!(fake.calls, ["roots", "fixes"]);
        assert_eq!(done.cleanup, None);
    }

    #[test]
    fn normal_cache_growth_does_not_abort_an_approved_run() {
        let review = sample();
        let mut fake = Fake {
            removed: 7,
            ..Fake::default()
        };
        let (result, done, text) = run_fake(
            &mut fake,
            &review,
            &cache_spec(),
            &Cancellation::default(),
            false,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(fake.calls, ["roots", "fixes", "clean", "apply"]);
        assert_eq!((done.files_estimated, done.files_removed), (2, 7));
        assert_eq!(done.cleanup, Some(CleanupStatus::Completed));
        assert!(text.contains("Removed 315 B in 7 files (estimated 90 B)"));
        assert!(text.contains("Verified 1 setting."));
        assert!(!text.contains("journal kept"));
        assert!(!done.settings_journal_kept);
    }

    #[test]
    fn incomplete_cleanup_never_applies_settings() {
        let review = sample();
        for status in [CleanupStatus::Interrupted, CleanupStatus::Failed] {
            let mut fake = Fake {
                status,
                ..Fake::default()
            };
            let (result, done, text) = run_fake(
                &mut fake,
                &review,
                &cache_spec(),
                &Cancellation::default(),
                false,
            );
            let stop = result.unwrap_err();
            assert_eq!(stop.code, 4);
            assert!(stop.message.contains("Settings not applied"));
            assert!(!fake.calls.contains(&"apply"));
            assert!(text.contains("Recovery record kept. No settings changed."));
            assert_eq!(done.settings_verified, 0);
        }
    }

    #[test]
    fn a_stop_after_cleanup_never_claims_nothing_changed() {
        let review = sample();
        let mut fake = Fake {
            apply: Err(CHANGED),
            ..Fake::default()
        };
        let (result, ..) = run_fake(
            &mut fake,
            &review,
            &cache_spec(),
            &Cancellation::default(),
            false,
        );
        let stop = result.unwrap_err();
        assert_eq!(stop.message, SETTINGS_CHANGED_AFTER_CLEANUP);
        assert_eq!(stop.code, PARTIAL);
        assert!(!stop.message.contains("Nothing changed"));
        for message in [
            SETTINGS_FAILED,
            SETTINGS_INTERRUPTED,
            RETAINED,
            JOURNAL_START,
        ] {
            assert_eq!(settings_stop(message, true).code, PARTIAL);
            assert!(
                !settings_stop(message, true)
                    .message
                    .contains("Nothing changed")
            );
        }
        assert_eq!(settings_stop(SETTINGS_FAILED, false).code, PARTIAL);
        assert_eq!(settings_stop(JOURNAL_START, false).code, 5);
        assert_eq!(settings_stop(STOPPED_BEFORE, false).code, INTERRUPTED);

        let mut fake = Fake {
            cancel_during_clean: true,
            ..Fake::default()
        };
        let (result, ..) = run_fake(
            &mut fake,
            &review,
            &cache_spec(),
            &Cancellation::default(),
            false,
        );
        let stop = result.unwrap_err();
        assert_eq!(stop.code, PARTIAL);
        assert!(
            stop.message
                .starts_with("Cleanup finished. Settings not applied")
        );
        assert!(!fake.calls.contains(&"apply"));

        // Settings alone: a changed setting at apply time still changed nothing.
        let mut fake = Fake {
            apply: Err(CHANGED),
            ..Fake::default()
        };
        let (result, ..) = run_fake(&mut fake, &review, &[], &Cancellation::default(), false);
        assert_eq!(result.unwrap_err().message, CHANGED);
        assert!(!fake.calls.contains(&"clean") && !fake.calls.contains(&"roots"));
    }

    #[test]
    fn an_unattended_run_keeps_the_settings_journal_and_says_so() {
        let review = sample();
        let mut fake = Fake::default();
        let (result, done, text) =
            run_fake(&mut fake, &review, &[], &Cancellation::default(), true);
        assert_eq!(result, Ok(()));
        assert!(done.settings_journal_kept);
        assert!(text.contains("Reverse with 'privr undo'"));
        let json = serde_json::to_value(&done).unwrap();
        assert_eq!(json["settings_verified"], 1);
        assert_eq!(json["cleanup"], serde_json::Value::Null);
    }

    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_closed_output_never_skips_approved_settings_or_downgrades_the_result() {
        let review = sample();
        let mut fake = Fake::default();
        let mut done = Done::estimate(&review);
        let result = approve(
            &review,
            &cache_spec(),
            &mut fake,
            &Cancellation::default(),
            Mode {
                retain: false,
                text: true,
            },
            &mut Closed,
            &mut done,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(fake.calls, ["roots", "fixes", "clean", "apply"]);
        assert_eq!((done.files_removed, done.settings_verified), (2, 1));
        assert!(!wait_for_undo(&mut Closed, &Cancellation::default()));
    }

    #[test]
    fn ctrl_c_or_a_closed_input_closes_the_undo_window() {
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let cancellation = Cancellation::default();
        cancellation.cancel();
        let started = Instant::now();
        assert!(!await_undo(
            &receive,
            &cancellation,
            started,
            SystemTime::now()
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        send.send("u\n".to_owned()).unwrap();
        assert!(await_undo(
            &receive,
            &Cancellation::default(),
            Instant::now(),
            SystemTime::now()
        ));
        send.send("\n".to_owned()).unwrap();
        assert!(!await_undo(
            &receive,
            &Cancellation::default(),
            Instant::now(),
            SystemTime::now()
        ));
        drop(send);
        assert!(!await_undo(
            &receive,
            &Cancellation::default(),
            Instant::now(),
            SystemTime::now()
        ));
    }

    #[test]
    fn a_journal_refusal_before_any_change_says_nothing_changed() {
        assert!(JOURNAL_START.starts_with("Nothing changed: files and settings untouched."));
        assert_eq!(settings_stop(JOURNAL_START, false).code, 5);
    }

    #[test]
    fn undo_expires_on_either_clock() {
        let now = Duration::from_secs(299);
        assert!(undo_requested("U\n", now, now));
        assert!(undo_requested("undo", now, now));
        for input in ["", "y", "yes", "cancel"] {
            assert!(!undo_requested(input, now, now));
        }
        assert!(!undo_requested("undo", now, UNDO));
        assert!(!undo_requested("undo", UNDO, now));
    }

    #[test]
    fn unmanaged_for_tidy_allows_linux_unknown_and_refuses_managed_or_non_linux_unknown() {
        let mut linux = HostFacts::unknown(crate::model::host::Platform::Linux);
        assert!(unmanaged_for_tidy(&linux));
        linux.managed = Fact::Known(Management::Unmanaged);
        assert!(unmanaged_for_tidy(&linux));
        linux.managed = Fact::Known(Management::Managed(vec![]));
        assert!(!unmanaged_for_tidy(&linux));

        let mut windows = HostFacts::unknown(crate::model::host::Platform::Windows);
        assert!(!unmanaged_for_tidy(&windows));
        windows.managed = Fact::Known(Management::Unmanaged);
        assert!(unmanaged_for_tidy(&windows));
    }

    #[test]
    fn partial_settings_failure_preserves_verified_count_and_journal_flag() {
        struct PartialFail;
        impl Steps for PartialFail {
            fn roots_ready(&mut self, _: &[ResidueSpec]) -> bool {
                true
            }
            fn fixes_current(&mut self, _: &[Fix]) -> bool {
                true
            }
            fn clean(
                &mut self,
                _: &[ResidueSpec],
                _: &Cancellation,
            ) -> Result<PurgeReport, &'static str> {
                unreachable!()
            }
            fn apply(&mut self, _: &[Fix], _: bool, _: &Cancellation) -> Result<usize, ApplyError> {
                Err(ApplyError {
                    message: SETTINGS_FAILED,
                    verified: 1,
                    journal_kept: true,
                })
            }
        }
        let review = Review {
            files: None,
            privacy: None,
            fixes: vec![Fix {
                id: "kde.user-feedback.global".into(),
                title: "KDE Plasma user feedback".into(),
                from: "enabled".into(),
                to: "disabled".into(),
                source: ManagementSource::User,
                tradeoff: "none",
                note: None,
            }],
        };
        let mut done = Done::estimate(&review);
        let mut out = Vec::new();
        let err = approve(
            &review,
            &[],
            &mut PartialFail,
            &Cancellation::default(),
            Mode {
                retain: true,
                text: false,
            },
            &mut out,
            &mut done,
        )
        .unwrap_err();
        assert_eq!(err.code, PARTIAL);
        assert_eq!(done.settings_verified, 1);
        assert!(done.settings_journal_kept);
    }
}
