//! A short-lived, foreground review. No saved preferences, scheduler or background cleaner.
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::catalog::{self, Context, Control, residue};
use crate::journal::{self, TransactionJournal};
use crate::model::{
    host::{Fact, HostFacts, Management, ManagementSource},
    outcome::{ControlResult, Exception, Outcome, Remediation, Reversibility, Summary, Support},
    posture::{FrictionTier, WorkloadPersona},
    residue::{CleanupStatus, PurgeMode, ResidueSpec},
};
use crate::report::{Report, count_label, format_byte_size};
use crate::{OutputFormat, platform, ui::Ui};

const WRITE_ERROR: &str = "Cannot display review or result.";
const RETAINED: &str = "Could not retire the completed record. Check 'privr history'.";
const CHANGED: &str = "Selection changed. Review again with 'privr tidy'.";
const FIXES: [&str; 2] = ["windows.advertising.id", catalog::EDGE_ID];
const UNDO: Duration = Duration::from_secs(300);

pub(crate) struct Options {
    pub files_only: bool,
    pub settings_only: bool,
    pub exclude: Vec<String>,
    pub only: Vec<String>,
    pub details: bool,
    pub format: OutputFormat,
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
    specs.retain(|(s, selected, _)| *selected && !s.requires_risk_ack && !s.requires_elevation);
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

fn inventory(specs: &[ResidueSpec], mut update: impl FnMut(String)) -> Vec<Space> {
    let mut rows = Vec::new();
    for spec in specs {
        update(format!("Checking {}", spec.title));
        let item = platform::inspect_residue_target(spec, true, None);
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

pub(crate) fn eligible(host: &HostFacts, c: &Control, r: &ControlResult) -> bool {
    matches!(host.managed, Fact::Known(Management::Unmanaged))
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
    fn matches(&self, current: &[Space]) -> bool {
        current.iter().eq(self.selected())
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

pub(crate) fn run(
    options: Options,
    dir: Option<&Path>,
    out: &mut impl Write,
    ui: &Ui,
) -> Result<i32, &'static str> {
    let specs = targets(&options)?;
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
        review.files = Some(inventory(&specs, |text| progress.update(text)));
    }
    progress.finish();
    if options.format == OutputFormat::Json {
        writeln!(
            out,
            "{}",
            serde_json::json!({"schema":1,"preview":true,"review":review})
        )
        .map_err(|_| WRITE_ERROR)?;
        return Ok(0);
    }
    review
        .describe(out, options.details)
        .map_err(|_| WRITE_ERROR)?;
    let Some(dir) = dir else {
        writeln!(out, "Preview only. Nothing changed.").map_err(|_| WRITE_ERROR)?;
        return Ok(0);
    };
    if review.empty() {
        writeln!(out, "Nothing selected for automatic changes.").map_err(|_| WRITE_ERROR)?;
        return Ok(0);
    }
    if !confirm(out, &review, io::stdin().lock()).map_err(|_| WRITE_ERROR)? {
        writeln!(out, "Nothing changed.").map_err(|_| WRITE_ERROR)?;
        return Ok(0);
    }
    let approved = for_approval(specs, &review);
    if !approved.is_empty() {
        let mut progress = ui.spinner("Rechecking selection...");
        let current = inventory(&approved, |text| progress.update(text));
        if !review.matches(&current) {
            return Err(CHANGED);
        }
        if !review.fixes.is_empty() {
            let host = platform::discover();
            validate_fixes(&Context::live(&host), &review.fixes)?;
        }
        let mut last = None;
        let report =
            crate::cleanup::execute_recorded(PurgeMode::Aggressive, &approved, false, dir, |tx| {
                if let Some(text) = tx
                    .cleanup
                    .as_ref()
                    .and_then(|s| crate::app::cleanup_progress(s, &approved))
                {
                    progress.update(text);
                }
                last = Some(tx.clone());
            })
            .map_err(|_| "Could not start cleanup. No settings changed.")?;
        progress.finish();
        let kept: usize = report.items.iter().map(|r| r.files_retained).sum();
        let denied: usize = report.items.iter().map(|r| r.files_denied).sum();
        let skipped = report
            .items
            .iter()
            .filter(|r| r.skipped_reason.is_some())
            .count();
        writeln!(
            out,
            "Removed {} in {} {}. Locked or retained {kept}, denied {denied}, skipped targets {skipped}.",
            format_byte_size(report.total_bytes_affected),
            report.total_files_affected, count_label(report.total_files_affected,"file","files")
        )
        .map_err(|_| WRITE_ERROR)?;
        if report.status != Some(CleanupStatus::Completed) || report.journal_error.is_some() {
            writeln!(
                out,
                "Cleanup incomplete. Recovery record kept. No settings changed."
            )
            .map_err(|_| WRITE_ERROR)?;
            return Ok(4);
        }
        journal::forget_completed(dir, &last.ok_or(RETAINED)?).map_err(|_| RETAINED)?;
    }
    if !review.fixes.is_empty() {
        let host = platform::discover();
        let ctx = Context::live(&host);
        let tx = apply(&ctx, dir, &review.fixes)?;
        writeln!(
            out,
            "Verified {} {}.",
            tx.operations.len(),
            count_label(tx.operations.len(), "setting", "settings")
        )
        .map_err(|_| WRITE_ERROR)?;
        if tx
            .operations
            .iter()
            .any(|op| op.control_id == catalog::EDGE_ID)
        {
            writeln!(out, "{}", catalog::EDGE_RESTART).map_err(|_| WRITE_ERROR)?;
        }
        if wait_for_undo(out).map_err(|_| WRITE_ERROR)? {
            let host = platform::discover();
            let restored = restore(&Context::live(&host), dir, &tx)?;
            writeln!(out, "Restored {restored} settings.").map_err(|_| WRITE_ERROR)?;
        }
    }
    Ok(0)
}

fn validate_fixes(ctx: &Context, fixes: &[Fix]) -> Result<(), &'static str> {
    let ids: Vec<_> = fixes.iter().map(|f| f.id.clone()).collect();
    if fixes.is_empty() || settings(ctx, &ids).1 != fixes {
        return Err(CHANGED);
    }
    Ok(())
}

fn apply(ctx: &Context, dir: &Path, fixes: &[Fix]) -> Result<TransactionJournal, &'static str> {
    validate_fixes(ctx, fixes)?;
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
    journal::initialize_transaction(dir, &tx)
        .map_err(|_| "Cannot start a settings journal. No settings changed.")?;
    let controls = catalog::all();
    let failed =
        "Settings incomplete. Recovery record kept. Review 'privr history' and 'privr undo'.";
    for fix in fixes {
        validate_fixes(ctx, std::slice::from_ref(fix)).map_err(|_| failed)?;
        let c = controls
            .iter()
            .find(|c| c.spec.id == fix.id)
            .ok_or(failed)?;
        tx.apply_operation(
            &fix.id,
            |tx| journal::save_transaction_in(dir, tx),
            |prepare| c.apply_verified(ctx, prepare),
        )
        .map_err(|_| failed)?;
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
            return Err(failed);
        }
    }
    journal::forget_completed(dir, &tx).map_err(|_| RETAINED)?;
    Ok(tx)
}

fn restore(ctx: &Context, dir: &Path, tx: &TransactionJournal) -> Result<usize, &'static str> {
    if !matches!(ctx.host.managed, Fact::Known(Management::Unmanaged)) {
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

fn wait_for_undo(out: &mut impl Write) -> io::Result<bool> {
    let start = Instant::now();
    let wall = SystemTime::now();
    write!(
        out,
        "[u] Undo settings within 5 minutes  [Enter] Forget now  "
    )?;
    out.flush()?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let _ = send.send(line);
        }
    });
    let line = receive
        .recv_timeout(UNDO.saturating_sub(start.elapsed()))
        .unwrap_or_default();
    let undo = undo_requested(&line, start.elapsed(), wall.elapsed().unwrap_or(UNDO));
    if !undo {
        writeln!(out, "Undo closed.")?;
    }
    Ok(undo)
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

    #[test]
    fn changed_target_requires_a_new_review() {
        let review = sample();
        let mut current = sample().files.unwrap();
        assert!(!review.matches(&current));
        current.pop();
        assert!(review.matches(&current));
        current[0].files += 1;
        assert!(!review.matches(&current));
        current[0].files -= 1;
        current[0].bytes += 1;
        assert!(!review.matches(&current));
        current[0].bytes -= 1;
        current[0].id = "other".into();
        assert!(!review.matches(&current));
        assert!(!review.matches(&[]));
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
}
