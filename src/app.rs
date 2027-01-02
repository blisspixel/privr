use std::io::{IsTerminal, Write};

use serde::Serialize;

use crate::cli::{
    Cli, ColorWhen, Command, FrictionTier, OutputFormat, Platform, PostureDimension, Profile,
    WorkloadPersona,
};

#[derive(Serialize)]
struct PlanItem {
    id: String,
    title: String,
    section: String,
    current: String,
    desired: String,
    requires_elevation: bool,
    friction: FrictionTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<String>,
}

#[derive(Serialize)]
struct PlanReport {
    schema: u8,
    complete: bool,
    status: crate::report::ReportStatus,
    statement: String,
    next: String,
    profile: String,
    workload: Option<WorkloadPersona>,
    platform: String,
    planned_changes: usize,
    evaluated: usize,
    could_not_be_established: usize,
    unresolved_controls: Vec<String>,
    unautomated_drift: usize,
    requires_elevation_drift: usize,
    management: crate::report::ManagementSummary,
    managed_withheld: usize,
    changes: Vec<PlanItem>,
}

#[derive(Serialize)]
struct ApplyReport {
    schema: u8,
    profile: String,
    workload: Option<WorkloadPersona>,
    platform: String,
    transaction_id: String,
    applied_changes: usize,
    unautomated_drift: usize,
    requires_elevation_drift: usize,
    management: crate::report::ManagementSummary,
    managed_withheld: usize,
}

#[derive(Serialize)]
struct RollbackReport {
    schema: u8,
    transaction_id: String,
    restored_changes: usize,
}

#[derive(Clone, Copy)]
enum JournalAccess<'a> {
    Available(&'a std::path::Path),
    Unavailable(&'a std::io::Error),
    Unused,
}

impl<'a> JournalAccess<'a> {
    fn require(self, err: &mut impl Write) -> Option<&'a std::path::Path> {
        match self {
            Self::Available(root) => Some(root),
            Self::Unavailable(error) => {
                let _ = writeln!(err, "privr: {}", crate::journal::local_storage_error(error));
                None
            }
            Self::Unused => {
                let _ = writeln!(err, "privr: journal storage was not validated");
                None
            }
        }
    }

    fn write_report(self, out: &mut impl Write, report: &impl Serialize) {
        #[derive(Serialize)]
        struct WarnedReport<'a, T> {
            #[serde(flatten)]
            report: &'a T,
            journal_warning: crate::journal::StorageWarning,
        }
        let written = match self {
            Self::Unavailable(error) => serde_json::to_writer_pretty(
                &mut *out,
                &WarnedReport {
                    report,
                    journal_warning: crate::journal::storage_warning(error),
                },
            ),
            _ => serde_json::to_writer_pretty(&mut *out, report),
        };
        if written.is_ok() {
            let _ = writeln!(out);
        }
    }
}

pub fn run(cli: Cli, out: &mut impl Write, err: &mut impl Write) -> i32 {
    crate::platform::self_update::remove_stale();
    if matches!(
        cli.command,
        Some(
            Command::Version
                | Command::Completions { .. }
                | Command::Update { .. }
                | Command::Inspect { .. }
                | Command::List { .. }
                | Command::Profiles { .. }
                | Command::Explain { .. }
                | Command::Mcp { .. }
        )
    ) {
        return dispatch(cli, out, err, JournalAccess::Unused, None);
    }

    if !cli.strict_journal
        && matches!(cli.command, Some(Command::Tidy { yes: false, .. }))
        && (cli.no_input
            || cli.format == OutputFormat::Json
            || matches!(cli.command, Some(Command::Tidy { preview: true, .. }))
            || !std::io::stdin().is_terminal()
            || !std::io::stdout().is_terminal())
    {
        return dispatch(cli, out, err, JournalAccess::Unused, None);
    }
    let root = crate::journal::transactions_dir();
    let journal = match &root {
        Ok(root) => JournalAccess::Available(root),
        Err(error) => {
            let journal = JournalAccess::Unavailable(error);
            if cli.strict_journal {
                journal.require(err);
                return 5;
            }
            if matches!(
                cli.command,
                None | Some(
                    Command::Check { .. }
                        | Command::Plan { .. }
                        | Command::Recommend { .. }
                        | Command::Simulate { .. }
                        | Command::Doctor
                )
            ) {
                let _ = writeln!(
                    err,
                    "privr: warning: {} Journal-dependent commands will refuse while storage is unavailable.",
                    crate::journal::local_storage_error(error)
                );
            }
            journal
        }
    };
    dispatch(cli, out, err, journal, None)
}

/// Menu choices only select a scope. The normal CLI still previews and asks.
fn tidy_command() -> Command {
    Command::Tidy {
        preview: false,
        files_only: false,
        settings_only: false,
        exclude: vec![],
        only: vec![],
        details: false,
        yes: false,
    }
}

/// Quick or thorough cleanup without approval, risk acknowledgement or TRIM.
fn clean_command(quick: bool) -> Command {
    Command::Clean {
        details: false,
        quick,
        polite: false,
        preview: false,
        dry_run: false,
        yes: false,
        categories: Vec::new(),
        controls: Vec::new(),
        accept_risks: Vec::new(),
        trim: false,
        elevate: false,
        elevated_output: None,
    }
}

/// Details only expand the already inspected plan. They never approve it.
fn confirm_cleanup(
    input: &mut impl std::io::BufRead,
    out: &mut dyn Write,
    prompt: &str,
    mut expanded: bool,
    render_details: impl Fn() -> String,
) -> bool {
    loop {
        let choices = if expanded { "[y/N]" } else { "[y/N/d details]" };
        if write!(out, "\n{prompt} {choices} ")
            .and_then(|_| out.flush())
            .is_err()
        {
            return false;
        }
        let mut line = String::new();
        if input.read_line(&mut line).is_err() {
            return false;
        }
        if !expanded && matches!(line.trim().to_ascii_lowercase().as_str(), "d" | "details") {
            if write!(out, "{}", render_details()).is_err() {
                return false;
            }
            expanded = true;
            continue;
        }
        return interpret_confirmation(Ok(line)).unwrap_or(false);
    }
}

/// Exit code for `check` when the operator chose a follow-up action (such as
/// `[c] clean`) at its prompt.
///
/// A failed or refused follow-up (`4`, `5`, `2`) is reported first, because
/// the operator asked for that action and it did not complete. Otherwise the
/// check's own result stands, with `3` (incomplete) above `1` (drift) as the
/// documented exit codes require, so a successful clean never turns an
/// incomplete or drifted check into `0`.
fn combine_check_followup_code(check: i32, followup: i32) -> i32 {
    fn rank(code: i32) -> u8 {
        match code {
            0 => 0,
            1 => 1,
            3 => 2,
            2 => 3,
            5 => 4,
            4 => 5,
            _ => 6,
        }
    }
    if rank(followup) >= rank(check) {
        followup
    } else {
        check
    }
}

fn explicit_elevation_required(
    control: &crate::catalog::Control,
    elevated: bool,
    selected: &[String],
) -> bool {
    control.requires_elevation()
        && !elevated
        && selected
            .iter()
            .any(|id| crate::model::id_selector_matches(&control.spec.id, id))
}

fn find_explicit_elevation_blocker<'a>(
    candidates: impl IntoIterator<Item = &'a crate::catalog::Control>,
    elevated: bool,
    selected: &[String],
) -> Option<String> {
    candidates
        .into_iter()
        .find(|control| explicit_elevation_required(control, elevated, selected))
        .map(|control| control.spec.id.clone())
}

fn is_high_friction_deferred(
    yes: bool,
    friction: FrictionTier,
    control_id: &str,
    accept_risk: &[String],
) -> bool {
    yes && friction >= FrictionTier::Tier2WorkflowAltering
        && !accept_risk.iter().any(|r| r == control_id)
}

fn is_interactive_prompt(
    format: OutputFormat,
    no_input: bool,
    stdin_tty: bool,
    stdout_tty: bool,
) -> bool {
    format == OutputFormat::Text && !no_input && stdin_tty && stdout_tty
}

fn load_comparison_report(
    compare_path: &std::path::Path,
    err: &mut dyn Write,
) -> Result<crate::report::Report, i32> {
    let content =
        match crate::policy::read_bounded_text(compare_path, crate::policy::MAX_INPUT_FILE_BYTES) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(
                    err,
                    "privr: cannot read comparison report from '{}': {e}",
                    compare_path.display()
                );
                return Err(2);
            }
        };
    match crate::baseline::parse_comparison_input(&content) {
        Ok(parsed) => Ok(parsed.report),
        Err(crate::baseline::ComparisonLoadError::UnsupportedReportSchema(schema)) => {
            let _ = writeln!(
                err,
                "privr: unsupported comparison report schema {schema} in '{}' (expected schema {} or {})",
                compare_path.display(),
                crate::report::MIN_COMPARE_SCHEMA,
                crate::report::SCHEMA
            );
            Err(2)
        }
        Err(crate::baseline::ComparisonLoadError::UnsupportedBaselineSchema(schema)) => {
            let _ = writeln!(
                err,
                "privr: unsupported baseline schema {schema} in '{}' (expected schema {})",
                compare_path.display(),
                crate::baseline::BASELINE_SCHEMA
            );
            Err(2)
        }
        Err(
            crate::baseline::ComparisonLoadError::MalformedJson { message, .. }
            | crate::baseline::ComparisonLoadError::InvalidBaseline { message, .. }
            | crate::baseline::ComparisonLoadError::InvalidReport { message, .. },
        ) => {
            let _ = writeln!(
                err,
                "privr: invalid or incompatible comparison report in '{}': {message}",
                compare_path.display()
            );
            Err(2)
        }
    }
}

fn rollback_operations<F>(
    ops: &[&crate::journal::OperationJournal],
    mut run_one: F,
) -> Result<usize, (String, String, usize)>
where
    F: FnMut(&crate::journal::OperationJournal) -> Option<Result<bool, String>>,
{
    let mut restored = 0;
    for op in ops.iter().rev() {
        match run_one(op) {
            Some(Ok(changed)) => {
                restored += usize::from(changed);
            }
            Some(Err(e)) => {
                return Err((op.control_id.clone(), e, restored));
            }
            None => {}
        }
    }
    Ok(restored)
}

/// Scope of approval when confirming all sections at once.
const APPROVAL_SCOPE: &str = "(y: all sections, s: section-by-section, d: details, q: quit) [N]";

/// Prompt shown after an interactive bare `privr` -> `Plan` follow-up.
const PLAN_FOLLOWUP_APPLY_PROMPT: &str = "Apply these changes now? [y/N]: ";

fn section_stop_line(applied: usize, deferred: usize) -> String {
    format!("stopped {applied} sections applied, {deferred} deferred")
}

/// `Ok(true)` proceeds. `Ok(false)` cancels, including an empty entry.
/// `Err(2)` is a confirmation read failure.
pub(crate) fn interpret_confirmation(read: std::io::Result<String>) -> Result<bool, i32> {
    let input = read.map_err(|_| 2)?;
    let trimmed = input.trim();
    Ok(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalChoice {
    All,
    Step,
    Diff,
    Cancel,
}

fn interpret_approval(read: std::io::Result<String>) -> Result<ApprovalChoice, i32> {
    let input = read.map_err(|_| 2)?;
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        Ok(ApprovalChoice::All)
    } else if trimmed.eq_ignore_ascii_case("s")
        || trimmed.eq_ignore_ascii_case("step")
        || trimmed.eq_ignore_ascii_case("section")
        || trimmed.eq_ignore_ascii_case("sections")
    {
        Ok(ApprovalChoice::Step)
    } else if trimmed.eq_ignore_ascii_case("d")
        || trimmed.eq_ignore_ascii_case("diff")
        || trimmed.eq_ignore_ascii_case("details")
    {
        Ok(ApprovalChoice::Diff)
    } else {
        Ok(ApprovalChoice::Cancel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionChoice {
    Approve,
    Skip,
    StopAndApply,
}

fn interpret_section_choice(read: std::io::Result<String>) -> Result<SectionChoice, i32> {
    let input = read.map_err(|_| 2)?;
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        Ok(SectionChoice::Approve)
    } else if trimmed.eq_ignore_ascii_case("q")
        || trimmed.eq_ignore_ascii_case("quit")
        || trimmed.eq_ignore_ascii_case("stop")
    {
        Ok(SectionChoice::StopAndApply)
    } else {
        Ok(SectionChoice::Skip)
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

/// Narrate concealed rows already stored on a check. This does not probe again.
fn narrate_concealed(report: &crate::report::Report, ui: &crate::ui::Ui) -> String {
    let mut out = String::from("What couldn't be checked:\n");
    for result in report
        .results
        .iter()
        .filter(|result| result.outcome.conceals_state())
    {
        out.push_str(&format!(
            "  {}  {}\n    {}\n",
            result.outcome.as_str(),
            result.title,
            result.id
        ));
        if let Some(note) = &result.note {
            out.push_str(&ui.wrap(note, 4));
            out.push('\n');
        }
        if let Some(reason) = result.observation_reason {
            out.push_str(&format!("    reason: {}\n", uncertainty_word(reason)));
        }
    }
    out.push_str("Unknown means privr could not tell. It is never counted as passing.\n");
    out
}

fn render_verified_block(
    ui: &crate::ui::Ui,
    verified: usize,
    total: usize,
    platform: &str,
    transaction_id: &str,
    unverified: &[String],
) -> String {
    if verified == 0 {
        return String::new();
    }
    let name = crate::ui::platform_name(platform);
    let summary = format!("{verified} of {total} changes on {name}, transaction {transaction_id}");
    let hang = "verified  ".chars().count();
    let mut out = String::new();
    out.push_str(&ui.paint(
        crate::ui::style::outcome_style(crate::model::outcome::Outcome::Pass),
        "verified",
    ));
    out.push_str("  ");
    out.push_str(&ui.wrap_after(&summary, hang));
    out.push('\n');
    for id in unverified {
        let detail = format!("{id} did not verify");
        out.push_str(&" ".repeat(hang));
        out.push_str(&ui.paint(
            crate::ui::style::outcome_style(crate::model::outcome::Outcome::Drift),
            "drift",
        ));
        out.push_str("  ");
        out.push_str(&ui.wrap_after(&detail, hang + "drift  ".chars().count()));
        out.push('\n');
    }
    let command = format!("privr rollback {transaction_id}");
    out.push_str(&" ".repeat(hang));
    out.push_str(&ui.paint(crate::ui::style::MUTED, "undo: "));
    out.push_str(&ui.paint(crate::ui::style::INFO, &command));
    out.push('\n');
    out
}

fn verified_block_for(
    ui: &crate::ui::Ui,
    journal: &crate::journal::TransactionJournal,
    failed: Option<&str>,
) -> String {
    let verified = journal
        .operations
        .iter()
        .filter(|operation| operation.verified)
        .count();
    let mut unverified: Vec<String> = journal
        .operations
        .iter()
        .filter(|operation| !operation.verified)
        .map(|operation| operation.control_id.clone())
        .collect();
    let mut total = journal.operations.len();
    if let Some(id) = failed
        && !unverified.iter().any(|item| item == id)
    {
        unverified.push(id.to_owned());
        total += 1;
    }
    let mut text = render_verified_block(
        ui,
        verified,
        total,
        &journal.platform,
        &journal.transaction_id,
        &unverified,
    );
    if journal
        .operations
        .iter()
        .any(|op| op.verified && op.control_id == crate::catalog::EDGE_ID)
    {
        text.push_str(&ui.wrap(crate::catalog::EDGE_RESTART, 0));
        text.push('\n');
    }
    text
}

fn validate_control_selectors(
    controls: &[String],
    all_controls: &[crate::catalog::Control],
    err: &mut impl Write,
) -> bool {
    for sel in controls {
        let matches = all_controls
            .iter()
            .any(|c| crate::model::id_selector_matches(&c.spec.id, sel));
        if !matches {
            let _ = writeln!(err, "privr: no control matching '{sel}'");
            let suggestions = crate::explain::suggestions(sel);
            if !suggestions.is_empty() {
                let _ = writeln!(err, "\nDid you mean:");
                for item in suggestions {
                    let _ = writeln!(err, "  {item}");
                }
            }
            let _ = writeln!(err, "\nRun privr list to see every control in this build.");
            return false;
        }
    }
    true
}

fn zero_planned_changes_line(
    unautomated_drift: usize,
    summary: &crate::model::outcome::Summary,
) -> String {
    if summary.evaluated() == 0 {
        if summary.concealed() > 0 {
            format!(
                "Planned changes: 0 (nothing could be evaluated; {} could not be established)",
                summary.concealed()
            )
        } else {
            "Planned changes: 0 (nothing could be evaluated in the selected scope)".to_owned()
        }
    } else if summary.concealed() > 0 {
        format!(
            "Planned changes: 0 ({} evaluated, {} could not be established)",
            summary.evaluated(),
            summary.concealed()
        )
    } else if unautomated_drift > 0 {
        "Planned changes: 0 (some settings differ, but privr will not change them; see 'privr check --details')".to_owned()
    } else if summary.drift > 0 {
        "Planned changes: 0 (active policy exceptions exclude drift from remediation)".to_owned()
    } else if summary.review > 0 {
        "Planned changes: 0 (selected controls were evaluated; review items require operator judgment)"
            .to_owned()
    } else {
        "Planned changes: 0 (machine matches policy)".to_owned()
    }
}

fn elevate_hint() -> &'static str {
    if cfg!(windows) {
        "pass --elevate or run as Administrator"
    } else {
        "pass --elevate or run with sudo"
    }
}

fn run_elevated_hint() -> &'static str {
    if cfg!(windows) {
        "Run privr as Administrator"
    } else {
        "Run privr with sudo"
    }
}

fn elevation_prompt_name() -> &'static str {
    if cfg!(windows) { "UAC prompt" } else { "sudo" }
}

fn zero_applied_changes_line(
    requires_elevation_drift: usize,
    unautomated_drift: usize,
    summary: &crate::model::outcome::Summary,
) -> String {
    if requires_elevation_drift > 0 {
        format!(
            "No user-scope changes to apply ({requires_elevation_drift} change(s) require administrative privileges; {}).",
            elevate_hint()
        )
    } else if unautomated_drift > 0 {
        "No automated changes to apply (drift exists with no automatic remediation; run privr check to review)."
            .to_owned()
    } else if summary.evaluated() == 0 {
        if summary.concealed() > 0 {
            format!(
                "No changes to apply (nothing could be evaluated; {} could not be established; run privr check).",
                summary.concealed()
            )
        } else {
            "No changes to apply (nothing could be evaluated in the selected scope; run privr check)."
                .to_owned()
        }
    } else if summary.concealed() > 0 {
        format!(
            "No drifted controls to apply ({} evaluated, {} could not be established; run privr check).",
            summary.evaluated(),
            summary.concealed()
        )
    } else if summary.review > 0 {
        "No automated changes to apply (selected controls were evaluated; review items require operator judgment)."
            .to_owned()
    } else {
        "No drifted controls to apply. Machine matches policy.".to_owned()
    }
}

#[cfg(test)]
fn run_with_journal_dir(
    cli: Cli,
    out: &mut impl Write,
    err: &mut impl Write,
    journal_dir: &std::path::Path,
) -> i32 {
    run_with_check_context(cli, out, err, journal_dir, None)
}

#[cfg(test)]
fn run_with_check_context(
    cli: Cli,
    out: &mut impl Write,
    err: &mut impl Write,
    journal_dir: &std::path::Path,
    check_context: Option<&crate::catalog::Context>,
) -> i32 {
    dispatch(
        cli,
        out,
        err,
        JournalAccess::Available(journal_dir),
        check_context,
    )
}

fn dispatch(
    cli: Cli,
    out: &mut impl Write,
    err: &mut impl Write,
    journal: JournalAccess,
    check_context: Option<&crate::catalog::Context>,
) -> i32 {
    let format = cli.format;
    let ui = crate::ui::Ui::for_stdout(cli.color.into());
    // Opening elevated output creates a file. Require validated storage first.
    let elevated_output_path = match (&cli.command, journal) {
        (
            Some(
                Command::Apply {
                    elevated_output: Some(path),
                    ..
                }
                | Command::Rollback {
                    elevated_output: Some(path),
                    ..
                }
                | Command::Clean {
                    elevated_output: Some(path),
                    ..
                },
            ),
            JournalAccess::Available(_),
        ) => Some(path.as_path()),
        _ => None,
    };
    // Open the elevated output file exclusively once. For JSON output, attach
    // it only to stdout so diagnostic warnings on stderr never corrupt JSON.
    // An elevated child that cannot create its output file exclusively stops
    // here, before any change: the path may have been planted or swapped, and
    // the parent could not report what the child did.
    let elevated_file = match elevated_output_path {
        Some(p) => match crate::platform::elevation::open_elevated_output_file(p) {
            Ok(file) => Some(file),
            Err(e) => {
                let _ = writeln!(
                    err,
                    "privr: refusing to run elevated: cannot create the elevated output file ({e}). Nothing was changed."
                );
                return 5;
            }
        },
        None => None,
    };
    let elevated_err_file = if format == OutputFormat::Json {
        None
    } else {
        elevated_file.as_ref().and_then(|f| f.try_clone().ok())
    };
    let mut dual_out = crate::platform::elevation::DualWriter::with_file(out, elevated_file);
    let mut dual_err = crate::platform::elevation::DualWriter::with_file(err, elevated_err_file);
    let out = &mut dual_out;
    let err = &mut dual_err;
    let is_default_entry = cli.command.is_none();
    match cli.command.unwrap_or(Command::Check {
        topic: None,
        details: false,
        profile: Some(Profile::default()),
        policy: None,
        workload: None,
        controls: Vec::new(),
        sections: Vec::new(),
        all: false,
        compare: None,
        save_baseline: None,
        capture: None,
        since_baseline: None,
    }) {
        Command::Completions { shell } => {
            use clap::CommandFactory;
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "privr", &mut script);
            if out.write_all(&script).is_ok() { 0 } else { 2 }
        }
        Command::Version => {
            let version = env!("CARGO_PKG_VERSION");
            let commit = env!("PRIVR_BUILD_COMMIT");
            let target = env!("PRIVR_BUILD_TARGET");
            let rustc = env!("PRIVR_BUILD_RUSTC");
            let profile = env!("PRIVR_BUILD_PROFILE");
            let dirty = env!("PRIVR_BUILD_DIRTY");
            let channel = env!("PRIVR_BUILD_CHANNEL");
            let result = if cli.format == OutputFormat::Json {
                let report = serde_json::json!({
                    "version": version, "commit": commit, "dirty": dirty.parse::<bool>().ok(),
                    "target": target, "rustc": rustc, "profile": profile, "channel": channel,
                });
                writeln!(out, "{report}")
            } else {
                writeln!(
                    out,
                    "privr {version}\nCommit: {commit}\nTracked changes: {dirty}\nTarget: {target}\nCompiler: {rustc}\nProfile: {profile}\nBuild: {channel}"
                )
            };
            if result.is_err() { 2 } else { 0 }
        }
        Command::Update {
            check,
            yes,
            expect_release,
        } => crate::update::run(check, yes, expect_release, cli.no_input, format, out, err),
        Command::Check {
            topic,
            details,
            profile,
            policy,
            workload,
            controls,
            mut sections,
            all,
            compare,
            save_baseline,
            since_baseline,
            capture,
        } => {
            let catalog = crate::catalog::all();
            if let Some(topic) = topic {
                if !catalog
                    .iter()
                    .any(|c| c.spec.section.eq_ignore_ascii_case(&topic))
                {
                    let names: std::collections::BTreeSet<_> =
                        catalog.iter().map(|c| c.spec.section.as_str()).collect();
                    let _ = write!(err, "privr: unknown section '{topic}'. ");
                    if let Some(close) = crate::cli::nearest(&topic, names.iter().copied()) {
                        let _ = write!(err, "Did you mean '{close}'? ");
                    }
                    let _ = writeln!(
                        err,
                        "Choose one of {}.",
                        names.into_iter().collect::<Vec<_>>().join(", ")
                    );
                    return 2;
                }
                sections.push(topic);
            }
            let focused = !sections.is_empty() || !controls.is_empty();
            if !validate_control_selectors(&controls, &catalog, err) {
                return 2;
            }
            let loaded_policy = match policy {
                Some(ref p) => match crate::policy::CustomPolicy::from_file(p) {
                    Ok(pol) => Some(pol),
                    Err(e) => {
                        let _ = writeln!(err, "{e}");
                        return 2;
                    }
                },
                None => None,
            };

            if compare.is_some() && since_baseline.is_some() {
                let _ = writeln!(
                    err,
                    "privr: --compare and --since-baseline cannot be used together"
                );
                return 2;
            }
            if save_baseline.is_some() && (compare.is_some() || since_baseline.is_some()) {
                let _ = writeln!(
                    err,
                    "privr: --save-baseline cannot be combined with --compare or --since-baseline"
                );
                return 2;
            }
            if let Some(ref baseline_path) = save_baseline
                && let Err(e) = crate::baseline::validate_save_baseline_path(baseline_path)
            {
                let _ = writeln!(
                    err,
                    "privr: cannot save baseline to '{}': {e}",
                    baseline_path.display()
                );
                return 2;
            }

            let comparison_source = match (&compare, &since_baseline) {
                (Some(compare_path), None) => match load_comparison_report(compare_path, err) {
                    Ok(report) => Some((report, false)),
                    Err(code) => return code,
                },
                (None, Some(baseline_path)) => match load_comparison_report(baseline_path, err) {
                    Ok(report) => Some((report, true)),
                    Err(code) => return code,
                },
                _ => None,
            };

            let profile_str = if let Some(pol) = &loaded_policy {
                Some(pol.extends.as_str())
            } else if profile.is_none() && workload.is_none() {
                Some(Profile::default().as_str())
            } else {
                profile.map(|p| p.as_str())
            };
            let report = {
                // Progress goes to standard error and only when that is a
                // terminal, so a pipe, a redirect, and an agent parse stay
                // clean. The guard clears the line however this scope exits.
                let _progress = ui.spinner_for("Checking privacy settings...", format);
                if let Some(custom_policy) = &loaded_policy {
                    if let Some(context) = check_context {
                        crate::report::Report::build_with_policy(
                            context,
                            custom_policy,
                            &controls,
                            &sections,
                        )
                    } else {
                        let host = crate::platform::discover();
                        let context = crate::catalog::Context::live(&host);
                        crate::report::Report::build_with_policy(
                            &context,
                            custom_policy,
                            &controls,
                            &sections,
                        )
                    }
                } else if let Some(context) = check_context {
                    crate::report::Report::build_with_context(
                        context,
                        profile_str,
                        workload,
                        &controls,
                        &sections,
                    )
                } else {
                    let host = crate::platform::discover();
                    crate::report::Report::build_filtered_workload(
                        &host,
                        profile_str,
                        workload,
                        &controls,
                        &sections,
                    )
                }
            };

            if let Some((prior_report, is_since_baseline)) = comparison_source {
                if let Err(e) =
                    crate::baseline::validate_compatible_platform(&prior_report, &report)
                {
                    let _ = writeln!(err, "privr: {e}");
                    return 2;
                }
                let comparison = if is_since_baseline {
                    crate::report::compare_since_baseline(&prior_report, &report)
                } else {
                    crate::report::compare_reports(&prior_report, &report)
                };
                match format {
                    OutputFormat::Json => {
                        journal.write_report(out, &comparison);
                    }
                    OutputFormat::Text => {
                        let rendered = crate::report::render_comparison(&ui, &comparison);
                        let _ = write!(out, "{rendered}");
                    }
                }
                if is_since_baseline {
                    return comparison.since_baseline_exit_code();
                }
                if !comparison.complete {
                    return 3;
                }
                if !comparison.regressions.is_empty() || report.summary.drift > 0 {
                    return 1;
                }
                return 0;
            }

            if let Some(ref directory) = capture {
                match crate::capture::write(directory, &report) {
                    // Standard error, so a JSON report on standard output
                    // stays one document.
                    Ok(count) => {
                        let _ = writeln!(
                            err,
                            "privr: recorded {count} controls in {}. Nothing was sent. Read the \
                             files before sharing them.",
                            directory.display()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(err, "privr: cannot capture: {e}");
                        return 2;
                    }
                }
            }

            if let Some(ref baseline_path) = save_baseline {
                let baseline = crate::baseline::BaselineReport::from_report(&report);
                if let Err(e) = crate::baseline::write_baseline_atomic(baseline_path, &baseline) {
                    let _ = writeln!(
                        err,
                        "privr: cannot save baseline to '{}': {e}",
                        baseline_path.display()
                    );
                    return 2;
                }
            }

            // A filter that matches nothing is probably a typo. The report
            // and its exit code still say that nothing was evaluated.
            if report.results.is_empty() && !sections.is_empty() {
                let _ = writeln!(
                    err,
                    "privr: no check matches section '{}'. Section names are in 'privr list'.",
                    sections.join(", ")
                );
            }

            match format {
                OutputFormat::Text => {
                    let text = if all || details {
                        report.to_text(&ui, all || focused)
                    } else {
                        report.overview(&ui, focused)
                    };
                    let _ = write!(out, "{text}");
                    if let Some(ref baseline_path) = save_baseline {
                        let _ = writeln!(out, "Baseline saved to {}.", baseline_path.display());
                    }
                    let _ = out.flush();

                    // A terminal session can choose a next step. Drift keeps the
                    // preview-or-apply prompt. An incomplete check with no drift
                    // offers the saved concealed rows instead of a second probe.
                    let can_mutate = matches!(journal, JournalAccess::Available(_));
                    if !cli.no_input
                        && is_default_entry
                        && std::io::stdin().is_terminal()
                        && std::io::stdout().is_terminal()
                    {
                        let menu = crate::menu::actions(report.planned_fixes() > 0, can_mutate);
                        let ask = |out: &mut dyn Write, menu: &[crate::menu::Action]| {
                            let _ = write!(
                                out,
                                "{}",
                                ui.paint_lines(
                                    crate::ui::style::HEADING,
                                    &crate::menu::render(menu, &ui)
                                )
                            );
                            let _ = out.flush();
                            let mut input = String::new();
                            // End of input or a read error selects nothing.
                            match std::io::stdin().read_line(&mut input) {
                                Ok(n) if n > 0 => crate::menu::parse(&input, menu),
                                _ => None,
                            }
                        };
                        let mut choice = ask(out, &menu);
                        if choice == Some(crate::menu::Action::Details) {
                            let details = if report.summary.drift == 0 && !report.complete {
                                narrate_concealed(&report, &ui)
                            } else {
                                report.to_text(&ui, false)
                            };
                            let _ = write!(out, "\n{details}");
                            let _ = out.flush();
                            let rest: Vec<_> = menu
                                .iter()
                                .copied()
                                .filter(|a| *a != crate::menu::Action::Details)
                                .collect();
                            choice = ask(out, &rest);
                        }
                        let followup =
                            |command: Command, mut out: &mut dyn Write, mut err: &mut dyn Write| {
                                combine_check_followup_code(
                                    report.exit_code(),
                                    run(
                                        Cli {
                                            format,
                                            color: cli.color,
                                            no_input: cli.no_input,
                                            strict_journal: cli.strict_journal,
                                            command: Some(command),
                                        },
                                        &mut out,
                                        &mut err,
                                    ),
                                )
                            };
                        match choice {
                            Some(crate::menu::Action::Tidy) => {
                                return followup(tidy_command(), out, err);
                            }
                            Some(crate::menu::Action::QuickClean) => {
                                return followup(clean_command(true), out, err);
                            }
                            Some(crate::menu::Action::ThoroughClean) => {
                                return followup(clean_command(false), out, err);
                            }
                            Some(crate::menu::Action::Plan) => {
                                let plan_code = dispatch(
                                    Cli {
                                        format,
                                        color: cli.color,
                                        no_input: cli.no_input,
                                        strict_journal: cli.strict_journal,
                                        command: Some(Command::Plan {
                                            profile,
                                            policy: None,
                                            workload,
                                            max_friction: None,
                                            controls: controls.clone(),
                                            sections: sections.clone(),
                                        }),
                                    },
                                    out,
                                    err,
                                    journal,
                                    check_context,
                                );
                                if plan_code == 0 && can_mutate {
                                    let _ = write!(
                                        out,
                                        "{}",
                                        ui.paint(
                                            crate::ui::style::HEADING,
                                            PLAN_FOLLOWUP_APPLY_PROMPT
                                        )
                                    );
                                    let _ = out.flush();
                                    let mut plan_input = String::new();
                                    let read = std::io::stdin()
                                        .read_line(&mut plan_input)
                                        .map(|_| plan_input.clone());
                                    match interpret_confirmation(read) {
                                        Ok(true) => {
                                            return run(
                                                Cli {
                                                    format,
                                                    color: cli.color,
                                                    no_input: cli.no_input,
                                                    strict_journal: cli.strict_journal,
                                                    command: Some(Command::Apply {
                                                        profile,
                                                        policy: None,
                                                        workload,
                                                        max_friction: None,
                                                        dry_run: false,
                                                        yes: true,
                                                        interactive_sections: false,
                                                        accept_risk: Vec::new(),
                                                        force: false,
                                                        controls,
                                                        sections,
                                                        elevate: false,
                                                        elevated_output: None,
                                                    }),
                                                },
                                                out,
                                                err,
                                            );
                                        }
                                        Ok(false) => {}
                                        Err(code) => {
                                            let _ = writeln!(
                                                err,
                                                "privr: failed to read confirmation input"
                                            );
                                            return code;
                                        }
                                    }
                                }
                            }
                            Some(crate::menu::Action::Details) | None => {}
                        }
                    }
                }
                OutputFormat::Json => {
                    journal.write_report(out, &report);
                }
            }
            report.exit_code()
        }
        Command::Plan {
            profile,
            policy,
            workload,
            max_friction,
            controls,
            sections,
        } => {
            let all_controls = crate::catalog::all();
            if !validate_control_selectors(&controls, &all_controls, err) {
                return 2;
            }
            let loaded_policy = match policy {
                Some(ref p) => match crate::policy::CustomPolicy::from_file(p) {
                    Ok(pol) => Some(pol),
                    Err(e) => {
                        let _ = writeln!(err, "{e}");
                        return 2;
                    }
                },
                None => None,
            };
            let mut progress = ui.spinner_for("Checking settings and planning changes...", format);
            let discovered_host;
            let live_context;
            let (host, context) = if let Some(ctx) = check_context {
                (ctx.host, ctx)
            } else {
                discovered_host = crate::platform::discover();
                live_context = crate::catalog::Context::live(&discovered_host);
                (&discovered_host, &live_context)
            };
            let (workload, max_friction) =
                if profile.is_none() && workload.is_none() && loaded_policy.is_none() {
                    (Some(WorkloadPersona::General), max_friction)
                } else {
                    (workload, max_friction)
                };
            let profile_val = if let Some(pol) = &loaded_policy {
                pol.extends
            } else {
                profile.unwrap_or_default()
            };

            let recommended_ids: Option<std::collections::BTreeSet<String>> = workload.map(|w| {
                all_controls
                    .iter()
                    .filter(|c| {
                        crate::engine::recommend::is_control_recommended_for_workload(
                            &c.spec,
                            w,
                            max_friction,
                        )
                    })
                    .map(|c| c.spec.id.clone())
                    .collect()
            });

            let mut planned = Vec::new();
            let mut unautomated_drift = 0;
            let mut managed_withheld = 0;
            let mut requires_elevation_drift = 0;
            let mut scope = crate::report::PlanScope::default();

            for c in &all_controls {
                let matches_control = controls.is_empty()
                    || controls
                        .iter()
                        .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                let matches_section = sections.is_empty()
                    || sections.iter().any(|sec| {
                        c.spec.section.eq_ignore_ascii_case(sec)
                            || c.spec
                                .section
                                .to_ascii_lowercase()
                                .starts_with(&sec.to_ascii_lowercase())
                    });
                if !matches_control || !matches_section {
                    continue;
                }
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                let mut spec_clone = c.spec.clone();
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if !controls.is_empty()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                let resolution = if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    crate::engine::evaluate::Resolution::skipped()
                } else {
                    c.observe(context)
                };
                let today = crate::policy::today_iso();
                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };
                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    host,
                    exception,
                );
                scope.record(&eval);
                if eval.outcome == crate::model::outcome::Outcome::Drift {
                    // Active policy exception suppresses planning remediation
                    if eval.exception == crate::model::outcome::Exception::Active {
                        continue;
                    }
                    if eval.remediation == crate::model::outcome::Remediation::Automatic
                        && c.apply.is_some()
                    {
                        if c.spec.requires_elevation
                            && host.elevated == crate::model::host::Fact::Known(false)
                        {
                            requires_elevation_drift += 1;
                        }
                        let current_str = resolution
                            .state
                            .map(|s| s.0)
                            .unwrap_or_else(|| "drift".to_owned());
                        let details = c.tradeoff.or(Some(c.summary)).map(|s| s.to_string());
                        planned.push(PlanItem {
                            id: c.spec.id.clone(),
                            title: c.title.to_owned(),
                            section: c.spec.section.clone(),
                            current: current_str,
                            desired: spec_clone.desired.0.clone(),
                            requires_elevation: c.spec.requires_elevation,
                            friction: c.spec.friction,
                            details,
                        });
                    } else {
                        unautomated_drift += 1;
                        if crate::report::withheld_by_management(&eval) {
                            managed_withheld += 1;
                        }
                    }
                }
            }
            progress.finish();

            let profile_name = if let Some(pol) = &loaded_policy {
                format!("custom (extends {})", pol.extends)
            } else if let Some(w) = workload {
                format!("workload:{}", w.as_str())
            } else {
                profile_val.as_str().to_owned()
            };

            let verdict =
                crate::report::Verdict::for_plan(&scope.summary, planned.len(), unautomated_drift);
            let plan_report = PlanReport {
                schema: 1,
                complete: scope.summary.is_complete(),
                status: verdict.status,
                statement: verdict.statement.to_owned(),
                next: verdict.next.to_owned(),
                profile: profile_name,
                workload,
                platform: host.platform.as_str().to_owned(),
                planned_changes: planned.len(),
                evaluated: scope.summary.evaluated(),
                could_not_be_established: scope.summary.concealed(),
                unresolved_controls: scope.unresolved_controls,
                unautomated_drift,
                requires_elevation_drift,
                management: crate::report::ManagementSummary::from_host(host),
                managed_withheld,
                changes: planned,
            };

            match format {
                OutputFormat::Text => {
                    let labels = ["Workload", "Profile", "Platform", "Planned changes"];
                    let width = crate::ui::Ui::label_width(&labels);
                    if let Some(w) = workload {
                        let _ = write!(out, "{} ", ui.field("Workload", width));
                        let scope = format!(
                            "{} (only changes suggested for this use; 'privr check' covers more)",
                            w.as_str()
                        );
                        let _ = writeln!(out, "{}", ui.wrap_after(&scope, width + 1));
                    } else {
                        let _ = write!(out, "{} ", ui.field("Profile", width));
                        let _ = writeln!(out, "{}", ui.wrap_after(&plan_report.profile, width + 1));
                    }
                    let _ = write!(out, "{} ", ui.field("Platform", width));
                    let _ = writeln!(
                        out,
                        "{}",
                        ui.wrap_after(crate::ui::platform_name(&plan_report.platform), width + 1)
                    );
                    let _ = write!(
                        out,
                        "{}",
                        crate::report::management_notice(
                            &ui,
                            &plan_report.management,
                            plan_report.managed_withheld
                        )
                    );
                    if plan_report.planned_changes == 0 {
                        let _ = writeln!(
                            out,
                            "{}",
                            ui.wrap(
                                &zero_planned_changes_line(
                                    plan_report.unautomated_drift,
                                    &scope.summary
                                ),
                                0
                            )
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "Planned changes: {} (changes nothing without privr apply)\n",
                            plan_report.planned_changes
                        );
                        let mut last_section = "";
                        for item in &plan_report.changes {
                            if item.section != last_section {
                                if !last_section.is_empty() {
                                    let _ = writeln!(out);
                                }
                                let _ = writeln!(
                                    out,
                                    "{}",
                                    ui.paint(
                                        crate::ui::style::HEADING,
                                        crate::report::humanize_section(&item.section)
                                    )
                                );
                                last_section = &item.section;
                            }
                            let elev_tag = if item.requires_elevation {
                                format!(" {}", ui.paint(crate::ui::style::CAVEAT, "[needs admin]"))
                            } else {
                                String::new()
                            };
                            let _ = writeln!(
                                out,
                                "  {}{}",
                                ui.paint(crate::ui::style::IDENT, &item.title),
                                elev_tag
                            );
                            let _ = writeln!(
                                out,
                                "    Control:  {}",
                                ui.paint(crate::ui::style::MUTED, &item.id)
                            );
                            let arrow = ui.paint(crate::ui::style::MUTED, "->");
                            let cur_display = ui.paint(
                                crate::ui::style::outcome_style(
                                    crate::model::outcome::Outcome::Drift,
                                ),
                                &item.current,
                            );
                            let des_display = ui.paint(
                                crate::ui::style::outcome_style(
                                    crate::model::outcome::Outcome::Pass,
                                ),
                                &item.desired,
                            );
                            let _ =
                                writeln!(out, "    Change:   {cur_display} {arrow} {des_display}");
                            let _ = writeln!(
                                out,
                                "    Impact:   {}",
                                ui.paint(crate::ui::style::MUTED, item.friction.display_name())
                            );
                            if let Some(details) = &item.details {
                                let wrapped = ui.wrap_after(details, 14);
                                let _ = writeln!(
                                    out,
                                    "    Details:  {}",
                                    ui.paint_lines(crate::ui::style::MUTED, &wrapped)
                                );
                            }
                        }
                        if !plan_report.complete {
                            let _ = writeln!(
                                out,
                                "\n{} evaluated, {} could not be established.",
                                plan_report.evaluated, plan_report.could_not_be_established
                            );
                        }
                        if host.elevated == crate::model::host::Fact::Known(false)
                            && plan_report.requires_elevation_drift > 0
                        {
                            let _ = writeln!(
                                out,
                                "\nNote: {} change(s) require administrative privileges (run privr apply to elevate in-place).",
                                plan_report.requires_elevation_drift
                            );
                        }
                        let _ = writeln!(out, "\nRun privr apply to apply these changes.");
                    }
                    if plan_report.unautomated_drift > 0
                        && (plan_report.planned_changes > 0 || !plan_report.complete)
                    {
                        let left = format!(
                            "Differs from the profile, but privr will not change it: {} {}. See 'privr check --details'.",
                            plan_report.unautomated_drift,
                            crate::report::count_label(
                                plan_report.unautomated_drift,
                                "setting",
                                "settings"
                            )
                        );
                        let _ = writeln!(out, "{}", ui.wrap(&left, 0));
                    }
                    if !plan_report.unresolved_controls.is_empty() {
                        let _ = writeln!(out, "Could not be checked:");
                        for id in &plan_report.unresolved_controls {
                            let _ = writeln!(out, "  {id}");
                        }
                    }
                }
                OutputFormat::Json => {
                    journal.write_report(out, &plan_report);
                }
            }
            0
        }
        Command::Apply {
            profile,
            policy,
            workload,
            max_friction,
            dry_run,
            yes,
            interactive_sections,
            accept_risk,
            force,
            controls,
            sections,
            elevate,
            elevated_output: _,
        } => {
            let Some(journal_dir) = journal.require(err) else {
                return 5;
            };
            if dry_run {
                return dispatch(
                    Cli {
                        format,
                        color: cli.color,
                        no_input: cli.no_input,
                        strict_journal: cli.strict_journal,
                        command: Some(Command::Plan {
                            profile,
                            policy,
                            workload,
                            max_friction,
                            controls,
                            sections,
                        }),
                    },
                    out,
                    err,
                    journal,
                    check_context,
                );
            }
            let all_controls = crate::catalog::all();
            if !validate_control_selectors(&controls, &all_controls, err) {
                return 2;
            }
            let loaded_policy = match policy {
                Some(ref p) => match crate::policy::CustomPolicy::from_file(p) {
                    Ok(pol) => Some(pol),
                    Err(e) => {
                        let _ = writeln!(err, "{e}");
                        return 2;
                    }
                },
                None => None,
            };

            let (workload, max_friction) =
                if profile.is_none() && workload.is_none() && loaded_policy.is_none() {
                    (Some(WorkloadPersona::General), max_friction)
                } else {
                    (workload, max_friction)
                };

            let mut eval_progress =
                ui.spinner_for("Checking settings and planning changes...", format);
            let host = crate::platform::discover();
            let is_elevated = host.elevated == crate::model::host::Fact::Known(true);
            let context = crate::catalog::Context::live(&host);
            let profile_val = if let Some(pol) = &loaded_policy {
                pol.extends
            } else {
                profile.unwrap_or_default()
            };
            let mut approved_sections: Option<std::collections::BTreeSet<String>> = None;

            let recommended_ids: Option<std::collections::BTreeSet<String>> = workload.map(|w| {
                all_controls
                    .iter()
                    .filter(|c| {
                        crate::engine::recommend::is_control_recommended_for_workload(
                            &c.spec,
                            w,
                            max_friction,
                        )
                    })
                    .map(|c| c.spec.id.clone())
                    .collect()
            });

            use std::io::IsTerminal;
            let is_interactive = is_interactive_prompt(
                format,
                cli.no_input,
                std::io::stdin().is_terminal(),
                std::io::stdout().is_terminal(),
            );

            if !yes {
                if !is_interactive {
                    eval_progress.finish();
                    let _ = writeln!(
                        err,
                        "privr: no terminal for approval; review with privr plan, then run privr apply --yes [--section <name>]"
                    );
                    return 2;
                }

                let mut planned_items = Vec::new();
                let mut unautomated_count = 0;
                let mut elevation_count = 0;
                let mut preview_summary = crate::model::outcome::Summary::default();

                for c in &all_controls {
                    let matches_control = controls.is_empty()
                        || controls
                            .iter()
                            .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                    let matches_section = sections.is_empty()
                        || sections.iter().any(|sec| {
                            c.spec.section.eq_ignore_ascii_case(sec)
                                || c.spec
                                    .section
                                    .to_ascii_lowercase()
                                    .starts_with(&sec.to_ascii_lowercase())
                        });
                    if !matches_control || !matches_section {
                        continue;
                    }
                    let override_opt = loaded_policy
                        .as_ref()
                        .and_then(|pol| pol.controls.get(&c.spec.id));
                    let mut spec_clone = c.spec.clone();
                    crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                    let mode = if let Some(ov) = override_opt
                        && let Some(m) = ov.mode
                    {
                        m
                    } else if !controls.is_empty()
                        || recommended_ids
                            .as_ref()
                            .is_some_and(|recs| recs.contains(&c.spec.id))
                        || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                    {
                        crate::engine::evaluate::Mode::Enforce
                    } else {
                        crate::engine::evaluate::Mode::Ignore
                    };
                    let resolution = if mode == crate::engine::evaluate::Mode::Ignore
                        || spec_clone.applicability.resolve(&host).applies
                            != crate::model::applicability::Applies::Yes
                    {
                        crate::engine::evaluate::Resolution::skipped()
                    } else {
                        c.observe(&context)
                    };
                    let today = crate::policy::today_iso();
                    let exception = if let Some(pol) = &loaded_policy {
                        if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                            if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted)
                            {
                                ex.status(&today)
                            } else {
                                crate::model::outcome::Exception::None
                            }
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    };
                    let eval = crate::engine::evaluate::evaluate(
                        &spec_clone,
                        mode,
                        &resolution,
                        &host,
                        exception,
                    );
                    preview_summary.record(&eval);
                    if eval.outcome == crate::model::outcome::Outcome::Drift {
                        if eval.exception == crate::model::outcome::Exception::Active {
                            continue;
                        }
                        if eval.remediation == crate::model::outcome::Remediation::Automatic
                            && c.apply.is_some()
                        {
                            if c.spec.requires_elevation && !is_elevated {
                                elevation_count += 1;
                            }
                            let current_str = resolution
                                .state
                                .map(|s| s.0)
                                .unwrap_or_else(|| "drift".to_owned());
                            let details = c.tradeoff.or(Some(c.summary)).map(|s| s.to_string());
                            planned_items.push(PlanItem {
                                id: c.spec.id.clone(),
                                title: c.title.to_owned(),
                                section: c.spec.section.clone(),
                                current: current_str,
                                desired: spec_clone.desired.0.clone(),
                                requires_elevation: c.spec.requires_elevation,
                                friction: c.spec.friction,
                                details,
                            });
                        } else {
                            unautomated_count += 1;
                        }
                    }
                }
                eval_progress.finish();

                if planned_items.is_empty() {
                    let _ = writeln!(
                        out,
                        "{}",
                        zero_planned_changes_line(unautomated_count, &preview_summary)
                    );
                    return 0;
                }

                let labels = ["Workload", "Profile", "Platform", "Planned changes"];
                let width = crate::ui::Ui::label_width(&labels);
                if let Some(w) = workload {
                    let _ = write!(out, "{} ", ui.field("Workload", width));
                    let _ = writeln!(out, "{}", ui.wrap_after(w.as_str(), width + 1));
                } else {
                    let _ = write!(out, "{} ", ui.field("Profile", width));
                    let _ = writeln!(out, "{}", ui.wrap_after(profile_val.as_str(), width + 1));
                }
                let _ = write!(out, "{} ", ui.field("Platform", width));
                let _ = writeln!(
                    out,
                    "{}",
                    ui.wrap_after(crate::ui::platform_name(host.platform.as_str()), width + 1)
                );
                let _ = write!(out, "{} ", ui.field("Planned changes", width));
                let _ = writeln!(
                    out,
                    "{}\n",
                    ui.wrap_after(&planned_items.len().to_string(), width + 1)
                );

                let mut last_section = "";
                for item in &planned_items {
                    if item.section != last_section {
                        if !last_section.is_empty() {
                            let _ = writeln!(out);
                        }
                        let _ = writeln!(
                            out,
                            "{}",
                            ui.paint(
                                crate::ui::style::HEADING,
                                crate::report::humanize_section(&item.section)
                            )
                        );
                        last_section = &item.section;
                    }
                    let elev_tag = if item.requires_elevation && !is_elevated {
                        format!(" {}", ui.paint(crate::ui::style::CAVEAT, "[needs admin]"))
                    } else {
                        String::new()
                    };
                    let _ = writeln!(
                        out,
                        "  {}{}",
                        ui.paint(crate::ui::style::IDENT, &item.title),
                        elev_tag
                    );
                    let _ = writeln!(
                        out,
                        "    Control:  {}",
                        ui.paint(crate::ui::style::MUTED, &item.id)
                    );
                    let arrow = ui.paint(crate::ui::style::MUTED, "->");
                    let cur_display = ui.paint(
                        crate::ui::style::outcome_style(crate::model::outcome::Outcome::Drift),
                        &item.current,
                    );
                    let des_display = ui.paint(
                        crate::ui::style::outcome_style(crate::model::outcome::Outcome::Pass),
                        &item.desired,
                    );
                    let _ = writeln!(out, "    Change:   {cur_display} {arrow} {des_display}");
                    let _ = writeln!(
                        out,
                        "    Impact:   {}",
                        ui.paint(crate::ui::style::MUTED, item.friction.display_name())
                    );
                    if let Some(details) = &item.details {
                        let wrapped = ui.wrap_after(details, 14);
                        let _ = writeln!(
                            out,
                            "    Details:  {}",
                            ui.paint_lines(crate::ui::style::MUTED, &wrapped)
                        );
                    }
                }

                if elevation_count > 0 && !is_elevated {
                    let _ = writeln!(
                        out,
                        "\nNote: {} change(s) require administrative privileges.",
                        elevation_count
                    );
                    let notice = if cfg!(windows) {
                        "A Windows User Account Control (UAC) prompt will request approval to elevate."
                    } else {
                        "You may be prompted by sudo to approve administrative elevation."
                    };
                    let _ = writeln!(out, "{notice}");
                }

                let mut unique_sections: Vec<String> = Vec::new();
                for item in &planned_items {
                    if !unique_sections.contains(&item.section) {
                        unique_sections.push(item.section.clone());
                    }
                }

                let choice = if interactive_sections {
                    ApprovalChoice::Step
                } else {
                    loop {
                        let prompt_msg = format!(
                            "\nApply these changes ({})? [y/s/d/q] {APPROVAL_SCOPE}: ",
                            planned_items.len()
                        );
                        let _ = write!(out, "{prompt_msg}");
                        let _ = out.flush();

                        let mut input = String::new();
                        let read_res = std::io::stdin()
                            .read_line(&mut input)
                            .map(|_| input.clone());
                        match interpret_approval(read_res) {
                            Ok(ApprovalChoice::Diff) => {
                                let _ = writeln!(
                                    out,
                                    "\n{}",
                                    ui.paint(
                                        crate::ui::style::HEADING,
                                        "Planned Remediations (Detailed Diff):"
                                    )
                                );
                                for item in &planned_items {
                                    let elev_tag = if item.requires_elevation && !is_elevated {
                                        format!(
                                            " {}",
                                            ui.paint(crate::ui::style::CAVEAT, "[needs admin]")
                                        )
                                    } else {
                                        String::new()
                                    };
                                    let _ = writeln!(
                                        out,
                                        "  {} [{}]{}",
                                        ui.paint(crate::ui::style::IDENT, &item.title),
                                        ui.paint(crate::ui::style::MUTED, &item.id),
                                        elev_tag
                                    );
                                    let arrow = ui.paint(crate::ui::style::MUTED, "->");
                                    let cur = ui.paint(
                                        crate::ui::style::outcome_style(
                                            crate::model::outcome::Outcome::Drift,
                                        ),
                                        &item.current,
                                    );
                                    let des = ui.paint(
                                        crate::ui::style::outcome_style(
                                            crate::model::outcome::Outcome::Pass,
                                        ),
                                        &item.desired,
                                    );
                                    let _ = writeln!(
                                        out,
                                        "    Section:  {}",
                                        crate::report::humanize_section(&item.section)
                                    );
                                    let _ = writeln!(out, "    Change:   {cur} {arrow} {des}");
                                    let _ = writeln!(
                                        out,
                                        "    Impact:   {}",
                                        item.friction.display_name()
                                    );
                                    if let Some(details) = &item.details {
                                        let _ = writeln!(out, "    Details:  {details}");
                                    }
                                }
                                continue;
                            }
                            Ok(c) => break c,
                            Err(code) => {
                                let _ = writeln!(err, "privr: failed to read confirmation input");
                                return code;
                            }
                        }
                    }
                };

                match choice {
                    ApprovalChoice::Cancel => {
                        let _ = writeln!(out, "privr: apply cancelled by user.");
                        return 0;
                    }
                    ApprovalChoice::All => {
                        approved_sections = Some(unique_sections.into_iter().collect());
                    }
                    ApprovalChoice::Step => {
                        let mut approved = std::collections::BTreeSet::new();
                        let mut deferred = std::collections::BTreeSet::new();
                        let mut stopped_early = false;

                        for sec in &unique_sections {
                            if stopped_early {
                                deferred.insert(sec.clone());
                                continue;
                            }
                            let sec_items: Vec<_> =
                                planned_items.iter().filter(|i| i.section == *sec).collect();
                            let humanized = crate::report::humanize_section(sec);
                            let _ = writeln!(
                                out,
                                "\n{}",
                                ui.paint(
                                    crate::ui::style::HEADING,
                                    &format!(
                                        "Section '{}' ({} change(s)):",
                                        humanized,
                                        sec_items.len()
                                    )
                                )
                            );
                            for item in &sec_items {
                                let elev_tag = if item.requires_elevation && !is_elevated {
                                    format!(
                                        " {}",
                                        ui.paint(crate::ui::style::CAVEAT, "[needs admin]")
                                    )
                                } else {
                                    String::new()
                                };
                                let _ = writeln!(
                                    out,
                                    "  {}{}",
                                    ui.paint(crate::ui::style::IDENT, &item.title),
                                    elev_tag
                                );
                                let arrow = ui.paint(crate::ui::style::MUTED, "->");
                                let cur_display = ui.paint(
                                    crate::ui::style::outcome_style(
                                        crate::model::outcome::Outcome::Drift,
                                    ),
                                    &item.current,
                                );
                                let des_display = ui.paint(
                                    crate::ui::style::outcome_style(
                                        crate::model::outcome::Outcome::Pass,
                                    ),
                                    &item.desired,
                                );
                                let _ = writeln!(
                                    out,
                                    "    Change:   {cur_display} {arrow} {des_display}"
                                );
                                let _ = writeln!(
                                    out,
                                    "    Impact:   {}",
                                    ui.paint(crate::ui::style::MUTED, item.friction.display_name())
                                );
                                if let Some(details) = &item.details {
                                    let wrapped = ui.wrap_after(details, 14);
                                    let _ = writeln!(
                                        out,
                                        "    Details:  {}",
                                        ui.paint_lines(crate::ui::style::MUTED, &wrapped)
                                    );
                                }
                            }
                            let prompt = format!(
                                "Apply section '{}'? [y/n/q] (q to stop and apply approved) [N]: ",
                                humanized
                            );
                            let _ = write!(out, "{}", ui.paint(crate::ui::style::HEADING, &prompt));
                            let _ = out.flush();

                            let mut sec_input = String::new();
                            match interpret_section_choice(
                                std::io::stdin()
                                    .read_line(&mut sec_input)
                                    .map(|_| sec_input),
                            ) {
                                Ok(SectionChoice::Approve) => {
                                    approved.insert(sec.clone());
                                }
                                Ok(SectionChoice::Skip) => {
                                    deferred.insert(sec.clone());
                                }
                                Ok(SectionChoice::StopAndApply) => {
                                    stopped_early = true;
                                    deferred.insert(sec.clone());
                                }
                                Err(code) => {
                                    let _ =
                                        writeln!(err, "privr: failed to read section confirmation");
                                    return code;
                                }
                            }
                        }

                        if approved.is_empty() {
                            let _ = writeln!(
                                out,
                                "privr: apply cancelled by user (0 sections approved)."
                            );
                            return 0;
                        }

                        if !deferred.is_empty() {
                            let _ = writeln!(
                                out,
                                "\n{}",
                                ui.paint(
                                    crate::ui::style::MUTED,
                                    &section_stop_line(approved.len(), deferred.len())
                                )
                            );
                        }

                        approved_sections = Some(approved);
                    }
                    ApprovalChoice::Diff => unreachable!(),
                }

                if let Some(appr) = &approved_sections {
                    planned_items.retain(|item| appr.contains(&item.section));
                }
            }
            eval_progress.finish();

            // Check if machine-scope changes require elevation:
            let mut requires_elevation_drift = 0;
            let mut elevation_drift_controls = Vec::new();
            for c in &all_controls {
                let matches_control = controls.is_empty()
                    || controls
                        .iter()
                        .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                let matches_section = sections.is_empty()
                    || sections.iter().any(|sec| {
                        c.spec.section.eq_ignore_ascii_case(sec)
                            || c.spec
                                .section
                                .to_ascii_lowercase()
                                .starts_with(&sec.to_ascii_lowercase())
                    });
                if !matches_control || !matches_section {
                    continue;
                }
                if let Some(appr) = &approved_sections
                    && !appr.contains(&c.spec.section)
                {
                    continue;
                }
                if !c.spec.requires_elevation || c.apply.is_none() {
                    continue;
                }
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                let mut spec_clone = c.spec.clone();
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if !controls.is_empty()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(&host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    continue;
                }
                if is_high_friction_deferred(yes, c.spec.friction, &c.spec.id, &accept_risk) {
                    continue;
                }
                let resolution = c.observe(&context);
                let today = crate::policy::today_iso();
                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };
                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    &host,
                    exception,
                );
                if eval.outcome == crate::model::outcome::Outcome::Drift
                    && eval.exception != crate::model::outcome::Exception::Active
                    && eval.remediation == crate::model::outcome::Remediation::Automatic
                {
                    requires_elevation_drift += 1;
                    elevation_drift_controls.push(c);
                }
            }

            let precheck_explicit_elevation_failure = find_explicit_elevation_blocker(
                elevation_drift_controls.iter().copied(),
                is_elevated,
                &controls,
            );

            let mut perform_elevation = elevate;
            if !perform_elevation && !is_elevated && requires_elevation_drift > 0 && !yes {
                // In interactive mode without --yes, the user was already shown
                // the plan with "[needs admin]" and confirmed with 'y'.
                perform_elevation = true;
            }

            if perform_elevation && !is_elevated && requires_elevation_drift > 0 {
                let temp_file = match crate::platform::elevation::prepare_elevated_output_path(
                    "privr-elev",
                ) {
                    Ok(path) => path,
                    Err(e) => {
                        let _ = writeln!(
                            err,
                            "privr: elevation failed: cannot prepare the elevated output location ({e}). Nothing was changed."
                        );
                        return 5;
                    }
                };

                let mut child_args = vec!["apply", "--yes"];
                let format_str = match format {
                    OutputFormat::Text => "text",
                    OutputFormat::Json => "json",
                };
                child_args.push("--format");
                child_args.push(format_str);

                let color_str = match cli.color {
                    ColorWhen::Auto => "auto",
                    ColorWhen::Always => "always",
                    ColorWhen::Never => "never",
                };
                child_args.push("--color");
                child_args.push(color_str);

                let workload_str;
                if let Some(w) = workload {
                    child_args.push("--workload");
                    workload_str = clap::ValueEnum::to_possible_value(&w)
                        .map(|pv| pv.get_name().to_string())
                        .unwrap_or_else(|| w.as_str().to_string());
                    child_args.push(&workload_str);
                }
                let friction_str;
                if let Some(f) = max_friction {
                    child_args.push("--max-friction");
                    friction_str = clap::ValueEnum::to_possible_value(&f)
                        .map(|pv| pv.get_name().to_string())
                        .unwrap_or_else(|| f.as_str().to_string());
                    child_args.push(&friction_str);
                }
                let profile_str_val;
                if profile.is_some() {
                    child_args.push("--profile");
                    profile_str_val = clap::ValueEnum::to_possible_value(&profile_val)
                        .map(|pv| pv.get_name().to_string())
                        .unwrap_or_else(|| profile_val.as_str().to_string());
                    child_args.push(&profile_str_val);
                }
                for c_arg in &controls {
                    child_args.push("--control");
                    child_args.push(c_arg);
                }
                if let Some(appr) = &approved_sections {
                    for sec in appr {
                        child_args.push("--section");
                        child_args.push(sec);
                    }
                } else {
                    for s_arg in &sections {
                        child_args.push("--section");
                        child_args.push(s_arg);
                    }
                }
                let policy_str_val;
                if let Some(p) = &policy {
                    child_args.push("--policy");
                    policy_str_val = p.to_string_lossy().to_string();
                    child_args.push(&policy_str_val);
                }
                for r in &accept_risk {
                    child_args.push("--accept-risk");
                    child_args.push(r);
                }
                if force {
                    child_args.push("--force");
                }

                let mut elev_progress = ui.spinner_for(
                    &format!(
                        "Requesting administrative elevation ({})...",
                        elevation_prompt_name()
                    ),
                    format,
                );
                let res = crate::platform::elevation::run_elevated(&child_args, Some(&temp_file));
                elev_progress.finish();
                let _ = std::fs::remove_file(&temp_file);

                match res {
                    crate::platform::elevation::ElevationResult::Success { exit_code, output } => {
                        if exit_code == 0 {
                            if output.trim().is_empty() {
                                let _ = writeln!(
                                    out,
                                    "Applied changes successfully in elevated session."
                                );
                            } else {
                                let _ = write!(out, "{output}");
                            }
                        } else {
                            if output.trim().is_empty() {
                                let _ = writeln!(
                                    err,
                                    "privr: elevated process failed with exit code {exit_code}."
                                );
                            } else {
                                let _ = write!(err, "{output}");
                            }
                        }
                        let _ = out.flush();
                        let _ = err.flush();
                        return exit_code;
                    }
                    crate::platform::elevation::ElevationResult::Cancelled => {
                        let _ = writeln!(err, "privr: elevation request was cancelled by user.");
                        return 1;
                    }
                    crate::platform::elevation::ElevationResult::Failed(reason) => {
                        let _ = writeln!(
                            err,
                            "privr: elevation failed: {reason}. {} to apply machine-scope changes.",
                            run_elevated_hint()
                        );
                        return 4;
                    }
                }
            }

            if let Some(failed_id) = precheck_explicit_elevation_failure {
                let _ = writeln!(
                    err,
                    "privr: failed to apply {failed_id}: applying this control requires administrative privileges ({})",
                    elevate_hint()
                );
                return 4;
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let timestamp = crate::report::format_rfc3339_utc(std::time::SystemTime::now());
            let tx_id = crate::journal::new_transaction_id("tx", now, std::process::id());
            let profile_name = if let Some(pol) = &loaded_policy {
                format!("custom (extends {})", pol.extends)
            } else if let Some(w) = workload {
                format!("workload:{}", w.as_str())
            } else {
                profile_val.as_str().to_owned()
            };
            let mut journal = crate::journal::TransactionJournal {
                schema: crate::journal::JOURNAL_SCHEMA,
                cleanup: None,
                transaction_id: tx_id.clone(),
                timestamp: timestamp.clone(),
                platform: host.platform.as_str().to_owned(),
                profile: profile_name.clone(),
                operations: Vec::new(),
            };

            // Verify journal storage is writable before mutating system state.
            if let Err(e) = crate::journal::initialize_transaction(journal_dir, &journal) {
                let _ = writeln!(
                    err,
                    "privr: failed to initialize transaction journal: {e}. Halting apply."
                );
                return 4;
            }

            let mut unautomated_drift = 0;
            let mut managed_withheld = 0;
            let mut requires_elevation_drift_applied = 0;
            let mut explicit_elevation_failure = None;
            let mut apply_summary = crate::model::outcome::Summary::default();

            let mut apply_progress =
                ui.spinner_for("Applying and checking privacy changes...", format);
            for c in &all_controls {
                let matches_control = controls.is_empty()
                    || controls
                        .iter()
                        .any(|sel| crate::model::id_selector_matches(&c.spec.id, sel));
                let matches_section = sections.is_empty()
                    || sections.iter().any(|sec| {
                        c.spec.section.eq_ignore_ascii_case(sec)
                            || c.spec
                                .section
                                .to_ascii_lowercase()
                                .starts_with(&sec.to_ascii_lowercase())
                    });
                if !matches_control || !matches_section {
                    continue;
                }
                if let Some(appr) = &approved_sections
                    && !appr.contains(&c.spec.section)
                {
                    continue;
                }
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                let mut spec_clone = c.spec.clone();
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if !controls.is_empty()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                let resolution = if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(&host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    crate::engine::evaluate::Resolution::skipped()
                } else {
                    c.observe(&context)
                };
                let today = crate::policy::today_iso();
                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };
                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    &host,
                    exception,
                );
                apply_summary.record(&eval);
                if eval.outcome == crate::model::outcome::Outcome::Drift {
                    if eval.exception == crate::model::outcome::Exception::Active {
                        continue;
                    }
                    if is_high_friction_deferred(yes, c.spec.friction, &c.spec.id, &accept_risk) {
                        let _ = writeln!(
                            err,
                            "privr: deferring high-friction control '{}': pass --accept-risk {} to apply",
                            c.spec.id, c.spec.id
                        );
                        continue;
                    }
                    if eval.remediation == crate::model::outcome::Remediation::Automatic
                        && c.apply.is_some()
                    {
                        if c.spec.requires_elevation && !is_elevated {
                            if explicit_elevation_required(c, is_elevated, &controls) {
                                explicit_elevation_failure = Some(c.spec.id.clone());
                                break;
                            }
                            requires_elevation_drift_applied += 1;
                            continue;
                        }

                        if let Err(e) = journal.apply_operation(
                            &c.spec.id,
                            |tx| crate::journal::save_transaction_in(journal_dir, tx),
                            |prepare| c.apply_verified(&context, prepare),
                        ) {
                            if !journal.operations.is_empty() {
                                let _ = write!(
                                    out,
                                    "{}",
                                    verified_block_for(&ui, &journal, Some(&c.spec.id))
                                );
                                let _ = writeln!(
                                    err,
                                    "privr: failed to apply {}: {e}. Applied {} prior change(s) (transaction {}). To rollback: privr rollback {}",
                                    c.spec.id,
                                    journal.operations.iter().filter(|op| op.verified).count(),
                                    tx_id,
                                    tx_id,
                                );
                            } else {
                                let _ = writeln!(err, "privr: failed to apply {}: {e}", c.spec.id);
                            }
                            return 4;
                        }
                    } else {
                        unautomated_drift += 1;
                        if crate::report::withheld_by_management(&eval) {
                            managed_withheld += 1;
                        }
                    }
                }
            }
            apply_progress.finish();

            if let Some(failed_id) = explicit_elevation_failure {
                let initial_path = journal_dir.join(format!("{tx_id}.json"));
                if journal.operations.is_empty() {
                    let _ = std::fs::remove_file(initial_path);
                }
                let _ = writeln!(
                    err,
                    "privr: failed to apply {failed_id}: applying this control requires administrative privileges ({})",
                    elevate_hint()
                );
                return 4;
            }

            if journal.operations.is_empty() {
                let initial_path = journal_dir.join(format!("{tx_id}.json"));
                let _ = std::fs::remove_file(initial_path);
                match format {
                    OutputFormat::Text => {
                        let _ = write!(
                            out,
                            "{}",
                            crate::report::management_notice(
                                &ui,
                                &crate::report::ManagementSummary::from_host(&host),
                                managed_withheld
                            )
                        );
                        let _ = writeln!(
                            out,
                            "{}",
                            zero_applied_changes_line(
                                requires_elevation_drift_applied,
                                unautomated_drift,
                                &apply_summary,
                            )
                        );
                    }
                    OutputFormat::Json => {
                        let rep = ApplyReport {
                            schema: 1,
                            profile: profile_name,
                            workload,
                            platform: host.platform.as_str().to_owned(),
                            transaction_id: String::new(),
                            applied_changes: 0,
                            unautomated_drift,
                            requires_elevation_drift: requires_elevation_drift_applied,
                            management: crate::report::ManagementSummary::from_host(&host),
                            managed_withheld,
                        };
                        let _ = serde_json::to_writer_pretty(&mut *out, &rep);
                        let _ = writeln!(out);
                    }
                }
                return 0;
            }

            let apply_report = ApplyReport {
                schema: 1,
                profile: profile_name,
                workload,
                platform: host.platform.as_str().to_owned(),
                transaction_id: tx_id,
                applied_changes: journal.operations.len(),
                unautomated_drift,
                requires_elevation_drift: requires_elevation_drift_applied,
                management: crate::report::ManagementSummary::from_host(&host),
                managed_withheld,
            };

            match format {
                OutputFormat::Text => {
                    let _ = write!(
                        out,
                        "{}",
                        crate::report::management_notice(
                            &ui,
                            &apply_report.management,
                            managed_withheld
                        )
                    );
                    let _ = write!(out, "{}", verified_block_for(&ui, &journal, None));
                    if requires_elevation_drift_applied > 0 {
                        let _ = writeln!(
                            out,
                            "\nNote: {} change(s) require administrative privileges (run privr apply --elevate --yes to apply machine-scope changes).",
                            requires_elevation_drift_applied
                        );
                    }
                }
                OutputFormat::Json => {
                    if serde_json::to_writer_pretty(&mut *out, &apply_report).is_ok() {
                        let _ = writeln!(out);
                    }
                }
            }
            0
        }
        Command::Rollback {
            transaction_id,
            sections,
            yes,
            elevate,
            elevated_output: _,
        } => {
            let Some(journal_dir) = journal.require(err) else {
                return 5;
            };
            let transaction_id = match transaction_id {
                Some(id) => id,
                None => {
                    let history = crate::journal::History::read_in(journal_dir);
                    let transactions = &history.transactions;
                    match history.latest_reversible() {
                        Ok(Some(tx)) => tx.transaction_id.clone(),
                        Err(unreadable) => {
                            let _ = writeln!(
                                err,
                                "privr: cannot tell which change is the latest. Transaction record '{unreadable}' cannot be read: it is damaged, or a newer privr wrote it. Nothing was undone. Undo it with the privr that wrote it, or choose a change from privr history and run privr rollback ID."
                            );
                            return 5;
                        }
                        Ok(None) => {
                            if transactions.is_empty() {
                                let _ = writeln!(
                                    err,
                                    "privr: nothing to undo. There are no reversible transactions; transaction history is empty."
                                );
                            } else {
                                let clean_count = transactions
                                    .iter()
                                    .filter(|tx| tx.profile.starts_with("clean:"))
                                    .count();
                                let _ = writeln!(
                                    err,
                                    "privr: nothing to undo. There are no reversible transactions. History contains {clean_count} cleanup {}; cleanup cannot be rolled back.",
                                    crate::report::count_label(clean_count, "record", "records")
                                );
                            }
                            return 5;
                        }
                    }
                }
            };

            if !crate::journal::is_valid_transaction_id(&transaction_id) {
                let _ = writeln!(
                    err,
                    "privr: invalid transaction identifier '{transaction_id}'"
                );
                return 2;
            }

            use std::io::IsTerminal;
            let is_interactive = is_interactive_prompt(
                format,
                cli.no_input,
                std::io::stdin().is_terminal(),
                std::io::stdout().is_terminal(),
            );

            if !yes {
                if !is_interactive {
                    let _ = writeln!(
                        err,
                        "privr: no terminal for approval; review with privr history, then run privr rollback {transaction_id} --yes"
                    );
                    return 2;
                }
                // Say what would be restored. A bad record is reported below.
                if let Ok(record) =
                    crate::journal::load_transaction_in(journal_dir, &transaction_id)
                {
                    let _ = writeln!(
                        out,
                        "Settings changed {}:",
                        crate::report::format_timestamp_display(&record.timestamp)
                    );
                    for operation in &record.operations {
                        let _ = writeln!(out, "  {}", operation.control_id);
                    }
                }
                let _ = write!(
                    out,
                    "Undo transaction '{transaction_id}'? [y/N] (Press Enter to cancel): "
                );
                let _ = out.flush();
                let mut input = String::new();
                match interpret_confirmation(
                    std::io::stdin()
                        .read_line(&mut input)
                        .map(|_| input.clone()),
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = writeln!(out, "privr: rollback cancelled by user.");
                        return 0;
                    }
                    Err(code) => {
                        let _ = writeln!(err, "privr: failed to read confirmation input");
                        return code;
                    }
                }
            }

            let journal = match crate::journal::load_transaction_in(journal_dir, &transaction_id) {
                Ok(j) => j,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let _ = writeln!(
                        err,
                        "privr: no transaction record found with ID '{transaction_id}'"
                    );
                    return 2;
                }
                Err(_) => {
                    let _ = writeln!(
                        err,
                        "privr: transaction record '{transaction_id}' is unreadable or unsupported"
                    );
                    return 2;
                }
            };

            if journal.operations.is_empty() {
                if journal.profile.starts_with("clean:") {
                    let _ = writeln!(
                        err,
                        "privr: transaction '{transaction_id}' is an irreversible residue clean and cannot be rolled back."
                    );
                } else {
                    let _ = writeln!(
                        err,
                        "privr: transaction '{transaction_id}' contains no operations to roll back."
                    );
                }
                return 2;
            }

            let host = crate::platform::discover();
            if journal.platform != host.platform.as_str() {
                let _ = writeln!(
                    err,
                    "privr: transaction '{transaction_id}' was recorded on '{}' and cannot be rolled back on '{}'",
                    journal.platform,
                    host.platform.as_str()
                );
                return 2;
            }
            let is_elevated = host.elevated == crate::model::host::Fact::Known(true);
            let context = crate::catalog::Context::live(&host);
            let all_controls = crate::catalog::all();

            let matching_ops: Vec<&crate::journal::OperationJournal> = if sections.is_empty() {
                journal.operations.iter().collect()
            } else {
                journal
                    .operations
                    .iter()
                    .filter(|op| {
                        all_controls
                            .iter()
                            .find(|c| c.spec.id == op.control_id)
                            .map(|c| {
                                sections.iter().any(|sec| {
                                    c.spec.section.eq_ignore_ascii_case(sec)
                                        || c.spec
                                            .section
                                            .to_ascii_lowercase()
                                            .starts_with(&sec.to_ascii_lowercase())
                                })
                            })
                            .unwrap_or(false)
                    })
                    .collect()
            };

            if matching_ops.is_empty() {
                if !sections.is_empty() {
                    let _ = writeln!(
                        err,
                        "privr: no operations in transaction '{transaction_id}' match section(s) '{}'",
                        sections.join(", ")
                    );
                } else {
                    let _ = writeln!(
                        err,
                        "privr: transaction '{transaction_id}' contains no operations to roll back."
                    );
                }
                return 2;
            }

            let has_machine_scope = matching_ops.iter().any(|op| {
                all_controls
                    .iter()
                    .find(|c| c.spec.id == op.control_id)
                    .map(|c| c.spec.requires_elevation)
                    .unwrap_or(false)
            });

            if has_machine_scope && !is_elevated {
                let mut perform_elevation = elevate;
                if !perform_elevation && !yes {
                    perform_elevation = true;
                }

                if perform_elevation {
                    let temp_file = match crate::platform::elevation::prepare_elevated_output_path(
                        "privr-elev-rb",
                    ) {
                        Ok(path) => path,
                        Err(e) => {
                            let _ = writeln!(
                                err,
                                "privr: elevation failed: cannot prepare the elevated output location ({e}). Nothing was changed."
                            );
                            return 5;
                        }
                    };

                    let format_str = match format {
                        OutputFormat::Text => "text",
                        OutputFormat::Json => "json",
                    };
                    let color_str = match cli.color {
                        ColorWhen::Auto => "auto",
                        ColorWhen::Always => "always",
                        ColorWhen::Never => "never",
                    };
                    let mut child_args = vec![
                        "rollback",
                        &transaction_id,
                        "--yes",
                        "--format",
                        format_str,
                        "--color",
                        color_str,
                    ];
                    for sec in &sections {
                        child_args.push("--section");
                        child_args.push(sec);
                    }

                    let mut elev_progress = ui.spinner_for(
                        &format!(
                            "Requesting administrative elevation for rollback ({})...",
                            elevation_prompt_name()
                        ),
                        format,
                    );
                    let res =
                        crate::platform::elevation::run_elevated(&child_args, Some(&temp_file));
                    elev_progress.finish();
                    let _ = std::fs::remove_file(&temp_file);

                    match res {
                        crate::platform::elevation::ElevationResult::Success {
                            exit_code,
                            output,
                        } => {
                            if exit_code == 0 {
                                if output.trim().is_empty() {
                                    let _ = writeln!(
                                        out,
                                        "Restored changes successfully in elevated session."
                                    );
                                } else {
                                    let _ = write!(out, "{output}");
                                }
                            } else {
                                if output.trim().is_empty() {
                                    let _ = writeln!(
                                        err,
                                        "privr: elevated rollback process failed with exit code {exit_code}."
                                    );
                                } else {
                                    let _ = write!(err, "{output}");
                                }
                            }
                            let _ = out.flush();
                            let _ = err.flush();
                            return exit_code;
                        }
                        crate::platform::elevation::ElevationResult::Cancelled => {
                            let _ =
                                writeln!(err, "privr: elevation request was cancelled by user.");
                            return 1;
                        }
                        crate::platform::elevation::ElevationResult::Failed(reason) => {
                            let _ = writeln!(
                                err,
                                "privr: elevation failed: {reason}. {} to rollback machine-scope changes.",
                                run_elevated_hint()
                            );
                            return 5;
                        }
                    }
                }
            }
            let mut restore_progress =
                ui.spinner_for("Restoring previous privacy settings...", format);
            let rollback_result = rollback_operations(&matching_ops, |op| {
                all_controls
                    .iter()
                    .find(|item| item.spec.id == op.control_id)
                    .and_then(|c| c.rollback(&context, op))
            });
            restore_progress.finish();
            let restored = match rollback_result {
                Ok(restored) => restored,
                Err((control_id, e, restored)) => {
                    if restored > 0 {
                        let _ = writeln!(
                            err,
                            "privr: conflict during rollback of {control_id}: {e}. Restored {restored} prior change(s) before failing."
                        );
                        return 4;
                    }
                    let _ = writeln!(err, "privr: conflict during rollback of {control_id}: {e}");
                    let _ = writeln!(
                        err,
                        "If you already undid this, there is nothing left to restore."
                    );
                    return 5;
                }
            };

            let rep = RollbackReport {
                schema: 1,
                transaction_id,
                restored_changes: restored,
            };

            match format {
                OutputFormat::Text => {
                    if sections.is_empty() {
                        let _ = writeln!(
                            out,
                            "Restored {} changes from transaction {}.",
                            rep.restored_changes, rep.transaction_id
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "Restored {} changes in section(s) [{}] from transaction {}.",
                            rep.restored_changes,
                            sections.join(", "),
                            rep.transaction_id
                        );
                    }
                }
                OutputFormat::Json => {
                    if serde_json::to_writer_pretty(&mut *out, &rep).is_ok() {
                        let _ = writeln!(out);
                    }
                }
            }
            0
        }
        Command::History { purge, yes } => {
            let Some(journal_dir) = journal.require(err) else {
                return 5;
            };
            if purge {
                use std::io::IsTerminal;
                let is_interactive = is_interactive_prompt(
                    format,
                    cli.no_input,
                    std::io::stdin().is_terminal(),
                    std::io::stdout().is_terminal(),
                );
                if !yes {
                    if !is_interactive {
                        let _ = writeln!(
                            err,
                            "privr: no terminal for approval; rerun with privr history --purge --yes"
                        );
                        return 2;
                    }
                    let _ = write!(out, "Purge all transaction history records? [y/N]: ");
                    let _ = out.flush();
                    let mut input = String::new();
                    match interpret_confirmation(
                        std::io::stdin()
                            .read_line(&mut input)
                            .map(|_| input.clone()),
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = writeln!(out, "privr: history purge cancelled.");
                            return 0;
                        }
                        Err(code) => {
                            let _ = writeln!(err, "privr: failed to read confirmation input");
                            return code;
                        }
                    }
                }
                match crate::journal::purge_transactions_in(journal_dir) {
                    Ok(count) => match format {
                        OutputFormat::Text => {
                            let _ = writeln!(out, "Purged {count} transaction history record(s).");
                            let history = crate::journal::History::read_in(journal_dir);
                            if let Some(notice) = history.unreadable_notice() {
                                let _ = writeln!(err, "privr: {notice}. Not purged.");
                            }
                            0
                        }
                        OutputFormat::Json => {
                            let json = serde_json::json!({
                                "purged": count
                            });
                            let _ = writeln!(out, "{json}");
                            0
                        }
                    },
                    Err(e) => {
                        let _ = writeln!(err, "privr: cannot purge transaction history: {e}");
                        1
                    }
                }
            } else {
                let history = crate::journal::History::read_in(journal_dir);
                let txs = &history.transactions;
                match format {
                    OutputFormat::Text => {
                        if let Some(notice) = history.unreadable_notice() {
                            let _ = writeln!(out, "{notice}\n");
                        }
                        if txs.is_empty() && !history.unreadable.is_empty() {
                            let _ = writeln!(out, "No other transactions are recorded.");
                        } else if txs.is_empty() {
                            let _ = writeln!(
                                out,
                                "No transaction history found. 'privr apply' and 'privr clean' record changes here.\nA cleanup finished by 'privr tidy' is not recorded."
                            );
                        } else {
                            let _ =
                                writeln!(out, "Transaction History ({} recorded):\n", txs.len());
                            for tx in txs.iter().rev() {
                                let block = verified_block_for(&ui, tx, None);
                                let cleanup_mode =
                                    tx.profile.strip_prefix("clean:").map(|mode| match mode {
                                        "aggressive" => {
                                            crate::model::residue::PurgeMode::Aggressive
                                                .display_name()
                                        }
                                        other => other,
                                    });
                                if block.is_empty() {
                                    if let Some(mode_name) = cleanup_mode {
                                        let _ = writeln!(
                                            out,
                                            "{}  cleanup{}",
                                            ui.paint(crate::ui::style::IDENT, &tx.transaction_id),
                                            if mode_name == "polite" {
                                                " (--polite)"
                                            } else {
                                                ""
                                            }
                                        );
                                        if let Some(cleanup) = &tx.cleanup {
                                            let _ = writeln!(
                                                out,
                                                "          {}",
                                                cleanup.status.as_str()
                                            );
                                            let mut untouched = 0;
                                            for target in &cleanup.targets {
                                                if target.status
                                                    == crate::model::residue::CleanupStatus::Completed
                                                    && target.files_removed == 0
                                                    && target.bytes_removed == 0
                                                    && target.files_retained == 0
                                                    && target.files_denied == 0
                                                {
                                                    untouched += 1;
                                                    continue;
                                                }
                                                let not_removed =
                                                    target.files_retained + target.files_denied;
                                                let _ = writeln!(
                                                    out,
                                                    "          {}: {}, {} {} removed, {}, {not_removed} not removed",
                                                    target.id,
                                                    target.status.as_str(),
                                                    target.files_removed,
                                                    crate::report::count_label(
                                                        target.files_removed,
                                                        "file",
                                                        "files"
                                                    ),
                                                    crate::report::format_byte_size(
                                                        target.bytes_removed
                                                    )
                                                );
                                            }
                                            if untouched > 0 {
                                                let _ = writeln!(
                                                    out,
                                                    "          {untouched} {} had nothing to remove",
                                                    crate::report::count_label(
                                                        untouched, "target", "targets"
                                                    )
                                                );
                                            }
                                            if cleanup.status
                                                == crate::model::residue::CleanupStatus::Running
                                            {
                                                let _ = writeln!(
                                                    out,
                                                    "          Recorded totals only; an unfinished target may have changed further."
                                                );
                                            }
                                            if let Some(status) = cleanup.trim {
                                                let _ = writeln!(
                                                    out,
                                                    "          hardware TRIM: {}",
                                                    status.as_str()
                                                );
                                            }
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "          legacy record: completion and removal totals unknown"
                                            );
                                        }
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "{}  no verified changes",
                                            ui.paint(crate::ui::style::IDENT, &tx.transaction_id)
                                        );
                                    }
                                } else {
                                    let _ = write!(out, "{block}");
                                }
                                let mut meta =
                                    crate::report::format_timestamp_display(&tx.timestamp);
                                if cleanup_mode.is_none() {
                                    meta.push_str(&format!("  profile: {}", tx.profile));
                                }
                                let _ = writeln!(
                                    out,
                                    "{}{}\n",
                                    " ".repeat(10),
                                    ui.paint(crate::ui::style::MUTED, &meta)
                                );
                            }
                            if let Err(unreadable) = history.latest_reversible() {
                                let _ = writeln!(
                                    out,
                                    "'{unreadable}' may be the most recent change. To reverse another: privr rollback ID"
                                );
                            } else if txs.iter().any(|tx| !tx.operations.is_empty()) {
                                let _ = writeln!(
                                    out,
                                    "To reverse the most recent changes: privr undo\nIt refuses if a setting no longer matches, for example after an earlier undo."
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "No reversible transactions are recorded; cleanup cannot be rolled back."
                                );
                            }
                        }
                    }
                    OutputFormat::Json => {
                        if serde_json::to_writer_pretty(&mut *out, &txs).is_ok() {
                            let _ = writeln!(out);
                        }
                        if let Some(notice) = history.unreadable_notice() {
                            let _ = writeln!(err, "privr: {notice}");
                        }
                    }
                }
                0
            }
        }
        Command::List { platform, query } => {
            // The catalogue a build carries is the platform it was built for.
            // Asking for another one is a question this binary cannot answer,
            // and answering with the local catalogue would be a wrong answer.
            if let Some(requested) = platform
                && requested != Platform::Auto
                && requested.as_str() != crate::model::host::Platform::current().as_str()
            {
                let _ = writeln!(
                    err,
                    "privr: this build carries only {} controls",
                    crate::model::host::Platform::current().as_str()
                );
                return 2;
            }

            let manifest = crate::manifest::Manifest::build(query.as_deref());
            match format {
                OutputFormat::Text => {
                    let _ = write!(out, "{}", manifest.to_text(&ui));
                }
                OutputFormat::Json => {
                    if serde_json::to_writer_pretty(&mut *out, &manifest).is_ok() {
                        let _ = writeln!(out);
                    }
                }
            }
            0
        }
        Command::Explain { id } => {
            let topic_or_id = id.as_deref().unwrap_or("overview");
            if topic_or_id.eq_ignore_ascii_case("overview") {
                let _ = write!(out, "{}", crate::explain::render_topics(&ui));
                return 0;
            }
            if matches!(
                topic_or_id.to_ascii_lowercase().as_str(),
                "score" | "posture" | "critical"
            ) {
                let _ = write!(out, "{}", crate::explain::render_overview(&ui));
                return 0;
            }
            if topic_or_id.eq_ignore_ascii_case("privacy") {
                let platform = crate::model::host::Platform::current();
                let steps = crate::explain::privacy_steps(platform);
                match format {
                    OutputFormat::Text => {
                        let _ = writeln!(
                            out,
                            "{}",
                            ui.paint(crate::ui::style::HEADING, "Privacy setup (manual guidance)")
                        );
                        for (index, step) in steps.iter().enumerate() {
                            let _ =
                                writeln!(out, "\n{}. {}", index + 1, ui.wrap(step, 3).trim_start());
                        }
                    }
                    OutputFormat::Json => {
                        let guide = serde_json::json!({
                            "schema": 1, "platform": platform.as_str(), "steps": steps,
                        });
                        let _ = writeln!(out, "{guide:#}");
                    }
                }
                return 0;
            }
            if matches!(
                topic_or_id.to_ascii_lowercase().as_str(),
                "storage" | "trim" | "wipe" | "sanitization" | "ssd"
            ) {
                let _ = write!(out, "{}", crate::explain::render_storage_explanation(&ui));
                return 0;
            }
            if matches!(
                topic_or_id.to_ascii_lowercase().as_str(),
                "residue" | "clean" | "purge" | "forensics" | "cache" | "caches"
            ) {
                match format {
                    OutputFormat::Text => {
                        let _ = write!(out, "{}", crate::explain::render_residue_explanation(&ui));
                    }
                    OutputFormat::Json => {
                        let catalogue = serde_json::json!({
                            "schema": 1,
                            "platform": crate::model::host::Platform::current().as_str(),
                            "targets": crate::catalog::residue::compiled_residue_targets(),
                        });
                        let _ = writeln!(out, "{catalogue:#}");
                    }
                }
                return 0;
            }
            if matches!(
                topic_or_id.to_ascii_lowercase().as_str(),
                "shell" | "history" | "psreadline" | "bash" | "zsh"
            ) {
                let _ = write!(
                    out,
                    "{}",
                    crate::explain::render_shell_history_explanation(&ui)
                );
                return 0;
            }
            if let Ok(control) = crate::explain::find(topic_or_id) {
                let host = crate::platform::discover();
                let _ = write!(out, "{}", crate::explain::render(&control, &host, &ui));
                0
            } else if let Some(spec) = crate::explain::find_residue(topic_or_id) {
                let _ = write!(out, "{}", crate::explain::render_residue_target(&spec, &ui));
                0
            } else {
                // A bare failure wastes the caller's next step. Naming close
                // matches costs nothing and helps a person and an agent alike.
                let _ = writeln!(
                    err,
                    "privr: no control or cleanup target with the identifier '{topic_or_id}'"
                );
                let hits = crate::explain::explain_suggestions(topic_or_id);
                if !hits.is_empty() {
                    let _ = writeln!(err, "\nDid you mean:");
                    for hit in hits {
                        let _ = writeln!(err, "  {hit}");
                    }
                }
                let _ = writeln!(
                    err,
                    "\nSee setting IDs with 'privr list', cleanup IDs with 'privr explain residue',\nand topics with 'privr explain'. 'privr clean --preview' shows what cleanup would find."
                );
                2
            }
        }
        Command::Recommend {
            workload,
            max_friction,
            dimension,
        } => {
            let mut rec_progress = ui.spinner_for(
                "Analyzing posture and computing workload recommendations...",
                format,
            );
            let host = crate::platform::discover();
            let context = crate::catalog::Context::live(&host);
            let all_controls = crate::catalog::all();
            let recommendations = crate::engine::recommend::generate_recommendations(
                &all_controls,
                &context,
                &host,
                workload,
                max_friction,
                dimension,
            );
            rec_progress.finish();

            #[derive(Serialize)]
            struct RecommendReport {
                schema: u8,
                platform: String,
                workload: WorkloadPersona,
                max_friction: Option<FrictionTier>,
                dimension_filter: Option<PostureDimension>,
                recommendations_count: usize,
                recommendations: Vec<crate::model::posture::Recommendation>,
            }

            let report = RecommendReport {
                schema: 1,
                platform: host.platform.as_str().to_owned(),
                workload,
                max_friction,
                dimension_filter: dimension,
                recommendations_count: recommendations.len(),
                recommendations: recommendations.clone(),
            };

            match format {
                OutputFormat::Text => {
                    let labels = [
                        "Command",
                        "Status",
                        "Scope",
                        "Workload",
                        "Max Friction",
                        "Dimension",
                        "Recommendations",
                    ];
                    let width = crate::ui::Ui::label_width(&labels);
                    let row = |label: &str, value: &str| {
                        format!(
                            "{} {}",
                            ui.field(label, width),
                            ui.wrap_after(value, width + 1)
                        )
                    };
                    let _ = writeln!(out, "{}", row("Command", "privr recommend"));
                    let _ = writeln!(out, "{}", row("Status", "recommendation report"));
                    let _ = writeln!(
                        out,
                        "{}",
                        row(
                            "Scope",
                            "full compiled catalogue across profiles; workload and filters apply"
                        )
                    );
                    let _ = writeln!(out, "{}", row("Workload", workload.as_str()));
                    let friction_label = max_friction.map(|f| f.as_str()).unwrap_or("unlimited");
                    let _ = writeln!(out, "{}", row("Max Friction", friction_label));
                    let dim_label = dimension.map(|d| d.as_str()).unwrap_or("all");
                    let _ = writeln!(out, "{}", row("Dimension", dim_label));
                    let _ = writeln!(
                        out,
                        "{}\n",
                        row("Recommendations", &recommendations.len().to_string())
                    );

                    if recommendations.is_empty() {
                        let _ = writeln!(
                            out,
                            "No confirmed drift recommendations matched the workload and filters."
                        );
                        let _ = writeln!(
                            out,
                            "An empty recommendation list is not a compliance result."
                        );
                        let _ =
                            writeln!(out, "Run privr check to see what couldn't be established.");
                    } else {
                        for rec in &recommendations {
                            let friction_badge = ui.paint(
                                match rec.friction_tier {
                                    FrictionTier::Tier0Transparent => {
                                        crate::ui::style::outcome_style(
                                            crate::model::outcome::Outcome::Pass,
                                        )
                                    }
                                    FrictionTier::Tier1Cosmetic => crate::ui::style::MUTED,
                                    FrictionTier::Tier2WorkflowAltering => crate::ui::style::CAVEAT,
                                    FrictionTier::Tier3IncompatibleOrTradeoff => {
                                        crate::ui::style::outcome_style(
                                            crate::model::outcome::Outcome::Drift,
                                        )
                                    }
                                },
                                &format!("[{}]", rec.friction_tier.as_str()),
                            );
                            let _ = writeln!(
                                out,
                                "{}  {} ({})",
                                friction_badge, rec.title, rec.control_id
                            );
                            let _ = writeln!(out, "    Dimension:  {}", rec.dimension.as_str());
                            let _ = writeln!(out, "    Section:    {}", rec.section);
                            let _ = writeln!(
                                out,
                                "    State:      current: {}, desired: {}",
                                rec.current_state, rec.desired_state
                            );
                            let _ = writeln!(
                                out,
                                "    Rationale:  {}",
                                ui.wrap_after(&rec.rationale, 16)
                            );
                            if let Some(tradeoff) = &rec.tradeoff {
                                let _ = writeln!(
                                    out,
                                    "    Trade-off:  {}",
                                    ui.wrap_after(tradeoff, 16)
                                );
                            }
                            let _ = writeln!(out);
                        }
                        let _ = writeln!(
                            out,
                            "Run privr plan to review eligible changes before applying."
                        );
                    }
                    let _ = writeln!(
                        out,
                        "Unknown, unchecked, and filtered controls do not establish compliance. Run privr check for the selected profile's completeness and outcomes."
                    );
                }
                OutputFormat::Json => {
                    journal.write_report(out, &report);
                }
            }
            0
        }
        Command::Simulate {
            profile,
            policy,
            controls,
            sections,
        } => {
            let all_controls = crate::catalog::all();
            if !validate_control_selectors(&controls, &all_controls, err) {
                return 2;
            }
            let loaded_policy = if let Some(path) = &policy {
                match crate::policy::CustomPolicy::from_file(path) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        let _ = writeln!(err, "{e}");
                        return 2;
                    }
                }
            } else {
                None
            };

            let mut sim_progress =
                ui.spinner_for("Simulating counterfactual posture changes...", format);
            let host = crate::platform::discover();
            let context = crate::catalog::Context::live(&host);
            let simulation = if let Some(pol) = &loaded_policy {
                crate::engine::simulate::simulate_with_policy(
                    &all_controls,
                    &context,
                    &host,
                    pol,
                    &controls,
                    &sections,
                )
            } else {
                crate::engine::simulate::simulate_profile(
                    &all_controls,
                    &context,
                    &host,
                    profile.unwrap_or_default(),
                    &controls,
                    &sections,
                )
            };
            sim_progress.finish();

            #[derive(Serialize)]
            struct SimulateReport {
                schema: u8,
                platform: String,
                profile: String,
                simulated_changes: usize,
                unautomated_drift: usize,
                current_posture: crate::model::posture::PostureVector,
                simulated_posture: crate::model::posture::PostureVector,
                friction_breakdown: std::collections::BTreeMap<String, usize>,
                pending_restart_required: bool,
                pending_signout_required: bool,
                simulated_control_ids: Vec<String>,
            }

            let report = SimulateReport {
                schema: 1,
                platform: host.platform.as_str().to_owned(),
                profile: simulation.profile.clone(),
                simulated_changes: simulation.simulated_changes,
                unautomated_drift: simulation.unautomated_drift,
                current_posture: simulation.current_posture.clone(),
                simulated_posture: simulation.simulated_posture.clone(),
                friction_breakdown: simulation.friction_breakdown.clone(),
                pending_restart_required: simulation.pending_restart_required,
                pending_signout_required: simulation.pending_signout_required,
                simulated_control_ids: simulation.simulated_control_ids.clone(),
            };

            match format {
                OutputFormat::Text => {
                    let field =
                        |name: &str| ui.paint(crate::ui::style::MUTED, &format!("{name:<20}"));
                    let _ = writeln!(out, "{}privr simulate", field("Command"));
                    let _ = writeln!(out, "{}simulation report (counterfactual)", field("Status"));
                    let _ = writeln!(out, "{}{}", field("Target Profile"), simulation.profile);
                    let _ = writeln!(
                        out,
                        "{}{}",
                        field("Simulated Changes"),
                        simulation.simulated_changes
                    );
                    if simulation.unautomated_drift > 0 {
                        let _ = writeln!(
                            out,
                            "{}{}",
                            field("Unautomated Drift"),
                            simulation.unautomated_drift
                        );
                    }
                    let _ = writeln!(out);

                    let _ = writeln!(
                        out,
                        "{}",
                        ui.paint(crate::ui::style::HEADING, "Posture Comparison")
                    );
                    let _ = writeln!(
                        out,
                        "  {:<26}  {:<16}  {:<16}",
                        "Dimension", "Current (c/d/c)", "Projected (c/d/c)"
                    );
                    for (dim, cur) in &simulation.current_posture.dimensions {
                        let sim = simulation
                            .simulated_posture
                            .dimensions
                            .get(dim)
                            .copied()
                            .unwrap_or_default();
                        let cur_str = format!("{}/{}/{}", cur.compliant, cur.drift, cur.concealed);
                        let sim_str = format!("{}/{}/{}", sim.compliant, sim.drift, sim.concealed);
                        let _ = writeln!(
                            out,
                            "  {:<26}  {:<16}  {:<16}",
                            dim.display_name(),
                            cur_str,
                            sim_str
                        );
                    }
                    let _ = writeln!(out, "\n  c/d/c = compliant / drift / could not tell");

                    if !simulation.friction_breakdown.is_empty() {
                        let _ = writeln!(
                            out,
                            "\n{}",
                            ui.paint(crate::ui::style::HEADING, "Friction Breakdown")
                        );
                        for (tier, count) in &simulation.friction_breakdown {
                            let _ = writeln!(out, "  {:<32} {}", tier, count);
                        }
                    }

                    if simulation.pending_restart_required || simulation.pending_signout_required {
                        let _ = writeln!(
                            out,
                            "\n{}",
                            ui.paint(crate::ui::style::HEADING, "Session Requirements")
                        );
                        if simulation.pending_restart_required {
                            let _ = writeln!(out, "  App or system restart required: yes");
                        }
                        if simulation.pending_signout_required {
                            let _ = writeln!(out, "  User sign-out required: yes");
                        }
                    }

                    if simulation.simulated_changes > 0 {
                        let _ = writeln!(
                            out,
                            "\nCounterfactual projection only (machine state unchanged). To apply: privr apply --profile {} --yes",
                            simulation.profile
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "\nNo candidate changes for simulation under current filters."
                        );
                    }
                }
                OutputFormat::Json => {
                    journal.write_report(out, &report);
                }
            }
            0
        }
        Command::Tidy {
            preview,
            files_only,
            settings_only,
            exclude,
            only,
            details,
            yes,
        } => {
            let interactive = !preview
                && format == OutputFormat::Text
                && !cli.no_input
                && std::io::stdin().is_terminal()
                && std::io::stdout().is_terminal();
            // An explicit --yes approves the reviewed selection anywhere.
            // --preview always wins, as it does for clean.
            let approve = interactive || (yes && !preview);
            let dir = if approve || cli.strict_journal {
                let Some(dir) = journal.require(err) else {
                    return 5;
                };
                approve.then_some(dir)
            } else {
                None
            };
            let options = crate::tidy::Options {
                files_only,
                settings_only,
                exclude,
                only,
                details,
                format,
                yes,
                undo: interactive,
            };
            match crate::tidy::run(options, dir, out, &ui) {
                Ok(code) => code,
                Err(stop) => {
                    let _ = writeln!(err, "privr: {}", stop.message);
                    stop.code
                }
            }
        }
        Command::Inspect { scope, root } => {
            let rendered = match (scope, root) {
                (crate::Inspection::Scratch, Some(root)) => {
                    let inventory = crate::platform::inventory::scratch::inspect(&root);
                    crate::report::render_scratch(&inventory, format, &ui, out)
                }
                (_, Some(_)) => {
                    let _ = writeln!(err, "privr: only 'privr inspect scratch' takes a root.");
                    return 2;
                }
                (scope, None) => {
                    let inventory = crate::platform::inventory::inspect(scope);
                    crate::report::render_inventory(&inventory, format, &ui, out)
                }
            };
            match rendered {
                Ok(()) => 0,
                Err(_) => 2,
            }
        }
        Command::Profiles { action } => handle_profiles(action, format, &ui, out, err),
        Command::Doctor => {
            let host = crate::platform::discover();
            let report = match journal {
                JournalAccess::Available(root) => crate::doctor::diagnose_with_storage(&host, root),
                JournalAccess::Unavailable(error) => {
                    crate::doctor::diagnose_with_unavailable_storage(&host, error)
                }
                JournalAccess::Unused => crate::doctor::diagnose(&host),
            };
            match format {
                OutputFormat::Text => {
                    let _ = write!(out, "{}", report.to_text(&ui));
                }
                OutputFormat::Json => {
                    journal.write_report(out, &report);
                }
            }
            if report.healthy { 0 } else { 3 }
        }
        Command::Mcp { allow_apply } => {
            let stdin = std::io::stdin();
            let reader = stdin.lock();
            crate::mcp::run_stdio(allow_apply, reader, out, err)
        }
        Command::Clean {
            details,
            quick,
            polite,
            preview,
            dry_run,
            yes,
            mut categories,
            controls,
            accept_risks,
            trim,
            elevate,
            elevated_output: _,
        } => {
            let Some(journal_dir) = journal.require(err) else {
                return 5;
            };
            if quick {
                categories.push("quick".to_owned());
            }
            let is_preview_mode = preview || dry_run;
            let mode = if polite {
                crate::model::residue::PurgeMode::Polite
            } else {
                crate::model::residue::PurgeMode::Aggressive
            };

            if let Err(msg) =
                crate::catalog::residue::validate_residue_selectors(&controls, &categories)
            {
                let _ = writeln!(err, "privr: {msg}");
                return 2;
            }

            let target_specs =
                crate::catalog::residue::select_residue_targets(mode, &controls, &categories);
            if target_specs.is_empty() && !trim {
                let _ = writeln!(err, "privr: no matching residue targets found.");
                return 2;
            }

            if let Err(reason) = crate::platform::validate_residue_roots(&target_specs) {
                let _ = writeln!(err, "privr: {reason}");
                return 5;
            }

            // A JSON consumer cannot answer a prompt, and prompt text would
            // corrupt the JSON stream, so JSON never asks.
            let is_interactive = !cli.no_input
                && format == OutputFormat::Text
                && std::io::stdin().is_terminal()
                && std::io::stdout().is_terminal();

            if !is_preview_mode {
                // Check for required risk acknowledgements before any non-preview
                // prompt or execution; read-only --preview stays available so the
                // operator can review risk labels, sync warnings, and UI handoff steps.
                for (spec, selected, _) in &target_specs {
                    if *selected && spec.requires_risk_ack && !accept_risks.contains(&spec.id) {
                        let _ = writeln!(
                            err,
                            "privr: target '{}' ({}) requires explicit acknowledgement via --accept-risk {}",
                            spec.id,
                            spec.risk.display_label(),
                            spec.id
                        );
                        return 2;
                    }
                }
            }

            if !is_preview_mode && !yes && !is_interactive {
                if polite || !categories.is_empty() || !controls.is_empty() || trim || elevate {
                    let _ = writeln!(
                        err,
                        "privr: no terminal for approval. Keep the same options, add --preview to review, then replace --preview with --yes to clean."
                    );
                } else {
                    let _ = writeln!(
                        err,
                        "privr: no terminal for approval; review with privr clean --preview, then run privr clean --yes"
                    );
                }
                return 2;
            }

            let ui = crate::ui::Ui::for_stdout(cli.color.into());

            let mut trim = trim;
            if is_preview_mode || !yes {
                let trim_status = if trim {
                    Some(crate::platform::check_volume_trim_support())
                } else {
                    None
                };
                let preview_elevated =
                    crate::platform::discover().elevated == crate::model::host::Fact::Known(true);
                // Filtered targets need a label only, never a filesystem walk.
                let mut progress = ui.spinner_for("Checking selected cleanup targets...", format);
                let preview_items =
                    crate::platform::inspect_residue_targets(&target_specs, |done, total, spec| {
                        progress.update_step(
                            format!("Scanning {done}/{total} | {}", spec.title),
                            crate::tidy::slow_hint(&spec.id),
                            Some((done, total)),
                        );
                    });

                progress.finish();
                if is_preview_mode {
                    match cli.format {
                        OutputFormat::Json => {
                            let report = crate::report::purge_preview_report(
                                mode,
                                &preview_items,
                                trim_status,
                            );
                            let json = serde_json::to_string_pretty(&report).unwrap_or_default();
                            let _ = writeln!(out, "{}", json);
                        }
                        OutputFormat::Text => {
                            let rendered = crate::report::render_cleanup_preview(
                                &ui,
                                mode,
                                &preview_items,
                                trim_status.as_ref(),
                                preview_elevated,
                                details,
                            );
                            let _ = write!(out, "{}", rendered);
                            let _ = writeln!(out, "Preview only. Nothing was deleted.");
                            if preview_items.iter().any(|item| {
                                item.selected
                                    && item.native_handoff.is_none()
                                    && (item.file_count > 0 || item.requires_elevation)
                            }) {
                                let _ = writeln!(
                                    out,
                                    "To clean, run the same command without --preview."
                                );
                            }
                        }
                    }
                    return 0;
                }

                // A skipped preview must never become a maintenance request.
                trim = trim_status.as_ref().is_some_and(|status| status.supported);
                // Interactive confirmation when !yes && is_interactive
                let render = |expanded| {
                    crate::report::render_cleanup_preview(
                        &ui,
                        mode,
                        &preview_items,
                        trim_status.as_ref(),
                        preview_elevated,
                        expanded,
                    )
                };
                if write!(out, "{}", render(details)).is_err() {
                    return 2;
                }

                let selected_count = preview_items.iter().filter(|i| i.selected).count();
                if !trim
                    && (selected_count == 0
                        || (quick
                            && preview_items
                                .iter()
                                .all(|item| item.file_count == 0 && item.size_bytes == 0)))
                {
                    let _ = writeln!(out, "No eligible files found. Nothing was deleted.");
                    return 0;
                }

                let prompt = if selected_count == 0 && trim {
                    "Request free space TRIM?"
                } else if trim {
                    "Permanently clean and issue hardware TRIM?"
                } else {
                    "Permanently clean these targets?"
                };
                if !confirm_cleanup(&mut std::io::stdin().lock(), out, prompt, details, || {
                    render(true)
                }) {
                    let _ = writeln!(out, "Cleaning cancelled.");
                    return 0;
                }
                let _ = writeln!(out);
            }

            let selected: Vec<_> = target_specs
                .into_iter()
                .filter_map(|(spec, selected, _)| selected.then_some(spec))
                .collect();
            let (handoff, automated): (Vec<_>, Vec<_>) = selected
                .into_iter()
                .partition(|spec| spec.is_native_handoff());
            let handoff_ids: Vec<String> = handoff.iter().map(|spec| spec.id.clone()).collect();
            let handoff_items: Vec<crate::model::residue::ResiduePurgeItem> = handoff
                .iter()
                .map(|spec| crate::model::residue::ResiduePurgeItem {
                    id: spec.id.clone(),
                    title: spec.title.clone(),
                    category: spec.category,
                    trade_off: spec.trade_off.clone(),
                    files_removed: 0,
                    bytes_reclaimed: 0,
                    files_retained: 0,
                    files_denied: 0,
                    error: None,
                    skipped_reason: Some(crate::model::residue::NATIVE_HANDOFF_SKIPPED.to_owned()),
                    risk: spec.risk,
                    sync_warning: spec.sync_warning.clone(),
                    native_handoff: spec.native_handoff.clone(),
                })
                .collect();
            if automated.is_empty() && !trim {
                if !handoff_items.is_empty() {
                    let report = crate::model::residue::PurgeReport {
                        schema: 1,
                        mode,
                        dry_run: false,
                        status: Some(crate::model::residue::CleanupStatus::HandoffRequired),
                        transaction_id: None,
                        journal_error: None,
                        total_files_affected: 0,
                        total_bytes_affected: 0,
                        items: handoff_items,
                        trim: None,
                        elevated_transaction_id: None,
                        not_run_requires_elevation: Vec::new(),
                        not_run_native_handoff: handoff_ids,
                    };
                    match cli.format {
                        OutputFormat::Json => {
                            let json = serde_json::to_string_pretty(&report).unwrap_or_default();
                            let _ = writeln!(out, "{}", json);
                        }
                        OutputFormat::Text => {
                            let rendered =
                                crate::report::render_purge_report(&ui, &report, None, details);
                            let _ = write!(out, "{}", rendered);
                        }
                    }
                    return 5;
                }
                match cli.format {
                    OutputFormat::Json => {
                        let report = crate::model::residue::PurgeReport {
                            schema: 1,
                            mode,
                            dry_run: false,
                            status: Some(crate::model::residue::CleanupStatus::Completed),
                            transaction_id: None,
                            journal_error: None,
                            total_files_affected: 0,
                            total_bytes_affected: 0,
                            items: Vec::new(),
                            trim: None,
                            elevated_transaction_id: None,
                            not_run_requires_elevation: Vec::new(),
                            not_run_native_handoff: Vec::new(),
                        };
                        let json = serde_json::to_string_pretty(&report).unwrap_or_default();
                        let _ = writeln!(out, "{}", json);
                    }
                    OutputFormat::Text => {
                        let _ = writeln!(out, "Nothing to clean in selected scope.");
                    }
                }
                return 0;
            }
            // Machine-scope targets run in one elevated child after the
            // user-scope targets, so a declined UAC prompt still leaves the
            // user-scope cleanup done and reported.
            let elevated =
                crate::platform::discover().elevated == crate::model::host::Fact::Known(true);
            let (machine, local): (Vec<_>, Vec<_>) = automated
                .into_iter()
                .partition(|spec| spec.requires_elevation && !elevated);
            let mut report = if local.is_empty() && !trim {
                empty_purge_report(mode)
            } else {
                let progress = ui.spinner_for("Preparing cleanup...", cli.format);
                match crate::cleanup::execute(mode, &local, trim, journal_dir, |snapshot| {
                    if progress.is_active()
                        && let Some(label) = cleanup_progress(snapshot, &local)
                    {
                        progress.update_step(label, None, Some(cleanup_fraction(snapshot)));
                    }
                }) {
                    Ok(report) => report,
                    Err(reason) => {
                        let _ = writeln!(err, "privr: {reason}");
                        return 5;
                    }
                }
            };

            if !machine.is_empty() {
                let ids: Vec<String> = machine.iter().map(|spec| spec.id.clone()).collect();
                if report.status != Some(crate::model::residue::CleanupStatus::Completed) {
                    // A stopped or failed user phase must not start more cleanup.
                    report.not_run_requires_elevation = ids;
                } else if elevate || is_interactive {
                    let mut progress =
                        ui.spinner_for("Waiting for administrator approval...", cli.format);
                    let result = run_elevated_clean(mode, &ids, &progress);
                    progress.finish();
                    match result {
                        Ok(child) => merge_purge_reports(&mut report, child),
                        Err(ElevatedCleanError::Declined) => {
                            report.not_run_requires_elevation = ids;
                        }
                        Err(ElevatedCleanError::Failed(reason)) => {
                            let _ = writeln!(err, "privr: system cleanup did not run: {reason}");
                            report.not_run_requires_elevation = ids;

                            report.status = Some(crate::model::residue::CleanupStatus::Failed);
                        }
                    }
                } else {
                    report.not_run_requires_elevation = ids;
                }
            }
            if !handoff_items.is_empty() {
                report.items.extend(handoff_items);
                report.not_run_native_handoff.extend(handoff_ids);
            }
            let exit_code = match report.status {
                Some(crate::model::residue::CleanupStatus::Completed) => 0,
                Some(crate::model::residue::CleanupStatus::HandoffRequired) => 5,
                _ => 4,
            };

            match cli.format {
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&report).unwrap_or_default();
                    let _ = writeln!(out, "{}", json);
                }
                OutputFormat::Text => {
                    let rendered = crate::report::render_purge_report(
                        &ui,
                        &report,
                        report.transaction_id.as_deref(),
                        details,
                    );
                    let _ = write!(out, "{}", rendered);
                }
            }

            exit_code
        }
    }
}

fn profile_description(profile: crate::model::profile::Profile) -> &'static str {
    use crate::model::profile::Profile;
    match profile {
        Profile::Baseline => {
            "Disable passive optional collection while retaining features and security protections."
        }
        Profile::Strict => {
            "Default. Add controls with disclosed functionality tradeoffs to refuse optional telemetry."
        }
        Profile::Restrictive => "Add controls with substantial convenience or functionality cost.",
    }
}

fn handle_profiles(
    action: crate::cli::ProfileAction,
    format: OutputFormat,
    ui: &crate::ui::Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    use crate::cli::ProfileAction;
    use crate::model::profile::Profile;

    match action {
        ProfileAction::List => {
            let controls = crate::catalog::all();
            let profiles = [Profile::Baseline, Profile::Strict, Profile::Restrictive];
            match format {
                OutputFormat::Text => {
                    let _ = writeln!(
                        out,
                        "{}",
                        ui.paint(crate::ui::style::HEADING, "Built-in privacy profiles")
                    );
                    let _ = writeln!(out);
                    for profile in profiles {
                        let count = controls
                            .iter()
                            .filter(|c| c.spec.min_profile <= profile)
                            .count();
                        let marker = if profile == Profile::Strict {
                            " (default)"
                        } else {
                            ""
                        };
                        let _ = writeln!(
                            out,
                            "  {:12} {:>2} controls{}",
                            profile.as_str(),
                            count,
                            marker
                        );
                        let _ = writeln!(out, "    {}", profile_description(profile));
                    }
                    let _ = writeln!(
                        out,
                        "\nInspect one profile with 'privr profiles show <name>' or check a local policy with 'privr profiles validate <path>'."
                    );
                }
                OutputFormat::Json => {
                    let items: Vec<_> = profiles
                        .iter()
                        .map(|&profile| {
                            let count = controls
                                .iter()
                                .filter(|c| c.spec.min_profile <= profile)
                                .count();
                            serde_json::json!({
                                "name": profile.as_str(),
                                "default": profile == Profile::Strict,
                                "description": profile_description(profile),
                                "controls": count,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "schema": 1,
                        "default": Profile::Strict.as_str(),
                        "profiles": items,
                    });
                    if serde_json::to_writer_pretty(&mut *out, &payload).is_ok() {
                        let _ = writeln!(out);
                    }
                }
            }
            0
        }
        ProfileAction::Show { name } => {
            let profile = match Profile::parse(&name) {
                Ok(profile) => profile,
                Err(message) => {
                    let _ = writeln!(err, "privr: {message}");
                    return 2;
                }
            };
            let controls: Vec<_> = crate::catalog::all()
                .into_iter()
                .filter(|c| c.spec.min_profile <= profile)
                .collect();
            match format {
                OutputFormat::Text => {
                    let _ = writeln!(
                        out,
                        "{} ({} controls)",
                        ui.paint(
                            crate::ui::style::HEADING,
                            &format!("Profile: {}", profile.as_str())
                        ),
                        controls.len()
                    );
                    let _ = writeln!(out, "{}\n", profile_description(profile));
                    let mut current_section = "";
                    for c in &controls {
                        if c.spec.section != current_section {
                            if !current_section.is_empty() {
                                let _ = writeln!(out);
                            }
                            current_section = &c.spec.section;
                            let _ = writeln!(
                                out,
                                "{}",
                                ui.paint(crate::ui::style::HEADING, current_section)
                            );
                        }
                        let remediation = match c.spec.remediation {
                            crate::model::outcome::Remediation::Automatic => "automatic",
                            crate::model::outcome::Remediation::Guided => "guided",
                            crate::model::outcome::Remediation::AuditOnly => "audit_only",
                            crate::model::outcome::Remediation::None => "none",
                        };
                        let _ = writeln!(
                            out,
                            "  {}  (desired: {}, {}, {})",
                            c.spec.id,
                            c.spec.desired.0,
                            c.spec.friction.as_str(),
                            remediation
                        );
                    }
                }
                OutputFormat::Json => {
                    let items: Vec<_> = controls
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "id": c.spec.id,
                                "title": c.title,
                                "section": c.spec.section,
                                "desired": c.spec.desired.0,
                                "friction": c.spec.friction.as_str(),
                                "remediation": c.spec.remediation,
                                "min_profile": c.spec.min_profile.as_str(),
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "schema": 1,
                        "profile": profile.as_str(),
                        "description": profile_description(profile),
                        "controls": items,
                    });
                    if serde_json::to_writer_pretty(&mut *out, &payload).is_ok() {
                        let _ = writeln!(out);
                    }
                }
            }
            0
        }
        ProfileAction::Validate { path } => match crate::policy::CustomPolicy::from_file(&path) {
            Ok(policy) => {
                let today = crate::report::format_rfc3339_utc(std::time::SystemTime::now());
                let today_date = today.split('T').next().unwrap_or("");
                let expired = policy
                    .exceptions
                    .iter()
                    .filter(|ex| ex.is_expired(today_date))
                    .count();
                match format {
                    OutputFormat::Text => {
                        let _ = writeln!(
                            out,
                            "Valid policy (schema {}, extends {}, {} {}, {} {}, {} expired).",
                            policy.schema,
                            policy.extends.as_str(),
                            policy.controls.len(),
                            crate::report::count_label(
                                policy.controls.len(),
                                "override",
                                "overrides"
                            ),
                            policy.exceptions.len(),
                            crate::report::count_label(
                                policy.exceptions.len(),
                                "exception",
                                "exceptions"
                            ),
                            expired
                        );
                    }
                    OutputFormat::Json => {
                        let payload = serde_json::json!({
                            "schema": 1,
                            "valid": true,
                            "policy_schema": policy.schema,
                            "extends": policy.extends.as_str(),
                            "overrides": policy.controls.len(),
                            "exceptions": policy.exceptions.len(),
                            "expired_exceptions": expired,
                        });
                        if serde_json::to_writer_pretty(&mut *out, &payload).is_ok() {
                            let _ = writeln!(out);
                        }
                    }
                }
                0
            }
            Err(error) => {
                match format {
                    OutputFormat::Text => {
                        let _ = writeln!(err, "privr: invalid policy: {error}");
                    }
                    OutputFormat::Json => {
                        let payload = serde_json::json!({
                            "schema": 1,
                            "valid": false,
                            "error": error,
                        });
                        if serde_json::to_writer_pretty(&mut *out, &payload).is_ok() {
                            let _ = writeln!(out);
                        }
                    }
                }
                2
            }
        },
    }
}

fn empty_purge_report(
    mode: crate::model::residue::PurgeMode,
) -> crate::model::residue::PurgeReport {
    crate::model::residue::PurgeReport {
        schema: 1,
        mode,
        dry_run: false,
        status: Some(crate::model::residue::CleanupStatus::Completed),
        transaction_id: None,
        journal_error: None,
        total_files_affected: 0,
        total_bytes_affected: 0,
        items: Vec::new(),
        trim: None,
        elevated_transaction_id: None,
        not_run_requires_elevation: Vec::new(),
        not_run_native_handoff: Vec::new(),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ElevatedCleanError {
    Declined,
    Failed(String),
}

/// Fixed argument list for the elevated child: exact compiled target IDs only.
fn elevated_clean_args(mode: crate::model::residue::PurgeMode, ids: &[String]) -> Vec<String> {
    let mut args: Vec<String> = [
        "--no-input",
        "--format",
        "json",
        "--color",
        "never",
        "clean",
        "--yes",
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    if mode == crate::model::residue::PurgeMode::Polite {
        args.push("--polite".to_owned());
    }
    for id in ids {
        args.push("--control".to_owned());
        args.push(id.clone());
    }
    args
}

pub(crate) fn cleanup_progress(
    snapshot: &crate::model::residue::CleanupJournal,
    targets: &[crate::model::residue::ResidueSpec],
) -> Option<String> {
    use crate::model::residue::CleanupStatus;
    if snapshot.trim == Some(CleanupStatus::Running) {
        return Some("Requesting hardware TRIM...".to_owned());
    }
    let current = snapshot
        .targets
        .iter()
        .find(|t| t.status == CleanupStatus::Running)?;
    let title = &targets.iter().find(|t| t.id == current.id)?.title;
    let (finished, total) = cleanup_fraction(snapshot);
    Some(format!("Cleaning {}/{total} | {title}", finished + 1))
}

/// Targets that finished, in any state, out of all targets in the run. Real
/// counts only: no byte or time estimate is turned into a percentage.
pub(crate) fn cleanup_fraction(snapshot: &crate::model::residue::CleanupJournal) -> (usize, usize) {
    use crate::model::residue::CleanupStatus;
    let finished = snapshot
        .targets
        .iter()
        .filter(|t| !matches!(t.status, CleanupStatus::Pending | CleanupStatus::Running))
        .count();
    (finished, snapshot.targets.len())
}

fn run_elevated_clean(
    mode: crate::model::residue::PurgeMode,
    ids: &[String],
    progress: &crate::ui::progress::Spinner,
) -> Result<crate::model::residue::PurgeReport, ElevatedCleanError> {
    let args = elevated_clean_args(mode, ids);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let temp_file = crate::platform::elevation::prepare_elevated_output_path("privr-clean")
        .map_err(|e| {
            ElevatedCleanError::Failed(format!("cannot prepare the elevated output location ({e})"))
        })?;
    let result = if progress.is_active() {
        // The child creates its exclusive output file only after elevation.
        // Its presence changes the label only. Authority and the final verdict
        // still come from the elevation adapter and the child's report.
        std::thread::scope(|scope| {
            let child =
                scope.spawn(|| crate::platform::elevation::run_elevated(&args, Some(&temp_file)));
            while !child.is_finished() {
                if std::fs::symlink_metadata(&temp_file).is_ok_and(|m| m.is_file()) {
                    progress.update("System cleanup started. Waiting for Windows...".to_owned());
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            child.join().expect("elevation worker")
        })
    } else {
        crate::platform::elevation::run_elevated(&args, Some(&temp_file))
    };
    let _ = std::fs::remove_file(&temp_file);
    match result {
        crate::platform::elevation::ElevationResult::Success { exit_code, output } => {
            parse_elevated_clean_output(exit_code, &output)
        }
        crate::platform::elevation::ElevationResult::Cancelled => Err(ElevatedCleanError::Declined),
        crate::platform::elevation::ElevationResult::Failed(reason) => {
            Err(ElevatedCleanError::Failed(reason))
        }
    }
}

/// Accept only an executed (non-preview) report from the elevated child.
fn parse_elevated_clean_output(
    exit_code: i32,
    output: &str,
) -> Result<crate::model::residue::PurgeReport, ElevatedCleanError> {
    match serde_json::from_str::<crate::model::residue::PurgeReport>(output.trim()) {
        Ok(report) if !report.dry_run && report.status.is_some() => Ok(report),
        _ => Err(ElevatedCleanError::Failed(format!(
            "the elevated session returned no cleanup report (exit {exit_code})"
        ))),
    }
}

/// Fold the elevated child's results into the parent report. Any child status
/// other than completed makes the combined run not completed.
fn merge_purge_reports(
    report: &mut crate::model::residue::PurgeReport,
    child: crate::model::residue::PurgeReport,
) {
    use crate::model::residue::CleanupStatus;
    report.total_files_affected += child.total_files_affected;
    report.total_bytes_affected += child.total_bytes_affected;
    report.items.extend(child.items);
    if report.status == Some(CleanupStatus::Completed) || report.status.is_none() {
        report.status = child.status;
    }
    if report.journal_error.is_none() {
        report.journal_error = child.journal_error;
    }
    report.elevated_transaction_id = child.transaction_id;
    report
        .not_run_requires_elevation
        .extend(child.not_run_requires_elevation);
    report
        .not_run_native_handoff
        .extend(child.not_run_native_handoff);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_clean_child_gets_fixed_arguments_and_exact_ids() {
        let args = elevated_clean_args(
            crate::model::residue::PurgeMode::Aggressive,
            &["windows.system.temp".to_owned()],
        );
        assert_eq!(
            args,
            [
                "--no-input",
                "--format",
                "json",
                "--color",
                "never",
                "clean",
                "--yes",
                "--control",
                "windows.system.temp"
            ]
        );
        let polite =
            elevated_clean_args(crate::model::residue::PurgeMode::Polite, &["a".to_owned()]);
        assert!(polite.contains(&"--polite".to_owned()));
    }

    #[test]
    fn elevated_clean_output_must_be_an_executed_report() {
        // A preview or garbage from the child must never count as cleaned.
        let mut preview = empty_purge_report(crate::model::residue::PurgeMode::Aggressive);
        preview.dry_run = true;
        let preview = serde_json::to_string(&preview).unwrap();
        assert!(parse_elevated_clean_output(0, &preview).is_err());
        assert!(parse_elevated_clean_output(0, "").is_err());
        assert!(parse_elevated_clean_output(0, "not json").is_err());
        let ran = serde_json::to_string(&empty_purge_report(
            crate::model::residue::PurgeMode::Aggressive,
        ))
        .unwrap();
        assert!(parse_elevated_clean_output(0, &ran).is_ok());
    }

    #[test]
    fn merged_report_is_not_completed_when_the_elevated_child_failed() {
        use crate::model::residue::CleanupStatus;
        let mut parent = empty_purge_report(crate::model::residue::PurgeMode::Aggressive);
        parent.total_bytes_affected = 10;
        parent.transaction_id = Some("parent".to_owned());
        let mut child = empty_purge_report(crate::model::residue::PurgeMode::Aggressive);
        child.status = Some(CleanupStatus::Failed);
        child.total_bytes_affected = 5;
        child.transaction_id = Some("child".to_owned());
        merge_purge_reports(&mut parent, child);
        assert_eq!(parent.status, Some(CleanupStatus::Failed));
        assert_eq!(parent.total_bytes_affected, 15);
        assert_eq!(parent.transaction_id.as_deref(), Some("parent"));
        assert_eq!(parent.elevated_transaction_id.as_deref(), Some("child"));

        // A failed parent stays failed even when the child completed.
        let mut failed = empty_purge_report(crate::model::residue::PurgeMode::Aggressive);
        failed.status = Some(CleanupStatus::Failed);
        merge_purge_reports(
            &mut failed,
            empty_purge_report(crate::model::residue::PurgeMode::Aggressive),
        );
        assert_eq!(failed.status, Some(CleanupStatus::Failed));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_analytics_cli_keeps_the_selected_scope_unknown() {
        use clap::Parser;
        let host = crate::model::host::HostFacts::unknown(crate::model::host::Platform::Macos);
        let context = crate::catalog::Context { host: &host };
        for format in ["text", "json"] {
            let cli = Cli::try_parse_from([
                "privr",
                "--color",
                "never",
                "--format",
                format,
                "check",
                "--control",
                "macos.analytics.share-mac",
                "--all",
            ])
            .unwrap();
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run_with_check_context(
                    cli,
                    &mut out,
                    &mut err,
                    std::path::Path::new("unused-read-only-check"),
                    Some(&context),
                ),
                3,
            );
            assert!(err.is_empty());
            if format == "json" {
                let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
                assert_eq!(report["complete"], false);
                assert_eq!(report["summary"]["unknown"], 1);
                assert_eq!(report["summary"]["pass"], 0);
                assert_eq!(report["results"][0]["management_source"], "unknown");
            } else {
                let text = String::from_utf8(out).unwrap();
                assert!(text.contains("unverified"));
                assert!(
                    !text.contains("All evaluated controls in the selected scope match policy")
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue18_cli_file_only_storage_is_incomplete() {
        use crate::platform::linux::systemd::ConfigurationFamily;
        use clap::Parser;
        for (family, selector, bytes) in [
            (
                ConfigurationFamily::Coredump,
                "systemd.coredump",
                b"[Coredump]\nStorage=none\n".as_slice(),
            ),
            (
                ConfigurationFamily::Journald,
                "systemd.journald",
                b"[Journal]\nStorage=volatile\n".as_slice(),
            ),
        ] {
            let host = crate::test_context::host("arch", "hyprland");
            let reader = crate::test_context::configuration_reader(family, bytes);
            let context = crate::test_context::context(&host, &reader);
            for format in ["text", "json"] {
                let cli = Cli::try_parse_from([
                    "privr",
                    "--color",
                    "never",
                    "--format",
                    format,
                    "check",
                    "--control",
                    selector,
                    "--all",
                ])
                .unwrap();
                let mut out = Vec::new();
                let mut err = Vec::new();
                assert_eq!(
                    run_with_check_context(
                        cli,
                        &mut out,
                        &mut err,
                        std::path::Path::new("unused-read-only-check"),
                        Some(&context)
                    ),
                    3
                );
                assert!(err.is_empty());
                if format == "json" {
                    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(value["complete"], false);
                    assert_eq!(value["summary"]["unknown"], 1);
                    assert!(
                        value["results"][0]["note"]
                            .as_str()
                            .unwrap()
                            .contains("Loaded storage is unverified")
                    );
                } else {
                    let text = String::from_utf8(out).unwrap();
                    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
                    assert!(text.contains("Configured intent"));
                    assert!(text.contains("Loaded storage is unverified"));
                    assert!(text.contains(if family == ConfigurationFamily::Coredump {
                        "temporary writes"
                    } else {
                        "existing history"
                    }));
                    assert!(!text.contains("Machine is compliant"));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_cli_default_and_aliases_use_compiled_unevaluated_scope() {
        use clap::Parser;
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        for command in [
            None,
            Some("check"),
            Some("status"),
            Some("audit"),
            Some("scan"),
        ] {
            for format in ["json", "text"] {
                let mut argv = vec![
                    "privr",
                    "--no-input",
                    "--color",
                    "never",
                    "--format",
                    format,
                ];
                if let Some(command) = command {
                    argv.push(command);
                }
                let cli = Cli::try_parse_from(argv).unwrap();
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = run_with_check_context(
                    cli,
                    &mut out,
                    &mut err,
                    std::path::Path::new("unused-read-only-check"),
                    Some(&context),
                );
                assert_eq!(code, 3, "{command:?}/{format}");
                assert!(err.is_empty());
                if format == "json" {
                    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(value["complete"], false);
                    // The default profile is strict: only restrictive is unselected.
                    assert_eq!(value["summary"]["not_selected"], 1);
                    assert_eq!(value["summary"]["unknown"], 7);
                    assert_eq!(value["summary"]["not_applicable"], 9);
                } else {
                    let text = String::from_utf8(out).unwrap();
                    assert!(text.contains("No controls were evaluated"));
                    assert!(text.contains("privr list"));
                    assert!(matches!(
                        Cli::try_parse_from(["privr", "list"]).unwrap().command,
                        Some(Command::List { .. })
                    ));
                    assert!(!text.contains("Machine is compliant"));
                }
            }
        }
        // Strict selects controls that read evidence; with none recorded they
        // stay unknown, never pass. The baseline scope from issue 19 selects
        // nothing on this host and must not read anything at all.
        assert!(!reader.requested().is_empty());
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        for format in ["json", "text"] {
            let cli = Cli::try_parse_from([
                "privr",
                "--color",
                "never",
                "--format",
                format,
                "check",
                "--profile",
                "baseline",
            ])
            .unwrap();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_check_context(
                cli,
                &mut out,
                &mut err,
                std::path::Path::new("unused-read-only-check"),
                Some(&context),
            );
            assert_eq!(code, 3, "baseline/{format}");
            assert!(err.is_empty());
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains("Machine is compliant"));
            if format == "json" {
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(value["complete"], false);
                assert_eq!(value["summary"]["pass"], 0);
            }
        }
        assert!(reader.requested().is_empty());
        assert!(reader.requested_configurations().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_cli_selected_pass_drift_and_visibility_loss_keep_real_exit_codes() {
        use clap::Parser;
        let cases = [
            (Some(crate::test_context::fstrim_enabled()), 0),
            (Some(crate::test_context::fstrim_disabled()), 1),
            (None, 3),
        ];
        for (entries, expected) in cases {
            let host = crate::test_context::host("arch", "hyprland");
            let reader = crate::test_context::reader(entries.unwrap_or_default());
            let context = crate::test_context::context(&host, &reader);
            for format in ["json", "text"] {
                let cli = Cli::try_parse_from([
                    "privr",
                    "--color",
                    "never",
                    "--format",
                    format,
                    "check",
                    "--control",
                    "systemd.fstrim",
                    "--section",
                    "SYS",
                    "--all",
                ])
                .unwrap();
                let mut out = Vec::new();
                let mut err = Vec::new();
                assert_eq!(
                    run_with_check_context(
                        cli,
                        &mut out,
                        &mut err,
                        std::path::Path::new("unused-read-only-check"),
                        Some(&context)
                    ),
                    expected,
                    "{format} exit"
                );
                assert!(err.is_empty());
                if format == "json" {
                    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(value["complete"], expected != 3);
                    assert_eq!(value["results"].as_array().unwrap().len(), 1);
                    assert_eq!(value["carried"], 17);
                }
            }
        }
    }

    /// Collapse whitespace so assertions are not coupled to column padding.
    fn flatten(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn run_for_test(command: Option<Command>) -> (i32, String, String) {
        assert!(
            !matches!(
                command,
                Some(Command::Apply {
                    dry_run: false,
                    yes: true,
                    ..
                })
            ),
            "unit tests must not apply live controls"
        );
        let directory = crate::journal::TestDirectory::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: true,
                strict_journal: false,
                command,
            },
            &mut stdout,
            &mut stderr,
            &directory.0,
        );
        (
            code,
            String::from_utf8(stdout).expect("stdout is UTF-8"),
            String::from_utf8(stderr).expect("stderr is UTF-8"),
        )
    }

    #[test]
    fn the_default_command_checks_this_machine() {
        let (code, stdout, stderr) = run_for_test(None);

        assert!(stderr.is_empty());
        assert!(flatten(&stdout).contains("Profile strict"));
        // 0 clean, 1 drift, 3 incomplete. Anything else means the report did
        // not decide, which it always must.
        assert!(matches!(code, 0 | 1 | 3), "unexpected exit code {code}");
    }

    #[test]
    fn a_custom_policy_file_fails_closed_rather_than_substituting_a_profile() {
        // Silently evaluating the built-in profile would answer a question the
        // operator did not ask, and report it as though they had.
        let (code, stdout, stderr) = run_for_test(Some(Command::Check {
            topic: None,
            details: false,
            profile: None,
            policy: Some("laptop.toml".into()),
            workload: None,
            controls: Vec::new(),
            sections: Vec::new(),
            all: false,
            compare: None,
            save_baseline: None,
            capture: None,
            since_baseline: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("failed to read policy file"));
    }

    #[test]
    fn apply_requires_explicit_consent() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Apply {
            profile: Some(Profile::Baseline),
            workload: None,
            max_friction: None,
            policy: None,
            dry_run: false,
            yes: false,
            interactive_sections: false,
            accept_risk: Vec::new(),
            force: false,
            controls: Vec::new(),
            sections: Vec::new(),
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("no terminal for approval"));
        assert!(stderr.contains("privr apply --yes"));
    }

    #[test]
    fn plan_is_safe_and_reports_planned_changes() {
        let control_id = if cfg!(windows) {
            "windows.advertising.id"
        } else if cfg!(target_os = "macos") {
            "macos.analytics.share-mac"
        } else {
            "debian.popularity-contest.participation"
        };
        let (code, stdout, _) = run_for_test(Some(Command::Plan {
            profile: Some(Profile::Baseline),
            workload: None,
            max_friction: None,
            policy: None,
            controls: vec![control_id.to_owned()],
            sections: Vec::new(),
        }));
        assert_eq!(code, 0);
        assert!(stdout.contains("Profile"));
        assert!(stdout.contains("Planned changes"));
    }

    #[test]
    fn apply_dry_run_aliases_plan() {
        let (code, stdout, _) = run_for_test(Some(Command::Apply {
            profile: Some(Profile::Baseline),
            workload: None,
            max_friction: None,
            policy: None,
            dry_run: true,
            yes: false,
            interactive_sections: false,
            accept_risk: Vec::new(),
            force: false,
            controls: Vec::new(),
            sections: Vec::new(),
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 0);
        assert!(stdout.contains("Profile"));
        assert!(stdout.contains("Planned changes"));
    }

    #[test]
    fn json_output_is_machine_readable() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: false,
                strict_journal: false,
                command: Some(Command::Doctor),
            },
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let stdout = String::from_utf8(stdout).expect("stdout is UTF-8");
        let value: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(value["schema"], 1);
        assert_eq!(value["healthy"], true);
    }

    #[test]
    fn explaining_an_unknown_identifier_fails_with_guidance() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
            id: Some("missing.check".to_owned()),
        }));
        // A usage error, not an incomplete report: the machine was never asked.
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("missing.check"));
        assert!(stderr.contains("privr list"), "no next step offered");
    }

    #[test]
    fn explain_without_arguments_lists_topics_and_result_words() {
        for id in [None, Some("overview".to_owned())] {
            let (code, stdout, stderr) = run_for_test(Some(Command::Explain { id }));
            assert_eq!(code, 0, "stderr: {stderr}");
            for topic in ["privacy", "residue", "shell", "storage", "posture"] {
                assert!(stdout.contains(&format!("explain {topic}")), "{topic}");
            }
            for word in ["pass", "drift", "review", "unknown"] {
                assert!(stdout.contains(&format!("\n  {word} ")), "{word}");
            }
            assert!(stdout.contains("never counted as passing"));
            assert!(stdout.lines().count() <= 24, "more than one screen");
        }
    }

    #[test]
    fn explain_posture_renders_scoring_model() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
            id: Some("posture".to_owned()),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("privr Posture Model & Critical Controls"));
        assert!(stdout.contains("1. How Posture Is Calculated"));
        assert!(stdout.contains("2. Five Orthogonal Posture Dimensions"));
        assert!(stdout.contains("4. Compiled Controls For This Platform"));
    }

    #[test]
    fn explain_topic_keywords_render_scoring_model() {
        for topic in ["score", "posture", "critical"] {
            let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
                id: Some(topic.to_owned()),
            }));
            assert_eq!(code, 0, "topic {topic} failed with stderr: {stderr}");
            assert!(stdout.contains("privr Posture Model & Critical Controls"));
        }
    }

    #[test]
    fn explain_known_identifier_succeeds() {
        let control_id = if cfg!(windows) {
            "windows.advertising.id"
        } else if cfg!(target_os = "macos") {
            "macos.analytics.share-mac"
        } else {
            "debian.popularity-contest.participation"
        };
        let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
            id: Some(control_id.to_owned()),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("Why it matters"));
        assert!(stdout.contains("Evidence"));
    }

    #[test]
    fn explain_known_residue_target_succeeds_and_near_miss_suggests_it() {
        let target_id = if cfg!(windows) {
            "windows.residue.temp"
        } else if cfg!(target_os = "macos") {
            "browser.residue.safari-cache"
        } else {
            "linux.residue.thumbnails"
        };
        let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
            id: Some(target_id.to_owned()),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stderr.is_empty());
        assert!(stdout.contains(target_id));
        assert!(stdout.contains("cleanup target"));
        assert!(stdout.contains("What it cleans"));
        assert!(stdout.contains("What it costs"));
        assert!(stdout.contains(&format!("privr clean --preview --control {target_id}")));

        let near_miss = &target_id[..target_id.len() - 2];
        let (code, stdout, stderr) = run_for_test(Some(Command::Explain {
            id: Some(near_miss.to_owned()),
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains(target_id), "stderr: {stderr}");
        assert!(stderr.contains("privr explain residue"), "stderr: {stderr}");
        assert!(stderr.contains("privr clean --preview"), "stderr: {stderr}");
    }

    #[test]
    fn check_rejects_residue_target_id_without_suggesting_residue_targets() {
        let target_id = if cfg!(windows) {
            "windows.residue.temp"
        } else if cfg!(target_os = "macos") {
            "browser.residue.safari-cache"
        } else {
            "linux.residue.thumbnails"
        };
        let (code, stdout, stderr) = run_for_test(Some(Command::Check {
            topic: None,
            details: false,
            profile: Some(Profile::Baseline),
            policy: None,
            workload: None,
            controls: vec![target_id.to_owned()],
            sections: Vec::new(),
            all: false,
            compare: None,
            save_baseline: None,
            capture: None,
            since_baseline: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("no control matching"), "stderr: {stderr}");
        // Must never suggest cleanup targets in posture control validation.
        let suggestion_block = stderr.split("Did you mean:").nth(1).unwrap_or("");
        for spec in crate::catalog::residue::compiled_residue_targets() {
            assert!(
                !suggestion_block.contains(&spec.id),
                "check suggested cleanup target '{}' in: {stderr}",
                spec.id
            );
        }
    }

    #[test]
    fn clean_no_input_without_yes_fails_closed_with_exit_two_and_writes_no_journal() {
        let directory = crate::journal::TestDirectory::new();
        for format in [OutputFormat::Text, OutputFormat::Json] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_journal_dir(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format,
                    no_input: true,
                    strict_journal: false,
                    command: Some(Command::Clean {
                        details: false,
                        quick: false,
                        polite: false,
                        preview: false,
                        dry_run: false,
                        yes: false,
                        categories: Vec::new(),
                        controls: Vec::new(),
                        accept_risks: Vec::new(),
                        trim: false,
                        elevate: false,
                        elevated_output: None,
                    }),
                },
                &mut out,
                &mut err,
                &directory.0,
            );
            assert_eq!(code, 2);
            assert!(out.is_empty(), "expected empty stdout for {format:?}");
            assert_eq!(
                String::from_utf8_lossy(&err),
                "privr: no terminal for approval; review with privr clean --preview, then run privr clean --yes\n"
            );
        }
        assert!(
            crate::journal::list_transactions_in(&directory.0).is_empty(),
            "failed approval must not write any transaction journal"
        );
    }

    #[test]
    fn check_renders_a_report_header() {
        let (_, stdout, _) = run_for_test(Some(Command::Check {
            topic: None,
            details: false,
            profile: Some(Profile::Baseline),
            policy: None,
            workload: None,
            controls: Vec::new(),
            sections: Vec::new(),
            all: true,
            compare: None,
            save_baseline: None,
            capture: None,
            since_baseline: None,
        }));
        let flat = flatten(&stdout);
        assert!(flat.contains("Profile baseline"));
        assert!(flat.contains("Platform"));
        assert!(flat.contains("Coverage"));
    }

    #[test]
    fn confirmed_dry_run_previews_without_applying() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Apply {
            profile: Some(Profile::Baseline),
            workload: None,
            max_friction: None,
            policy: None,
            dry_run: true,
            yes: true,
            interactive_sections: false,
            accept_risk: Vec::new(),
            force: false,
            controls: Vec::new(),
            sections: Vec::new(),
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("Planned changes"));
    }

    #[test]
    fn rollback_requires_confirmation() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Rollback {
            transaction_id: Some("tx-123".to_owned()),
            sections: Vec::new(),
            yes: false,
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("no terminal for approval"));
        assert!(stderr.contains("privr rollback tx-123 --yes"));
    }

    #[test]
    fn rollback_reports_missing_transaction_honestly() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Rollback {
            transaction_id: Some("tx-nonexistent-999".to_owned()),
            sections: Vec::new(),
            yes: true,
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("no transaction record found with ID 'tx-nonexistent-999'"));
    }

    #[test]
    fn rollback_rejects_invalid_transaction_id() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Rollback {
            transaction_id: Some("../escaped".to_owned()),
            sections: Vec::new(),
            yes: true,
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("invalid transaction identifier '../escaped'"));
    }

    #[test]
    fn list_emits_the_capability_manifest_as_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: false,
                strict_journal: false,
                command: Some(Command::List {
                    platform: None,
                    query: None,
                }),
            },
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let stdout = String::from_utf8(stdout).expect("stdout is UTF-8");
        let value: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(
            value["platform"],
            crate::model::host::Platform::current().as_str()
        );
        assert!(value["total"].is_number());
        assert!(value["entries"].is_array());
    }

    #[test]
    fn listing_another_platform_is_refused_rather_than_answered_locally() {
        // A build carries only the platform it was compiled for. Answering with
        // the local catalogue would be a wrong answer to the question asked.
        let other = if cfg!(windows) {
            Platform::Linux
        } else {
            Platform::Windows
        };
        let (code, stdout, stderr) = run_for_test(Some(Command::List {
            platform: Some(other),
            query: None,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("carries only"));
    }

    #[test]
    fn platform_and_profile_names_are_stable() {
        assert_eq!(Profile::Baseline.as_str(), "baseline");
        assert_eq!(Profile::Strict.as_str(), "strict");
        assert_eq!(Profile::Restrictive.as_str(), "restrictive");
        assert_eq!(Profile::default(), Profile::Strict);
        assert_eq!(Platform::Auto.as_str(), "auto");
        assert_eq!(Platform::Windows.as_str(), "windows");
        assert_eq!(Platform::Macos.as_str(), "macos");
        assert_eq!(Platform::Linux.as_str(), "linux");
        assert_eq!(Platform::All.as_str(), "all");
    }

    #[test]
    fn plan_reports_planned_or_unautomated_drift() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Plan {
            profile: Some(Profile::Baseline),
            workload: None,
            max_friction: None,
            policy: None,
            controls: Vec::new(),
            sections: Vec::new(),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("Planned changes:"));
    }

    #[test]
    fn recommend_command_renders_text_and_json() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Recommend {
            workload: WorkloadPersona::Developer,
            max_friction: Some(FrictionTier::Tier1Cosmetic),
            dimension: None,
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("privr recommend"));
        assert!(stdout.contains("Workload"));
        assert!(stdout.contains("developer"));
        assert!(stdout.contains("full compiled catalogue across profiles"));
        assert!(
            stdout
                .contains("Unknown, unchecked, and filtered controls do not establish compliance")
        );
        assert!(!stdout.contains("machine matches target posture"));

        // JSON format test
        let mut out = Vec::new();
        let mut err = Vec::new();
        let json_code = run(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: false,
                strict_journal: false,
                command: Some(Command::Recommend {
                    workload: WorkloadPersona::Creative,
                    max_friction: None,
                    dimension: Some(PostureDimension::ForensicResidue),
                }),
            },
            &mut out,
            &mut err,
        );
        assert_eq!(json_code, 0);
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(val["schema"], 1);
        assert_eq!(val["workload"], "creative");
        let keys: Vec<_> = val
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "dimension_filter",
                "max_friction",
                "platform",
                "recommendations",
                "recommendations_count",
                "schema",
                "workload"
            ]
        );
    }

    #[test]
    fn simulate_command_renders_text_and_json() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Simulate {
            profile: Some(Profile::Baseline),
            policy: None,
            controls: Vec::new(),
            sections: Vec::new(),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("privr simulate"));
        assert!(stdout.contains("Posture Comparison"));

        // JSON format test
        let mut out = Vec::new();
        let mut err = Vec::new();
        let json_code = run(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: false,
                strict_journal: false,
                command: Some(Command::Simulate {
                    profile: Some(Profile::Strict),
                    policy: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                }),
            },
            &mut out,
            &mut err,
        );
        assert_eq!(json_code, 0);
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(val["schema"], 1);
        assert_eq!(val["profile"], "strict");
    }

    #[test]
    fn simulate_command_with_custom_policy_evaluates_overrides() {
        let toml = r#"
schema = 1
extends = "baseline"

[controls."windows.advertising.id"]
mode = "enforce"
desired = "disabled"
"#;
        let temp_file =
            std::env::temp_dir().join(format!("privr-sim-policy-test-{}.toml", std::process::id()));
        std::fs::write(&temp_file, toml).expect("write policy");

        let (code, stdout, stderr) = run_for_test(Some(Command::Simulate {
            profile: None,
            policy: Some(temp_file.clone()),
            controls: Vec::new(),
            sections: Vec::new(),
        }));
        let _ = std::fs::remove_file(&temp_file);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("custom (extends baseline)"));
    }

    #[test]
    fn check_with_sections_filter_limits_scope() {
        let (code, stdout, _) = run_for_test(Some(Command::Check {
            topic: None,
            details: false,
            profile: Some(Profile::Baseline),
            policy: None,
            workload: None,
            controls: Vec::new(),
            sections: vec!["advertising".to_owned()],
            all: true,
            compare: None,
            save_baseline: None,
            capture: None,
            since_baseline: None,
        }));
        assert!(matches!(code, 0 | 1 | 3));
        if cfg!(windows) {
            assert!(stdout.contains("windows.advertising.id"));
        }
    }

    #[test]
    fn check_with_workload_evaluates_persona() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Check {
            topic: None,
            details: false,
            profile: None,
            policy: None,
            workload: Some(WorkloadPersona::Developer),
            controls: Vec::new(),
            sections: Vec::new(),
            all: false,
            compare: None,
            save_baseline: None,
            capture: None,
            since_baseline: None,
        }));
        assert!(matches!(code, 0 | 1 | 3), "code: {code}, stderr: {stderr}");
        assert!(stdout.contains("workload:developer"));
    }

    #[test]
    fn history_command_renders_text_and_json() {
        let (code, stdout, stderr) = run_for_test(Some(Command::History {
            purge: false,
            yes: false,
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(
            stdout.contains("Transaction History")
                || stdout.contains("No transaction history found")
        );

        let directory = crate::journal::TestDirectory::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let json_code = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: false,
                strict_journal: false,
                command: Some(Command::History {
                    purge: false,
                    yes: false,
                }),
            },
            &mut out,
            &mut err,
            &directory.0,
        );
        assert_eq!(json_code, 0);
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert!(val.is_array());
    }

    #[test]
    fn history_command_purges_transactions_with_yes() {
        let directory = crate::journal::TestDirectory::new();
        let tx = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-purge-test".to_owned(),
            timestamp: "2026-10-20T00:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: Vec::new(),
        };
        crate::journal::save_transaction_in(&directory.0, &tx).expect("save tx");
        assert_eq!(crate::journal::list_transactions_in(&directory.0).len(), 1);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: false,
                strict_journal: false,
                command: Some(Command::History {
                    purge: true,
                    yes: true,
                }),
            },
            &mut out,
            &mut err,
            &directory.0,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8(out).expect("utf-8");
        assert!(stdout.contains("Purged 1 transaction history record(s)."));
        assert!(crate::journal::list_transactions_in(&directory.0).is_empty());
    }

    #[test]
    fn rollback_without_transaction_id_reports_empty_isolated_history() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Rollback {
            transaction_id: None,
            sections: Vec::new(),
            yes: true,
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 5);
        assert!(stdout.is_empty());
        assert!(stderr.contains("no reversible transactions; transaction history is empty"));
    }

    #[test]
    fn history_purge_without_yes_refuses_when_not_interactive() {
        let (code, stdout, stderr) = run_for_test(Some(Command::History {
            purge: true,
            yes: false,
        }));
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert!(
            stderr.contains(
                "privr: no terminal for approval; rerun with privr history --purge --yes"
            )
        );
    }

    #[test]
    fn rollback_refuses_irreversible_clean_transaction() {
        let directory = crate::journal::TestDirectory::new();
        let clean_tx = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "clean-123-456".to_owned(),
            timestamp: "2026-11-01T00:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "clean:aggressive".to_owned(),
            operations: Vec::new(),
        };
        crate::journal::save_transaction_in(&directory.0, &clean_tx).expect("save clean tx");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: false,
                strict_journal: false,
                command: Some(Command::Rollback {
                    transaction_id: Some("clean-123-456".to_owned()),
                    sections: Vec::new(),
                    yes: true,
                    elevate: false,
                    elevated_output: None,
                }),
            },
            &mut out,
            &mut err,
            &directory.0,
        );
        assert_eq!(code, 2);
        let stderr = String::from_utf8(err).expect("utf-8");
        assert!(stderr.contains("is an irreversible residue clean and cannot be rolled back"));
    }

    #[test]
    fn an_unreadable_newest_record_stops_undo_without_an_id_and_shows_in_history() {
        let id = |nanos: u32| format!("{nanos:020}-apply-1");
        let run_command = |directory: &std::path::Path, format, command| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with_journal_dir(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format,
                    no_input: true,
                    strict_journal: false,
                    command: Some(command),
                },
                &mut out,
                &mut err,
                directory,
            );
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };
        // Without consent undo stops after choosing a transaction, exit 2, so
        // this never reaches the machine the test runs on.
        let undo = || Command::Rollback {
            transaction_id: None,
            sections: Vec::new(),
            yes: false,
            elevate: false,
            elevated_output: None,
        };
        let history = || Command::History {
            purge: false,
            yes: false,
        };
        let directory = crate::journal::TestDirectory::new();
        crate::journal::save_transaction_in(
            &directory.0,
            &crate::journal::TransactionJournal {
                schema: crate::journal::JOURNAL_SCHEMA,
                cleanup: None,
                transaction_id: id(200),
                timestamp: "2026-10-01T00:00:00Z".to_owned(),
                platform: "linux".to_owned(),
                profile: "baseline".to_owned(),
                operations: vec![crate::journal::OperationJournal {
                    control_id: "test".to_owned(),
                    target_key: "test".to_owned(),
                    preimage: None,
                    postimage: crate::model::evidence::RawValue::u32(0),
                    verified: true,
                    created: None,
                }],
            },
        )
        .unwrap();

        let older = directory.0.join(format!("{}.json", id(100)));
        std::fs::write(&older, "{").unwrap();
        let (code, _, err) = run_command(&directory.0, OutputFormat::Text, undo());
        assert_eq!(code, 2, "an older unreadable record does not stop undo");
        assert!(err.contains(&id(200)), "{err}");
        std::fs::remove_file(older).unwrap();

        for (name, content) in [
            (
                id(300),
                r#"{"schema":1,"operations":[{"preimage":{"kind":"new"}}]}"#,
            ),
            ("copied".to_owned(), "{"),
        ] {
            let newest = directory.0.join(format!("{name}.json"));
            std::fs::write(&newest, content).unwrap();
            let (code, out, err) = run_command(&directory.0, OutputFormat::Text, undo());
            assert_eq!(code, 5, "{out}{err}");
            assert!(err.contains(&name), "{err}");

            let (code, out, _) = run_command(&directory.0, OutputFormat::Text, history());
            assert_eq!(code, 0);
            assert!(out.contains(&name) && out.contains(&id(200)), "{out}");
            let (code, out, err) = run_command(&directory.0, OutputFormat::Json, history());
            assert_eq!(code, 0);
            let listed: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(listed.as_array().unwrap().len(), 1);
            assert!(err.contains(&name), "{err}");
            std::fs::remove_file(newest).unwrap();
        }

        // With nothing else recorded, history is not reported as empty.
        let only = crate::journal::TestDirectory::new();
        std::fs::write(only.0.join(format!("{}.json", id(300))), "{").unwrap();
        let (code, _, err) = run_command(&only.0, OutputFormat::Text, undo());
        assert_eq!(code, 5);
        assert!(err.contains(&id(300)) && !err.contains("is empty"), "{err}");
        let (_, out, _) = run_command(&only.0, OutputFormat::Text, history());
        assert!(
            out.contains(&id(300)) && !out.contains("No changes have been applied"),
            "{out}"
        );
    }

    #[test]
    fn rollback_without_id_skips_clean_transactions_to_find_revertible_apply() {
        let directory = crate::journal::TestDirectory::new();
        let apply_tx = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-apply-1".to_owned(),
            timestamp: "2026-10-01T00:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: vec![crate::journal::OperationJournal {
                control_id: "windows.advertising.id".to_owned(),
                target_key: "HKCU|Software\\Test|Val#native".to_owned(),
                preimage: Some(crate::model::evidence::RawValue::new(
                    crate::model::evidence::ValueKind::U32,
                    vec![1, 0, 0, 0],
                )),
                postimage: crate::model::evidence::RawValue::new(
                    crate::model::evidence::ValueKind::U32,
                    vec![0, 0, 0, 0],
                ),
                verified: true,
                created: None,
            }],
        };
        let clean_tx = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "clean-recent".to_owned(),
            timestamp: "2026-10-02T00:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "clean:polite".to_owned(),
            operations: Vec::new(),
        };
        crate::journal::save_transaction_in(&directory.0, &apply_tx).expect("save apply tx");
        crate::journal::save_transaction_in(&directory.0, &clean_tx).expect("save clean tx");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let _ = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: false,
                strict_journal: false,
                command: Some(Command::Rollback {
                    transaction_id: None,
                    sections: Vec::new(),
                    yes: true,
                    elevate: false,
                    elevated_output: None,
                }),
            },
            &mut out,
            &mut err,
            &directory.0,
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        assert!(combined.contains("tx-apply-1") || combined.contains("windows.advertising.id"));
        assert!(!combined.contains("clean-recent"));
    }

    #[test]
    fn plan_with_workload_and_friction_filters_planned_changes() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Plan {
            profile: None,
            workload: Some(WorkloadPersona::Developer),
            max_friction: Some(FrictionTier::Tier1Cosmetic),
            policy: None,
            controls: Vec::new(),
            sections: Vec::new(),
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(flatten(&stdout).contains("Workload developer"));
        assert!(stdout.contains("Platform"));
    }

    #[test]
    fn apply_with_workload_dry_run_is_safe() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Apply {
            profile: None,
            workload: Some(WorkloadPersona::Developer),
            max_friction: Some(FrictionTier::Tier1Cosmetic),
            policy: None,
            dry_run: true,
            yes: false,
            interactive_sections: false,
            accept_risk: Vec::new(),
            force: false,
            controls: Vec::new(),
            sections: Vec::new(),
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(flatten(&stdout).contains("Workload developer"));
    }

    #[test]
    fn apply_with_workload_and_yes_dry_run_previews() {
        let (code, stdout, stderr) = run_for_test(Some(Command::Apply {
            profile: None,
            workload: Some(WorkloadPersona::Developer),
            max_friction: Some(FrictionTier::Tier0Transparent),
            policy: None,
            dry_run: true,
            yes: true,
            interactive_sections: false,
            accept_risk: Vec::new(),
            force: false,
            controls: Vec::new(),
            sections: Vec::new(),
            elevate: false,
            elevated_output: None,
        }));
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("Planned changes"));
        assert!(flatten(&stdout).contains("Workload developer"));
    }

    #[test]
    fn explicit_machine_selection_requires_elevation() {
        let controls = crate::catalog::all();
        let machine = controls
            .iter()
            .find(|c| c.requires_elevation())
            .expect("machine control");
        assert!(explicit_elevation_required(
            machine,
            false,
            std::slice::from_ref(&machine.spec.id)
        ));
        assert!(explicit_elevation_required(
            machine,
            false,
            &[machine
                .spec
                .id
                .split('.')
                .next()
                .expect("platform prefix")
                .to_owned()]
        ));
        assert!(
            !explicit_elevation_required(machine, false, &[]),
            "batch changes defer machine controls"
        );
        assert!(!explicit_elevation_required(
            machine,
            false,
            &["unrelated.control".to_owned()]
        ));
        assert!(!explicit_elevation_required(
            machine,
            true,
            std::slice::from_ref(&machine.spec.id)
        ));
    }

    #[test]
    fn rollback_refuses_unsupported_or_mismatched_journals_before_using_operations() {
        let directory = crate::journal::TestDirectory::new();
        for (schema, stored_id) in [
            (crate::journal::JOURNAL_SCHEMA + 1, "tx-requested"),
            (crate::journal::JOURNAL_SCHEMA, "tx-different"),
        ] {
            let transaction = crate::journal::TransactionJournal {
                schema,
                cleanup: None,
                transaction_id: stored_id.to_owned(),
                timestamp: "2026-10-06T12:00:00Z".to_owned(),
                platform: "windows".to_owned(),
                profile: "baseline".to_owned(),
                operations: Vec::new(),
            };
            let path = directory.0.join("tx-requested.json");
            let bytes = serde_json::to_vec(&transaction).expect("synthetic journal");
            std::fs::write(&path, &bytes).expect("isolated journal");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_journal_dir(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format: OutputFormat::Text,
                    no_input: false,
                    strict_journal: false,
                    command: Some(Command::Rollback {
                        transaction_id: Some("tx-requested".to_owned()),
                        sections: Vec::new(),
                        yes: true,
                        elevate: false,
                        elevated_output: None,
                    }),
                },
                &mut out,
                &mut err,
                &directory.0,
            );
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(
                String::from_utf8(err)
                    .expect("stderr")
                    .contains("unreadable or unsupported")
            );
            assert_eq!(std::fs::read(&path).expect("preserved journal"), bytes);
        }
    }

    #[test]
    fn confirmation_defaults_to_cancel_and_read_failure_is_usage() {
        assert!(!interpret_confirmation(Ok("\n".to_owned())).expect("empty"));
        assert!(interpret_confirmation(Ok("y\n".to_owned())).expect("yes"));
        assert!(interpret_confirmation(Ok("YES".to_owned())).expect("YES"));
        assert!(!interpret_confirmation(Ok("n".to_owned())).expect("no"));
        assert_eq!(
            interpret_confirmation(Err(std::io::Error::other("closed"))),
            Err(2)
        );
        assert_eq!(
            interpret_approval(Ok("y\n".to_owned())).expect("all"),
            ApprovalChoice::All
        );
        assert_eq!(
            interpret_approval(Ok("s\n".to_owned())).expect("step"),
            ApprovalChoice::Step
        );
        assert_eq!(
            interpret_approval(Ok("step\n".to_owned())).expect("step word"),
            ApprovalChoice::Step
        );
        assert_eq!(
            interpret_approval(Ok("d\n".to_owned())).expect("diff"),
            ApprovalChoice::Diff
        );
        assert_eq!(
            interpret_approval(Ok("diff\n".to_owned())).expect("diff word"),
            ApprovalChoice::Diff
        );
        assert_eq!(
            interpret_approval(Ok("q\n".to_owned())).expect("cancel"),
            ApprovalChoice::Cancel
        );
        assert_eq!(
            interpret_approval(Ok("\n".to_owned())).expect("cancel empty"),
            ApprovalChoice::Cancel
        );

        assert_eq!(
            interpret_section_choice(Ok("y\n".to_owned())).expect("approve"),
            SectionChoice::Approve
        );
        assert_eq!(
            interpret_section_choice(Ok("n\n".to_owned())).expect("skip"),
            SectionChoice::Skip
        );
        assert_eq!(
            interpret_section_choice(Ok("q\n".to_owned())).expect("stop"),
            SectionChoice::StopAndApply
        );
        assert_eq!(
            interpret_section_choice(Ok("\n".to_owned())).expect("skip default"),
            SectionChoice::Skip
        );
        assert_eq!(
            section_stop_line(2, 1),
            "stopped 2 sections applied, 1 deferred"
        );
    }

    #[test]
    fn verified_line_names_the_journal_and_omits_yes() {
        let journal = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-10-1".to_owned(),
            timestamp: "2026-10-20T00:00:00Z".to_owned(),
            platform: "linux".to_owned(),
            profile: "baseline".to_owned(),
            operations: vec![
                crate::journal::OperationJournal {
                    control_id: "debian.popularity-contest.participation".to_owned(),
                    target_key: "/etc/popularity-contest.conf".to_owned(),
                    preimage: None,
                    postimage: crate::model::evidence::RawValue::new(
                        crate::model::evidence::ValueKind::String,
                        b"PARTICIPATE=\"no\"\n".to_vec(),
                    ),
                    verified: true,
                    created: None,
                },
                crate::journal::OperationJournal {
                    control_id: "second.control".to_owned(),
                    target_key: "secret-path".to_owned(),
                    preimage: None,
                    postimage: crate::model::evidence::RawValue::new(
                        crate::model::evidence::ValueKind::String,
                        b"/home/secret-user".to_vec(),
                    ),
                    verified: true,
                    created: None,
                },
            ],
        };
        let plain = verified_block_for(&crate::ui::Ui::plain(), &journal, None);
        assert!(plain.contains("verified  2 of 2 changes on Linux, transaction tx-10-1"));
        assert!(plain.contains("undo: privr rollback tx-10-1"));
        assert!(!plain.contains("--yes"));
        assert!(!plain.contains("/home/secret-user"));
        assert!(!plain.contains("secret-path"));
        assert!(!plain.contains('\u{2014}'));

        let partial = verified_block_for(
            &crate::ui::Ui::plain(),
            &journal,
            Some("windows.advertising.id"),
        );
        assert!(partial.contains("verified  2 of 3 changes on Linux"));
        assert!(partial.contains("drift  windows.advertising.id did not verify"));

        let coloured = verified_block_for(&crate::ui::Ui::render(true, false, 60), &journal, None);
        assert!(coloured.contains('\u{1b}'));
        assert!(coloured.contains("privr rollback tx-10-1"));
        assert!(!coloured.contains("--yes"));
    }

    #[test]
    fn history_leads_with_the_verified_line_and_hides_journal_bytes() {
        let directory = crate::journal::TestDirectory::new();
        let transaction = crate::journal::TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-10-2".to_owned(),
            timestamp: "2026-10-20T00:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: vec![crate::journal::OperationJournal {
                control_id: "windows.advertising.id".to_owned(),
                target_key: "HKCU|Software\\SecretUser|Value".to_owned(),
                preimage: None,
                postimage: crate::model::evidence::RawValue::new(
                    crate::model::evidence::ValueKind::U32,
                    vec![0, 0, 0, 0],
                ),
                verified: true,
                created: None,
            }],
        };
        crate::journal::save_transaction_in(&directory.0, &transaction).expect("save");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_journal_dir(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: false,
                strict_journal: false,
                command: Some(Command::History {
                    purge: false,
                    yes: false,
                }),
            },
            &mut out,
            &mut err,
            &directory.0,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8(out).expect("utf-8");
        assert!(stdout.contains("Transaction History"));
        assert!(stdout.contains("verified  1 of 1 changes on Windows, transaction tx-10-2"));
        assert!(stdout.contains("undo: privr rollback tx-10-2"));
        assert!(stdout.contains("2026-10-20 00:00:00 UTC  profile: baseline"));
        assert!(!stdout.contains("SecretUser"));
        assert!(!stdout.contains("HKCU"));
        assert!(!stdout.contains("--yes"));
    }

    #[test]
    fn cleanup_detail_key_never_approves_deletion() {
        for (keys, approved, expanded) in [
            ("d\n", false, true),
            ("D\nn\n", false, true),
            ("details\ny\n", true, true),
            ("d\nd\ny\n", false, true),
            ("\n", false, false),
            ("yes\n", true, false),
        ] {
            let mut output = Vec::new();
            assert_eq!(
                confirm_cleanup(&mut keys.as_bytes(), &mut output, "Delete?", false, || {
                    "expanded".to_owned()
                }),
                approved
            );
            let text = String::from_utf8(output).unwrap();
            assert_eq!(text.matches("expanded").count(), usize::from(expanded));
            assert_eq!(text.matches("Delete?").count(), 1 + usize::from(expanded));
        }
    }

    #[test]
    fn cleanup_progress_and_verdict_preserve_partial_results() {
        use crate::model::residue::*;
        let targets = crate::catalog::residue::compiled_residue_targets();
        let mut snapshot = CleanupJournal {
            targets: targets
                .iter()
                .take(3)
                .map(|t| CleanupTarget {
                    id: t.id.clone(),
                    status: CleanupStatus::Pending,
                    files_removed: 0,
                    bytes_removed: 0,
                    files_retained: 0,
                    files_denied: 0,
                })
                .collect(),
            status: CleanupStatus::Running,
            trim: None,
        };
        assert!(cleanup_progress(&snapshot, &targets).is_none());
        snapshot.targets[0].status = CleanupStatus::Completed;
        snapshot.targets[1].status = CleanupStatus::Running;
        let label = cleanup_progress(&snapshot, &targets).unwrap();
        assert!(label.starts_with("Cleaning 2/3 | ") && label.contains(&targets[1].title));
        assert!(!label.contains('%'));
        assert_eq!(cleanup_fraction(&snapshot), (1, 3));
        snapshot.targets[1].status = CleanupStatus::Failed;
        snapshot.targets[2].status = CleanupStatus::Running;
        assert!(
            cleanup_progress(&snapshot, &targets)
                .unwrap()
                .starts_with("Cleaning 3/3 | ")
        );
        assert_eq!(cleanup_fraction(&snapshot), (2, 3));
        let mut report = empty_purge_report(PurgeMode::Aggressive);
        let render = |report: &PurgeReport| {
            crate::report::render_purge_report(&crate::ui::Ui::plain(), report, None, false)
        };
        assert!(render(&report).starts_with("Nothing to clean"));
        report.total_files_affected = 1;
        report.total_bytes_affected = 1024;
        report.items.push(ResiduePurgeItem {
            title: "cache".into(),
            id: "cache".into(),
            category: ResidueCategory::AppCache,
            trade_off: String::new(),
            files_removed: 1,
            bytes_reclaimed: 1024,
            files_retained: 0,
            files_denied: 0,
            error: None,
            skipped_reason: None,
            risk: ResidueRisk::SafeCache,
            sync_warning: None,
            native_handoff: None,
        });
        assert!(render(&report).starts_with("Completed\n"));
        report.items[0].files_retained = 1;
        assert!(render(&report).starts_with("Completed with skips"));
        assert!(render(&report).contains("1 locked"));
        report.items[0].files_retained = 0;
        report
            .not_run_requires_elevation
            .push("windows.system.temp".into());
        let declined = render(&report);
        assert!(declined.starts_with("Completed with skips"));
        assert!(declined.contains("1.00 KiB") && declined.contains("did not run"));
        report.status = Some(CleanupStatus::Interrupted);
        assert!(render(&report).starts_with("Interrupted"));
        report.status = Some(CleanupStatus::Failed);
        assert!(render(&report).starts_with("Failed"));
    }

    #[test]
    fn menu_commands_preview_and_never_request_approval_or_trim() {
        for quick in [true, false] {
            assert!(matches!(clean_command(quick), Command::Clean {
                quick: q, yes: false, elevate: false, trim: false, preview: false, ..
            } if q == quick));
        }
        assert!(matches!(
            tidy_command(),
            Command::Tidy {
                yes: false,
                preview: false,
                ..
            }
        ));
    }

    #[test]
    fn check_prompt_clean_keeps_the_check_result_unless_the_clean_failed() {
        // A successful clean never hides drift or an incomplete check.
        assert_eq!(combine_check_followup_code(1, 0), 1);
        assert_eq!(combine_check_followup_code(3, 0), 3);
        assert_eq!(combine_check_followup_code(0, 0), 0);
        // A failed, refused, or unconfirmed clean is reported.
        assert_eq!(combine_check_followup_code(0, 4), 4);
        assert_eq!(combine_check_followup_code(1, 4), 4);
        assert_eq!(combine_check_followup_code(3, 4), 4);
        assert_eq!(combine_check_followup_code(3, 5), 5);
        assert_eq!(combine_check_followup_code(1, 2), 2);
    }

    #[test]
    fn elevated_child_refuses_before_any_change_when_its_output_file_cannot_be_created() {
        let directory = crate::journal::TestDirectory::new();
        let planted = crate::platform::elevation::prepare_elevated_output_path("privr-test")
            .expect("prepare output path");
        std::fs::write(&planted, "planted").expect("plant output file");
        let arbitrary = planted.with_file_name("victim.dll");
        // Preview and dry-run commands keep the host untouched even if the
        // guard were missing; the guard must still stop them first.
        for output in [&planted, &arbitrary] {
            for cmd in [
                Command::Clean {
                    details: false,
                    quick: false,
                    polite: false,
                    preview: true,
                    dry_run: true,
                    yes: true,
                    categories: Vec::new(),
                    controls: Vec::new(),
                    accept_risks: Vec::new(),
                    trim: false,
                    elevate: false,
                    elevated_output: Some(output.clone()),
                },
                Command::Apply {
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    max_friction: None,
                    dry_run: true,
                    yes: true,
                    interactive_sections: false,
                    accept_risk: Vec::new(),
                    force: false,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    elevate: false,
                    elevated_output: Some(output.clone()),
                },
            ] {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = run_with_journal_dir(
                    Cli {
                        color: crate::cli::ColorWhen::Never,
                        format: OutputFormat::Text,
                        no_input: true,
                        strict_journal: false,
                        command: Some(cmd),
                    },
                    &mut out,
                    &mut err,
                    &directory.0,
                );
                assert_eq!(code, 5);
                assert!(out.is_empty());
                assert!(String::from_utf8_lossy(&err).contains("refusing to run elevated"));
            }
        }
        assert_eq!(
            std::fs::read_to_string(&planted).expect("read planted"),
            "planted"
        );
        assert!(!arbitrary.exists());
        assert!(crate::journal::list_transactions_in(&directory.0).is_empty());
        let _ = std::fs::remove_file(&planted);
        crate::platform::elevation::discard_elevated_output(&planted);
    }

    #[test]
    fn control_selectors_reject_partial_segments_and_accept_whole_segments() {
        let all_controls = crate::catalog::all();
        let Some(first) = all_controls.first() else {
            return;
        };
        let mut segments = first.spec.id.split('.');
        let platform = segments.next().unwrap_or_default().to_owned();
        let section = segments.next().unwrap_or_default().to_owned();
        let mut err = Vec::new();
        for partial in [
            platform[..1].to_owned(),
            format!("{platform}.{}", &section[..section.len() - 1]),
        ] {
            assert!(
                !validate_control_selectors(
                    std::slice::from_ref(&partial),
                    &all_controls,
                    &mut err
                ),
                "{partial} must not select any control"
            );
        }
        let whole = format!("{platform}.{section}");
        assert!(validate_control_selectors(
            std::slice::from_ref(&whole),
            &all_controls,
            &mut err
        ));
    }

    #[test]
    fn unknown_control_and_category_selectors_fail_with_exit_code_2_and_write_no_journal() {
        let directory = crate::journal::TestDirectory::new();
        for cmd in [
            Command::Check {
                topic: None,
                details: false,
                profile: Some(Profile::Baseline),
                policy: None,
                workload: None,
                controls: vec!["nonexistent.control.id".to_owned()],
                sections: Vec::new(),
                all: false,
                compare: None,
                save_baseline: None,
                capture: None,
                since_baseline: None,
            },
            Command::Plan {
                profile: Some(Profile::Baseline),
                policy: None,
                workload: None,
                max_friction: None,
                controls: vec!["nonexistent.control.id".to_owned()],
                sections: Vec::new(),
            },
            Command::Apply {
                profile: Some(Profile::Baseline),
                policy: None,
                workload: None,
                max_friction: None,
                dry_run: false,
                yes: true,
                interactive_sections: false,
                accept_risk: Vec::new(),
                force: false,
                controls: vec!["nonexistent.control.id".to_owned()],
                sections: Vec::new(),
                elevate: false,
                elevated_output: None,
            },
            Command::Simulate {
                profile: Some(Profile::Baseline),
                policy: None,
                controls: vec!["nonexistent.control.id".to_owned()],
                sections: Vec::new(),
            },
            Command::Clean {
                details: false,
                quick: false,
                polite: false,
                preview: true,
                dry_run: false,
                yes: false,
                categories: vec!["bogus".to_owned()],
                controls: Vec::new(),
                accept_risks: Vec::new(),
                trim: false,
                elevate: false,
                elevated_output: None,
            },
            Command::Clean {
                details: false,
                quick: false,
                polite: false,
                preview: false,
                dry_run: false,
                yes: true,
                categories: vec!["bogus".to_owned()],
                controls: Vec::new(),
                accept_risks: Vec::new(),
                trim: false,
                elevate: false,
                elevated_output: None,
            },
            Command::Clean {
                details: false,
                quick: false,
                polite: false,
                preview: false,
                dry_run: false,
                yes: true,
                categories: Vec::new(),
                controls: vec!["nonexistent.residue.target".to_owned()],
                accept_risks: Vec::new(),
                trim: false,
                elevate: false,
                elevated_output: None,
            },
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_journal_dir(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format: OutputFormat::Text,
                    no_input: false,
                    strict_journal: false,
                    command: Some(cmd),
                },
                &mut out,
                &mut err,
                &directory.0,
            );
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(!err.is_empty());
        }
        assert!(
            crate::journal::list_transactions_in(&directory.0).is_empty(),
            "failed selector validation must never write a transaction journal"
        );
    }

    #[test]
    fn zero_change_plan_and_apply_lines_require_complete_evaluation_before_claiming_compliance() {
        let empty = crate::model::outcome::Summary::default();
        let empty_plan = zero_planned_changes_line(0, &empty);
        assert!(!empty_plan.contains("machine matches policy"));
        assert!(empty_plan.contains("nothing could be evaluated"));

        let empty_apply = zero_applied_changes_line(0, 0, &empty);
        assert!(!empty_apply.contains("Machine matches policy"));

        let elevated_apply = zero_applied_changes_line(1, 0, &empty);
        if cfg!(windows) {
            assert!(elevated_apply.contains("Administrator"));
        } else {
            assert!(elevated_apply.contains("sudo"));
            assert!(!elevated_apply.contains("Administrator"));
        }
        assert!(empty_apply.contains("nothing could be evaluated"));

        let unknown_only = crate::model::outcome::Summary {
            unknown: 3,
            ..Default::default()
        };
        let unknown_plan = zero_planned_changes_line(0, &unknown_only);
        assert!(!unknown_plan.contains("machine matches policy"));
        assert!(unknown_plan.contains("3 could not be established"));

        let partial = crate::model::outcome::Summary {
            pass: 2,
            unknown: 1,
            ..Default::default()
        };
        let partial_plan = zero_planned_changes_line(0, &partial);
        assert!(!partial_plan.contains("machine matches policy"));
        assert!(partial_plan.contains("2 evaluated, 1 could not be established"));

        let excepted = crate::model::outcome::Summary {
            drift: 1,
            active_exceptions: 1,
            ..Default::default()
        };
        assert!(zero_planned_changes_line(0, &excepted).contains("active policy exceptions"));

        let complete_pass = crate::model::outcome::Summary {
            pass: 2,
            ..Default::default()
        };
        assert_eq!(
            zero_planned_changes_line(0, &complete_pass),
            "Planned changes: 0 (machine matches policy)"
        );
        assert_eq!(
            zero_applied_changes_line(0, 0, &complete_pass),
            "No drifted controls to apply. Machine matches policy."
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_renders_the_same_mixed_scope_in_text_and_json() {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader(crate::test_context::fstrim_enabled());
        let context = crate::test_context::context(&host, &reader);
        let directory = crate::journal::TestDirectory::new();
        for format in [OutputFormat::Text, OutputFormat::Json] {
            let mut out = Vec::new();
            let code = run_with_check_context(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format,
                    no_input: true,
                    strict_journal: false,
                    command: Some(Command::Plan {
                        profile: None,
                        policy: None,
                        workload: None,
                        max_friction: None,
                        controls: vec![
                            "systemd.fstrim.timer".to_owned(),
                            "freedesktop.thumbnails.caching".to_owned(),
                        ],
                        sections: Vec::new(),
                    }),
                },
                &mut out,
                &mut Vec::new(),
                &directory.0,
                Some(&context),
            );
            assert_eq!(code, 0);
            match format {
                OutputFormat::Text => {
                    let rendered = String::from_utf8(out).unwrap();
                    assert!(
                        rendered.contains("1 evaluated, 1 could not be established"),
                        "{rendered}"
                    );
                    assert!(rendered.contains("freedesktop.thumbnails.caching"));
                    assert!(!rendered.contains("run privr check"));
                    assert!(!rendered.contains("machine matches policy"));
                }
                OutputFormat::Json => {
                    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(report["schema"], 1);
                    assert_eq!(report["planned_changes"], 0);
                    assert_eq!(report["evaluated"], 1);
                    assert_eq!(report["could_not_be_established"], 1);
                    assert_eq!(report["complete"], false);
                    assert_eq!(
                        report["unresolved_controls"],
                        serde_json::json!(["freedesktop.thumbnails.caching"])
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue52_plan_on_unevaluated_linux_scope_never_claims_machine_matches_policy() {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        let directory = crate::journal::TestDirectory::new();
        for cmd in [
            Command::Plan {
                profile: None,
                policy: None,
                workload: None,
                max_friction: None,
                controls: Vec::new(),
                sections: Vec::new(),
            },
            Command::Plan {
                profile: Some(Profile::Strict),
                policy: None,
                workload: None,
                max_friction: None,
                controls: Vec::new(),
                sections: Vec::new(),
            },
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_check_context(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format: OutputFormat::Text,
                    no_input: false,
                    strict_journal: false,
                    command: Some(cmd),
                },
                &mut out,
                &mut err,
                &directory.0,
                Some(&context),
            );
            assert_eq!(code, 0);
            let stdout = String::from_utf8(out).expect("utf-8");
            assert!(
                !stdout.contains("machine matches policy"),
                "unevaluated plan must not claim compliance: {stdout}"
            );
            assert!(stdout.contains("nothing could be evaluated"));
        }
    }

    #[test]
    fn yes_force_and_accept_risk_all_never_authorize_high_friction_controls() {
        let id = "windows.security.llmnr";
        let all_wildcard = vec!["all".to_owned()];
        let prefix = vec!["windows.security".to_owned()];
        let exact = vec![id.to_owned()];

        for tier in [
            FrictionTier::Tier2WorkflowAltering,
            FrictionTier::Tier3IncompatibleOrTradeoff,
        ] {
            assert!(
                is_high_friction_deferred(true, tier, id, &[]),
                "--yes alone must defer {tier:?}"
            );
            assert!(
                is_high_friction_deferred(true, tier, id, &all_wildcard),
                "--accept-risk all must not authorize {tier:?}"
            );
            assert!(
                is_high_friction_deferred(true, tier, id, &prefix),
                "prefix selector must not authorize {tier:?}"
            );
            assert!(
                !is_high_friction_deferred(true, tier, id, &exact),
                "exact control ID must authorize {tier:?}"
            );
        }

        assert!(!is_high_friction_deferred(
            true,
            FrictionTier::Tier1Cosmetic,
            id,
            &[]
        ));
    }

    #[test]
    fn rollback_operations_distinguishes_partial_failure_from_initial_refusal() {
        let op1 = crate::journal::OperationJournal {
            control_id: "test.control.first".to_owned(),
            target_key: "loc1".to_owned(),
            preimage: None,
            postimage: crate::model::evidence::RawValue::u32(0),
            verified: true,
            created: None,
        };
        let op2 = crate::journal::OperationJournal {
            control_id: "test.control.second".to_owned(),
            target_key: "loc2".to_owned(),
            preimage: None,
            postimage: crate::model::evidence::RawValue::u32(0),
            verified: true,
            created: None,
        };
        let ops = [&op1, &op2];

        // First reversed operation (op2) fails before any state is restored -> refusal (exit 5).
        let refusal = rollback_operations(&ops, |op| {
            if op.control_id == "test.control.second" {
                Some(Err("postimage mismatch".to_owned()))
            } else {
                Some(Ok(true))
            }
        });
        let (failed_id, _, restored) = refusal.expect_err("expected refusal");
        assert_eq!(failed_id, "test.control.second");
        assert_eq!(restored, 0);
        let refusal_exit = if restored > 0 { 4 } else { 5 };
        assert_eq!(refusal_exit, 5);

        // First reversed operation (op2) restores 1 change, then op1 fails -> partial failure (exit 4).
        let partial = rollback_operations(&ops, |op| {
            if op.control_id == "test.control.second" {
                Some(Ok(true))
            } else {
                Some(Err("write denied".to_owned()))
            }
        });
        let (failed_id, _, restored) = partial.expect_err("expected partial failure");
        assert_eq!(failed_id, "test.control.first");
        assert_eq!(restored, 1);
        let partial_exit = if restored > 0 { 4 } else { 5 };
        assert_eq!(partial_exit, 4);
    }

    #[test]
    fn check_compare_rejects_oversized_and_unsupported_schema_reports() {
        let dir = crate::journal::TestDirectory::new();

        // Oversized (>1 MiB) comparison file exits 2 before probing.
        let oversized = dir.0.join("oversized.json");
        let big = vec![b' '; usize::try_from(crate::policy::MAX_INPUT_FILE_BYTES).unwrap() + 1];
        std::fs::write(&oversized, &big).expect("write oversized file");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: None,
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: false,
                    compare: Some(oversized),
                    save_baseline: None,
                    capture: None,
                    since_baseline: None,
                }),
            },
            &mut out,
            &mut err,
            &dir.0,
            None,
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let err_str = String::from_utf8(err).expect("utf-8");
        assert!(err_str.contains("larger than"), "{err_str}");

        // Report with unsupported schema: 99 exits 2.
        let bad_schema = dir.0.join("schema99.json");
        let report_json = serde_json::json!({
            "schema": 99,
            "complete": true,
            "truncated": false,
            "profile": "strict",
            "platform": "linux",
            "carried": 0,
            "summary": {
                "pass": 0, "drift": 0, "review": 0, "unknown": 0,
                "error": 0, "not_checked": 0, "not_applicable": 0, "not_selected": 0
            },
            "posture": { "dimensions": {} },
            "sources": [],
            "results": []
        });
        std::fs::write(&bad_schema, report_json.to_string()).expect("write schema99");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: None,
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: false,
                    compare: Some(bad_schema),
                    save_baseline: None,
                    capture: None,
                    since_baseline: None,
                }),
            },
            &mut out,
            &mut err,
            &dir.0,
            None,
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let err_str = String::from_utf8(err).expect("utf-8");
        assert!(
            err_str.contains("unsupported comparison report schema 99"),
            "{err_str}"
        );
    }

    #[test]
    fn json_format_without_yes_never_prompts_and_exits_2_with_empty_stdout() {
        assert!(!is_interactive_prompt(
            OutputFormat::Json,
            false,
            true,
            true
        ));
        assert!(is_interactive_prompt(OutputFormat::Text, false, true, true));
        assert!(!is_interactive_prompt(OutputFormat::Text, true, true, true));

        let dir = crate::journal::TestDirectory::new();
        for cmd in [
            Command::Apply {
                profile: None,
                policy: None,
                workload: None,
                max_friction: None,
                dry_run: false,
                yes: false,
                interactive_sections: false,
                accept_risk: Vec::new(),
                force: false,
                controls: Vec::new(),
                sections: Vec::new(),
                elevate: false,
                elevated_output: None,
            },
            Command::Rollback {
                transaction_id: Some("tx-20261101-120000-1".to_owned()),
                sections: Vec::new(),
                yes: false,
                elevate: false,
                elevated_output: None,
            },
            Command::History {
                purge: true,
                yes: false,
            },
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_check_context(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format: OutputFormat::Json,
                    no_input: false,
                    strict_journal: false,
                    command: Some(cmd),
                },
                &mut out,
                &mut err,
                &dir.0,
                None,
            );
            assert_eq!(code, 2, "stderr: {}", String::from_utf8_lossy(&err));
            assert!(
                out.is_empty(),
                "expected empty stdout, got: {}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    #[test]
    fn mixed_user_and_machine_explicit_selection_blocks_before_mutation() {
        let all = crate::catalog::all();
        let user = all
            .iter()
            .find(|c| !c.requires_elevation())
            .expect("user-scope control");
        let machine = all
            .iter()
            .find(|c| c.requires_elevation())
            .expect("machine-scope control");
        let selected = vec![user.spec.id.clone(), machine.spec.id.clone()];

        assert_eq!(
            find_explicit_elevation_blocker([user, machine], false, &selected),
            Some(machine.spec.id.clone()),
            "mixed user + machine selection must block before mutating user controls"
        );
        assert_eq!(
            find_explicit_elevation_blocker([user, machine], true, &selected),
            None,
            "elevated session may proceed"
        );
        assert_eq!(
            find_explicit_elevation_blocker([user], false, std::slice::from_ref(&user.spec.id)),
            None,
            "user-only selection must not block"
        );
    }

    #[test]
    fn plan_followup_apply_prompt_matches_yes_no_confirmation() {
        assert_eq!(
            PLAN_FOLLOWUP_APPLY_PROMPT,
            "Apply these changes now? [y/N]: "
        );
        assert!(!PLAN_FOLLOWUP_APPLY_PROMPT.contains(APPROVAL_SCOPE));
        assert!(!PLAN_FOLLOWUP_APPLY_PROMPT.contains("[N]"));
        assert!(!PLAN_FOLLOWUP_APPLY_PROMPT.contains("s:"));
        assert!(!PLAN_FOLLOWUP_APPLY_PROMPT.contains("d:"));
    }

    #[test]
    fn check_save_baseline_and_since_baseline_workflow_keeps_default_check_read_only() {
        use clap::Parser;

        let journal_dir = crate::journal::TestDirectory::new();
        let baseline_dir = crate::journal::TestDirectory::new();
        let baseline_file = baseline_dir.0.join("host-baseline.json");

        // Negative control: default `privr check` must never write any baseline or journal file.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let default_code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: true,
                    compare: None,
                    save_baseline: None,
                    capture: None,
                    since_baseline: None,
                }),
            },
            &mut out,
            &mut err,
            &journal_dir.0,
            None,
        );
        assert!(matches!(default_code, 0 | 1 | 3));
        assert!(!baseline_file.exists());
        assert!(
            std::fs::read_dir(&journal_dir.0).unwrap().next().is_none(),
            "default check must not write anything to privr journal storage"
        );

        // Opt-in save-baseline writes reduced JSON atomically while stdout stays pure JSON.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let save_code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: true,
                    compare: None,
                    save_baseline: Some(baseline_file.clone()),
                    capture: None,
                    since_baseline: None,
                }),
            },
            &mut out,
            &mut err,
            &journal_dir.0,
            None,
        );
        assert!(matches!(save_code, 0 | 1 | 3));
        assert!(baseline_file.exists());
        assert!(
            std::fs::read_dir(&journal_dir.0).unwrap().next().is_none(),
            "save-baseline must not write into privr journal storage"
        );
        let stdout_report: serde_json::Value =
            serde_json::from_slice(&out).expect("stdout must remain pure JSON");
        assert_eq!(stdout_report["schema"], crate::report::SCHEMA);

        let saved_raw = std::fs::read_to_string(&baseline_file).expect("read saved baseline");
        let saved_json: serde_json::Value =
            serde_json::from_str(&saved_raw).expect("valid baseline JSON");
        assert_eq!(saved_json["kind"], crate::baseline::BASELINE_KIND);
        assert_eq!(saved_json["schema"], crate::baseline::BASELINE_SCHEMA);
        assert!(saved_json.get("sources").is_none());

        // Compare back-to-back with --since-baseline in JSON and text modes.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let since_code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Json,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: true,
                    compare: None,
                    save_baseline: None,
                    capture: None,
                    since_baseline: Some(baseline_file.clone()),
                }),
            },
            &mut out,
            &mut err,
            &journal_dir.0,
            None,
        );
        let cmp_json: serde_json::Value =
            serde_json::from_slice(&out).expect("valid comparison JSON");
        assert_eq!(cmp_json["mode"], "since_baseline");
        assert!(cmp_json.get("baseline_age_secs").is_some());
        assert!(cmp_json.get("current_status").is_some());
        if cmp_json["complete"] == true {
            assert_eq!(
                since_code, 0,
                "unchanged complete host must exit 0 under --since-baseline even with standing drift"
            );
        } else {
            assert_eq!(since_code, 3);
        }

        // Schema-2 saved report is also accepted by --since-baseline.
        let mut v2_report = stdout_report.clone();
        v2_report["schema"] = serde_json::json!(crate::report::MIN_COMPARE_SCHEMA);
        let v2_obj = v2_report.as_object_mut().expect("report object");
        v2_obj.remove("status");
        v2_obj.remove("statement");
        v2_obj.remove("next");
        let v2_file = baseline_dir.0.join("legacy-schema2.json");
        std::fs::write(&v2_file, v2_report.to_string()).expect("write schema 2 report");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let v2_code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: true,
                    compare: None,
                    save_baseline: None,
                    capture: None,
                    since_baseline: Some(v2_file),
                }),
            },
            &mut out,
            &mut err,
            &journal_dir.0,
            None,
        );
        assert!(
            matches!(v2_code, 0 | 3),
            "stderr: {}",
            String::from_utf8_lossy(&err)
        );
        let text_out = String::from_utf8(out).expect("utf-8");
        assert!(text_out.contains("Baseline age:"), "{text_out}");
        assert!(text_out.contains("Current status:"), "{text_out}");

        // CLI parser rejects conflicting flag combinations cleanly.
        assert!(
            Cli::try_parse_from([
                "privr",
                "check",
                "--compare",
                "a.json",
                "--since-baseline",
                "b.json",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "privr",
                "check",
                "--save-baseline",
                "a.json",
                "--since-baseline",
                "b.json",
            ])
            .is_err()
        );
    }

    #[test]
    fn check_since_baseline_negative_controls_fail_closed_with_exit_2() {
        let dir = crate::journal::TestDirectory::new();

        // 1. Cross-platform baseline must fail closed (exit 2), never reading as "nothing changed".
        let wrong_platform = if cfg!(windows) { "linux" } else { "windows" };
        let cross_platform_file = dir.0.join("cross-platform-baseline.json");
        let cross_json = serde_json::json!({
            "kind": crate::baseline::BASELINE_KIND,
            "schema": crate::baseline::BASELINE_SCHEMA,
            "timestamp": "2026-11-01T10:00:00Z",
            "tool_version": env!("CARGO_PKG_VERSION"),
            "platform": wrong_platform,
            "profile": "baseline",
            "complete": true,
            "controls": []
        });
        std::fs::write(&cross_platform_file, cross_json.to_string()).expect("write cross-platform");

        // 2. Tampered baseline with injected unknown field must fail closed (exit 2).
        let tampered_file = dir.0.join("tampered-baseline.json");
        let mut tampered_json = cross_json.clone();
        tampered_json["platform"] = serde_json::json!(if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        });
        tampered_json
            .as_object_mut()
            .unwrap()
            .insert("injected".to_owned(), serde_json::json!(true));
        std::fs::write(&tampered_file, tampered_json.to_string()).expect("write tampered");

        // 3. Truncated JSON baseline must fail closed (exit 2).
        let corrupt_file = dir.0.join("corrupt-baseline.json");
        std::fs::write(&corrupt_file, "{\"kind\":\"privr_baseline\"").expect("write corrupt");

        for (label, path, expected_err) in [
            (
                "cross-platform",
                cross_platform_file,
                "does not match current host platform",
            ),
            (
                "tampered",
                tampered_file,
                "invalid or incompatible comparison report",
            ),
            (
                "corrupt",
                corrupt_file,
                "invalid or incompatible comparison report",
            ),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_check_context(
                Cli {
                    color: crate::cli::ColorWhen::Never,
                    format: OutputFormat::Json,
                    no_input: true,
                    strict_journal: false,
                    command: Some(Command::Check {
                        topic: None,
                        details: false,
                        profile: Some(Profile::Baseline),
                        policy: None,
                        workload: None,
                        controls: Vec::new(),
                        sections: Vec::new(),
                        all: false,
                        compare: None,
                        save_baseline: None,
                        capture: None,
                        since_baseline: Some(path),
                    }),
                },
                &mut out,
                &mut err,
                &dir.0,
                None,
            );
            let err_str = String::from_utf8(err).expect("utf-8");
            assert_eq!(code, 2, "{label} case failed: {err_str}");
            assert!(out.is_empty(), "{label} case wrote stdout");
            assert!(err_str.contains(expected_err), "{label}: {err_str}");
        }

        // 4. --save-baseline targeting a directory must fail closed (exit 2).
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_check_context(
            Cli {
                color: crate::cli::ColorWhen::Never,
                format: OutputFormat::Text,
                no_input: true,
                strict_journal: false,
                command: Some(Command::Check {
                    topic: None,
                    details: false,
                    profile: Some(Profile::Baseline),
                    policy: None,
                    workload: None,
                    controls: Vec::new(),
                    sections: Vec::new(),
                    all: false,
                    compare: None,
                    save_baseline: Some(dir.0.clone()),
                    capture: None,
                    since_baseline: None,
                }),
            },
            &mut out,
            &mut err,
            &dir.0,
            None,
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("directory"));
    }
}
