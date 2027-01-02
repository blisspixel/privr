//! `privr update`: bring the installed binary up to date.
//!
//! Two modes, chosen by [`select_mode`]. Source mode brings a binary that
//! `cargo install` placed in Cargo's bin directory to the latest `main` of the
//! git checkout it was built from. Release mode (see [`release`]) replaces any
//! other binary, including every published release build, with the latest
//! GitHub release after verifying its checksum.
//!
//! Source-mode observation and decisions run through [`Host`], so they are
//! tested with recorded git output and never touch a real repository, Cargo,
//! or the network. Every subprocess uses a fixed program name and a fixed
//! argument list; the only variable arguments are the checkout directory and
//! the installed commit, both compiled into the binary.

pub mod manifest;
mod release;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::cli::OutputFormat;
use crate::platform::self_update;

const BRANCH: &str = "main";
const REMOTE_REF: &str = "refs/remotes/origin/main";
const SCHEMA: u8 = 1;
/// Pending commits listed in text output before summarising the rest.
const TEXT_COMMIT_LIMIT: usize = 20;

/// Captured result of one git invocation.
#[derive(Debug, Clone, Default)]
pub(crate) struct GitOutput {
    pub(crate) success: bool,
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
}

/// Result of running `cargo install`.
#[derive(Debug, Clone, Default)]
pub(crate) struct InstallOutcome {
    pub(crate) success: bool,
    /// Redacted directory Cargo installs into, when known.
    pub(crate) location: Option<String>,
    /// Extra operator-facing note, such as a restored previous binary.
    pub(crate) note: Option<String>,
}

/// Side effects of `privr update`, replaced by recorded output in tests.
pub(crate) trait Host {
    /// Run git in the checkout with a fixed argument list.
    fn git(&mut self, args: &[&str]) -> io::Result<GitOutput>;
    /// Run `cargo install --locked --path <checkout>`, streaming its output.
    fn cargo_install(&mut self, err: &mut dyn Write) -> io::Result<InstallOutcome>;
}

/// A commit on `origin/main` that the installed binary does not contain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PendingCommit {
    pub(crate) commit: String,
    pub(crate) subject: String,
}

/// Why `privr update` refuses to touch the checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Blocker {
    NotOnMain,
    UncommittedChanges,
    Diverged,
}

impl Blocker {
    fn describe(self) -> &'static str {
        match self {
            Self::NotOnMain => "the checkout is not on main",
            Self::UncommittedChanges => "the checkout has uncommitted tracked changes",
            Self::Diverged => "the checkout has diverged from origin/main (not a fast-forward)",
        }
    }
}

/// Observed state of the installed build and its checkout after fetching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    pub(crate) installed: Option<String>,
    pub(crate) installed_dirty: Option<bool>,
    pub(crate) branch: Option<String>,
    pub(crate) head: String,
    pub(crate) origin_main: String,
    pub(crate) dirty: bool,
    /// `HEAD` equals or is an ancestor of `origin/main`.
    pub(crate) fast_forward: bool,
    /// `None` when the installed commit is unknown or absent from the checkout.
    pub(crate) pending: Option<Vec<PendingCommit>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ObserveError {
    NotARepository,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    UpToDate,
    Blocked(Vec<Blocker>),
    /// Fast-forward the checkout to `origin/main`, then install.
    FastForwardAndInstall,
    /// The checkout is already at `origin/main`; rebuild and install.
    InstallOnly,
}

/// A full commit ID compiled into the binary, or `None` when unknown.
pub(crate) fn valid_commit(value: &str) -> Option<String> {
    let value = value.trim();
    ((value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| value.to_owned())
}

fn run_git(host: &mut impl Host, args: &[&str], step: &str) -> Result<GitOutput, ObserveError> {
    host.git(args)
        .map_err(|_| ObserveError::Failed(format!("git could not be run ({step})")))
}

fn required_commit(
    host: &mut impl Host,
    args: &[&str],
    step: &str,
) -> Result<String, ObserveError> {
    let output = run_git(host, args, step)?;
    if !output.success {
        return Err(ObserveError::Failed(format!("{step} failed")));
    }
    valid_commit(&output.stdout)
        .ok_or_else(|| ObserveError::Failed(format!("{step} returned an unexpected value")))
}

fn parse_log(stdout: &str) -> Option<Vec<PendingCommit>> {
    stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (commit, subject) = line.split_once('\x1f')?;
            Some(PendingCommit {
                commit: valid_commit(commit)?,
                subject: subject.trim().to_owned(),
            })
        })
        .collect()
}

/// Fetch and read the checkout. Changes nothing but remote-tracking refs.
pub(crate) fn observe(
    host: &mut impl Host,
    installed: Option<&str>,
    installed_dirty: Option<bool>,
) -> Result<Observation, ObserveError> {
    let tree = run_git(
        host,
        &["rev-parse", "--is-inside-work-tree"],
        "work tree check",
    )?;
    if !tree.success || tree.stdout.trim() != "true" {
        return Err(ObserveError::NotARepository);
    }
    let fetch = run_git(
        host,
        &["fetch", "--prune", "origin"],
        "git fetch --prune origin",
    )?;
    if !fetch.success {
        return Err(ObserveError::Failed(
            "git fetch --prune origin failed; run it in the checkout to see why".to_owned(),
        ));
    }
    let head = required_commit(
        host,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        "reading HEAD",
    )?;
    let origin_main = required_commit(
        host,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "refs/remotes/origin/main^{commit}",
        ],
        "reading origin/main",
    )?;
    let branch = run_git(
        host,
        &["symbolic-ref", "--quiet", "--short", "HEAD"],
        "reading branch",
    )?;
    let branch = (branch.success && !branch.stdout.trim().is_empty())
        .then(|| branch.stdout.trim().to_owned());
    let status = run_git(
        host,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
        ],
        "reading status",
    )?;
    if !status.success {
        return Err(ObserveError::Failed("reading status failed".to_owned()));
    }
    let dirty = !status.stdout.trim().is_empty();
    let ancestry = run_git(
        host,
        &["merge-base", "--is-ancestor", "HEAD", REMOTE_REF],
        "comparing HEAD with origin/main",
    )?;
    let fast_forward = match (ancestry.success, ancestry.code) {
        (true, _) => true,
        (false, Some(1)) => false,
        _ => {
            return Err(ObserveError::Failed(
                "comparing HEAD with origin/main failed".to_owned(),
            ));
        }
    };
    let installed = installed.and_then(valid_commit);
    let mut pending = None;
    if let Some(commit) = installed.as_deref() {
        let object = format!("{commit}^{{commit}}");
        let known = run_git(
            host,
            &["rev-parse", "--verify", "--quiet", &object],
            "locating installed commit",
        )?;
        if known.success {
            let log = run_git(
                host,
                &[
                    "log",
                    "--no-show-signature",
                    "--format=%H%x1f%s",
                    REMOTE_REF,
                    "--not",
                    commit,
                    "--",
                ],
                "listing commits not installed",
            )?;
            if !log.success {
                return Err(ObserveError::Failed(
                    "listing commits not installed failed".to_owned(),
                ));
            }
            pending = Some(parse_log(&log.stdout).ok_or_else(|| {
                ObserveError::Failed("listing commits returned unexpected output".to_owned())
            })?);
        }
    }
    Ok(Observation {
        installed,
        installed_dirty,
        branch,
        head,
        origin_main,
        dirty,
        fast_forward,
        pending,
    })
}

/// Conditions under which the checkout must not be changed.
pub(crate) fn blockers(observation: &Observation) -> Vec<Blocker> {
    let mut blockers = Vec::new();
    if observation.branch.as_deref() != Some(BRANCH) {
        blockers.push(Blocker::NotOnMain);
    }
    if observation.dirty {
        blockers.push(Blocker::UncommittedChanges);
    }
    if !observation.fast_forward {
        blockers.push(Blocker::Diverged);
    }
    blockers
}

/// Up to date means the installed binary was built from a clean tree at
/// exactly `origin/main`. The checkout's own state never substitutes for that.
pub(crate) fn is_up_to_date(observation: &Observation) -> bool {
    observation.installed.as_deref() == Some(observation.origin_main.as_str())
        && observation.installed_dirty == Some(false)
}

pub(crate) fn decide(observation: &Observation) -> Decision {
    if is_up_to_date(observation) {
        return Decision::UpToDate;
    }
    let blockers = blockers(observation);
    if !blockers.is_empty() {
        Decision::Blocked(blockers)
    } else if observation.head == observation.origin_main {
        Decision::InstallOnly
    } else {
        Decision::FastForwardAndInstall
    }
}

/// Replace a leading home directory with `~`. Case-insensitive on Windows.
pub(crate) fn redact_home(path: &str, home: Option<&str>) -> String {
    let Some(home) = home.map(|home| home.trim_end_matches(['/', '\\'])) else {
        return path.to_owned();
    };
    if home.is_empty() || path.len() < home.len() || !path.is_char_boundary(home.len()) {
        return path.to_owned();
    }
    let (prefix, rest) = path.split_at(home.len());
    let matches = if cfg!(windows) {
        prefix.eq_ignore_ascii_case(home)
    } else {
        prefix == home
    };
    if matches && (rest.is_empty() || rest.starts_with(['/', '\\'])) {
        format!("~{rest}")
    } else {
        path.to_owned()
    }
}

fn redact(path: &Path) -> String {
    let home = self_update::home_dir();
    redact_home(
        &path.to_string_lossy(),
        home.as_deref().and_then(Path::to_str),
    )
}

fn short(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum UpdateResult {
    Checked,
    UpToDate,
    Refused,
    Cancelled,
    Installed,
    Failed,
}

#[derive(Serialize)]
struct UpdateReport<'a> {
    schema: u8,
    mode: &'static str,
    checkout: &'a str,
    installed_commit: Option<&'a str>,
    installed_dirty: Option<bool>,
    checkout_branch: Option<&'a str>,
    checkout_head: &'a str,
    origin_main: &'a str,
    up_to_date: bool,
    pending_count: Option<usize>,
    pending_commits: Option<&'a [PendingCommit]>,
    blockers: Vec<Blocker>,
    result: UpdateResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_to: Option<String>,
}

/// Caller choices for one run.
pub(crate) struct Options {
    pub(crate) check: bool,
    pub(crate) yes: bool,
    pub(crate) expect_release: Option<String>,
    pub(crate) interactive: bool,
    pub(crate) format: OutputFormat,
}

fn write_status(out: &mut dyn Write, checkout: &str, observation: &Observation) {
    let installed = match (&observation.installed, observation.installed_dirty) {
        (Some(commit), Some(false)) => format!("{} (clean build)", short(commit)),
        (Some(commit), Some(true)) => format!("{} (built with uncommitted changes)", short(commit)),
        (Some(commit), None) => format!("{} (build state unknown)", short(commit)),
        (None, _) => "unknown".to_owned(),
    };
    let branch = observation.branch.as_deref().unwrap_or("detached HEAD");
    let _ = writeln!(out, "Checkout:       {checkout}");
    let _ = writeln!(out, "Installed:      {installed}");
    let _ = writeln!(
        out,
        "Checkout HEAD:  {} on {branch}",
        short(&observation.head)
    );
    let _ = writeln!(out, "origin/main:    {}", short(&observation.origin_main));
    if is_up_to_date(observation) {
        let _ = writeln!(out, "Status:         up to date with origin/main");
    } else {
        match &observation.pending {
            Some(pending) if !pending.is_empty() => {
                let _ = writeln!(
                    out,
                    "Status:         update available, {} commit(s) not installed",
                    pending.len()
                );
                for commit in pending.iter().take(TEXT_COMMIT_LIMIT) {
                    let _ = writeln!(out, "  {} {}", short(&commit.commit), commit.subject);
                }
                if pending.len() > TEXT_COMMIT_LIMIT {
                    let _ = writeln!(out, "  ... and {} more", pending.len() - TEXT_COMMIT_LIMIT);
                }
            }
            Some(_) => {
                let _ = writeln!(
                    out,
                    "Status:         update available, installed build differs from origin/main"
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "Status:         update available, installed commit is not in the checkout"
                );
            }
        }
    }
    let blockers = blockers(observation);
    if !blockers.is_empty() {
        let reasons: Vec<_> = blockers.iter().map(|b| b.describe()).collect();
        let _ = writeln!(out, "Checkout state: {}", reasons.join("; "));
    }
}

fn finish(
    out: &mut dyn Write,
    options: &Options,
    checkout: &str,
    observation: &Observation,
    result: UpdateResult,
    installed_to: Option<String>,
    code: i32,
) -> i32 {
    if options.format == OutputFormat::Json {
        let report = UpdateReport {
            schema: SCHEMA,
            mode: "source",
            checkout,
            installed_commit: observation.installed.as_deref(),
            installed_dirty: observation.installed_dirty,
            checkout_branch: observation.branch.as_deref(),
            checkout_head: &observation.head,
            origin_main: &observation.origin_main,
            up_to_date: is_up_to_date(observation),
            pending_count: observation.pending.as_ref().map(Vec::len),
            pending_commits: observation.pending.as_deref(),
            blockers: blockers(observation),
            result,
            installed_to,
        };
        if serde_json::to_writer_pretty(&mut *out, &report).is_ok() {
            let _ = writeln!(out);
        }
    }
    code
}

/// Run `privr update` against `host`. `read_line` supplies the confirmation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with(
    host: &mut impl Host,
    checkout: &str,
    installed: Option<&str>,
    installed_dirty: Option<bool>,
    options: &Options,
    read_line: &mut dyn FnMut() -> io::Result<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let observation = match observe(host, installed, installed_dirty) {
        Ok(observation) => observation,
        Err(ObserveError::NotARepository) => {
            write_manual_steps(err, Some(checkout));
            return 5;
        }
        Err(ObserveError::Failed(reason)) => {
            let _ = writeln!(
                err,
                "privr: could not establish update state: {reason}. Nothing was changed."
            );
            return 3;
        }
    };
    let text = options.format == OutputFormat::Text;
    if text {
        write_status(out, checkout, &observation);
    }
    let decision = decide(&observation);
    if options.check {
        let (code, hint) = match &decision {
            Decision::UpToDate => (0, None),
            Decision::Blocked(_) => (
                1,
                Some("privr update will refuse until the checkout state above is resolved."),
            ),
            _ => (1, Some("Run privr update to install.")),
        };
        if text && let Some(hint) = hint {
            let _ = writeln!(out, "{hint}");
        }
        return finish(
            out,
            options,
            checkout,
            &observation,
            UpdateResult::Checked,
            None,
            code,
        );
    }
    match &decision {
        Decision::UpToDate => {
            if text {
                let _ = writeln!(out, "privr is up to date. Nothing to install.");
            }
            return finish(
                out,
                options,
                checkout,
                &observation,
                UpdateResult::UpToDate,
                None,
                0,
            );
        }
        Decision::Blocked(blockers) => {
            let reasons: Vec<_> = blockers.iter().map(|b| b.describe()).collect();
            let _ = writeln!(
                err,
                "privr: refusing to update: {}. Nothing was changed.",
                reasons.join("; ")
            );
            return finish(
                out,
                options,
                checkout,
                &observation,
                UpdateResult::Refused,
                None,
                5,
            );
        }
        Decision::FastForwardAndInstall | Decision::InstallOnly => {}
    }

    if !options.yes {
        if !options.interactive {
            let _ = writeln!(
                err,
                "privr: no terminal for approval; rerun with privr update --yes"
            );
            return 2;
        }
        let question = if decision == Decision::InstallOnly {
            "Rebuild and install privr from origin/main? [y/N]: "
        } else {
            "Fast-forward the checkout to origin/main and install? [y/N]: "
        };
        let prompt: &mut dyn Write = if text { &mut *out } else { &mut *err };
        let _ = write!(prompt, "{question}");
        let _ = prompt.flush();
        match crate::app::interpret_confirmation(read_line()) {
            Ok(true) => {}
            Ok(false) => {
                if text {
                    let _ = writeln!(out, "privr: update cancelled. Nothing was changed.");
                }
                return finish(
                    out,
                    options,
                    checkout,
                    &observation,
                    UpdateResult::Cancelled,
                    None,
                    0,
                );
            }
            Err(code) => {
                let _ = writeln!(err, "privr: failed to read confirmation input");
                return code;
            }
        }
    }

    if decision == Decision::FastForwardAndInstall {
        let merged = host
            .git(&["merge", "--ff-only", &observation.origin_main])
            .is_ok_and(|output| output.success);
        if !merged {
            let _ = writeln!(
                err,
                "privr: fast-forward to origin/main failed or could not be verified. Check git status in the checkout. Nothing was installed."
            );
            return finish(
                out,
                options,
                checkout,
                &observation,
                UpdateResult::Failed,
                None,
                4,
            );
        }
    }

    let head = host
        .git(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .ok()
        .filter(|output| output.success)
        .and_then(|output| valid_commit(&output.stdout));
    let clean = host
        .git(&[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
        ])
        .is_ok_and(|output| output.success && output.stdout.trim().is_empty());
    if head.as_deref() != Some(observation.origin_main.as_str()) || !clean {
        let _ = writeln!(
            err,
            "privr: checkout state could not be verified at origin/main before installing. Check git status in the checkout. Nothing was installed."
        );
        return finish(
            out,
            options,
            checkout,
            &observation,
            UpdateResult::Failed,
            None,
            4,
        );
    }
    if decision == Decision::FastForwardAndInstall && text {
        let _ = writeln!(
            out,
            "Checkout fast-forwarded to {}.",
            short(&observation.origin_main)
        );
    }

    let _ = out.flush();
    let outcome = match host.cargo_install(err) {
        Ok(outcome) => outcome,
        Err(_) => InstallOutcome {
            success: false,
            location: None,
            note: Some("cargo could not be run".to_owned()),
        },
    };
    if let Some(note) = &outcome.note {
        let _ = writeln!(err, "privr: {note}");
    }
    if !outcome.success {
        let _ = writeln!(
            err,
            "privr: cargo install failed. The checkout is at origin/main; rerun privr update after fixing the build."
        );
        return finish(
            out,
            options,
            checkout,
            &observation,
            UpdateResult::Failed,
            outcome.location,
            4,
        );
    }
    if text {
        let location = outcome
            .location
            .as_deref()
            .unwrap_or("Cargo's install directory");
        let _ = writeln!(
            out,
            "Installed privr built from {} to {location}. Run privr version to confirm.",
            short(&observation.origin_main)
        );
    }
    finish(
        out,
        options,
        checkout,
        &observation,
        UpdateResult::Installed,
        outcome.location,
        0,
    )
}

fn write_manual_steps(err: &mut dyn Write, checkout: Option<&str>) {
    let source = checkout
        .filter(|checkout| !checkout.is_empty())
        .map(|checkout| format!(" ({checkout})"))
        .unwrap_or_default();
    let _ = writeln!(
        err,
        "privr: the source checkout this binary was built from{source} is missing or is not a git checkout. Nothing was changed.\n\
         Update manually from a checkout of privr:\n  git pull\n  cargo install --locked --path ."
    );
}

/// Real git and Cargo in the compiled-in checkout.
struct SystemHost {
    dir: PathBuf,
}

impl Host for SystemHost {
    fn git(&mut self, args: &[&str]) -> io::Result<GitOutput> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            // The environment must not redirect git to another repository,
            // and git must never wait on a credential prompt.
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_COMMON_DIR")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .output()?;
        Ok(GitOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        })
    }

    fn cargo_install(&mut self, err: &mut dyn Write) -> io::Result<InstallOutcome> {
        let bin_dir = self_update::cargo_bin_dir_from_env();
        let location = bin_dir.as_deref().map(redact);
        let exe = std::env::current_exe().ok();
        let replaces_running = match (&exe, &bin_dir) {
            (Some(exe), Some(bin_dir)) => self_update::is_in_dir(exe, bin_dir),
            _ => false,
        };
        let moved = match (&exe, replaces_running && self_update::MOVE_ASIDE_REQUIRED) {
            (Some(exe), true) => match self_update::move_aside(exe) {
                Ok(moved) => Some(moved),
                Err(_) => {
                    return Ok(InstallOutcome {
                        success: false,
                        location,
                        note: Some(
                            "could not move the running executable aside; close other privr processes and retry"
                                .to_owned(),
                        ),
                    });
                }
            },
            _ => None,
        };
        let _ = err.flush();
        let status = Command::new("cargo")
            .args(["install", "--locked", "--path"])
            .arg(&self.dir)
            .stdin(Stdio::null())
            .stdout(io::stderr())
            .stderr(Stdio::inherit())
            .status();
        let success = matches!(&status, Ok(status) if status.success());
        let mut note = (!replaces_running).then(|| {
            "the running privr is not in Cargo's install directory; it was not replaced".to_owned()
        });
        if status.is_err() {
            note = Some("cargo could not be run".to_owned());
        }
        if !success && let Some(moved) = moved {
            let restored = match moved.restore() {
                Ok(true) => "the previous privr executable was restored",
                Ok(false) => "a new executable exists; the previous one was kept as privr.exe.old",
                Err(_) => "could not restore the previous executable; it remains as privr.exe.old",
            };
            note = Some(match note {
                Some(note) => format!("{note}; {restored}"),
                None => restored.to_owned(),
            });
        }
        Ok(InstallOutcome {
            success,
            location,
            note,
        })
    }
}

/// How `privr update` replaces the running binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Fast-forward the embedded checkout and `cargo install` from it.
    Source,
    /// Download, verify, and swap in the latest published release.
    Release,
}

/// Source mode only for a source build whose checkout still exists and whose
/// running binary is the one `cargo install` replaces. A release build always
/// uses release mode, whatever its paths look like.
pub(crate) fn select_mode(channel: &str, checkout_usable: bool, in_cargo_bin: bool) -> Mode {
    if channel == "source" && checkout_usable && in_cargo_bin {
        Mode::Source
    } else {
        Mode::Release
    }
}

/// Entry point for `privr update`.
pub(crate) fn run(
    check: bool,
    yes: bool,
    expect_release: Option<String>,
    no_input: bool,
    format: OutputFormat,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let channel = env!("PRIVR_BUILD_CHANNEL");
    let source = env!("PRIVR_BUILD_SOURCE_DIR");
    let dir = PathBuf::from(source);
    let checkout_usable = !source.is_empty()
        && dir.is_absolute()
        && dir.join(".git").exists()
        && dir.join("Cargo.toml").is_file();
    let in_cargo_bin = match (
        std::env::current_exe(),
        self_update::cargo_bin_dir_from_env(),
    ) {
        (Ok(exe), Some(bin_dir)) => self_update::is_in_dir(&exe, &bin_dir),
        _ => false,
    };
    let options = Options {
        check,
        yes,
        expect_release,
        interactive: !no_input && io::stdin().is_terminal() && io::stdout().is_terminal(),
        format,
    };
    let managed = std::env::current_exe()
        .ok()
        .and_then(|exe| self_update::package_manager(&exe));
    if managed.is_some() || select_mode(channel, checkout_usable, in_cargo_bin) == Mode::Release {
        let running = release::Running {
            version: env!("CARGO_PKG_VERSION"),
            channel,
            target: release::release_target(std::env::consts::OS, std::env::consts::ARCH),
            managed,
        };
        return release::run(&running, &options, out, err);
    }
    if options.expect_release.is_some() {
        let _ = writeln!(
            err,
            "privr: a release update cannot change a source installation."
        );
        return 5;
    }
    let checkout = redact(&dir);
    let installed_dirty = env!("PRIVR_BUILD_DIRTY").parse::<bool>().ok();
    let mut read_line = || {
        let mut input = String::new();
        io::stdin().read_line(&mut input).map(|_| input)
    };
    run_with(
        &mut SystemHost { dir },
        &checkout,
        Some(env!("PRIVR_BUILD_COMMIT")),
        installed_dirty,
        &options,
        &mut read_line,
        out,
        err,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccccccccccc";

    /// Recorded git responses keyed by argument list, plus a call log.
    #[derive(Default)]
    struct Recorded {
        responses: Vec<(Vec<String>, VecDeque<GitOutput>)>,
        calls: Vec<String>,
        install: Option<InstallOutcome>,
    }

    fn ok(stdout: &str) -> GitOutput {
        GitOutput {
            success: true,
            code: Some(0),
            stdout: stdout.to_owned(),
        }
    }

    fn fail(code: i32) -> GitOutput {
        GitOutput {
            success: false,
            code: Some(code),
            stdout: String::new(),
        }
    }

    impl Recorded {
        fn on(mut self, args: &[&str], output: GitOutput) -> Self {
            let key: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            if let Some((_, queue)) = self.responses.iter_mut().find(|(k, _)| *k == key) {
                queue.push_back(output);
            } else {
                self.responses.push((key, VecDeque::from([output])));
            }
            self
        }

        fn ran(&self, prefix: &str) -> bool {
            self.calls.iter().any(|call| call.starts_with(prefix))
        }
    }

    impl Host for Recorded {
        fn git(&mut self, args: &[&str]) -> io::Result<GitOutput> {
            self.calls.push(format!("git {}", args.join(" ")));
            let key: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            let queue = self
                .responses
                .iter_mut()
                .find(|(k, _)| *k == key)
                .map(|(_, queue)| queue)
                .ok_or_else(|| io::Error::other(format!("unrecorded git {}", args.join(" "))))?;
            let output = if queue.len() > 1 {
                queue.pop_front()
            } else {
                queue.front().cloned()
            };
            output.ok_or_else(|| io::Error::other("empty"))
        }

        fn cargo_install(&mut self, _err: &mut dyn Write) -> io::Result<InstallOutcome> {
            self.calls.push("cargo install".to_owned());
            Ok(self.install.clone().unwrap_or(InstallOutcome {
                success: true,
                location: Some("~/.cargo/bin".to_owned()),
                note: None,
            }))
        }
    }

    struct Checkout<'a> {
        installed: &'a str,
        head: &'a str,
        origin: &'a str,
        branch: Option<&'a str>,
        status: &'a str,
        ancestor: bool,
        log: &'a str,
    }

    impl Default for Checkout<'_> {
        fn default() -> Self {
            Self {
                installed: A,
                head: A,
                origin: B,
                branch: Some("main"),
                status: "",
                ancestor: true,
                log: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\x1ffix: something\n",
            }
        }
    }

    fn recorded(c: &Checkout) -> Recorded {
        let installed_object = format!("{}^{{commit}}", c.installed);
        Recorded::default()
            .on(&["rev-parse", "--is-inside-work-tree"], ok("true\n"))
            .on(&["fetch", "--prune", "origin"], ok(""))
            .on(
                &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
                ok(&format!("{}\n", c.head)),
            )
            .on(
                &[
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    "refs/remotes/origin/main^{commit}",
                ],
                ok(&format!("{}\n", c.origin)),
            )
            .on(
                &["symbolic-ref", "--quiet", "--short", "HEAD"],
                match c.branch {
                    Some(branch) => ok(&format!("{branch}\n")),
                    None => fail(1),
                },
            )
            .on(
                &[
                    "--no-optional-locks",
                    "status",
                    "--porcelain",
                    "--untracked-files=no",
                ],
                ok(c.status),
            )
            .on(
                &["merge-base", "--is-ancestor", "HEAD", REMOTE_REF],
                if c.ancestor { ok("") } else { fail(1) },
            )
            .on(
                &["rev-parse", "--verify", "--quiet", &installed_object],
                ok(&format!("{}\n", c.installed)),
            )
            .on(
                &[
                    "log",
                    "--no-show-signature",
                    "--format=%H%x1f%s",
                    REMOTE_REF,
                    "--not",
                    c.installed,
                    "--",
                ],
                ok(c.log),
            )
    }

    fn options(check: bool, yes: bool, interactive: bool, format: OutputFormat) -> Options {
        Options {
            check,
            yes,
            expect_release: None,
            interactive,
            format,
        }
    }

    fn drive(
        host: &mut Recorded,
        installed_dirty: Option<bool>,
        options: &Options,
        answer: &str,
    ) -> (i32, String, String) {
        let installed = host
            .responses
            .iter()
            .find(|(k, _)| k.first().is_some_and(|a| a == "log"))
            .and_then(|(k, _)| {
                let pos = k.iter().position(|a| a == "--not")?;
                k.get(pos + 1).cloned()
            });
        let mut out = Vec::new();
        let mut err = Vec::new();
        let answer = answer.to_owned();
        let mut read = || Ok(answer.clone());
        let code = run_with(
            host,
            "~/src/privr",
            installed.as_deref(),
            installed_dirty,
            options,
            &mut read,
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8(out).expect("utf8"),
            String::from_utf8(err).expect("utf8"),
        )
    }

    #[test]
    fn valid_commit_accepts_only_full_lowercase_hex() {
        assert_eq!(valid_commit(&format!("{A}\n")).as_deref(), Some(A));
        assert!(valid_commit("unknown").is_none());
        assert!(valid_commit(&A.to_uppercase()).is_none());
        assert!(valid_commit(&A[..12]).is_none());
        assert!(valid_commit(&"a".repeat(64)).is_some());
        assert!(valid_commit(&format!("--{}", &A[2..])).is_none());
    }

    #[test]
    fn parse_log_reads_commit_and_subject_and_rejects_malformed_lines() {
        let parsed = parse_log(&format!("{B}\x1ffeat: one\n{C}\x1ffix: two\n")).expect("parsed");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].commit, B);
        assert_eq!(parsed[1].subject, "fix: two");
        assert_eq!(parse_log(""), Some(Vec::new()));
        assert!(parse_log("not a commit line").is_none());
    }

    #[test]
    fn redact_home_replaces_only_a_whole_leading_home_component() {
        assert_eq!(
            redact_home("/home/fixture/src/privr", Some("/home/fixture")),
            "~/src/privr"
        );
        assert_eq!(
            redact_home("/home/fixture2/src", Some("/home/fixture")),
            "/home/fixture2/src"
        );
        assert_eq!(
            redact_home("/opt/privr", Some("/home/fixture")),
            "/opt/privr"
        );
        assert_eq!(redact_home("/opt/privr", None), "/opt/privr");
        assert_eq!(redact_home("/home/fixture", Some("/home/fixture/")), "~");
        if cfg!(windows) {
            assert_eq!(
                redact_home(r"C:\Users\Fixture\src\privr", Some(r"c:\users\fixture")),
                r"~\src\privr"
            );
        }
    }

    #[test]
    fn up_to_date_requires_a_clean_installed_build_at_origin_main() {
        let mut host = recorded(&Checkout {
            installed: B,
            head: B,
            ..Checkout::default()
        });
        let observation = observe(&mut host, Some(B), Some(false)).expect("observe");
        assert_eq!(decide(&observation), Decision::UpToDate);

        let observation = observe(&mut host, Some(B), Some(true)).expect("observe");
        assert_eq!(decide(&observation), Decision::InstallOnly);
        let observation = observe(&mut host, Some(B), None).expect("observe");
        assert_eq!(decide(&observation), Decision::InstallOnly);
    }

    #[test]
    fn fast_forward_lists_pending_commits() {
        let mut host = recorded(&Checkout::default());
        let observation = observe(&mut host, Some(A), Some(false)).expect("observe");
        assert_eq!(decide(&observation), Decision::FastForwardAndInstall);
        assert_eq!(
            observation.pending,
            Some(vec![PendingCommit {
                commit: B.to_owned(),
                subject: "fix: something".to_owned()
            }])
        );
        assert!(
            host.calls.iter().any(|call| {
                call == &format!(
                    "git log --no-show-signature --format=%H%x1f%s {REMOTE_REF} --not {A} --"
                )
            }),
            "git log must pass --no-show-signature and --: {:?}",
            host.calls
        );
    }

    #[test]
    fn checkout_at_origin_with_older_install_rebuilds_without_merging() {
        let mut host = recorded(&Checkout {
            head: B,
            ..Checkout::default()
        });
        let (code, stdout, _) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 0, "{stdout}");
        assert!(!host.ran("git merge --ff-only"));
        assert!(host.ran("cargo install"));
        assert!(stdout.contains("Installed privr built from bbbbbbbbbbbb"));
    }

    #[test]
    fn unknown_installed_commit_is_never_up_to_date() {
        let mut host = recorded(&Checkout {
            head: B,
            ..Checkout::default()
        });
        let observation = observe(&mut host, Some("unknown"), Some(false)).expect("observe");
        assert_eq!(observation.installed, None);
        assert_eq!(observation.pending, None);
        assert_eq!(decide(&observation), Decision::InstallOnly);
    }

    #[test]
    fn installed_commit_missing_from_checkout_reports_unknown_pending() {
        let installed_object = format!("{C}^{{commit}}");
        let mut host = recorded(&Checkout {
            installed: C,
            ..Checkout::default()
        })
        .on(
            &["rev-parse", "--verify", "--quiet", &installed_object],
            fail(1),
        );
        // Replace the recorded success with the failure.
        host.responses
            .iter_mut()
            .filter(|(k, _)| k.last().is_some_and(|a| *a == installed_object))
            .for_each(|(_, queue)| {
                queue.pop_front();
            });
        let observation = observe(&mut host, Some(C), Some(false)).expect("observe");
        assert_eq!(observation.pending, None);
        assert!(!host.ran("git log"));
        assert_eq!(decide(&observation), Decision::FastForwardAndInstall);
    }

    /// False-pass guard: a diverged or dirty checkout, or one on another
    /// branch, is never reported as up to date and is never updated.
    #[test]
    fn diverged_dirty_or_wrong_branch_checkout_is_never_up_to_date_or_updated() {
        let cases = [
            (
                Checkout {
                    head: C,
                    installed: C,
                    ancestor: false,
                    ..Checkout::default()
                },
                Some(false),
                vec![Blocker::Diverged],
            ),
            (
                Checkout {
                    head: B,
                    installed: B,
                    status: " M src/app.rs\n",
                    ..Checkout::default()
                },
                Some(true),
                vec![Blocker::UncommittedChanges],
            ),
            (
                Checkout {
                    branch: Some("feature"),
                    ..Checkout::default()
                },
                Some(false),
                vec![Blocker::NotOnMain],
            ),
            (
                Checkout {
                    branch: None,
                    head: C,
                    installed: C,
                    status: "M  build.rs\n",
                    ancestor: false,
                    ..Checkout::default()
                },
                Some(false),
                vec![
                    Blocker::NotOnMain,
                    Blocker::UncommittedChanges,
                    Blocker::Diverged,
                ],
            ),
        ];
        for (checkout, installed_dirty, expected) in cases {
            let mut host = recorded(&checkout);
            let observation =
                observe(&mut host, Some(checkout.installed), installed_dirty).expect("observe");
            assert!(!is_up_to_date(&observation));
            assert_eq!(decide(&observation), Decision::Blocked(expected.clone()));

            for format in [OutputFormat::Text, OutputFormat::Json] {
                let mut host = recorded(&checkout);
                let (code, stdout, stderr) = drive(
                    &mut host,
                    installed_dirty,
                    &options(true, false, false, format),
                    "",
                );
                assert_eq!(code, 1);
                assert!(!stdout.contains("up to date with origin/main"));
                assert!(stderr.is_empty(), "{stderr}");
                if format == OutputFormat::Json {
                    let value: serde_json::Value =
                        serde_json::from_str(&stdout).expect("json report");
                    assert_eq!(value["up_to_date"], false);
                    assert_eq!(value["result"], "checked");
                    assert_eq!(
                        value["blockers"].as_array().map(Vec::len),
                        Some(expected.len())
                    );
                }

                let mut host = recorded(&checkout);
                let (code, stdout, stderr) = drive(
                    &mut host,
                    installed_dirty,
                    &options(false, true, true, format),
                    "y",
                );
                assert_eq!(code, 5);
                assert!(stderr.contains("refusing to update"));
                assert!(stderr.contains("Nothing was changed"));
                assert!(!stdout.contains("Installed privr"));
                assert!(!host.ran("git merge --ff-only"));
                assert!(!host.ran("cargo install"));
            }
        }
    }

    #[test]
    fn check_exits_zero_when_up_to_date_and_one_when_an_update_is_available() {
        let mut host = recorded(&Checkout {
            installed: B,
            head: B,
            ..Checkout::default()
        });
        let (code, stdout, _) = drive(
            &mut host,
            Some(false),
            &options(true, false, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 0);
        assert!(stdout.contains("up to date with origin/main"));
        assert!(stdout.contains("~/src/privr"));

        let mut host = recorded(&Checkout::default());
        let (code, stdout, _) = drive(
            &mut host,
            Some(false),
            &options(true, true, true, OutputFormat::Text),
            "y",
        );
        assert_eq!(code, 1);
        assert!(stdout.contains("1 commit(s) not installed"));
        assert!(stdout.contains("bbbbbbbbbbbb fix: something"));
        assert!(!host.ran("git merge --ff-only"));
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn update_when_up_to_date_exits_zero_without_building() {
        let mut host = recorded(&Checkout {
            installed: B,
            head: B,
            ..Checkout::default()
        });
        let (code, stdout, _) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 0);
        let value: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(value["result"], "up_to_date");
        assert_eq!(value["checkout"], "~/src/privr");
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn update_without_terminal_or_yes_refuses_with_usage_code() {
        let mut host = recorded(&Checkout::default());
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, false, false, OutputFormat::Text),
            "y",
        );
        assert_eq!(code, 2);
        assert!(stderr.contains("--yes"));
        assert!(!host.ran("git merge --ff-only"));
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn confirmation_defaults_to_no() {
        let mut host = recorded(&Checkout::default());
        let (code, stdout, _) = drive(
            &mut host,
            Some(false),
            &options(false, false, true, OutputFormat::Text),
            "\n",
        );
        assert_eq!(code, 0);
        assert!(stdout.contains("[y/N]"));
        assert!(stdout.contains("cancelled"));
        assert!(!host.ran("git merge --ff-only"));
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn confirmed_update_fast_forwards_verifies_and_installs() {
        let mut host = recorded(&Checkout::default());
        // The second HEAD read, after the merge, returns origin/main.
        host = host
            .on(
                &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
                ok(B),
            )
            .on(&["merge", "--ff-only", B], ok(""));
        let (code, stdout, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, false, true, OutputFormat::Text),
            "y\n",
        );
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.contains("Checkout fast-forwarded to bbbbbbbbbbbb"));
        assert!(stdout.contains("to ~/.cargo/bin"));
        let merge = host
            .calls
            .iter()
            .position(|c| c == &format!("git merge --ff-only {B}"));
        let install = host.calls.iter().position(|c| c == "cargo install");
        assert!(merge.is_some() && install.is_some() && merge < install);
    }

    #[test]
    fn unverified_fast_forward_stops_before_installing() {
        let mut host = recorded(&Checkout::default()).on(&["merge", "--ff-only", B], ok(""));
        // HEAD still reads A after the merge.
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("could not be verified"));
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn install_only_stops_before_installing_when_head_or_status_drifts() {
        // HEAD drifts after observe() before cargo install runs.
        let mut host = recorded(&Checkout {
            head: B,
            ..Checkout::default()
        })
        .on(
            &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            ok(C),
        );
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("could not be verified"));
        assert!(!host.ran("cargo install"));

        // Tracked tree becomes dirty after observe() before cargo install runs.
        let mut host = recorded(&Checkout {
            head: B,
            ..Checkout::default()
        })
        .on(
            &[
                "--no-optional-locks",
                "status",
                "--porcelain",
                "--untracked-files=no",
            ],
            ok(" M src/lib.rs\n"),
        );
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("could not be verified"));
        assert!(!host.ran("cargo install"));
    }

    #[test]
    fn failed_cargo_install_exits_four_with_json_failure() {
        let mut host = recorded(&Checkout {
            head: B,
            ..Checkout::default()
        });
        host.install = Some(InstallOutcome {
            success: false,
            location: None,
            note: Some("the previous privr executable was restored".to_owned()),
        });
        let (code, stdout, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("restored"));
        let value: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(value["result"], "failed");
    }

    #[test]
    fn observation_failures_change_nothing() {
        let mut host = Recorded::default().on(&["rev-parse", "--is-inside-work-tree"], fail(128));
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 5);
        assert!(stderr.contains("git pull"));
        assert!(stderr.contains("cargo install --locked --path ."));
        assert!(!host.ran("git fetch"));

        let mut host = recorded(&Checkout::default());
        host.responses
            .iter_mut()
            .filter(|(k, _)| k.first().is_some_and(|a| a == "fetch"))
            .for_each(|(_, queue)| *queue = VecDeque::from([fail(128)]));
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(true, false, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 3);
        assert!(stderr.contains("git fetch --prune origin failed"));
        assert!(!host.ran("git merge --ff-only"));

        // git missing entirely.
        let mut host = Recorded::default();
        let (code, _, stderr) = drive(
            &mut host,
            Some(false),
            &options(true, false, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 3);
        assert!(stderr.contains("git could not be run"));
    }

    #[test]
    fn ancestry_errors_are_not_treated_as_fast_forward() {
        let mut host = recorded(&Checkout::default());
        host.responses
            .iter_mut()
            .filter(|(k, _)| k.first().is_some_and(|a| a == "merge-base"))
            .for_each(|(_, queue)| *queue = VecDeque::from([fail(128)]));
        assert!(matches!(
            observe(&mut host, Some(A), Some(false)),
            Err(ObserveError::Failed(_))
        ));
    }

    /// A release build never rebuilds from a checkout, and a source build
    /// uses its checkout only when that checkout exists and `cargo install`
    /// would replace the running binary.
    #[test]
    fn mode_selection_uses_source_only_for_a_cargo_installed_source_build() {
        assert_eq!(select_mode("source", true, true), Mode::Source);
        for (channel, checkout, cargo_bin) in [
            ("release", true, true),
            ("release", false, false),
            ("source", false, true),
            ("source", true, false),
            ("source", false, false),
            ("unknown", true, true),
        ] {
            assert_eq!(
                select_mode(channel, checkout, cargo_bin),
                Mode::Release,
                "{channel} {checkout} {cargo_bin}"
            );
        }
    }
}
