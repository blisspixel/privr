use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Top-level help, grouped by what a person is trying to do. Clap cannot group
/// subcommands under headings, so the list is written here and a test keeps it
/// in step with the visible subcommands.
pub(crate) const TOP_LEVEL_HELP: &str = "\
{name} {version}: {about}

{usage-heading} {usage}

Start here (each asks before changing anything):
  (no command)  Check this machine and suggest the next step
  tidy          Review quick cleanup and low-impact privacy fixes together
  clean         Preview and clean caches, temp files, and system leftovers  [purge]

Privacy settings:
  check         Check settings without changing anything        [status, scan, audit]
  explain       Explain one setting, cleanup target, or topic
  plan          Show the exact changes apply would make         [diff]
  apply         Confirm those changes, make them, and check they took effect  [fix, harden]
  rollback      Undo an apply                                   [undo, restore]
  history       Show past applies and cleans                    [log]
  list          List every setting this build can check

More:
  inspect       Measure Firefox, workspace or package caches without cleanup
  recommend     Suggest changes for a workload
  simulate      Show what check would report after a profile is applied
  profiles      List, inspect, or validate privacy profiles
  update        Update privr to the latest version
  doctor        Diagnose this host and privr's journal storage
  version       Show build identity
  completions   Print a shell completion script (bash, zsh, fish, powershell, elvish)
  mcp           Run the agent server (Model Context Protocol)

Options:
  --format <text|json>         Output format for reports (default: text)
  --color <auto|always|never>  When to use color; overrides NO_COLOR
  --no-input                   Never prompt; stop where approval is needed
  --strict-journal             Refuse checks when change records cannot be stored
  -h, --help                   Print help
  -V, --version                Print version

Examples:
  privr tidy --preview      See what cleanup would remove; changes nothing
  privr check --details     See evidence for findings and review items
  privr explain privacy     Steps to turn off optional sharing on this platform

Run 'privr <command> --help' for details.
";

#[derive(Debug, Parser, Default)]
#[command(
    name = "privr",
    bin_name = "privr",
    version,
    about = "Clean up caches, say no to optional telemetry, and check what changed",
    help_template = TOP_LEVEL_HELP
)]
pub struct Cli {
    /// Output format for commands that produce reports.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
    /// When to colour output. An explicit choice overrides NO_COLOR.
    #[arg(long, global = true, value_enum, default_value_t = ColorWhen::Auto)]
    pub color: ColorWhen,
    /// Never prompt. Any operation that would require confirmation fails closed.
    #[arg(long = "no-input", global = true)]
    pub no_input: bool,
    /// Refuse read-only audits when transaction journal storage is unavailable.
    #[arg(long, global = true)]
    pub strict_journal: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

pub use crate::model::posture::{FrictionTier, PostureDimension, WorkloadPersona};
pub use crate::model::profile::Profile;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show package version and build identity.
    Version,
    /// Print a shell completion script to standard output.
    #[command(
        about = "Print a shell completion script to standard output",
        long_about = "Print a completion script for your shell to standard output. Nothing is
                      installed or changed; redirect the output where your shell loads it.

                      Examples:
                          privr completions bash > ~/.local/share/bash-completion/completions/privr
                          privr completions zsh > \"${fpath[1]}/_privr\"
                          privr completions fish > ~/.config/fish/completions/privr.fish
                          privr completions powershell >> $PROFILE"
    )]
    Completions {
        /// The shell to generate completions for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Update the installed binary to the latest release or source checkout.
    #[command(
        about = "Update the installed binary to the latest release or source checkout",
        long_about = "Bring the installed binary up to date. This is the only privr command that\n\
                      contacts the network, and only when invoked.\n\n\
                      A binary installed from a release (or any binary not placed by cargo install)\n\
                      updates from the latest GitHub release: it reads the release, downloads the\n\
                      archive for this platform and SHA256SUMS with curl, verifies the SHA-256\n\
                      before changing anything, and replaces the running executable. It never\n\
                      downgrades.\n\n\
                      A binary that cargo install built from a git checkout, while that checkout\n\
                      still exists, updates from the checkout instead: it refuses when the checkout\n\
                      is not on main, has uncommitted tracked changes, or has diverged from\n\
                      origin/main; otherwise it fast-forwards and runs\n\
                      cargo install --locked --path <checkout>.\n\n\
                      A copy that Homebrew, Scoop or WinGet installed is left to that package\n\
                      manager: privr refuses and prints the command to use.\n\n\
                      Exit codes:\n  \
                        0  Up to date, installed, or cancelled at the prompt\n  \
                        1  --check only: an update is available\n  \
                        2  Usage or confirmation failure (no terminal and no --yes)\n  \
                        3  Could not establish state (network, git, or response failure)\n  \
                        4  Verification, fast-forward, or install failed (a failed\n     \
                           checksum or version check changes nothing)\n  \
                        5  Refused before any change was made\n\n\
                      Examples:\n  \
                        privr update --check             Report whether an update is available\n  \
                        privr update                     Review, confirm, and install the update\n  \
                        privr update --yes               Install without prompting"
    )]
    Update {
        /// Report status only. Reads release or remote state, changes nothing.
        #[arg(long)]
        check: bool,
        /// Confirm the update without prompting.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Install only if the latest release still matches the reviewed version.
        #[arg(
            long,
            requires = "yes",
            conflicts_with = "check",
            value_name = "VERSION"
        )]
        expect_release: Option<String>,
    },
    /// Check the current machine without changing it.
    #[command(
        alias = "status",
        alias = "audit",
        alias = "scan",
        about = "Check the current machine without changing it",
        long_about = "Audit effective privacy settings on the local machine.\n\n\
                      Compares current machine state against the chosen privacy profile or workload\n\
                      persona without making any modifications. Reports compliant settings, drifted\n\
                      controls, and dimensional posture scores.\n\n\
                      Exit codes:\n  \
                        0  All evaluated controls pass\n  \
                        1  One or more evaluated controls drifted\n  \
                        2  Error or invalid argument\n  \
                        3  Incomplete: one or more selected controls could not be established\n  \
                        5  Refused before observation (for example --strict-journal with unsafe storage)\n\n\
                      Examples:\n  \
                        privr check                      Check the default strict profile\n  \
                        privr check --all                Show passing, drifted, and not-selected controls\n  \
                        privr check --workload developer Audit against developer persona rules\n  \
                        privr check --section diagnostics  Check diagnostic data sharing\n  \
                        privr check --format json        Emit machine-readable JSON report\n  \
                        privr check --all --save-baseline baseline.json   Export an opt-in baseline\n  \
                        privr check --all --since-baseline baseline.json  Alert only on new drift or lost visibility"
    )]
    Check {
        /// Focus on one section, for example clipboard on Windows.
        #[arg(value_name = "SECTION", conflicts_with_all = ["sections", "controls"])]
        topic: Option<String>,
        /// Include IDs, evidence and manual steps. Use --all to include every result.
        #[arg(long)]
        details: bool,
        /// Privacy policy profile to evaluate.
        #[arg(long, value_enum, conflicts_with = "workload")]
        profile: Option<Profile>,
        /// Evaluate a custom local policy instead of a built-in profile.
        #[arg(long, conflicts_with = "profile")]
        policy: Option<PathBuf>,
        /// Workload persona to evaluate against (general, developer, creative, mobile, high-assurance).
        #[arg(long, value_enum, conflicts_with = "profile")]
        workload: Option<WorkloadPersona>,
        /// Check only an exact control ID or whole-segment ID prefix (windows.security). Repeatable.
        #[arg(long = "control")]
        controls: Vec<String>,
        /// Check only controls in a specific section. Repeatable.
        #[arg(long = "section")]
        sections: Vec<String>,
        /// List passing, not applicable, and not selected controls in text output.
        #[arg(long)]
        all: bool,
        /// Compare this check against a saved historical JSON report or baseline to detect update regressions.
        #[arg(long = "compare", value_name = "SAVED_REPORT")]
        compare: Option<PathBuf>,
        /// Export a reduced, privacy-preserving opt-in baseline JSON to FILE (replaces FILE atomically).
        #[arg(
            long = "save-baseline",
            value_name = "FILE",
            conflicts_with_all = ["compare", "since_baseline"]
        )]
        save_baseline: Option<PathBuf>,
        /// Compare against a saved baseline or report using change-only exit codes (0 if no new drift even with standing drift, 1 on new drift, 3 if incomplete or visibility lost).
        #[arg(
            long = "since-baseline",
            value_name = "FILE",
            conflicts_with = "compare"
        )]
        since_baseline: Option<PathBuf>,
        /// Also record what each check read into a new directory DIR, one reviewable file per control (Windows). Nothing is sent.
        #[arg(
            long = "capture",
            value_name = "DIR",
            conflicts_with_all = ["compare", "since_baseline", "save_baseline"]
        )]
        capture: Option<PathBuf>,
    },
    /// Show the exact supported changes without applying them.
    #[command(
        alias = "diff",
        about = "Show the exact supported changes without applying them",
        long_about = "Preview exact planned configuration changes without applying them.\n\n\
                      Compares current machine state against the target profile, calculates necessary\n\
                      remediations, and displays exact value transitions, friction tiers, and required\n\
                      privilege levels.\n\n\
                      Exit codes:\n  \
                        0  Plan computed\n  \
                        2  Error or invalid argument\n  \
                        5  Refused before observation (for example --strict-journal with unsafe storage)\n\n\
                      Examples:\n  \
                        privr plan                       Preview changes suggested for general use\n  \
                        privr plan --workload creative   Plan changes for creative/media workload\n  \
                        privr plan --section security    Preview only network and perimeter changes\n  \
                        privr plan --format json         Output planned changes as JSON"
    )]
    Plan {
        /// Privacy policy profile to evaluate.
        #[arg(long, value_enum, conflicts_with = "workload")]
        profile: Option<Profile>,
        /// Plan from a custom local policy instead of a built-in profile.
        #[arg(long, conflicts_with = "profile")]
        policy: Option<PathBuf>,
        /// Workload persona to generate adaptive recommendations for (general, developer, creative, mobile, high-assurance).
        #[arg(long, value_enum)]
        workload: Option<WorkloadPersona>,
        /// Maximum tolerable friction tier for workload recommendations.
        #[arg(long, value_enum)]
        max_friction: Option<FrictionTier>,
        /// Plan only an exact control ID or whole-segment ID prefix (windows.security). Repeatable.
        #[arg(long = "control")]
        controls: Vec<String>,
        /// Plan only controls in a specific section. Repeatable.
        #[arg(long = "section")]
        sections: Vec<String>,
    },
    /// Recompute, confirm, apply, and verify supported changes.
    #[command(
        alias = "fix",
        alias = "harden",
        about = "Recompute, confirm, apply, and verify supported changes",
        long_about = "Apply reviewed privacy baselines with safety verification and rollback journaling.\n\n\
                      Before modifying any setting, privr writes a local transaction journal with\n\
                      the prior state. After modification, it verifies authoritative state to ensure\n\
                      the change succeeded. If verification fails, the transaction is marked for rollback.\n\n\
                      Exit codes:\n  \
                        0  Applied and verified (or intentionally stopped after approved sections)\n  \
                        2  Usage, policy parsing, or confirmation failure\n  \
                        4  Apply failed or was interrupted; state may be partially changed\n  \
                        5  Refused before any change was made\n\n\
                      Examples:\n  \
                        privr apply                      Interactively review and apply changes\n  \
                        privr apply -y                   Apply standard-risk changes noninteractively\n  \
                        privr apply -e                   Request elevation (UAC/sudo) to apply machine settings\n  \
                        privr apply --dry-run            Alias for 'privr plan'\n  \
                        privr apply --control windows.security.llmnr  Apply a single targeted control"
    )]
    Apply {
        /// Privacy policy profile to apply.
        #[arg(long, value_enum, conflicts_with = "workload")]
        profile: Option<Profile>,
        /// Apply a custom local policy instead of a built-in profile.
        #[arg(long, conflicts_with = "profile")]
        policy: Option<PathBuf>,
        /// Workload persona to apply adaptive recommendations for (general, developer, creative, mobile, high-assurance).
        #[arg(long, value_enum)]
        workload: Option<WorkloadPersona>,
        /// Maximum tolerable friction tier for workload recommendations.
        #[arg(long, value_enum)]
        max_friction: Option<FrictionTier>,
        /// Compatibility alias for `privr plan`.
        #[arg(long)]
        dry_run: bool,
        /// Confirm the displayed standard-risk plan in noninteractive use.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Interactively review and approve planned changes section by section.
        #[arg(short = 'i', long = "interactive-sections", alias = "step")]
        interactive_sections: bool,
        /// Accept risk for specific high-friction or tradeoff controls in noninteractive apply. Repeatable.
        #[arg(long = "accept-risk", value_name = "CONTROL_ID")]
        accept_risk: Vec<String>,
        /// Accepted for compatibility and changes nothing. Controls with a tradeoff still need `--accept-risk`.
        #[arg(long)]
        force: bool,
        /// Apply only an exact control ID or whole-segment ID prefix (windows.security). Repeatable.
        #[arg(long = "control")]
        controls: Vec<String>,
        /// Apply only controls in a specific section. Repeatable.
        #[arg(long = "section")]
        sections: Vec<String>,
        /// Request elevation (UAC on Windows, sudo on Unix) to apply machine-scope changes in-place.
        #[arg(short = 'e', long)]
        elevate: bool,
        /// Internal path used by elevated child process to return output to parent.
        #[arg(long, hide = true)]
        elevated_output: Option<PathBuf>,
    },
    /// Roll back a transaction recorded by `privr apply`.
    #[command(
        alias = "restore",
        alias = "undo",
        about = "Roll back a transaction recorded by privr apply",
        long_about = "Roll back settings to their prior state using recorded transaction journals.\n\n\
                      By default, rolls back the most recent transaction. Transactions are safely\n\
                      verified against current values before restoration.\n\n\
                      Exit codes:\n  \
                        0  Rolled back and verified\n  \
                        2  Usage or confirmation failure\n  \
                        4  Rollback failed or was interrupted; state may be partially restored\n  \
                        5  Refused before any change was made\n\n\
                      Examples:\n  \
                        privr rollback                   Interactively undo most recent transaction\n  \
                        privr rollback -y                Undo most recent transaction noninteractively\n  \
                        privr rollback -e                Roll back machine-scope settings with elevation\n  \
                        privr rollback <TRANSACTION_ID>  Roll back a specific transaction ID"
    )]
    Rollback {
        /// Internal transaction ID shown by `privr history` (defaults to most recent transaction).
        transaction_id: Option<String>,
        /// Roll back only controls in a specific section. Repeatable.
        #[arg(short = 's', long = "section")]
        sections: Vec<String>,
        /// Confirm that settings may be restored.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Request elevation (UAC on Windows, sudo on Unix) to rollback machine-scope changes in-place.
        #[arg(short = 'e', long)]
        elevate: bool,
        /// Internal path used by elevated child process to return output to parent.
        #[arg(long, hide = true)]
        elevated_output: Option<PathBuf>,
    },
    /// Show transaction history of applied changes.
    #[command(
        alias = "log",
        about = "Show transaction history of applied changes",
        long_about = "Display the chronological journal of past mutation transactions.\n\n\
                      Shows transaction IDs, timestamps, affected controls, and whether\n\
                      each transaction has been rolled back.\n\n\
                      Examples:\n  \
                        privr history                    List all transactions in text format\n  \
                        privr history --purge            Purge all transaction history files\n  \
                        privr history --purge -y         Purge history without prompting\n  \
                        privr history --format json      Emit transaction records as JSON"
    )]
    History {
        /// Purge and destroy all saved transaction history files.
        #[arg(long)]
        purge: bool,
        /// Confirm history purge without interactive prompting.
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Recommend confirmed drift changes across profiles, filtered by workload and friction.
    #[command(
        about = "Recommend confirmed drift changes across profiles, filtered by workload and friction",
        long_about = "Generate workload-tailored recommendations based on confirmed machine drift.\n\n\
                      Filters recommendations by persona (general, developer, creative, mobile,\n\
                      high-assurance) and caps tolerable friction tiers to avoid disrupting your\n\
                      daily workflow.\n\n\
                      Examples:\n  \
                        privr recommend                  Recommendations for general daily use\n  \
                        privr recommend --workload developer  Recommendations for software developers\n  \
                        privr recommend --max-friction tier1-cosmetic  Allow only cosmetic changes\n  \
                        privr recommend --dimension network-exposure   Focus on network perimeter"
    )]
    Recommend {
        /// Workload persona (general, developer, creative, mobile, high-assurance).
        #[arg(long, value_enum, default_value_t = WorkloadPersona::General)]
        workload: WorkloadPersona,
        /// Maximum tolerable friction tier.
        #[arg(long, value_enum)]
        max_friction: Option<FrictionTier>,
        /// Filter recommendations to a specific posture dimension.
        #[arg(long, value_enum)]
        dimension: Option<PostureDimension>,
    },
    /// Counterfactually simulate applying a profile or controls without modifying machine state.
    #[command(
        about = "Counterfactually simulate applying a profile or controls without modifying machine state",
        long_about = "Project privacy score and compliance outcomes if specific controls were applied.\n\n\
                      Allows testing hypothetical changes and evaluating compliance impact\n\
                      without altering any machine state. Posture dimension columns show\n\
                      c/d/c (compliant / drift / could not tell).\n\n\
                      Note: this projection is a best case; it assumes every eligible automatic\n\
                      write succeeds and verifies on re-read.\n\n\
                      Examples:\n  \
                        privr simulate --profile strict  Simulate applying strict profile\n  \
                        privr simulate --control windows.security.llmnr  Simulate one control"
    )]
    Simulate {
        /// Target policy profile to simulate.
        #[arg(long, value_enum, conflicts_with = "policy")]
        profile: Option<Profile>,
        /// Simulate applying a custom local policy.
        #[arg(long, conflicts_with = "profile")]
        policy: Option<PathBuf>,
        /// Simulate only an exact control ID or whole-segment ID prefix (windows.security). Repeatable.
        #[arg(long = "control")]
        controls: Vec<String>,
        /// Simulate only controls in a specific section. Repeatable.
        #[arg(long = "section")]
        sections: Vec<String>,
    },
    /// List the catalogue: every control this build can examine.
    #[command(
        about = "List the catalogue: every control this build can examine",
        long_about = "List all supported privacy controls compiled into this binary.\n\n\
                      Displays control identifiers, titles, sections, and supported platforms.\n\n\
                      Examples:\n  \
                        privr list                       List all controls for the current platform\n  \
                        privr list --query diagnostic    Search controls mentioning 'diagnostic'\n  \
                        privr list --platform all        List controls across all supported platforms"
    )]
    List {
        /// Platform catalogue to list. Defaults to the current platform.
        #[arg(long, value_enum)]
        platform: Option<Platform>,
        /// Show only controls matching this text, in the identifier, title,
        /// section, or summary.
        #[arg(long)]
        query: Option<String>,
    },
    /// Explain posture scoring, a topic, a posture control, or a cleanup target.
    #[command(
        about = "Explain posture scoring, a topic, a posture control, or a cleanup target",
        long_about = "Explain posture scoring, dimensions, critical controls, a topic, or inspect a\n\
                      specific posture control or cleanup residue target.\n\n\
                      Topics:\n  \
                        overview   Default summary of scoring and posture dimensions\n  \
                        score      Detailed scoring mathematics and weighting model\n  \
                        posture    Posture dimensions and compliance standards\n  \
                        critical   High-risk controls and priority remediations\n  \
                        privacy    Recommended settings for this platform, available offline\n  \
                        residue    List every cleanup target ID and explain cleanup modes\n  \
                        storage    Flash storage, hardware TRIM, and media sanitization limits\n  \
                        shell      Shell command history retention and session-only posture\n\n\
                      Examples:\n  \
                        privr explain                         Show posture scoring overview\n  \
                        privr explain residue                 List cleanup targets, including empty ones\n  \
                        privr explain storage                 Explain flash storage and TRIM\n  \
                        privr explain shell                   Explain shell command history\n  \
                        privr explain windows.security.llmnr  Inspect a posture control's evidence\n  \
                        privr explain windows.residue.temp    Inspect a cleanup target's scope and tradeoffs"
    )]
    Explain {
        /// Exact control ID, cleanup target ID, or topic (overview, score, posture, critical, privacy, residue, storage, shell). Defaults to overview.
        #[arg(value_name = "CONTROL_ID_OR_TOPIC")]
        id: Option<String>,
    },
    /// Read-only storage inventory. No file names, commands or deletion.
    Inspect {
        /// Firefox, all supported browser caches, the current Cargo workspace, Homebrew (macOS), Linux package caches, Linux Flatpak caches, or one job scratch root.
        #[arg(value_enum)]
        scope: Inspection,
        /// Job scratch root owned by your harness. Required by, and only valid with, scratch.
        #[arg(value_name = "ROOT", required_if_eq("scope", "scratch"))]
        root: Option<PathBuf>,
    },
    /// Review quick cleanup and reversible privacy fixes in one step.
    ///
    /// A terminal asks once. Without --yes, JSON, pipes and --no-input
    /// always preview. Successful runs keep no history. Undo settings during
    /// this session for five minutes. File deletion is permanent.
    Tidy {
        /// Inspect without prompting or changing anything.
        #[arg(long)]
        preview: bool,
        /// Skip the settings check entirely.
        #[arg(long, conflicts_with = "settings_only")]
        files_only: bool,
        /// Skip cache and temporary file inspection entirely.
        #[arg(long, conflicts_with = "exclude")]
        settings_only: bool,
        /// Skip a quick category or exact cleanup ID before scanning. Repeatable.
        #[arg(long, value_name = "CATEGORY_OR_ID")]
        exclude: Vec<String>,
        /// Review only these exact quick cleanup or eligible fix IDs. Repeatable.
        #[arg(long, value_name = "ID", conflicts_with_all = ["exclude", "settings_only", "files_only"])]
        only: Vec<String>,
        /// Show target IDs and tradeoffs.
        #[arg(long)]
        details: bool,
        /// Approve the reviewed quick cleanup and fixes without a prompt.
        /// Also runs with JSON, pipes and --no-input. --preview still wins.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Report host facts, compiled adapters, and transaction storage checks.
    #[command(
        about = "Report host facts, compiled adapters, and transaction storage checks",
        long_about = "Run host environment diagnostics and check transaction storage.\n\n\
                      Validates operating system version, elevation capabilities, journal storage\n\
                      accessibility, and compiled platform adapters.\n\n\
                      Exit codes:\n  \
                        0  Transaction storage checks passed\n  \
                        3  Transaction storage check failed or incomplete\n  \
                        5  Refused under --strict-journal\n\n\
                      Examples:\n  \
                        privr doctor                     Display environment health check\n  \
                        privr doctor --format json       Emit diagnostic facts as JSON"
    )]
    Doctor,
    /// Run a stdio Model Context Protocol (MCP) server for agent integration.
    Mcp {
        /// Expose mutation tools in tool discovery.
        #[arg(long)]
        allow_apply: bool,
    },
    /// Preview or clean disposable caches, temporary files, and residue.
    #[command(
        name = "clean",
        alias = "purge",
        about = "Clean disposable caches, temporary files, and activity residue",
        long_about = clean_help()
    )]
    Clean {
        /// Show individual target IDs, sizes and full tradeoffs.
        #[arg(long)]
        details: bool,
        /// Limit cleanup to caches, plus user temp files and crash dumps at least a week old where supported. Skip history and system cleanup.
        #[arg(long, conflicts_with_all = ["categories", "trim", "elevate"])]
        quick: bool,
        /// Retain disruptive or costly-to-rebuild caches (e.g. thumbnail cache, recent items).
        #[arg(long)]
        polite: bool,
        /// Force preview only; never mutate even if confirmed.
        #[arg(long)]
        preview: bool,
        /// Compatibility alias for --preview.
        #[arg(long)]
        dry_run: bool,
        /// Confirm permanent cleanup of the selected scope, including supported history.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Filter by residue category. See privr clean --help for categories and aliases.
        #[arg(short = 'c', long = "category", value_delimiter = ',')]
        categories: Vec<String>,
        /// Clean only an exact target ID or whole-segment ID prefix (browser.residue). Repeatable.
        #[arg(long = "control", visible_alias = "target")]
        controls: Vec<String>,
        /// Explicitly acknowledge risk for a targeted category. Repeatable.
        #[arg(long = "accept-risk")]
        accept_risks: Vec<String>,
        /// Issue hardware TRIM / Deallocate to solid-state drives (SSDs/NVMe) to unmap free blocks and optimize write performance.
        #[arg(long)]
        trim: bool,
        /// Request elevation (UAC on Windows) for machine-wide system cleanup.
        /// Interactive confirmation in a terminal requests it automatically.
        #[arg(short = 'e', long)]
        elevate: bool,
        /// Internal path used by elevated child process to return output to parent.
        #[arg(long, hide = true)]
        elevated_output: Option<std::path::PathBuf>,
    },
    /// List built-in profiles, inspect one profile, or validate a custom policy file.
    Profiles {
        #[command(subcommand)]
        action: ProfileAction,
    },
}

/// Subcommands under `privr profiles`.
#[derive(Subcommand, Debug)]
pub enum ProfileAction {
    /// List the built-in privacy profiles and their control counts.
    List,
    /// Show every control enforced or reviewed by a built-in profile.
    Show {
        /// Built-in profile name (baseline, strict, or restrictive).
        #[arg(value_name = "PROFILE")]
        name: String,
    },
    /// Validate a custom local policy file (TOML or JSON) offline.
    Validate {
        /// Path to the local policy file to validate.
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
}

/// Words people try that are not commands, and the command that fits.
const INTENTS: &[(&str, &str)] = &[
    ("cleanup", "clean"),
    ("delete", "clean"),
    ("remove", "clean"),
    ("cache", "clean"),
    ("caches", "clean"),
    ("settings", "check"),
    ("privacy", "check"),
    ("preview", "plan"),
    ("revert", "undo"),
    ("upgrade", "update"),
];

/// The closest candidate within a small edit distance, or none.
pub(crate) fn nearest<'a>(
    word: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let word: Vec<char> = word.to_lowercase().chars().collect();
    let limit = (word.len() / 3).min(3);
    candidates
        .into_iter()
        .map(|candidate| (distance(&word, &candidate.to_lowercase()), candidate))
        .filter(|(far, _)| *far <= limit)
        .min_by_key(|(far, _)| *far)
        .map(|(_, candidate)| candidate)
}

/// Levenshtein distance, where swapping two neighboring letters is one edit.
fn distance(a: &[char], b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut before: Vec<usize> = Vec::new();
    let mut row: Vec<usize> = (0..=a.len()).collect();
    for j in 0..b.len() {
        let mut next = vec![j + 1];
        for i in 0..a.len() {
            let mut best = (row[i] + usize::from(a[i] != b[j]))
                .min(row[i + 1] + 1)
                .min(next[i] + 1);
            if i > 0 && j > 0 && a[i] == b[j - 1] && a[i - 1] == b[j] {
                best = best.min(before[i - 1] + 1);
            }
            next.push(best);
        }
        before = std::mem::replace(&mut row, next);
    }
    row[a.len()]
}

/// The command a mistyped or guessed word most likely means.
fn suggest_command(word: &str) -> Option<String> {
    let command = <Cli as clap::CommandFactory>::command();
    let names: Vec<&str> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .flat_map(|sub| std::iter::once(sub.get_name()).chain(sub.get_all_aliases()))
        .collect();
    let close = nearest(
        word,
        names.iter().copied().chain(INTENTS.iter().map(|i| i.0)),
    )?;
    let intent = INTENTS.iter().find(|(said, _)| *said == close);
    Some(intent.map_or(close, |(_, meant)| meant).to_owned())
}

/// A short message for an unknown top-level command. Other usage errors keep
/// the parser's own text.
pub fn unknown_command(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if error.kind() != ErrorKind::InvalidSubcommand {
        return None;
    }
    // A nested group such as `privr profiles` names itself in the usage line.
    match error.get(ContextKind::Usage) {
        Some(ContextValue::StyledStr(usage))
            if usage.to_string().contains("privr [OPTIONS] [COMMAND]") => {}
        _ => return None,
    }
    let Some(ContextValue::String(word)) = error.get(ContextKind::InvalidSubcommand) else {
        return None;
    };
    let hint = suggest_command(word)
        .map(|name| format!(" Did you mean 'privr {name}'?"))
        .unwrap_or_default();
    Some(format!(
        "privr: unknown command '{word}'.{hint}\nRun 'privr' to check this machine, or 'privr --help' to see every command."
    ))
}

fn clean_help() -> String {
    use crate::model::residue::ResidueCategory;
    let mut help = String::from(
        "Preview first. Deletion is permanent. Close affected apps.\n\
         The thorough default includes supported command history and recent activity.\n\
         Browser caches exclude cookies, logins, site data, and browsing history.\n\
         Browser history and site data are explicit-only native handoff categories.\n\
         Without a terminal or with --no-input, use --preview or --yes. Otherwise clean exits 2.\n\n\
         Examples:\n  \
         privr clean --quick             Caches, plus week-old temp files and crash dumps where supported\n  \
         privr clean -c caches           Caches only, skip temporary files\n  \
         privr clean -c browser          Browser caches only (keeps cookies and history)\n  \
         privr clean -c browser-history --preview  Review history sync risk and UI handoff\n  \
         privr clean -c browser-site-data --preview  Review cookies/site-data sign-out risk\n  \
         privr clean --category app      Application caches only\n  \
         privr clean --quick --preview   Estimate only, even with --yes\n  \
         privr explain residue           All target IDs and effects without scanning\n\n\
         Categories: available in this build (aliases share a row)\n",
    );
    let targets = crate::catalog::residue::compiled_residue_targets();
    for filter in crate::catalog::residue::available_category_filters(&targets) {
        let names = filter.names.join(", ");
        let scope = match filter.categories {
            None => "every standard category in this build (excludes explicit-only browser history and site data)".to_owned(),
            // List each target once, under its specific category. Combined
            // filters above it describe the scope without duplicating names.
            Some([category]) => {
                let items = targets
                    .iter()
                    .filter(|target| target.category == *category)
                    .map(|target| {
                        target
                            .title
                            .trim_end_matches(" web cache")
                            .trim_end_matches(" browsing and download history")
                            .trim_end_matches(" cookies and site data")
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                match category {
                    ResidueCategory::BrowserHistory => {
                        format!("{items} (explicit only, native handoff)")
                    }
                    ResidueCategory::BrowserSiteData => {
                        format!("{items} (explicit only, native handoff)")
                    }
                    _ => items,
                }
            }
            Some(categories) => categories
                .iter()
                .filter(|category| targets.iter().any(|target| target.category == **category))
                .map(|category| category.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        };
        help.push_str(&format!("  {names}: {scope}\n"));
    }
    help
}

/// When to emit colour.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum ColorWhen {
    /// Colour when writing to a terminal that supports it.
    #[default]
    Auto,
    /// Always colour, even when redirected.
    Always,
    /// Never colour.
    Never,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]

pub enum Platform {
    Auto,
    Windows,
    Macos,
    Linux,
    All,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::All => "all",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Inspection {
    Firefox,
    Browsers,
    Workspace,
    Homebrew,
    Packages,
    Flatpak,
    Scratch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn grouped_help_lists_every_visible_command_and_its_aliases() {
        let command = Cli::command();
        for sub in command.get_subcommands() {
            if sub.is_hide_set() || sub.get_name() == "help" {
                continue;
            }
            let row = TOP_LEVEL_HELP
                .lines()
                .find(|line| {
                    line.trim_start()
                        .starts_with(&format!("{} ", sub.get_name()))
                })
                .unwrap_or_else(|| panic!("help omits '{}'", sub.get_name()));
            for alias in sub.get_visible_aliases().chain(sub.get_all_aliases()) {
                assert!(
                    row.contains(alias),
                    "help row for '{}' omits alias '{alias}'",
                    sub.get_name()
                );
            }
        }
    }

    #[test]
    fn grouped_help_lists_every_global_option() {
        for arg in Cli::command().get_arguments() {
            let long = arg.get_long().expect("global options have a long name");
            assert!(
                TOP_LEVEL_HELP.contains(&format!("--{long}")),
                "help omits --{long}"
            );
        }
    }

    #[test]
    fn a_near_miss_or_plain_word_suggests_one_command() {
        for (word, expected) in [
            ("chek", "check"),
            ("chekc", "check"),
            ("claen", "clean"),
            ("tidyy", "tidy"),
            ("undoo", "undo"),
            ("cleanup", "clean"),
            ("delete", "clean"),
            ("setings", "check"),
            ("histroy", "history"),
            ("CLEAN", "clean"),
        ] {
            let error = Cli::try_parse_from(["privr", word]).unwrap_err();
            let text = unknown_command(&error).expect("an unknown command");
            assert!(
                text.contains(&format!("Did you mean 'privr {expected}'?")),
                "{word}: {text}"
            );
        }
        let error = Cli::try_parse_from(["privr", "zzzzzz"]).unwrap_err();
        let text = unknown_command(&error).expect("an unknown command");
        assert!(!text.contains("Did you mean"), "{text}");
        assert!(text.contains("privr --help"));
        for other in [
            &["privr", "profiles", "lst"][..],
            &["privr", "check", "--detail"],
        ] {
            let error = Cli::try_parse_from(other).unwrap_err();
            assert!(unknown_command(&error).is_none(), "{other:?}");
        }
    }

    #[test]
    fn completions_cover_every_visible_command_for_each_shell() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
            clap_complete::Shell::Elvish,
        ] {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "privr", &mut script);
            let script = String::from_utf8(script).unwrap();
            for sub in Cli::command().get_subcommands() {
                if sub.is_hide_set() {
                    continue;
                }
                assert!(
                    script.contains(sub.get_name()),
                    "{shell} completions omit '{}'",
                    sub.get_name()
                );
            }
        }
    }

    #[test]
    fn usage_names_the_command_not_the_executable() {
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Usage: privr [OPTIONS] [COMMAND]"), "{help}");
    }

    #[test]
    fn inspect_help_summary_is_platform_neutral() {
        assert!(
            TOP_LEVEL_HELP.contains("Measure Firefox, workspace or package caches without cleanup")
        );
        assert!(!TOP_LEVEL_HELP.contains("Mac package caches"));
    }
}
