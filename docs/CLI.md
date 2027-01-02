# CLI contract

## Status

This is the target contract, not a description of the current build. What
exists today, and where it falls short of this contract, is recorded in
[ROADMAP.md](../ROADMAP.md#current-state).

## Design goals

The CLI should be understandable at a terminal and predictable in automation.
Read-only actions are obvious. Mutating actions recompute and show a plan,
capture only needed prior state, verify the result, and report honestly what was
and was not changed.

Automation and agent callers are first-class. Output is deterministic, ordered,
and versioned, and every result carries enough context to be explained without a
second call.

## Canonical command surface

```text
privr
privr tidy [--preview] [--yes] [--details] [--files-only | --settings-only] [--exclude <category-or-id>]...
privr tidy [--preview] [--yes] [--details] --only <id> [--only <id>]...
privr inspect <firefox|browsers|workspace|homebrew|packages|flatpak>
privr inspect scratch <ROOT>
privr check [<section>] [--details] [--profile <name> | --policy <path>] [--control <id-or-prefix>]
            [--section <name>] [--all]
            [--save-baseline <file> | --since-baseline <file> | --compare <file> | --capture <dir>]
privr explain [<control-id-or-topic>]
privr list [--platform <name>] [--profile <name>] [--section <name>]
privr plan [--profile <name> | --policy <path>] [--control <id-or-prefix>]
           [--section <name>]
privr recommend [--workload <general|developer|creative|mobile|high-assurance>]
                [--max-friction <tier>] [--dimension <dimension>]
privr simulate [--profile <name>] [--control <id-or-prefix>] [--section <name>]
privr apply [--profile <name> | --policy <path>] [--control <id-or-prefix>]
            [--section <name>] [--yes] [--force] [--accept-risk <control-id>]
privr clean [--details] [--quick | --category <name>] [--target <id>] [--polite] [--preview] [--yes]
privr history
privr rollback [<transaction-id>] [--section <name>] [--yes] [--elevate]
privr profiles list
privr profiles show <name>
privr profiles validate <path>
privr mcp [--allow-apply]
privr doctor
privr version
privr update [--check] [--yes]
privr completions <bash|zsh|fish|powershell|elvish>
```

`privr` without a subcommand means `privr check`.
- `check` aliases: `status`, `scan`, `audit`
- `plan` alias: `diff`
- `apply` aliases: `fix`, `harden`
- `rollback` aliases: `restore`, `undo`
- `history` alias: `log`

## Global options

| Option | Behavior |
|---|---|
| `--format text\|json` | Output format. Default `text` on a terminal. |
| `--detail ids\|summary\|full` | Machine-readable verbosity tier. Default `summary`. |
| `--color auto\|always\|never` | Overrides `NO_COLOR` when given explicitly. |
| `-v`, `-vv` | Increase diagnostic verbosity on standard error. |
| `-q` | Suppress non-essential output. Errors still print. |
| `--no-input` | Never prompt. Any operation that would require confirmation fails closed. |
| `--root <path>` | Read platform state from an alternate root. Read-only, and refused by every mutating command. |

`--detail` changes how much of each result is emitted. It never changes which
controls are included and never changes an outcome. Truncation, if any, is
always reported.

`--root` exists for testing and offline analysis of captured state. It is
rejected by `apply`, `purge`, and `rollback` without exception.

## `check`

`check` observes effective machine state and compares enforce-mode controls with
the selected policy. It does not mutate, and it does not request elevation
merely to turn an unreadable result green.

Start with `privr` for a summary. It lists drift and unknown results, groups
manual reviews and keeps exclusions separate from passing checks. In a
terminal it then says "No changes made" and lists numbered next steps, one
per line, showing only those that apply: when privr can change a setting,
review cleanup and fixes together or preview privacy changes; then preview
everyday cleanup, see check details, and an
advanced thorough cleanup. Every choice still previews and asks before any
change. Enter, end of input, unknown text and ambiguous words such as `clean`
select nothing. The earlier letters (`b`, `d`, `c`, `e`, `t`) still select
their listed action. Use `privr check --details` for IDs and guidance or
`privr check --all` to include every result. JSON is unchanged.

Use `privr check <section>` to focus on one section, including passing and
inactive settings. For example, `privr check clipboard` reads Windows history
and sync independently. With sync off it skips the automatic upload mode.
It never reads clipboard contents or assumes which mode was saved.

- `--section <name>` and `--control <id-or-prefix>` are repeatable filters.
  Use them without a positional section.
- `--profile` selects a built-in policy. `--policy` loads a local policy.
- `--compare <saved-check.json>` compares observations against a saved report
  or reduced baseline file and exits `1` on any standing or regressed drift
  (see [POST_UPDATE_WORKFLOW.md](POST_UPDATE_WORKFLOW.md)).
- `--save-baseline <file>` explicitly exports a reduced, privacy-preserving
  baseline JSON file atomically to the operator-named path (replacing any
  existing file there). Default `privr check` remains strictly read-only and
  writes nothing.
- `--since-baseline <file>` runs a fresh read-only check against a saved
  reduced baseline or schema 2/3 report using change-only exit codes (`0` when
  complete with no new drift even with standing drift, `1` on new drift,
  `2` on invalid/incompatible/cross-platform baseline, `3` when incomplete or
  visibility was lost), while always reporting current status, standing drift
  count, and baseline age.
- `--capture <dir>` (Windows only) also writes what each compiled probe read,
  one JSON file per control, into a new directory. Nothing else is collected.
  Free text becomes `PRIVR-REDACTED`, decoded text is shown, and a file is written only if replaying
  it gives the same result. It reads the settings a second time and judges them
  by the catalogue's own desired values, not by a policy file. Read the files before sharing them. The check keeps
  its usual exit code; a failed capture exits `2`.

## `explain`

Running `privr explain` without arguments (or with `overview`) lists the topics and what each check result means. `privr explain posture` (or `score`, `critical`) renders an educational walkthrough explaining:
- exact posture scoring math (`Compliant Controls / Evaluated Controls`);
- the five orthogonal posture dimensions;
- the four operational friction tiers;
- the five most critical Windows privacy and security controls (`llmnr`, `wpad`, `error-reporting`, `inventory-collector`, `delivery-optimization`);
- recommended next commands (`privr diff`, `privr fix`).

Running `privr explain storage` (or aliases `trim`, `wipe`, `sanitization`, `ssd`) details:
- flash and magnetic storage, including the limits of file overwrites;
- TRIM and logical deallocation, including what a read of discarded space can establish;
- the role of encryption when an adversary has physical access;
- the distinction between routine cleanup and verified media sanitization. [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final).

Running `privr explain shell` (or aliases `history`, `psreadline`, `bash`, `zsh`) details:
- physical retention mechanics of PSReadLine, GNU Readline, and Zsh history;
- accidental credential leakage in CLI flags and multi-line pastes;
- recommended session-only command recall configuration (`Set-PSReadLineOption -HistorySaveStyle SaveNothing` in PowerShell, `HISTCONTROL=ignorespace` or `HISTFILE=/dev/null` in Bash/Zsh);
- operational tradeoffs and the boundary between user command recall and operating system security audit logging.

`privr explain privacy` prints the offline [setup checklist](PRIVACY_SETUP.md)
for the current platform. JSON contains `schema`, `platform` and `steps`.
These are manual instructions. Use `check` for measured results.

`privr explain residue` (aliases `clean`, `purge`, `forensics`, `cache`, `caches`)
lists every compiled cleanup ID by category, including empty targets. It does
not inspect files. JSON contains `schema`, `platform` and `targets`, including
tradeoffs, polite retention and elevation requirements. Text also covers:
- local forensic artifact generation across Windows, Linux, and macOS;
- thorough default cleanup versus polite retention mode (`--polite`);
- safe handling of locks, in-use files, and strict preservation of cookies, passwords, and sessions.

Passing an exact posture control identifier (e.g. `privr explain windows.security.llmnr`) inspects deep technical evidence:
- current and desired semantic values;
- data involved and likely destination;
- privacy benefit, and security or functionality tradeoffs;
- any mitigation that preserves the affected capability;
- platform, version, edition, architecture, and scope;
- management source and effective-state logic;
- required privilege and restart behavior;
- observation, apply, verification, and rollback support;
- reversibility class, and why remediation is unavailable when it is;
- primary source links, last review date, and last verified platforms.

Passing an exact cleanup target identifier (e.g. `privr explain windows.residue.temp` or `privr explain browser.residue.firefox-cache`) inspects the compiled target metadata:
- target title, ID, category, and scope/elevation requirement;
- thorough default versus `--polite` retention behavior;
- risk-acknowledgement requirement;
- description of what is cleaned, tradeoffs, irreversibility, and open-application caveats;
- actionable preview command (`privr clean --preview --control <id>`).

Explanatory prose lives here rather than being inlined into every result, so a
full report stays small enough for a constrained context window.

## `list`

`list` enumerates the catalogue rather than evaluating the host. It is the
capability manifest: every control, its section, risk, reversibility, maturity,
remediation mode, and applicability. It answers "what could this tool do" as a
separate question from "what is true here".

## `plan`

`plan` is always read-only. It displays the exact eligible changes grouped into
sections, with dependencies, scope, privilege boundaries, required
acknowledgements, and pending effects.

`plan` supports `--workload <persona>` and `--max-friction <tier>` to preview
recommendations tailored to specific operational requirements. Controls that require
administrative elevation are annotated with `[requires elevation]`.

Plans are not saved as executable files. They create stale-state and local data
risks. `apply` recomputes from fresh observations and compares each target again
immediately before writing.

Plan JSON includes `evaluated`, `could_not_be_established`, `complete`, and
`unresolved_controls` in schema 1. The unresolved count includes unknown,
not-checked, and error outcomes in the selected scope. The list contains
their control IDs in catalogue order. A complete plan evaluated at least one
control and had no unresolved controls. Completeness describes the evidence
and can coexist with drift, review items, or policy exceptions. Text identifies
the same unresolved controls for follow-up with `privr explain <control-id>`.

## `apply`

In an interactive terminal, `apply` displays the fresh plan and requests
approval section by section. The operator may approve a section, decline it, or
stop entirely.

`apply` supports `--workload <persona>` and `--max-friction <tier>` to execute
defensive, adaptive hardening without running ad-hoc scripts. By default, running
`privr apply` targets the `general` daily-driver persona and `tier1-cosmetic` friction
ceiling, applying high-impact privacy protections with zero workflow disruption.

**Native and adaptive elevation handling:**
- User-scope and machine-scope subplans are evaluated with elevation awareness.
- When run interactively, `apply` displays the planned changes and prompts for confirmation. If changes require elevation, confirming triggers native elevation in-place (UAC prompt on Windows via `Shell.Application`, or `sudo` on Unix) without requiring terminal hopping.
- Operators can pass `-e, --elevate` to explicitly authorize elevation handoff.
- In non-interactive contexts (scripts, CI) without `--elevate`, unprivileged batch runs defensively defer machine-scope changes, apply user-scope remediations, report `requires_elevation_drift` honestly, and exit with code 0.
- If a user explicitly specifies a machine-scope control via `--control <id>` while
  unelevated and without `--elevate`, `apply` fails closed with clear elevation guidance and exits with code 4.

**Stopping partway is a success.** Approving two sections and declining the rest
is a completed operation with exit code `0`, not a partial failure. Every
approved change is verified and journaled.

Consent is split rather than blanket:

| Flag | Authorizes |
|---|---|
| `--policy <path>` | Load a custom policy file (TOML/JSON) extending a profile with overrides and exceptions. |
| `-e, --elevate` | Request native in-place elevation (UAC on Windows, sudo on Unix) to apply machine-scope changes without switching terminals. |
| `-i, --interactive-sections` | Step through planned changes section by section with interactive approval. |
| `--yes` | Standard-risk changes in noninteractive use. Nothing else. |
| `--workload <persona>` | Tailor candidate remediations to a persona (`general`, `developer`, `creative`, `mobile`, `high-assurance`). |
| `--max-friction <tier>` | Cap remediation candidate friction (`tier0-transparent`, `tier1-cosmetic`, `tier2-workflow-altering`, `tier3-incompatible-or-tradeoff`). |
| `--force` | Nothing. It is accepted for compatibility, never overrides external management, and never substitutes for `--accept-risk`. |
| `--accept-risk <control-id>` | One named control carrying a security tradeoff, destructive effect, or major functionality change. Repeatable. Never accepts a class or a wildcard. |

`--yes` must not authorize an unnamed security reduction, destructive operation,
logout, restart, account unlink, or data deletion. Those require the specific
control to be named.

Only controls with verified observation, a compiled typed adapter, exact
rollback, and successful native tests are eligible for automatic remediation.
Externally managed controls are not overwritten. On a device managed by an
organization (MDM enrollment or directory Group Policy), no control that writes
a policy store is applied; `plan` and `apply` warn about the management and
report `managed_withheld` in JSON. When management cannot be established,
machine policy stores are left unchanged.

## `recommend`

`recommend` generates prioritized, explainable remediation recommendations
based on evaluated machine drift, workload personas, and friction ceilings.
It examines the full eligible compiled catalogue across profiles, then applies
the workload, dimension, and friction filters. This differs from `check`, which
defaults to strict. Only confirmed drift produces a recommendation. An empty
list does not establish compliance: unknown, unchecked, and filtered controls
remain outside that claim. Use `check` for selected-profile completeness.

Instead of reducing complex operational trade-offs to a lossy scalar score,
recommendations are ordered by friction tier (Tier 0 Transparent, Tier 1 Cosmetic,
Tier 2 Workflow-Altering, Tier 3 Incompatible/Tradeoff) and tailored to specific
workload personas:

- `general`: daily-driver workstation with zero workflow disruption;
- `developer`: uses a Windows reporting-specific rationale; other controls keep
  their own platform rationale and diagnostic tradeoffs. Linux core retention
  removal is Tier 3 and is excluded by a lower friction ceiling;
- `creative`: preserves local thumbnail caching for image and video asset curation;
- `mobile`: suppresses broadcast protocols (LLMNR, WPAD) on untrusted Wi-Fi while
  omitting slow pagefile clearing on shutdown;
- `high-assurance`: air-gapped workstation with maximum memory and disk lockdown.

## `simulate`

`simulate` performs an in-memory counterfactual dry run projecting posture
vector transitions, friction tier breakdowns, and pending restart or signout
requirements without modifying machine state.

Options:
- `--profile <baseline|strict|restrictive>`: Target policy profile to simulate (default: `strict`).
- `--policy <path>`: Simulate applying a custom local policy (TOML/JSON) with overrides and active exceptions.
- `-s, --section <name>`: Simulate changes only in specific posture section(s).
- `-c, --control <id>`: Simulate changes only for specific control(s).

It computes the exact transition from current posture to simulated posture across
all five posture dimensions (`Behavioral & Commercial`, `Forensic Residue`,
`Network Exposure`, `Diagnostic & Crash`, `Sensor & Perimeter`), distinguishing automated
remediation candidates from unautomated drift. Text output displays dimension columns as
`c/d/c` (`compliant / drift / could not tell`). Active policy exceptions remain respected
and are excluded from counterfactual remediation. The projection is a best case: it
assumes every eligible automatic write succeeds and verifies on re-read.

## `tidy`

Review quick cleanup and the lowest-friction reversible fixes together.
In a terminal `tidy` shows the review and asks once. Without `--yes`,
`--preview`, `--no-input`, JSON, or a redirected input or output stream
always produces a preview. The preview JSON object has `schema: 1`,
`preview: true` and `review`. A null `files` or `privacy` means that phase
was not requested. Skipped rows do not count toward the estimate. Use
`--details` to see IDs and tradeoffs.

`--yes` (`-y`) shows the same review and approves exactly that selection
without a prompt, including with JSON, pipes and `--no-input`. It never
widens eligibility: targets needing elevation or risk acknowledgement,
admin-only drift and review items stay out. `--preview` still wins.
Approved JSON has `preview: false`, the `review` and a `result` object with
`cleanup` (null when no cleanup ran), removed, estimated, retained and
denied counts, `settings_verified`, `settings_journal_kept` and `stopped`
(null, or why the run stopped). Without a terminal to offer undo, the
settings journal stays on disk so `privr undo` can reverse it.

Use `--only` once per exact ID to limit both inspection and approval. For
example, `privr tidy --only dev.residue.cargo-cache --only windows.advertising.id`
reviews only those two targets on Windows. The ordinary eligibility rules
still apply. Prefixes, categories, duplicate IDs and mixing `--only` with
exclusions or phase filters are refused. An empty result never widens scope.

Use `--exclude dev` to keep packages for offline use. Repeat the option
for additional categories or exact quick IDs. Unknown exclusions refuse
before scanning. Only nonempty, unskipped targets enter approval.
Targets are scanned on a few worker threads, so one slow target such as a
large Temp folder no longer delays the rest. On Linux and macOS each target
also shares its folders between up to eight threads, because a cold scan
mostly waits on storage.

After approval `tidy` does not scan the approved targets again. It confirms
that each cache root still resolves where expected and that the reviewed
fixes still match the settings in effect. The delete walk then rechecks every
entry (links, age and eligibility) before removing it, and a root reached
through a link is skipped and reported. Caches that grew or shrank since the
review do not stop the run; the result shows what was removed next to the
estimate.

On unmanaged Windows, only verified automatic user-level drift in
`windows.advertising.id` and `windows.browser.edge.telemetry` is eligible.
Required Edge diagnostics remain. On unmanaged Linux in a live unprivileged
desktop session, verified Tier-0 user-level drift in
`gnome.crash-reporting.technical-problems`, `gnome.telemetry.software-usage`,
and `kde.user-feedback.global` is eligible (dconf locks, Kiosk locks, root,
unconfirmed sessions, and higher-friction controls are refused). A GNOME change
also needs the `dconf` command (package `dconf-cli` on Debian and Ubuntu) to
read your own value apart from an administrator default. Without it, `check`
still reports the setting and no change is offered. macOS checks only. A completed cleanup precedes any fixes. A declined or empty plan exits 0.
Success describes the selected work and never certifies the whole device.

When an approved run stops, the message says plainly what changed:

- A changed setting, an unconfirmed cache root or a journal refusal before
  any change prints `Nothing changed: files and settings untouched.` with
  the reason and exits 5.
- Ctrl-C after approval and before cleanup starts prints the same line and
  exits 130.
- A failed or interrupted cleanup keeps its recovery record, applies no
  settings and exits 4.
- Any stop after cleanup ran, or after a setting was written, exits 4 and
  never claims that nothing changed. Ctrl-C during the settings step stops
  before the next setting.

After successful verification the terminal offers `u` for up to five
minutes. Press Enter, Ctrl-C or close to forget; the run still exits 0.
Undo refuses a changed postimage. Output that cannot be written after a
change never stops the approved work; a JSON result that cannot be
delivered after a change exits 4.
Files are permanent. After an interactive run, `privr undo` in another
process targets durable history, which may be an earlier apply. An
unattended `--yes` run instead keeps its settings journal for `privr undo`.

## `inspect`

Read-only aggregate file counts and logical byte estimates. JSON schema 1
includes the measurement convention and per-location states. Missing,
unknown, unsupported, denied, linked, configured and limited locations have
null totals. These results confer no deletion rights.

- `firefox` measures only `cache2` under expected profile cache roots. Linux
  reports the host and Flatpak separately. Paths alone cannot identify the
  active profile, installation, or sync status. For a single profile follow
  [Mozilla's instructions](https://support.mozilla.org/en-US/kb/how-clear-firefox-cache)
  and select only temporary cached files and pages. The CLI web cache target
  covers all eligible host profiles. It leaves `startupCache` alone.
- `browsers` measures read-only HTTP and shader caches across supported
  browsers (Firefox, Chrome, Chromium, Brave, Edge, and Safari on macOS)
  while excluding cookies, logins, browsing history, bookmarks, and
  persistent site storage.
- `workspace` requires the current directory's Cargo manifest and a tagged
  local `target`. It does not parse the project or invoke Cargo.
  [Cargo configuration files](https://doc.rust-lang.org/cargo/reference/config.html)
  in local or ancestor `.cargo` directories or Cargo home suppress the estimate,
  even if unrelated to build output. Known output overrides also skip it.
  Job scratch needs the separate `scratch` scope.
- `homebrew` measures the default Mac downloads cache. A custom root is
  skipped. Compare with `brew cleanup -n` on a trusted installation.
- `packages` measures standard Linux package cache directories (`pacman`,
  `yay`, `paru`, `apt`, `dnf`, `dnf5`) read-only without running any package
  manager. Use the distribution's own tool to prune safely.
- `flatpak` measures sandboxed Linux Flatpak app caches (`~/.var/app/*/cache`)
  and the user Flatpak cache read-only without running `flatpak`, touching
  app config or data, or following symlinks.
- `scratch <ROOT>` measures one job scratch root that a harness, such as an
  agent tool or build runner, owns. The root is never guessed or searched for.
  It must be a real path: one with `..` or a linked ancestor is refused. On
  macOS `/tmp` and `$TMPDIR` pass through links, so name the `/private` path.

### Job scratch receipts

Each direct child directory of the named root is one job. A harness that wants
its jobs counted writes `.privr-job.json` directly inside each job directory:

```json
{"schema": 1, "kind": "privr.job-scratch", "state": "completed", "resumable": false}
```

All four fields are required. `state` is `active` or `completed`. Write
`active` when the job starts. Write `completed` with `resumable: false`, by
atomic replacement, only after the approved deliverables have moved out and
nothing will return to the directory. Unknown fields and files over 4 KiB are
refused, so a receipt has no place for paths, names or contents.

Only that final receipt makes a job's bytes disposable. Everything else is
counted as an entry, not measured, and listed by reason:

| Reason | Meaning |
|---|---|
| `active`, `resumable` | The owner says the job is not closed. |
| `no_receipt`, `malformed_receipt`, `unsupported_receipt` | Closure is unknown. |
| `nested_job`, `repository` | Another receipt below the job's top level, or a `.git` entry, was found inside. |
| `linked` | A link or, on Windows, a reparse point was met. |
| `other_filesystem`, `foreign_owner` | An entry has a different device or owner than the root. Compared on macOS and Linux only. |
| `changed` | The job directory was replaced or removed during inspection. |
| `too_deep` | Directories are nested more than 48 levels below the job. |
| `unreadable`, `unsupported_entry` | The job could not be measured completely, or holds a special file. |
| `not_a_job` | The entry is not a directory. |

Age, names and missing processes are never used. One doubtful entry keeps the
whole job. A harness that was killed leaves `active` behind, so its job stays
unknown until the owner settles it.

These conditions refuse the whole root, and `state` says which applied:

- `linked`, `missing`, `denied`, or `unknown` for a path that is not usable.
- `foreign_owner`: on macOS and Linux, the root is not owned by the effective user
  running the command. Other platforms do not check this yet.
- `job` or `repository`: the root itself holds `.privr-job.json` or `.git`.
- `limit`: the root and all its jobs exceed 250,000 entries together.
- `changed`: the root was replaced during inspection.

The result is a point-in-time snapshot. Each counted job's receipt and
directory identity are checked again after its walk and once more before the
totals. File changes inside a job that keeps its closed receipt are not
detected, nor is anything after the last check. A mount is noticed only when
its device differs, so a bind mount from the same filesystem is measured as
part of the job.

JSON schema 1 has `state`, `disposable` (`jobs`, `files`, `logical_bytes`,
`reclaimable_bytes`), `kept` (`reason`, `entries`), `measurement` and
`guidance`. `disposable` and `kept` are null unless `state` is `measured`.
`logical_bytes` counts a hard-linked file once. `reclaimable_bytes` is the
allocated size on macOS and Linux, without files that also have a name outside
the closed jobs. On Windows it is null because allocated size is not read.
Transparent compression, copy-on-write sharing and snapshots can still make
the space actually freed smaller. Output never includes paths or job names, and no command deletes
scratch. The exit code is 0 for any completed inventory, including a missing or
refused root. Read `state`.

## `clean` (alias: `purge`)

See [platform status](../ROADMAP.md#current-state). For everyday cleanup,
`privr clean --quick` selects the `quick` category. It covers browser, app,
thumbnail, shader and package caches, plus your temporary files on Windows and
your crash dumps and reports on Windows and macOS once they are a week old.
`-c caches` omits both. Neither preset selects agent traces, command history,
recent lists or elevated system maintenance.
`--quick` conflicts with `--category`, `--trim` and `--elevate`. Narrow it with
`--target` (alias for `--control`) or `--polite`. The default entry menu
lists everyday cleanup and, labeled advanced, thorough cleanup. Both still
ask before deletion. If no eligible files are found, interactive quick
cleanup exits without deleting anything. JSON output never prompts; without
`--preview` or `--yes` it fails closed like other noninteractive use.

The short preview groups routine targets and shows an estimate. Press `d`
before approval to expand the same scan. This does not approve anything.
`--details` also shows target IDs and per-target results. The terminal tracks
the active step and completed targets. Locked, denied and unstarted work stays
visible in the short result. Use `--format json` for structured reports.

```text
privr explain residue
privr clean --quick --preview
privr clean --quick
privr clean --target dev.residue.cargo-cache --preview
```

Windows user temp cleanup only considers files last modified at least seven
days ago under `%LOCALAPPDATA%\Temp`. It ignores `TEMP` and `TMP` overrides.
Files with unreadable or future timestamps stay in place. Windows npm cleanup
targets `_cacache` only. VS Code service worker data is excluded.

Crash dump cleanup uses the same seven-day rule in every mode, including
`-c crash` and thorough cleanup, so a recent crash can still be looked into. On
Windows it covers `*.dmp` in `%LOCALAPPDATA%\CrashDumps` and your own Windows
Error Reporting files. On macOS it covers reports in
`~/Library/Logs/DiagnosticReports`. On Linux, systemd already removes its core
dumps on a schedule. Skip them with `--exclude crash` in `tidy`.

`clean` removes supported local privacy residue. The default includes compiled
cache and temporary-file targets, recent-file lists, and the default PowerShell
ConsoleHost history file. Ordinary history loss and cache rebuilding are expected
consequences, disclosed in the preview. Actual target coverage depends on the
platform.

Browser cleanup strictly separates three data classes:

- **Browser caches** (`-c browser`, `-c browsers`, `-c browser-cache`; IDs
  `browser.residue.<browser>-cache`): automated local-only removal of HTTP
  caches, bytecode, and GPU/shader caches. Leaves cookies, active sessions,
  browsing and download history, localStorage, IndexedDB, saved passwords,
  bookmarks, extensions, and downloaded files byte-identical.
- **Browser history** (`-c browser-history`; IDs `browser.history.<browser>`):
  explicit opt-in only, excluded from default `clean`, `--quick`, `-c caches`,
  `-c browser`, `-c all`, and `tidy`. Carries `risk: "browser_history_sync_risk"`,
  cloud/account sync warnings (including Safari iCloud history sync), and
  `native_handoff` browser UI instructions. Requires `--accept-risk <id>` on
  non-preview runs; privr refuses direct browser SQLite database edits and
  exits `5` with `status: "handoff_required"` when only native-handoff targets
  are selected rather than claiming deletion.
- **Browser site data** (`-c browser-site-data`, aliases `cookies`,
  `site-data`; IDs `browser.site-data.<browser>`): explicit opt-in only,
  excluded from default `clean`, `--quick`, `-c caches`, `-c browser`,
  `-c all`, and `tidy`. Covers cookies, active sessions, localStorage,
  IndexedDB, and persistent site storage with `risk: "site_data_sign_out_risk"`
  and sign-out / unsynced offline data warnings. Requires `--accept-risk <id>`
  on non-preview runs; privr refuses direct encrypted-store or database edits
  and shows native browser UI handoff instructions (`not_run_native_handoff`)
  instead of claiming deletion.

On Windows the thorough default also covers at least everything Disk Cleanup
covers ([decision 13a](DECISIONS.md#13a-cleanup-covers-at-least-what-windows-disk-cleanup-covers)).
The `windows.system.*` targets are machine scope: system Temp of any age, the
Windows Update download cache, system memory dumps, system error reports, and a
Disk Cleanup sweep with every registered handler except Downloads and File
History. The sweep empties the Recycle Bin, removes `Windows.old` (no going back
to the previous Windows version), and removes superseded update backups
(installed updates can no longer be uninstalled). It reports the measured
free-space gain rather than file counts. User-scope targets run first; machine
targets then run in one elevated session. A terminal confirmation raises the UAC
prompt; scripts pass `--elevate` (`-e`). Without elevation, or when the prompt
is declined, those targets are listed as not run and the exit code reflects only
what ran. `--polite` keeps the Disk Cleanup sweep out of scope.

In a terminal, `clean` displays the selected targets and tradeoffs, then asks for
one confirmation. Without a terminal (or with `--no-input`), `clean` fails closed
with exit code `2` unless `--preview` (`--dry-run`) or `--yes` is supplied, writing
nothing to standard output and modifying nothing.
`clean --yes` confirms permanent cleanup of the selected scope, including
supported history. Routine activity targets do not require separate
`--accept-risk` flags. That flag remains available for targets explicitly marked
as needing additional acknowledgement.

`--preview` (or `--dry-run`) always prevents deletion and exits `0`, even with
`--no-input` or `--yes`, and allows inspecting risk labels, sync warnings, and
native handoff instructions without `--accept-risk`.
`--polite` reduces selection by retaining convenience-sensitive categories such
as recent activity and thumbnails. `--control` and `--category` narrow scope.
Run `privr clean --help` for categories and aliases available in the current
build. The CLI and MCP report the same set when a category cannot be selected.
Filters limit inspection as well as deletion. Use `privr clean -c caches` to
skip scanning temporary files, including deep Windows Temp trees. Close
affected apps before retrying locked items. Leave restricted items alone.
The short preview groups routine caches. Use `--details` to see IDs, counts
and tradeoffs for populated targets. Use `privr explain residue`
for IDs even when nothing is eligible. JSON preview and
execution reports use `"mode": "aggressive"` (and cleanup journals record
`"profile": "clean:aggressive"`) as the stable schema-1 serialized name for
thorough mode, and `"mode": "polite"` (`"profile": "clean:polite"`) for
`--polite`. JSON preview and execution items include additive `trade_off`, `risk`
(`safe_cache`, `local_history`, `browser_history_sync_risk`,
`site_data_sign_out_risk`, or `system_maintenance`), and optional
`sync_warning` and `native_handoff` fields; older items without them remain
readable. Executed `PurgeReport` JSON includes additive
`not_run_native_handoff` alongside `not_run_requires_elevation`, and uses
`"status": "handoff_required"` (CLI exit `5`) when only native-handoff targets
were selected so privr never claims deletion it did not perform. Preview items
expose `files_affected` and `bytes_affected`.
Schema 1 retains `files_removed` and `bytes_reclaimed` as compatibility
aliases in previews. Consumers should use the affected fields when
`dry_run` is true and the removal fields for executed cleanup. Text summaries
count targets from which files were removed and all attempted targets.
Unknown `--control` or `--category` selectors fail with exit
code `2` without mutating or writing a transaction journal.

Deletion cannot be rolled back. Close affected applications first: open shells
and desktop applications can recreate records. The PowerShell target does not
cover customized history paths, other hosts, or in-memory recall. Cleanup does
not disable future recording or clear cloud copies. It does not establish
physical-media sanitization.

Actual user content, credentials, recovery material, and security/audit logs
remain outside routine cleanup. Do not kill applications or bypass locks. On
Unix, XDG overrides and HOME fallbacks must resolve to absolute roots; selected
cleanup and journal access are refused when the required root is unavailable.

`--trim` requests separate free-space maintenance. A discard request can
prevent recovery of previously deleted data. It cannot prove erasure or
measure flash wear. Windows requires one matching SSD before requesting
[retrim](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/defrag).
Linux requires a non-rotational device advertising discard in its
[block queue](https://docs.kernel.org/5.16/block/queue-sysfs.html) and a
successful [fstrim dry run](https://man7.org/linux/man-pages/man8/fstrim.8.html).
The filesystem can still reject the request. Manual TRIM is unavailable
on macOS. A skipped terminal or client form preview never grants permission
for a later TRIM. Cleanup journals record selected target IDs,
per-target aggregate counts, and explicit progress states. They cannot restore
deleted files.

SIGINT and SIGTERM request a stop between files. An interrupted run prints its
partial totals and exits `4`; MCP returns the same partial report with
`isError: true`. Cleanup removes everything it can. Files that are locked by
a running application or deny access are skipped, counted per target, and
summarized (`Skipped: N locked (in use), M access denied`); they do not stop the
run or fail it, and cleanup never kills applications or bypasses locks. On
Windows, a folder that cannot be held safely in place while it is emptied is
left alone, counted once, and explained in `skipped_reason`, including when the
disk is too full to create the empty file that holds it. Like a locked file or
a location reached through a link, such a folder is a skip and not a failure: a
run that only skipped things exits `0` with verdict `Completed with skips`, even
when a target's only folder was left alone. A target that reports an `error`
is failed, later targets still run, and the run exits `4`. A failed
progress-journal write stops later targets. Failure to prepare the journal
refuses cleanup before deletion (exit `5`).
External hardware maintenance completes its current subprocess before the
cancellation request is reconciled; it is journaled separately before execution.

A hard kill or crash can leave `running` in the journal. `history` labels that
record unfinished with completion unverified. Totals are the last durable
checkpoint, not a reconstruction of everything that might have been deleted.
Legacy cleanup records without progress metadata have unknown completion and
unknown totals. Neither case is reported as completed.

## `rollback`

With no reversible transaction, `rollback` exits `5` and distinguishes empty
history from recorded irreversible cleanup. It never restores deleted residue.

Without an ID it reverses the latest change. If a record that may be newer
cannot be read, because it is damaged or a newer privr wrote it, `rollback`
names that record, changes nothing and exits `5`. An explicit ID still works.

`rollback` accepts only an internal transaction ID. It never reads a caller-
selected snapshot file as an elevated mutation request.

Before restoring a value, it confirms that current state still equals the
transaction's verified postimage. It refuses overlapping older transactions and
external changes. `--section` restores one section of a transaction rather than
all of it.

Undo restores the stored value, not always its spelling. In KDE's
`PlasmaUserFeedback`, a line such as `FeedbackLevel[$e]=64` comes back as
`FeedbackLevel=64`, which KDE reads the same way, and repeated lines become one.

Results separate `restored`, `skipped`, `conflict`, `failed`, and
`manual_recovery` items. A refusal that changes nothing exits `5`. A rollback
that fails partway exits `4`.

Rollback is verified and best-effort, not globally atomic.

## `history`

History stores mutation transactions, not full audit reports. It contains the
minimum state required for conflict detection and rollback. Default output shows
transaction ID, human-readable UTC time, policy digest, control IDs, scope, reversibility,
and result. Entries are ordered newest first in text output and chronologically in JSON output.

Records that cannot be read are named above the list, or on standard error with
`--format json`. A purge keeps them.

`history purge` deletes transaction records the operator no longer wants to
keep. It is the operator's own record and they may destroy it. Purging a
transaction record makes its changes unrollbackable, and the command says so
before proceeding.

No command exposes an arbitrary transaction storage path. See
[PRIVACY.md](PRIVACY.md).

## `mcp`

`mcp` runs a stdio server exposing `privr` to an agent harness.

Read-only tools are always available. Mutating tools are **absent from tool
discovery entirely** unless `--allow-apply` is passed. There is no mode flag on
a mutating tool, and no dry-run boolean on apply: a read is a different tool from
a write.

Every mutating tool needs a server started with `--allow-apply`, and then the
person's answer in a form their own client shows. `privr_apply`,
`privr_rollback` and a `privr_history` purge have no other path: anything but a
2026-07-28 request that declares form elicitation is refused, with the terminal
command to run instead where one is safe to suggest. `yes: true` is set by the
caller, so it is never consent for these three. `privr_clean` still accepts it
from a client without forms, and never from one that has them
([docs/AGENT_INTERFACE.md](AGENT_INTERFACE.md#approval)).

`privr` makes no network requests and never calls a language model. The server
speaks over standard input and output only. `privr_check`, `privr_plan`, `privr_simulate`,
and `privr_apply` accept an optional `policy` argument (file path or inline TOML/JSON) allowing
autonomous agent workflows to audit, plan, and apply settings against enterprise policies.
`privr_apply` and `privr_clean` accept `accept_risk` for explicit authorization of high-friction
or risk-acknowledged actions. `privr_rollback` validates host platform matches the transaction
journal and supports `section` filtering.

## `doctor`

`doctor` reports non-identifying capability information:

- operating-system version, edition, and architecture;
- current privilege and supported elevation path;
- whether relevant external management is present;
- compiled platform adapters, with live capability explicitly unverified;
- transaction-root permission and reparse-point checks;
- catalogue staleness summary;
- catalogue, policy, report, and journal schema versions.

It does not print tenant IDs, enrollment IDs, account IDs, security identifiers,
policy object identifiers, usernames, or machine identifiers.
Windows editions are shown as not applicable on Linux/macOS, distinct from an
unknown edition. Linux privilege uses the effective UID from `/proc/self/status`,
not environment variables. A rolling distribution can have a known ID and no
numeric version; that version remains unknown for applicability. Reported
elevation mechanisms are implemented paths, not proof that the helper is
installed. A successful storage check does not attest other host capabilities.
The fixed Linux discovery interfaces follow the kernel's
[procfs UID ordering](https://www.kernel.org/doc/html/latest/filesystems/proc.html)
and the [os-release specification](https://www.freedesktop.org/software/systemd/man/latest/os-release.html).
`/etc/os-release` exclusively takes precedence over the vendor file; an
unreadable or malformed present file does not permit a lower-priority fallback.

## `update`

`update` brings the installed binary up to date. It is the only command that
contacts the network, and only when invoked. Installing is covered in
[INSTALL.md](INSTALL.md).

It runs in one of two modes:

- **Source mode** when the binary is a source build (`privr version` reports
  `Build: source`), the git checkout it was built from still exists, and the
  running binary is in Cargo's bin directory (`$CARGO_INSTALL_ROOT/bin`,
  `$CARGO_HOME/bin`, or `~/.cargo/bin`), so `cargo install` replaces it.
- **Release mode** otherwise, including every binary built by the release
  workflow (`Build: release`). The workflow sets a build-time marker, so this
  never depends on where the binary happens to live.

`--format json` reports carry `"mode": "source"` or `"mode": "release"`.

A copy installed by Homebrew, Scoop or WinGet belongs to that package manager.
`update` refuses to replace it with exit `5`, before any network access, and
prints the command to use instead. `update --check` still reports the latest
release, and its JSON names the package manager in `managed_by`. The package manager is recognized by where the running binary is. A
WinGet install into a folder chosen with `--location` is not recognized.

### Release mode

Release mode follows `https://github.com/blisspixel/privr/releases/latest` with
the system `curl` (HTTPS only, user configuration ignored). It must end at
`https://github.com/blisspixel/privr/releases/tag/vMAJOR.MINOR.PATCH`, and that
version is compared with the running one. Any other address, such as a sign-in
page or a pre-release, is a failed observation (exit `3`), never "up to date".
When a newer release exists, or for `--format json`, it also reads that
release's `SHA256SUMS`. Failing to read it exits `3`, unless GitHub answers that
the file does not exist.

For a two-step installation, read `privr update --check --format json`.
For release mode only, pass the reviewed version to
`privr update --yes --expect-release <version>`. A different latest version
or a source installation stops the update before downloading an archive.

`update --check` changes nothing. It exits `0` when the running version equals
or is newer than the latest release, and `1` when a newer release exists.

Without `--check`, `update` does nothing when no newer release exists; it
never downgrades. It refuses with exit `5` when the latest release does not
publish `SHA256SUMS` or that file does not list this platform's archive, and with
exit `4` when that file is malformed or lists the archive twice. Otherwise it
asks for confirmation (default no), naming the executable it will replace;
`--yes` skips the prompt, and without a terminal and without `--yes` it exits
`2`.

On confirmation it downloads the archive into a new private temporary directory.
All URLs are built from the validated version, never taken from a response.
Before anything is replaced:

- `SHA256SUMS` must list the archive exactly once and be well formed;
- the archive's SHA-256 must match that entry;
- the archive must contain the expected binary, extracted alone with the
  system `tar`;
- that binary must report exactly the release version.

Any failure exits `4` and changes nothing. A failed download exits `3`. The
binary is then copied beside the running executable and renamed over it: an
atomic rename on macOS and Linux; on Windows the running executable is first
renamed to `privr.exe.old`, restored if the swap fails, and deleted on a later
run. A failed replacement exits `4`. The temporary directory is always
removed.

### Source mode

Source mode brings the binary up to the latest `main` of the git checkout it
was built from. The build embeds the checkout's absolute path; reports show it
with the home directory replaced by `~`.

It runs `git fetch --prune origin` in the checkout, then reports the installed
commit, the checkout `HEAD`, `origin/main`, and the subjects of commits not
yet installed. Up to date means the installed binary was built from a clean
tree at exactly `origin/main`; the checkout's state never substitutes for that.

`update --check` changes nothing beyond remote-tracking refs. It exits `0`
when up to date and `1` when an update is available. `--format json` is
supported.

Without `--check`, `update` refuses with exit `5` when the checkout is not on
`main`, has uncommitted tracked changes, or has diverged from `origin/main`.
Otherwise it shows the incoming commits and asks for confirmation (default
no). `--yes` skips the prompt; without a terminal and without `--yes` it exits
`2`. On confirmation it runs `git merge --ff-only`, verifies `HEAD`, then
`cargo install --locked --path <checkout>`, streaming Cargo's output to
standard error. When the checkout is already at `origin/main` but the
installed binary is older, it rebuilds without merging.

On Windows a running executable cannot be overwritten, so the running binary
is renamed to `privr.exe.old` first, restored if the install fails, and
deleted on a later run.

If the checkout stops being a git work tree between mode selection and the
first git call, `update` prints the manual steps (`git pull`, then
`cargo install --locked --path .`) and exits `5`. A failed fetch exits `3`. A
failed fast-forward or install exits `4`.

## `completions`

`privr completions <shell>` prints a completion script for `bash`, `zsh`,
`fish`, `powershell`, or `elvish` to standard output. It changes nothing and
needs no journal or network. Redirect it where your shell loads completions:

```sh
privr completions bash > ~/.local/share/bash-completion/completions/privr
privr completions zsh > "${fpath[1]}/_privr"
privr completions fish > ~/.config/fish/completions/privr.fish
```

```powershell
privr completions powershell >> $PROFILE
```

The scripts are generated at run time with `clap_complete` (same maintainers as
`clap`), so they always match the installed binary.

## Selection

`--control` is repeatable. Each value is an exact semantic control ID or a
prefix made of whole dotted segments: `windows.browser` selects
`windows.browser.edge`, but `w` and `windows.brow` select nothing and fail as
unknown selectors. The same rule applies to `clean --control`.
`--accept-risk` never matches by prefix. Dependencies are added
automatically and shown in the plan.
The selector never accepts an operation, command, path, or wildcard supplied to
a shell.

`--section` selects a named section from the closed section list.

`--profile` and `--policy` are mutually exclusive. Built-in profiles are ordered:
`baseline`, `strict` (the default), and `restrictive`. Each is a strict superset
of the one below. No profile in that ladder contains a control that reduces
security; those require explicit selection and `--accept-risk`.

## Results

Outcome is one of `pass`, `drift`, `review`, `unknown`, `not_applicable`,
`not_selected`, `not_checked`, or `error`.

Separate fields describe management source, remediation and its reason, support,
reversibility, maturity, section, pending effect, and exceptions. See
[RESULTS.md](RESULTS.md) for exact definitions, aggregate rules, and
completeness rules.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, including an apply the operator intentionally stopped after approving some sections |
| `1` | Complete check with enforce-mode drift, or `update --check` found an update |
| `2` | Usage, policy parsing, or confirmation failure |
| `3` | Incomplete result caused by unknown state, unsupported scope, missing privilege, or failed observation |
| `4` | Apply, rollback, or update failed or was interrupted, and state may be partially changed; a release update whose verification fails also exits `4` and changes nothing |
| `5` | Operation refused before any change was made, and nothing was changed |
| `130` | `tidy` was interrupted with Ctrl-C after approval and before any change |

When drift and incomplete results coexist, `3` wins and the JSON report retains
both counts.

Starting in v0.1.17, an unsafe or unresolved journal root blocks `apply`,
`rollback`, `clean`, and `history` with exit 5. This includes `apply --dry-run`
and `clean --preview`. The local error names the failing component when known
and explains how to address the condition.

`check`, `plan`, `recommend`, and `simulate` continue with their normal exit
codes and one local warning. `doctor` includes the storage failure in its
report and exits 3. Use `--strict-journal` to make those commands refuse with
exit 5 when journal storage fails validation. `list`, `explain`, and MCP server
startup are independent of journal availability. MCP tools that use the
journal validate storage when called.

Supported JSON audit reports add a redacted `journal_warning` object only
when storage validation failed. Its fields are `code`, `condition`, and
`remedy`. This warning is separate from the posture result's completeness.

## JSON output

Every report includes schema, tool, catalogue, and policy versions and digests;
platform applicability; `complete`; `truncated`; dimensional results; section
membership; source references; warnings; and redaction metadata.

Results are emitted in a stable documented order so two runs can be diffed
without normalization.

`check`, `plan`, and `apply` JSON include `management`: `state` is `managed`,
`unmanaged`, or `unknown`, and `evidence` lists the kinds of authority found
(`mdm`, `group_policy`) when managed. No tenant, domain, or enrollment
identifier is included.

Stable machine IDs, usernames, security identifiers, tenant IDs, enrollment IDs,
policy object identifiers, recovery material, raw command output, and unreviewed
paths are excluded. JSON is written to standard output so the caller controls
whether it is retained.

## Terminal behavior

- Color is optional and is never the only state indicator.
- `NO_COLOR` is respected, and an explicit `--color` overrides it.
- Unicode output degrades to ASCII when the terminal cannot render it.
- Standard output carries results. Diagnostics go to standard error.
- A closed pipe is not an error. `privr list | head` exits cleanly.
- Progress goes to standard error on a terminal only. One line names the
  phase (`Scanning`, `Cleaning`), the position, the current target and,
  after two seconds, the elapsed time. A step that runs long adds a short
  hint. The line is cut to the terminal width. Windows Terminal, ConEmu and
  Ghostty also receive OSC 9;4 taskbar progress from real target counts,
  cleared when the work finishes or fails. A Ctrl-C that ends the process
  can leave it until the terminal resets it. `TERM=dumb`, pipes and JSON
  get no frames or escape sequences.
- Prompts occur only in an interactive terminal. `--no-input` disables them.
- Noninteractive mutation without required confirmation fails closed.
- Sensitive values never appear in arguments, prompts, progress output, or
  errors.
- Normal commands do not use the network. Only an explicit `privr update`
  does: release mode contacts `github.com` and its download host through the
  system `curl`; source mode contacts the checkout's git remote.
