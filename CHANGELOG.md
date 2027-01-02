# Changelog

All notable changes to privr. Versions follow [Semantic Versioning](https://semver.org/);
while the major version is 0, a minor bump may change defaults or contracts.
What is planned lives in [ROADMAP.md](ROADMAP.md); this file records what shipped.

## 0.20.0 - 2027-01-02

### Changes that can affect you

- **Some checks that passed before now report drift or unknown.** They could pass
  while the setting was not in effect:
  - KDE usage feedback now follows the files, groups and locks that KDE reads.
  - GNOME settings are unknown when the settings database is not in use. Problem
    reporting is unknown on Ubuntu, which uses a different switch.
  - The SSD trim timer no longer passes when it is stopped, masked, overridden, or
    in a container.
  - Avahi is unknown when privr cannot tell whether it restarted after its settings
    changed.
  - Windows proxy auto-discovery passes only on Windows versions that honor the
    setting. Its new title, "WinHTTP proxy auto-discovery", says what it covers.
    Browsers can follow a separate switch.
- Changing a GNOME setting, or undoing a change made by any version, now needs the
  `dconf` command (`dconf-cli` on Debian and Ubuntu), so that undo can restore
  exactly what was there.
- `privr update` exits 5, not 4, when `SHA256SUMS` does not list this platform's
  archive. `privr update --check` exits 3 when it needs that file and cannot read it.
- **Undo before you downgrade.** Versions up to 0.19.1 cannot read some new history
  records and can skip them.

### Added

- **Install with one pasted line, or one sentence to your coding agent.** On macOS
  and Linux, `install.sh` adds `privr` to `PATH` once and names the file it changed.
  `PRIVR_NO_MODIFY_PATH=1` prevents this.
- Install with Homebrew or Scoop, or with WinGet from a checkout.

### Improved

- **Windows cleanup is faster.** Version 0.19.1 slowed down folders with many small
  subfolders. In hosted tests, emptying 10,000 folders of five files took 30 to 36
  seconds with 0.19.1 and now takes 5 to 8. The protection added in 0.19.1 stays.
- Swapped letters in a command, such as `privr chekc`, get a suggestion.
- `privr update --check --format json` names the package manager that owns the copy
  in `managed_by`.
- Cleanup previews on Linux and macOS scan folders in parallel. A cold preview of
  about 175,000 files took a third of the time on ext4 in hosted tests.

### Fixed

- **Undo restores what was there before.** GNOME and KDE settings you never set
  become unset again, and values set by an administrator are not taken for yours.
  Windows values keep their exact type. This applies to changes made with 0.20.0 or
  later: undoing an older change writes back the value that was recorded then.
- `privr undo` no longer skips a newest record it cannot read and reverses an older
  change. It refuses and names the record.
- A KDE change that cannot be confirmed puts the settings file back.
- `privr update` no longer fails where many people share one internet address, such
  as an office or a VPN. Errors now say what GitHub answered. Older copies still
  have the problem: if yours cannot update, run the install command from the README
  once.
- `privr update` no longer overwrites a copy that Homebrew, Scoop or WinGet
  installed. It prints the command to use.
- `privr apply --help` now says that `--force` changes nothing. It never skipped a
  tradeoff confirmation.

## 0.19.1 - 2027-01-02

### Security

- **Windows cleanup stays inside the folder it is emptying.** In earlier
  versions, another program running during a cleanup could lead it into deleting
  files elsewhere, including during administrator cleanup. Update before running
  `privr clean` on Windows, above all on a shared PC.

### Changes that can affect you

- On Windows, a folder that refuses new files, or that privr cannot hold safely in
  place, is now skipped. The result says so and gives the reason.
- `privr check --since-baseline` exits 1 when a setting differs now and the
  baseline had not established it, for example because it was unknown. Before, it
  exited 0 and could say that settings match policy. `--compare` now reports it too.

### Improved

- `privr check` explains drift and unknown in plain words, and mentions
  `privr plan` only when privr can change something.
- Mistyped commands, sections and IDs suggest the right one.
- `privr explain` is one screen. The scoring model moved to
  `privr explain posture`.
- `privr undo` lists the settings it will restore. `privr history` no longer
  implies that an undone change can be reversed again.

### Fixed

- **`privr update` works on a Mac with the `curl` that macOS includes.** Mac users on
  0.19.0 or earlier must run the install command from the README once, because their
  copy cannot update itself. On macOS the minimum is now TLS 1.2. Windows and Linux
  still require TLS 1.3, and every download must still match its checksum.

## 0.19.0 - 2027-01-01

### Changes that can affect you

- **Everyday cleanup now removes old crash dumps.** `privr clean --quick` and
  `privr tidy` include your crash dumps and reports on Windows and macOS once they
  are a week old. `privr tidy --exclude crash` skips them.
- Crash dumps and reports from the last week now stay in every mode, including
  `-c crash` and thorough cleanup. Before, those removed recent ones too.

### Added

- The Windows desktop preview is a download with each release (#153). It is not
  code-signed and needs the .NET 11 Desktop Runtime.
- On Windows 11, recent files in Explorer are shown as already off when the
  Start setting that controls them is off (#142).

### Fixed

- The Windows desktop preview showed unreadable labels when Windows was in dark
  mode.
- Automatic dependency updates never ran, because GitHub rejected their
  configuration (#204).

## 0.18.0 - 2027-01-01

### Changes that can affect you

- **Agents can no longer approve setting changes.** Over MCP, `privr_apply`,
  `privr_rollback` and a history purge now need the person's answer in a form
  their own client shows. `yes: true` no longer counts for these. A client
  without forms is refused and given the terminal command to run instead (#88).
- Over MCP, `accept_risk` for `privr_apply` takes exact control IDs. `all` is
  refused, and the form marks each change whose risk the agent asked to accept.
  Combining `profile` with `workload` is refused.
- **Windows Home may pass fewer checks.** Seven settings relied on policies
  Microsoft lists only for Pro and higher: error reporting, app inventory,
  Recall snapshots, Delivery Optimization, LLMNR, network probing and the
  thumbnail cache. On Home, or when the edition cannot be read, the policy alone
  no longer passes and is no longer written. Error reporting uses its documented
  non-policy setting there instead (#178).
- The source-only Windows preview now needs .NET 11 (#204).

### Added

- `privr check --capture <dir>` on Windows records what each check read, with
  free text removed, for contributing test evidence (#180).
- `privr inspect scratch <ROOT>` measures job folders whose owner left a receipt
  saying the job is finished. It never deletes anything (#151).
- An elevated apply over MCP reports an error when fewer changes were made than
  the person approved, and a history purge deletes only the approved records.
- A passing crash dump setting now notes that Windows applies it after a restart.

### Evidence

- An extract of Microsoft's policy data and an offline test hold every Windows
  policy control to its published editions, builds and value names. A weekly job
  reports vendor changes and links that no longer load (#178).
- 33 reviewed captures from Windows 11 Enterprise 25H2 replay in the tests (#180).
- Cleanup trials on hosted machines: a standard Windows 11 account, macOS, and
  Firefox from a package and from Flatpak. Results and limits are in
  [the validation plan](docs/VALIDATION_WAVES.md#current-evidence) (#146, #148,
  #150, #164).

## 0.17.0 - 2026-12-29

### Check baselines and post-update drift

- **Opt-in check baselines (`src/baseline.rs`, `src/cli.rs`, `src/app.rs`, `src/report.rs`, `src/mcp.rs`, #181, #200):** Add `privr check --save-baseline <FILE>` for atomic, privacy-preserving reduced baseline export strictly to an operator-named path (default `privr check` remains read-only) and `privr check --since-baseline <FILE>` with change-only exit codes (`0` when complete with zero regressions even with standing drift, `1` on regression, `2` on invalid/tampered/cross-platform baseline, `3` when incomplete or visibility is lost), always surfacing current status, standing drift count, baseline age, and leading OS/edition upgrade banners; unify CLI and read-only MCP `privr_check` `compare` on the shared schema 2/3 + reduced-baseline loader and fail-closed cross-platform check.

### Browser cleanup safety

- **Separate browser cache, history, and site-data cleanup (`#149`, `#199`):** Separate disposable browser caches from explicit-risk browser history and site-data/cookie targets, requiring explicit `--accept-risk` and reporting native browser UI handoffs (`handoff_required`) instead of mutating live browser databases or encrypted stores directly.

## 0.16.0 - 2026-12-29

### Security and update verification

- **Native post-quantum release verifier (`src/update/manifest.rs`, `src/update/mod.rs`):** Add native FIPS 204 `ML-DSA-87` and `Ed25519` manifest signature verification with RFC 10073 key separation, domain-separated canonical payloads, and fail-closed strict PQ policy enforcement (#187, #196).
- **TLS 1.3 minimum and offline PQ qualification (`src/update/mod.rs`, `docs/UPDATE_SECURITY.md`):** Enforce `--tlsv1.3` minimum on update downloads and qualify the offline post-quantum release verification profile (#195).

### Reports, CLI, and MCP

- **Explicit verdict fields across JSON and MCP (Schema 3, #179, #197):** Add single-source-of-truth `status` (`ok`/`drift`/`incomplete`, defaulting fail-closed to `incomplete`), `statement`, and `next` verdict fields across `Report` (schema 3, with schema 2 baseline compatibility in CLI `--compare` and MCP `compare`), `ReportComparison`, `PlanReport`/`privr_plan`, `DoctorReport`/`privr_doctor`, and text rendering.
- **Schema parity, narration fixtures, and narrow consoles:** Enforce report schema parity in MCP `compare` and document the post-update workflow (#193); exercise incomplete checks with paired offline narration fixtures (#190); keep interactive warnings aligned under numbered choices on narrow consoles (#191).

### Linux

- **Btrfs / dm-crypt root SSD TRIM detection (`src/platform/linux/residue.rs`):** Resolve anonymous (`major == 0`) Btrfs root mounts via `/proc/self/mountinfo` and verify every backing device under `/sys/fs/btrfs/*/devices/` before reporting TRIM eligibility (#184).
- **Probe and cleanup hardening (`src/platform/linux/exposure.rs`, `src/platform/linux/residue.rs`):** Prevent `systemd-resolved` mid-probe `NotPresent` races from producing a false pass; attribute Avahi drift to `ManagementSource::User` only when an active publish flag is explicitly enabled; report symlinked browser/AI/app cleanup roots consistently instead of hiding them; deduplicate hardlinked inode bytes in Linux cleanup previews to match purge reclamation; harden KDE `PlasmaUserFeedback` reads and atomic writes (`O_NOFOLLOW`, sequence-numbered staging files, preserved Unix mode) (#184, #185, #186).
- **Codex desktop caches and Linux UX (`src/platform/linux/residue.rs`, `src/explain.rs`, `src/doctor.rs`, `src/app.rs`, `src/mcp.rs`):** Include `$XDG_CACHE_HOME/Codex` web caches in `ai.residue.codex` while keeping config/sessions untouched; add compositor/system-service guidance to `privr explain privacy`; align long Linux adapter names in `privr doctor`; use `sudo` wording for Unix elevation prompts; pass `no_input` in non-interactive unit tests so `cargo test` never blocks on a TTY (#184, #185, #186).

### Windows and CI

- Mark `windows.ai.recall-snapshot` as irreversible audit-only (#183).
- Replace three HTTP 404 Microsoft Learn policy citations (`policy-csp-windowscopilot`, `policy-csp-applicationcompatibility`, `policy-csp-dnsclient`) with their live replacements and raise the `windows.ai.recall-snapshot` build floor to `10.0.26100.3915` (Refs #178, #192).
- Add manual `windows-11-arm` native evidence workflow, 6/6 release smoke checks (#194), and daily Windows preview NuGet update checks (#188).

## 0.15.0 - 2026-12-21

### Security and correctness

- **Unix XDG root safety (`src/platform/xdg.rs`, `src/platform/linux/exposure.rs`):** Reject `..` (`Component::ParentDir`) in `HOME`/`XDG_*` overrides; fail closed in `has_symlink_ancestor_under` when a target is outside `base`; verify `home` itself is not a symlink in `link_free_root` and always spell paths under the canonical real home; route KDE `PlasmaUserFeedback` config path checks through `link_free_root`.
- **Windows residue cleanup (`src/platform/windows/residue.rs`):** Re-verify `path_has_reparse_component` after acquiring `pin_directory` (and pin parent directories for single-file targets); reject empty/relative/`..` environment overrides in `env_path`; check cancellation between roots in `purge_roots`; treat concurrent `NotFound` during directory walks as already gone rather than locked; preserve deletion errors if restoring read-only permissions fails; use `saturating_add` for byte totals.
- **Report timestamps and policy exceptions (`src/report.rs`):** Normalize non-UTC RFC 3339 offsets accurately in `format_timestamp_display` and reject non-finite/negative floats; guard `seconds_from_civil` against `d == 0` underflow; evaluate all matching exceptions for a control in `Report::build_with_policy` (preferring active over expired).

### Documentation

- Aligned `docs/CLI.md`, `docs/AGENT_INTERFACE.md`, `docs/VALIDATION_WAVES.md`, and `ROADMAP.md` with `privr inspect browsers`/`flatpak`, Linux Tier-0 `tidy` fixes, `privr_inspect`/`privr_profiles` MCP tools, and recent isolated Linux trial evidence.

## 0.14.0 - 2026-12-21

### Security and correctness

- **Evaluator false-pass guards (`src/engine/evaluate.rs`):** Treat truncated `OsVersion` values whose known components match the `verified_through` ceiling prefix as stale; refuse to accept `Resolution::state` when `probed` is false or `uncertainty` is present; return `Uncertainty::Undetermined` when `Resolution::from_observation` receives duplicate `ManagementSource` entries.
- **Cleanup pre-TRIM checkpoint refusal (`src/cleanup.rs`):** Return a refusal error (exit `5`) instead of a partial report (exit `4`) when a TRIM-only run fails to checkpoint its journal before running TRIM.
- **Explain applicability messaging (`src/explain.rs`):** Omit the `"not verified on this platform version"` caveat when the reason is `ApplicabilityUndetermined` rather than version staleness.

### Features and test coverage

- Added read-only `privr inspect browsers` (CLI and MCP `privr_inspect`) to estimate HTTP/shader caches across Firefox, Chrome, Chromium, Brave, Edge, and Safari while excluding cookies, logins, browsing history, and site storage.
- Reached 100% file-backed synthetic fixture coverage for all 17 compiled Linux controls (36 states) and all 6 compiled macOS controls (6 states), with automated coverage assertions preventing new Linux/macOS controls from landing without fixtures.

## 0.13.0 - 2026-12-21

### Security and bug fixes

- **Linux interactive `tidy` undo:** Use the same Linux-aware management check in `tidy::restore` as in `tidy::eligible` so interactive `[u] Undo` succeeds on unmanaged Linux hosts instead of unconditionally refusing and dropping the settings journal.
- **Pinned cleanup walks (Linux and macOS):** Break out of `dir.iter()` on persistent `readdir` errors (preventing infinite loops on `EIO`/`ESTALE`/revoked access), check cancellation during directory enumeration, pin single-file targets via `Dir::open(parent)` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `unlinkat`, and use `saturating_add` for `u64` byte counters.
- **`tidy` JSON partial-failure reporting:** Preserve `settings_verified` and `settings_journal_kept` when `apply` fails or is interrupted partway through multiple fixes.

### Features and test coverage

- Added read-only `privr_inspect` and `privr_profiles` tools to the MCP server (`src/mcp.rs`) with full `readOnlyHint`/`idempotentHint` annotations and strict argument validation.
- Expanded file-backed synthetic fixture replay to 7 Linux controls (22 states, adding `systemd.resolved.llmnr`, `systemd.resolved.mdns`, and `debian.popularity-contest.participation`) and added a file-backed macOS synthetic fixture suite (3 controls, 3 states verifying unverified macOS preferences never false-pass).

## 0.12.0 - 2026-12-21

- Wired `gnome.telemetry.software-usage` (`org.gnome.desktop.privacy` `send-software-usage-stats`) to live GSettings + dconf lock reading, verified user-scope `apply`, and exact `rollback`, completing all 4 `org.gnome.desktop.privacy` controls.
- Enabled verified Linux Tier-0 user-scope fixes (`gnome.crash-reporting.technical-problems`, `gnome.telemetry.software-usage`, and `kde.user-feedback.global`) in `privr tidy` on unmanaged Linux hosts while refusing policy locks, root, unconfirmed sessions, and higher-friction controls.
- Added read-only `privr inspect flatpak` to estimate sandboxed Flatpak app caches (`~/.var/app/*/cache`) and user Flatpak cache on Linux without running `flatpak`, touching config/data, or following symlinks.
- Added a file-backed synthetic fixture replay suite for 4 Linux controls (14 states across GNOME, KDE, NetworkManager, and Avahi, including false-pass guards).

## 0.11.0 - 2026-12-21

- Added `privr profiles list`, `privr profiles show <name>`, and `privr profiles validate <path>` in text and JSON, implementing the profile inspection and offline policy validation commands from the CLI contract.
- Pinned macOS cleanup walks with descriptor-relative `openat`, `fstatat(AT_SYMLINK_NOFOLLOW)`, and `unlinkat` (matching Linux), closing the macOS symlink-TOCTOU cleanup blocker.
- Marked `windows.ai.recall-snapshots` inert (`honored: false`) on Windows builds earlier than 26100 so direct probe calls cannot return a compliant pass.

## 0.10.0 - 2026-12-21

### Security

- **Elevation:** Require private (`0o700`) Unix parent directories under `temp_dir()` for `--elevated-output` and write output files as `0o644` so the unprivileged parent can read them; resolve Unix `sudo` only from fixed system paths (`/usr/bin/sudo`, `/bin/sudo`); reject symlinked ancestor directories and open `read_elevated_output` with `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`; fail closed when PowerShell `Start-Process -PassThru` returns `$null`.
- **Self-update and source update:** Resolve Windows `SystemRoot` from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRoot` instead of the mutable `SystemRoot` environment variable; stage binary replacements at unique sibling paths with `create_new` + `O_NOFOLLOW` and preserve restrictive Unix permissions; pass `--no-show-signature` to `git log`; merge the exact reviewed commit SHA and re-verify `HEAD` and clean tracked status before `cargo install`.
- **Redaction and consent:** Enforce path-component boundaries in `privr doctor` storage path redaction and redact custom roots outside `$HOME`; enforce split consent so `apply --yes`, `--force`, and `--accept-risk all` never authorize Tier 2/3 controls without their exact control IDs; check mixed user/machine explicit `--control` elevation requirements before mutating any control.

### Reliability and polish

- Bound `privr check --compare` reads to 1 MiB and validate the report schema version before probing the host.
- Prevent `--format json` from prompting interactively in `apply`, `rollback`, and `history --purge` (exiting `2` with empty stdout).
- Exit `4` (not `5`) and report already-restored changes when `rollback` fails partway.
- Fix `privr doctor` reparse-point diagnostics on unavailable storage and dangling symlinks.
- Render `Other Changes` in `privr check --compare` text output, label all-unknown posture dimensions as `unverified` instead of `not in profile`, clean up the bare `privr` plan-to-apply prompt, and make `inspect` top-level help platform-neutral.

## 0.9.0 - 2026-12-21

### Linux

- Added verified, atomic user-scope `apply` and exact conflict-aware `rollback` for `kde.user-feedback.global` (`$XDG_CONFIG_HOME/PlasmaUserFeedback`), preserving unrelated sections, keys, and comments. Recognizes `Enabled=false` in `/etc/xdg/KDE/UserFeedback.conf` as global Kiosk force-off and refuses root, unconfirmed sessions, and Kiosk locks. Validated in an isolated live trial.

### Security and reliability

- **Journal storage:** Refuse symlinked transaction roots on macOS and Windows as well as Linux, and reject symlinked directories before changing permissions or touching files in all `*_in` helpers. Made `initialize_transaction` atomic without exposing a 0-byte placeholder. Made legacy journal migration atomic and symlink-safe without deleting conflicting or unrelated files. Limited `purge_transactions_in` to validated transaction records. Removed the Windows `C:\ProgramData` fallback and required an absolute user root.
- **Release updates:** Stream `curl` downloads through a bounded copy so chunked responses and older `curl` builds cannot exceed size limits, and reject non-zero exit status when checking the extracted binary's version.
- **MCP server:** Reject wrong-typed filter, policy, and boolean arguments instead of silently dropping them and widening mutation scope. Bound stdio line reads and enforce JSON-RPC 2.0 request framing.
- **Policy parsing:** Reject duplicate keys and tables in TOML and JSON policies, unknown fields in JSON policies, malformed `[[exceptions]]` omitting `control`, empty or whitespace-padded `desired` overrides, empty control override blocks, and malformed `extends` values.

## 0.8.0 - 2026-12-21

### Linux

- Added verified user-scope `apply` and exact conflict-aware `rollback` for the three `org.gnome.desktop.privacy` controls (`gnome.crash-reporting.technical-problems`, `gnome.history.application-usage`, `gnome.history.recent-files`). Refuses under root, outside a confirmed live desktop session, or when locked by dconf policy. Validated end-to-end in an isolated `dbus-run-session` trial.
- Added `privr inspect packages` for read-only storage estimates of standard Linux package caches (`pacman`, `yay`, `paru`, `apt`, `dnf`, `dnf5`) without running any package manager or deleting files.
- Made `privr explain residue` platform-native on Linux and macOS instead of listing Windows-only examples.
- Updated `privr doctor` on Linux to report the compiled `networkmanager_dbus`, `avahi_reload_check`, `gsettings`, and `kde_feedback` adapters.
- Recorded native isolated Chromium cleanup qualification evidence (cache removed, profile and bookmarks preserved).

## 0.7.0 - 2026-12-21

### Tidy

- An approved `privr tidy` no longer scans every target a second time. It rechecks cache roots and the reviewed settings, then the delete walk rechecks each entry. Caches that grew since the review no longer stop the run; the result shows removed next to estimated (#163).
- A run that stops before changing anything says `Nothing changed: files and settings untouched.` with the reason. Ctrl-C after approval and before cleanup exits 130. Any stop after files or settings may have changed exits 4 and never claims nothing changed (#166).
- `privr tidy --yes` (`-y`) approves exactly the reviewed selection without a prompt, also with JSON, pipes and `--no-input`. `--preview` still wins. Without a terminal for the undo offer, the settings journal stays for `privr undo`. Approved JSON adds a `result` object (#167).

### Interface

- The bare `privr` menu lists numbered, plain-language actions, only those that apply. Thorough cleanup is labeled advanced. Enter, unknown text and ambiguous words such as `clean` select nothing (#162).
- Progress names the phase and position, shows elapsed time after two seconds, adds a hint for slow Temp scans and fits the terminal width. Windows Terminal, ConEmu and Ghostty also get OSC 9;4 taskbar progress (#165).
- Cleanup previews scan targets on up to four threads. A synthetic 90,000-file preview across three caches took 0.05 s instead of 0.15 s on one Linux host (#164).
- `clean --format json` never prompts in a terminal.

### Safety and accuracy

- Linux cleanup walks pinned directory descriptors and never follows a link swapped in during deletion. Linux and macOS keep subdirectories under file-filtered rules and count no bytes for files with other hard links.
- A cleanup whose first progress record cannot be saved is a refusal (exit 5), not a partial run.
- Windows account information and motion capability toggles honor the AppPrivacy machine policy. Force allow never passes and refuses a per-user write. The motion control now describes motion activity.
- Linux: an unreachable system bus reads Unknown instead of not installed. Distribution controls match os-release `ID_LIKE`. Desktop controls read Unknown under SSH or sudo instead of not applicable, which also applies to a headless host checked over SSH. fstrim timer drop-ins prevent a pass.
- Linux: recognize modern Wayland and X11 compositors (`hyprland`, `sway`, `niri`, `cosmic`, `i3`, and others) so GNOME and KDE controls are not applicable there. Read NetworkManager live connectivity over D-Bus (preventing stale-file false passes and resolving non-root access), check Avahi config freshness against daemon start time, read GNOME `org.gnome.desktop.privacy` GSettings and dconf locks in live unprivileged sessions, read KDE `PlasmaUserFeedback` and Kiosk locks, include Mesa 24+ `mesa_shader_cache_db` and RADV shader caches, and show honest read-only next-step guidance when no automated fixes exist.
- A higher-precedence source that was never read can no longer be skipped in favor of a lower one.
- `explain` shows no reading when the check did not read one.

## 0.6.0 - 2026-12-18

- Keep old read-only files in Windows user Temp. Check the link count before changing a read-only cache attribute. Restore it on failed removal.
- Limit Windows Firefox web cleanup to `cache2`, matching inspection. Show how to clear a single profile from Firefox.
- Skip workspace estimates when parent or Cargo home configuration could redirect output. Keep the inventory read-only.
- Require device evidence for a TRIM offer. Keep skipped maintenance out of interactive approvals and avoid claims about wear or erasure.
- Bound release metadata and checksum reads, and set download size limits.
- Include `privr.1` in Mac and Linux archives, generated from the CLI help.
- Show the Windows source preview and actual CLI output with synthetic data in the README. Keep the selection visible on resize and refuse inconsistent preview groups. Desktop packaging remains separate.

## 0.5.0 - 2026-12-18

- Limit `privr tidy` to checked caches and eligible Windows settings with repeatable `--only` IDs. Skipped or unselected targets stay out of the review.
- Verify Windows writes against exact stored bytes and the governing policy before marking the journal verified. Restart Edge after changing diagnostic data policy.
- Group unresolved Mac privacy settings by pane and show Linux steps for applicable checks. Settings remain read-only on both platforms.
- Bind a release update to a reviewed version with `privr update --yes --expect-release <version>`. A changed offer stops the install.
- The source-only Windows preview adds individual choices, appearance settings and manual CLI updates. The offline HTML sample shows the repaired shield after completion. Release archives remain CLI-only.

## 0.4.0 - 2026-12-18

- `privr tidy` shows quick cleanup and eligible privacy fixes together with one terminal confirmation. Use `--exclude dev` to keep developer caches. JSON and redirected output only preview.
- Successful tidy runs remove their own journals. Undo verified settings for up to five minutes before exiting. File deletion is permanent. Failed or interrupted work can leave recovery records.
- `privr inspect firefox`, `workspace` and `homebrew` report local storage estimates without deleting files or starting other tools. Linux separates host and Flatpak Firefox locations.
- MCP cleanup approval now checks each target's size, count and skip status again.
- The local desktop design and experimental Windows source preview start a read-only scan on open. Release archives remain CLI-only.

## 0.3.3 - 2026-12-18

- Cleanup distinguishes files in use from restricted items and no longer suggests elevation for either.
- `privr clean --help` starts with everyday commands and lists categories without repeating every target. Use `privr clean -c caches` to skip the Temp scan.

## 0.3.2 - 2026-12-18

- Start with a short privacy summary. Use `privr check --details` for evidence or `privr check --all` for every result.
- Run `privr check clipboard` on Windows. It reads the history and sync flags without accessing clipboard items. When sync is off, automatic upload is inactive and needs no manual review.
- `privr clean --quick` groups routine caches and eligible temp files. Press `d` for details before confirming or add `--details`. The scope and JSON contracts are unchanged.
- Terminal cleanup shows the active target, skipped work and interruptions. A failed or interrupted user phase stops before system cleanup. Declined elevation leaves the user result visible.

## 0.3.1 - 2026-12-17

- Windows user Temp cleanup leaves every folder in place, including empty installer staging folders. Previously an empty subfolder could disappear even when the preview showed zero files.
- Windows previews use metadata from directory listings to avoid reopening every file. Cleanup still rechecks links, age and other eligibility rules before deletion.

## 0.3.0 - 2026-12-17

### Everyday cleanup

- Start with `privr clean --quick --preview` for caches and eligible user temp files. Drop `--preview` to review and confirm. The startup menu offers `c` for quick cleanup and `t` for thorough cleanup.
- `privr explain residue` lists every cleanup ID, even on an empty machine, in text or JSON (#141). Filter with `--target` or `-c caches`. Filtered previews skip unrelated targets.
- Windows user Temp now covers only files at least a week old in the standard folder. npm cleanup stays inside `_cacache`. VS Code service worker storage is preserved. Thorough system cleanup remains separate and can still remove rollback data.

### Privacy

- `privr explain privacy` gives offline setup steps for Windows, macOS and Linux. The strict profile remains the default.
- Windows checks clipboard history and sync through separate status APIs without reading contents. Both legacy clipboard writes are withdrawn. Existing journal rollback remains available. Review automatic upload and Explorer Home visibility manually (#142, #143).
- Windows diagnostic data off, where effective, now satisfies the Required ceiling. PowerShell session history no longer gets an assumed current value.
- Linux recognizes desktop lists such as `ubuntu:GNOME` and avoids treating an SSH desktop label as a live graphical session. Linux and macOS remain experimental.

## 0.2.1 - 2026-12-15

CLI, `explain`, and `update` consistency fixes following the `v0.2.0` binary release.

### Fixed
- `privr clean --no-input` (or piped stdin/stdout) without `--preview`, `--dry-run`, or `--yes` now fails closed with exit code `2` instead of printing a preview and exiting `0`, matching `apply`, `rollback`, `history --purge`, and `update` (#135).
- `privr explain <id>` and MCP `privr_explain` now explain cleanup target IDs shown by `privr clean --preview` in addition to posture controls, while keeping `check`/`plan`/`apply`/`simulate` selector suggestions posture-only (#136).
- `privr update --check` (and release download/extract failures) no longer leak raw `curl` or `tar` stderr errors before privr's own single-line diagnostic (#137).
- Documented schema-1 `"mode": "aggressive"` (and journal `"profile": "clean:aggressive"`) as the stable serialized name for thorough cleanup mode, added `thorough` as an accepted deserialization alias, and aligned `explain` wording (#138).
- Updated MCP `privr_clean` tool description, `ROADMAP.md`, and `SKILL.md` to reflect form elicitation applying with or without TRIM (#88).

## 0.2.0 - 2026-12-11

The first release with downloadable binaries. Install with one line (see the
README), then keep current with `privr update`.

**Before you upgrade:** the default profile is now `strict`, so `privr check`
evaluates more settings than before. Binaries are not yet code-signed or
notarized; integrity rests on `SHA256SUMS` and GitHub build attestations
([docs/INSTALL.md](docs/INSTALL.md)). MCP form confirmation is tested with a
scripted client and not yet in a shipping host (#88).

### Changed
- The default profile is now `strict`. privr is opinionated toward refusing
  optional telemetry, so `check`, `plan`, `apply`, `simulate`, and the MCP tools
  evaluate against the level that says no to it. Pass `--profile baseline` for
  the previous default. No-argument `apply` still stays within its friction
  ceiling.
- `check` ends with one next step: `privr apply` shows the fixes and applies the
  approved ones, with a single admin prompt for those that need it.
- README screenshots are synthetic example output, not captures of a real
  machine.

### Added
- MCP: a non-preview `privr_clean` always asks the person to confirm in their
  own app when a 2026-07-28 request declares form elicitation; `yes: true`
  cannot skip it. The confirmation is bound to the exact target set, filters,
  and TRIM choice, states that TRIM makes deleted data unrecoverable, expires,
  works once, and a decline or cancel removes nothing. Other clients, apply,
  rollback, and history purge keep the explicit `yes` gate (#88).
- `privr clean` covers at least everything Windows Disk Cleanup covers: a
  `cleanmgr /sagerun` sweep with every registered handler (Windows Update
  Cleanup, `Windows.old`, temporary setup files, Recycle Bin, old driver
  packages, Delivery Optimization, Defender, error reports, and more), plus
  machine-wide system Temp, the Windows Update download cache, system memory
  dumps, and system error reports. Downloads and File History are never touched.
  Machine targets run in one elevated session after confirmation (#123).
- Release binaries for Windows, macOS, and Linux (x64 and ARM64), with
  `SHA256SUMS` and GitHub build attestations, built by a tagged release
  workflow (#126).
- One-line installers, `install.sh` and `install.ps1`: download the latest
  release, verify its checksum (and attestation when `gh` is available), and
  install for the current user without admin rights (#126).
- `privr update` downloads, verifies, and installs the latest release in place,
  never downgrading. A source install instead fast-forwards its checkout and
  rebuilds (#124, #126). `privr version` reports the build channel.
- `privr completions <shell>` prints completion scripts for bash, zsh, fish,
  PowerShell, and elvish (#104).
- `privr clean --elevate` for scripted machine-wide cleanup.
- Grouped top-level help, a scope meter and a one-line next step in `check`,
  and a compact `clean` preview that ends in a single plan line.
- `CHANGELOG.md`, and a shorter README with a use-at-your-own-risk notice.
- Windows management detection: MDM enrollment and directory Group Policy are
  read from the registry, read-only. A managed device gets a plain warning in
  `check`, `plan`, and `apply` that the organization can set policies, collect
  diagnostics, and may monitor it, and that privr cannot make it private. JSON
  reports carry a `management` object with no identifiers.

### Fixed
- Linux `clean` skips a cleanup root (pip, npm, cargo, and the others) that is
  reached through a symlink in the root or any ancestor under home, in both the
  preview and the purge, as Windows and macOS already do. The walk never
  follows a symlink, not even to test whether a root exists.
- `clean` skipped a location reached through a symlink or junction silently,
  so a linked cache looked empty. The preview, the results, and their JSON
  (`skipped_reason`) now say it was skipped because privr does not follow
  links. On Linux and macOS, a home reached through a link, such as Fedora
  Silverblue's `/home` linking to `/var/home`, no longer causes legitimate
  caches to be skipped; no link below home is ever followed.
- MCP `privr_plan` and `privr_apply` matched `control` by raw prefix, so `w`
  selected every `windows.` control. They now use the CLI's whole dotted
  segment selector, and `w` selects nothing.
- `windows.browser.edge.telemetry` read and wrote `MetricsReportingEnabled`,
  which Edge ignores after version 88, so it could pass on an inert value. It
  now reads `DiagnosticData` (machine policy first), never passes when no
  policy is set, is not applicable for an Edge older than 122, and writes the
  per-user required-only value.
- `windows.storage.dma-protection` treated the documented default (1) as the
  only compliant value and absent as disabled. 0 and 1 and absent now read as
  restricted, and the control asks for review because the policy is inert
  unless firmware Kernel DMA Protection is on. It no longer applies a change
  and is not applicable on Home.
- `windows.storage.bitlocker-cipher` passed on the cipher policy alone, even
  with BitLocker off or a drive already encrypted at 128 bits. It is now a
  policy-only review item that says how to confirm the drive, no longer
  applies a change, and is not applicable on Home.
- `windows.ai.copilot-shell` passed on a deprecated policy that Home ignores
  and that does not govern the Copilot app on Windows 11 24H2 and later. It now
  applies only to Pro and above on the builds Microsoft lists, and only before
  the Copilot app replaced the legacy experience: Windows 11 22H2 and 23H2
  builds before 22621.4249 and 22631.4249 (September 2024), and Windows 10
  builds before 19044.5131 and 19045.5131 (November 2024). A host whose update
  revision cannot be read is undetermined for such bounds, never assumed to be
  on revision 0.
- `windows.security.ncsi-probing` fell through a denied or undetermined policy
  read to the service setting and could pass. Any read other than present or
  absent is now unknown. The same rule now covers the other Windows probes.
- On a managed device, or a device whose management is unknown, `plan` offered
  and `apply` wrote values in policy stores that Group Policy or MDM may own.
  Those writes are now refused.
- MCP `privr_plan` and `privr_apply` JSON omitted the `management` object and
  `managed_withheld` count that the CLI reports. They now carry the same
  fields, computed the same way.
- The edition-gated diagnostic level note, and other diagnostic level text,
  contained runs of spaces from a broken line continuation.
- `privr clean` no longer stops at the first locked or access-denied file.
  Such files are skipped, counted, and summarized; every target runs (#122).
- Deep package caches (npm, Codex) were cut off at depth 8 and reported as
  locked; cleanup now traverses up to depth 64 on every platform.
- PowerShell progress records no longer leak into elevated output.
- serde 1.0.229 was yanked upstream; updated to 1.0.230.
- `--control` matches an exact ID or whole dotted segments only, on `check`,
  `plan`, `apply`, `simulate`, and `clean`. `clean --control w` no longer
  selects every Windows target.
- A failed UAC launch is reported as a failure (clean exits 4), not as a
  declined prompt.
- Disk Cleanup handler selections are restored even if the sweep panics.
- Choosing `[c]` at the `check` prompt keeps check's exit 1 or 3 unless the
  clean itself fails.
- `avahi.mdns.publishing` could pass when it should not. It now reads only
  `/etc/avahi/avahi-daemon.conf` with the daemon's own parsing (the first
  character decides a boolean, so `on` is no), reports unknown when a vendor
  or drop-in layer exists, and passes only on `disable-publishing=yes`:
  turning off address, hinfo, and workstation records still leaves static and
  D-Bus services announced.
- `systemd.fstrim.timer` passed from unit files alone. It now passes only when
  systemd is the running init system and `fstrim.service` is not masked;
  containers, chroots, and WSL without systemd report unknown.

### Security
- Elevated Windows cleanup can no longer be redirected by swapping a folder
  for a junction mid-walk: every folder on the walk path is held open so it
  cannot be renamed, and verified as a real folder through that handle.
- Cleanup skips any resolved root reached through a junction or symlink on
  Windows and macOS, not only browser roots.
- The elevated child refuses before any change if it cannot exclusively
  create its output file, accepts only a privr-generated file name, and the
  parent creates that file's folder fresh with a random name.
- PowerShell, defrag, and the update tools run by absolute System32 path and
  fail closed when the system copy is missing.
- MCP `policy` and `compare` file arguments must be absolute local paths to
  regular files of at most 1 MiB. Network (UNC), device, and FIFO paths are
  refused before anything is opened, and parse errors no longer quote file
  content. The CLI policy loader has the same size cap.
- The release workflow never replaces a published asset, and its publish job
  runs in the `release` environment so reviewers can gate uploads.
- `privr update` hashes the archive again immediately before extracting it,
  and on Windows holds it open against other writers until extraction ends.

## 0.1.25 - 2026-12-07
- Hardened the elevated output handoff, updated vulnerable crates, fixed
  platform bugs (#108). Daily dependency checks with safe auto-merge (#107).

## 0.1.24 - 2026-12-05
- `privr version` reports offline build identity: commit, dirty state,
  target, compiler, profile (#105). Recorded Debian evidence (#103).

## 0.1.23 - 2026-12-04
- CLI and MCP share one journal storage behavior (#102). Clarified release
  evidence and cleanup approval scope (#98, #99).

## 0.1.19 to 0.1.22 - 2026-12-03
- Clearer cleanup preview counts and execution receipts (#94). Modern MCP
  discovery over stdio, discovery annotations, and actionable tool refusals
  (#95, #96, #97).

## 0.1.15 to 0.1.18 - 2026-12-02
- Audits stay available when journal storage is unsafe; mutation refuses.
- Plan reports evidence completeness in text and JSON.
- Cleanup categories are discovered the same way in CLI and MCP.

## 0.1.14 - 2026-11-17
- Journal storage is protected and prepared operations persist before writes.
- Cleanup journals record per-target totals and stop cooperatively on
  interruption (#69). Cleanup and journal roots are validated before access
  (#67). Selectors are validated with exit 2 and no journal (#71).
- Denied residue is distinguished from in-use files; Linux journals live under
  `$XDG_STATE_HOME` (#73). MCP tool contracts aligned; `--no-input` (#72).

## 0.1.13 - 2026-11-03
- Windows verified ceiling extended to build 26300 (26H2) with validated
  remediation.

## 0.1.7 to 0.1.12 - 2026-11-02
- Custom policy engine: TOML and JSON, profile inheritance, per-control
  overrides, dated exceptions, risk acceptance, section rollback.
- Interactive section approval for `apply`; review staleness engine.
- Cross-platform residue cleanup (`clean`) with browser, agent, developer, and
  activity targets, hardware TRIM, and post-update `check --compare`.
- PowerShell session-only history control and explain walkthroughs.

## 0.1.4 to 0.1.6 - 2026-10-13 to 2026-10-21
- Unevaluated checks report as incomplete, never as pass. Stopped several
  Linux false passes (avahi, popularity-contest, fstrim, thumbnails, KDE).
- Mac analytics sharing stays unknown without effective-state evidence.

## 0.1.0 to 0.1.3 - 2026-10-03
- First source release: Windows `check`, `plan`, `apply`, `rollback` with
  journaling, native in-place elevation, and the compact terminal report.
