# privr roadmap

What is planned, in order. What already shipped is in
[CHANGELOG.md](CHANGELOG.md); why things are the way they are is in
[docs/DECISIONS.md](docs/DECISIONS.md). Nothing here carries a date.

## What privr is

One small, honest tool that does two jobs well on Windows, macOS, and Linux:

1. **Clean.** Remove the caches, temp files, crash dumps, activity traces, and
   system leftovers that pile up, at least as thoroughly as the built-in
   cleaners, without the bloat, upsells, bundled offers, or background agents
   that made the old cleaners a liability.
2. **Harden.** Turn off optional telemetry, advertising IDs, and data sharing,
   and prove it: read the value that is actually in effect, explain it, apply a
   change in reviewed steps, and undo it exactly.

It is opinionated. The default answer to optional telemetry is no, the default
profile is `strict`, and privr itself never phones home, never shows ads, and
never asks for an account. Privacy is a precondition for speaking freely; a
machine that reports on its owner by default is not one they fully control.

What it will not become: a web app, a resident service, a paid tier, a
"debloater" that rips out system components, or a tool that promises anonymity.

## Current state

The [agent guide](skills/privr/SKILL.md) covers both MCP launch modes.
Nine [synthetic cases](docs/AGENT_INTERFACE.md#synthetic-narration-checks)
exercise schema 2 reporting. Model evaluation is still open in #179.

This table is the single statement of counts and maturity; other documents link
here. **Implemented**: code exists. **Tested**: automated tests cover it.
**Validated**: run and checked on a real machine. **Experimental**: runs, but its
results should not be trusted yet.

| Area | State |
|---|---|
| Windows `check`, `explain`, `list` | Tested and validated on Windows 11 Pro 25H2/26H2. 34 controls across 5 posture dimensions. Policies Microsoft lists only for Pro and higher neither pass nor get written on Home or an unknown edition; that path is tested with recorded evidence, not yet on a real Home machine. A passing crash dump scope carries a restart note. Account information and motion capability toggles honor the AppPrivacy machine policy (force allow never passes); the policy reading is tested with recorded evidence, not yet on a policy-configured host. Clipboard history and cross-device sync use separate status APIs. When sync is off, `check` and `explain` show upload mode as inactive. Explorer visibility remains guided. Default profile `strict`. Detects MDM enrollment and directory Group Policy, warns on a managed device, and never writes a policy store there. |
| Windows `plan`, `apply`, `rollback` | Tested. 23 controls carry apply and rollback with pre/postimage checks, UAC elevation, section approval, and section rollback. Writes require exact readback and the governing control probe. Restart Edge for policy changes. A policy reading cannot establish browser runtime behavior. |
| `inspect` | Experimental read-only estimates for Firefox (`firefox`), all supported browser caches (`browsers`), the current tagged Cargo target without inherited configuration (`workspace`), standard Linux package caches (`packages`), Linux Flatpak app and user caches (`flatpak`), Mac Homebrew downloads (`homebrew`), and job folders whose owner left a closing receipt (`scratch <ROOT>`). No cleanup authority or ownership inference. |
| `tidy` | Combined review with one terminal confirmation, or `--yes` for the same selection without a prompt. Exact `--only` IDs or quick targets, exclusions before inspection, parallel target scans, no elevation, optional advertising ID and Edge fixes on eligible Windows hosts, and verified Tier-0 GNOME/KDE fixes on eligible Linux hosts. No second inventory after approval: roots and settings are rechecked and the delete walk rechecks each entry. Stops before any change say "Nothing changed" (exit 5, or 130 for Ctrl-C); later stops exit 4. Interactive undo lives in memory for at most five minutes; unattended `--yes` keeps the settings journal for `privr undo`. Tested with injected steps and a Linux `--yes` fixture. Windows approval timings on real Temp folders are not yet recorded. |
| `clean` | `--quick` groups caches and eligible user temp files. Previews scan targets in parallel. The terminal shows phase, position, elapsed time and a slow Temp hint, plus OSC 9;4 taskbar progress on Windows Terminal, ConEmu and Ghostty. JSON never prompts. Linux and macOS deletion walks pinned directory descriptors without following links. Linux and macOS keep subdirectories under file-filtered rules and count no bytes for files with other hard links. Locked files and access denials have separate guidance. Windows user Temp keeps directories, read-only files and files modified within a week. Browser cleanup strictly separates automated caches (`-c browser` / `-c browser-cache`, `browser.residue.*-cache`; Firefox only targets `cache2`) from explicit-only, risk-labeled `browser-history` (`browser.history.*`) and `browser-site-data` (`browser.site-data.*`) native-handoff targets that disclose cloud/iCloud sync and sign-out risks, refuse direct browser DB/encrypted-store edits, and exit 5 (`handoff_required`) rather than claiming deletion. TRIM requires separate device evidence on Windows and Linux. `explain residue` lists every target offline. Thorough Windows cleanup includes Disk Cleanup except Downloads and File History, plus machine-wide targets. Linux and macOS remain experimental. Synthetic quick and browser-separation cleanup validated on Windows and Linux fixtures; an offline paired-run cache-regrowth measurement harness (`privr::regrowth`, [CACHE_REGROWTH.md](docs/CACHE_REGROWTH.md)) validates preview-only regrowth explanations and fail-closed allocation uncertainty on disposable Cargo and browser fixtures without changing cleanup authority or consent; live per-profile reopened-browser validation remains open. |
| `update` | Release installs: tested (checksum-verified download, in-place replace, no downgrade). Validated Windows x64 upgrades from v0.2.1 to v0.3.0 and v0.3.1 to v0.3.2 against the published binaries. Source installs: tested and validated (`git` fast-forward plus rebuild). |
| Linux `check`, `apply`, `rollback` | Experimental. 17 controls (GNOME, Ubuntu, Debian, Fedora, KDE, systemd, NetworkManager, Avahi, resolved). Recorded-evidence tests and live smoke runs on Ubuntu 26.04 and Omarchy/Hyprland. Recognizes modern Wayland/X11 compositors, reads NetworkManager live connectivity over D-Bus, checks Avahi config freshness against daemon start time, reads GNOME `org.gnome.desktop.privacy` GSettings and dconf locks in live unprivileged sessions, and reads KDE `PlasmaUserFeedback` and Kiosk locks (`Enabled=false` and `[$i]`). All 4 `org.gnome.desktop.privacy` controls and `kde.user-feedback.global` carry user-scope `apply` and exact `rollback` (refusing root, unconfirmed sessions, and policy/Kiosk locks), validated in isolated trials. Distribution controls match os-release `ID_LIKE`. An unreachable system bus and fstrim timer drop-ins read Unknown. Full GNOME and Plasma desktop validation remains open. |
| macOS `check` | Experimental. 6 controls. Groups unresolved privacy checks by settings pane. No automated settings writes. Compiled and tested in CI. No physical Mac validation. |
| Desktop | [Design and Windows experiment](docs/DESKTOP.md). The source-only Windows window adapts to width and starts parallel previews on open. Choose individual caches and fixes without waiting for Temp. Consent and changes still run in the terminal. Settings offers a manual GitHub CLI update. No packaged desktop app. |
| Agent server (`mcp`) | Tested. Read-only tools by default (including `privr_inspect` and `privr_profiles`); mutation needs `--allow-apply`. Apply, rollback and history purge need the person's answer in a client form and have no `yes` path. A non-preview `privr_clean` with or without TRIM asks the person through form elicitation when a 2026-07-28 client declares it; tested with a scripted client, not yet in a shipping host. |
| Policy files | Tested. TOML and JSON, profile inheritance, per-control overrides, dated exceptions, and `privr profiles` (`list`, `show`, `validate`). |
| Fixtures | Synthetic observation fixtures for 10 Windows controls (96 states), all 17 Linux controls (36 states), and all 6 macOS controls (6 states). 33 reviewed native captures from one Windows 11 Enterprise 25H2 machine. Home and Pro captures and remaining Windows control coverage are still owed. |
| Distribution | Tagged releases build unsigned binaries for 6 targets with `SHA256SUMS`, build attestations and a generated Unix manual for macOS and Linux. See `install.sh` and `install.ps1`. No code signing or notarization yet. |

### Known issues

Open defects in code already on `main`. Each blocks the milestone named.

- Per-control fixtures required by [CONTROL_STANDARD.md](docs/CONTROL_STANDARD.md)
  are incomplete: Home and Pro captures and mutation fixtures (blocks 1.0).
- macOS analytics sharing stays Unknown until it is read through the supported
  preference APIs on a real Mac (blocks macOS release).
- Linux recognizes colon-separated desktop names and modern Wayland/X11
  compositors, and rejects SSH and sudo as proof of a desktop session. Desktop
  controls then read Unknown rather than not applicable, so a headless host
  checked over SSH also reports them Unknown. Ordered environment detection and
  verified session authority remain open (blocks Linux release).
- Windows Explorer visibility [#142](https://github.com/blisspixel/privr/issues/142)
  and clipboard [#143](https://github.com/blisspixel/privr/issues/143) still need
  independent toggle, pin, restart and policy trials on disposable Home and Pro
  systems. This release does not change either setting.
- Cleanup cancellation has Linux signal tests and a native Windows Ctrl+Break
  smoke test. Windows automated console coverage and native macOS validation
  remain open (blocks 1.0).
- Linux NetworkManager live connectivity is read over D-Bus and Avahi checks
  configuration freshness against daemon start time, but both still need
  end-to-end reload trials on disposable Linux hosts (blocks Linux release).
- On Linux and macOS an elevated apply started over MCP would share the server's
  output stream. No setting that needs elevation can be changed there yet, so
  nothing reaches this path (fix before one can).
- Crash dump scope passes on the stored value with a restart note. privr has no
  safe way to tell whether Windows restarted since it changed (blocks 1.0).
- The bare menu passed an [installed 40-column PowerShell check](docs/WINDOWS_MENU.md)
  with writable and read-only files. The separate progress line still needs
  Windows Terminal and classic console captures for
  [#165](https://github.com/blisspixel/privr/issues/165). Windows Temp batch
  enumeration from [#164](https://github.com/blisspixel/privr/issues/164)
  needs Win32 calls the safe crates do not expose; parallel target scans
  shipped instead.

## Next

### Cleanup and privacy waves

The [validation plan](docs/VALIDATION_WAVES.md#remaining-work-in-order)
maps every open issue to evidence needed for closure. Use the
[desktop experiment](docs/DESKTOP.md) to measure the first scan before
choosing a toolkit.

1. **Shipped in 0.3.0.** Discover every target, run a quick cleanup, and
   [review optional sharing and retention](docs/PRIVACY_SETUP.md) offline.
2. **Shipped in 0.3.0.** Separate clipboard status, Explorer display and
   actual erasure. Recognize GNOME desktop aliases and keep missing evidence
   visible. Accept an effective diagnostic level below Required.
3. **Shipped in 0.3.2.** Show a short overview, expose details on request and
   skip the clipboard upload review when Windows reports sync off.
4. **Shipped in 0.4 and 0.5.** Combine a reviewed cleanup and reversible
   fixes, keep undo briefly in memory, accept exact IDs and check policy
   readback. Start the Windows source experiment.
5. **0.6.** Protect read-only files and linked attributes, narrow Firefox
   web cleanup, check inherited Cargo config, bound update responses and
   include the Unix manual. Test desktop resizing and selection boundaries.
6. **0.7.** Approve `tidy` without a second inventory, add `tidy --yes`,
   report stops plainly, number the bare menu, show phase progress, scan
   targets in parallel and pin Linux deletion walks.
7. **0.8.** Add verified user-scope GNOME GSettings `apply` and exact
   `rollback`, `privr inspect packages` for Linux, platform-native
   `explain residue`, and live isolated GNOME and Chromium trials.
8. **0.9.** Add verified user-scope KDE `PlasmaUserFeedback` `apply` and
   `rollback` with Kiosk `Enabled=false` enforcement, and harden journal
   storage, release downloads, MCP argument/framing validation, and TOML/JSON
   policy parsing.
9. **0.10.** Harden elevation, self-update, source update, storage path
   redaction, split-consent risk checks, partial rollback reporting, bounded
   comparison reads, JSON non-prompting, and comparison/dimension text output.
10. **0.11.** Add `privr profiles` (`list`, `show`, `validate`), pin macOS
    cleanup walks with `openat`/`unlinkat`, and mark Windows Recall inert
    before build 26100.
11. **0.12.** Complete all 4 GNOME `org.gnome.desktop.privacy` controls with
    verified `apply` and exact `rollback`, enable Linux Tier-0 GNOME/KDE fixes
    in `privr tidy`, add read-only `privr inspect flatpak`, and add file-backed
    Linux synthetic fixtures.
12. **0.13.** Fix Linux interactive `tidy` undo, `readdir` error loops,
    single-file pinned unlinking, and `tidy` partial-failure JSON reporting;
    add read-only `privr_inspect` and `privr_profiles` to MCP; expand Linux
    and add macOS file-backed synthetic fixtures.
13. **0.14.** Harden `evaluate()` against truncated-version, contradictory
    `Resolution`, and duplicate-source false passes; fix TRIM-only cleanup
    checkpoint refusal and `explain` applicability caveats; add read-only
    `privr inspect browsers` (CLI and MCP); reach 100% file-backed synthetic
    fixture coverage for all 17 Linux controls and all 6 macOS controls.
14. **0.15.** Harden Unix XDG/symlink root resolution, Windows reparse-point
    pinning/cancellation/error handling, and report timestamp/exception
    handling; align CLI, MCP, and validation documentation.
15. **0.16 and 0.17.** Verify signed release manifests, add explicit verdict
    fields, check baselines, and separate browser cache, history and site data.
16. **0.18.** Hold Windows policies to their published editions, replay native
    captures, run trials on disposable machines, require the person's approval
    for setting changes over MCP, and inventory finished job scratch.
17. **Next.** Complete the Home and Pro trials above, native cancellation,
    full GNOME, Plasma and Mac checks, and a real MCP host confirmation
    [#88](https://github.com/blisspixel/privr/issues/88). Keep the scripted
    and host results distinct.
18. **After validation.** Expand cleanup one target at a time using the
   [admission criteria and failure matrix](docs/CACHE_PRIVACY_PLAN.md#target-admission-criteria).
   Never automate browser history or site storage with unknown sync scope.

### Distribution and longer-term milestones

1. **Install and update in one command.** Binaries, installers, and release
   `update` are in place; next are WinGet, Homebrew, and Scoop entries, and
   Windows code signing and macOS notarization as soon as certificates exist.
   Tracked debt: `privr update` should verify a release signature over
   `SHA256SUMS` with an embedded public key, once key custody and rotation are
   decided ([SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md#update-ownership)).
2. **A CLI that is easy and powerful.** One obvious entry point (`privr` shows
   your state and the next step), help grouped by workflow, consistent meters
   and wording, shell completions, JSON reports and the release manual
   are in place. Next test the manual in distribution packages.
3. **Clean more, everywhere.** Browser cookies, history, and site data as
   explicit targets with sign-out disclosure; Linux parity (distribution package
   caches and selected Flatpak and Snap caches); macOS parity (user and system
   caches, Xcode and simulator caches). Every target keeps the rules: no user
   documents, no audit logs, no cloud data, locked files skipped.
4. **Harden more, everywhere.** More Windows telemetry surfaces (Edge, Office,
   Copilot and Recall, app diagnostics); macOS read through supported preference
   APIs and validated on real hardware; Linux validated on named desktops
   (GNOME and KDE on Ubuntu, Fedora, Debian). Promote each control to
   `apply` only with exact rollback and evidence.
5. **MCP consent in the user's app**
   ([#88](https://github.com/blisspixel/privr/issues/88)). The server side is
   in place; next is verifying the confirm and refuse flow in a shipping host.
6. **1.0: stable contracts.** Frozen control IDs, report, policy, and journal
   schemas; a documented support matrix; scheduled re-verification of every
   cited source, reviewed by a person.

## Later

- **A native desktop app.** Rust, native widgets, no webview, no browser engine,
  no JavaScript runtime ([decision 14](docs/DECISIONS.md)). A thin shell over
  the same engine the CLI uses, adding no capability the CLI lacks. Product work remains gated
  on CLI 1.0. The Windows experiment is for qualification only.
- A signed, non-executable catalogue update format that can narrow but never
  widen what the binary may do.

## Not doing

- Telemetry, analytics, ads, accounts, paid tiers, bundled offers.
- A web app, webview, or hosted control plane. A resident background service.
- Removing system components or apps ("debloating"), disabling updates,
  encryption, or malware protection.
- Erasing audit logs, cloud data, user documents, Downloads, or backups.
- Promising anonymity, or a single privacy score.
- Mobile operating systems, VPN, DNS, or firewall blocklists.

## Open research questions

1. Which Windows controls stay reliable on Home when the policy UI and actual
   enforcement differ?
2. Which unmanaged macOS settings can be read through stable public APIs?
3. What is the smallest useful KDE and non-systemd support matrix?
4. Can shell history support bounded local retention without weakening security
   logging or reading command contents?
