# Cleanup and desktop validation plan

Reviewed 2027-01-01. [Current support](../ROADMAP.md#current-state) stays separate
from these acceptance tests. Each wave ends with an observable result. Use a
disposable profile and synthetic data. Keep only the version, build, package
type, counts, aggregate bytes, elapsed time and outcome in test records.

## Known limits

These need a machine, account or person the project does not have. They are
recorded here and hold neither a release nor an issue open
([decision 26](DECISIONS.md#26-no-release-waits-for-a-certificate-or-hardware-we-do-not-have)).
Reports from anyone who has one are welcome.

- Windows Home and Pro: the settings matrix, Explorer toggles and clipboard
  restart behavior. Policy rules are tested with recorded evidence.
- A signed-in GNOME or Plasma desktop, and a Mac account without admin rights.
- A cleanup of a large Temp folder on a cold disk.
- An approval form filled in by a person in a shipping MCP application.
- A screen reader session with the Windows preview.

## Current evidence

**Hosted disposable machines, 2027-01-01.** Scripts and method:
[platform trials](TESTING.md#platform-trials).
- Settings on Windows 11 Enterprise ARM64, as an administrator: all 21 settings
  privr can change there were applied and undone from a stored value and, where
  that also shares data, from no value. Undo restored presence, type and data,
  and refused after another number, a deletion or a changed type. A kernel trace
  found no registry value written by privr outside its plan. An empty key that
  privr had to create stays after undo. The Copilot setting does not apply to
  this build and was not written.
- GNOME and KDE settings on Ubuntu 26.04, in a session bus without a desktop
  shell: the same sequence, plus administrator defaults and locks.
- NetworkManager and Avahi on Ubuntu 26.04: check followed the running daemon,
  not an edited file it had not loaded, and did not start a stopped service.
- macOS 26: `check --all` attempted no write. None of the 6 settings passed,
  because none can be established there yet.
- Chrome and Edge on Windows Server 2025 and macOS 26, headless
  ([#149](https://github.com/blisspixel/privr/issues/149)): after cache cleanup
  each browser reopened with its cookie, site storage, bookmark and history, and
  downloaded the cached file again.
- Official MCP Python client 2.4.1
  ([#88](https://github.com/blisspixel/privr/issues/88)): declining, or leaving
  the box unticked, changed nothing. Accepting removed only the reviewed file. A
  history purge with `yes: true` still asked, and was refused without forms.
- Interrupted cleanup on macOS 26 and Linux: SIGINT and SIGTERM left exit 4 and a
  report that matched the files left on disk.
- Packaged Windows preview
  ([#152](https://github.com/blisspixel/privr/issues/152)): opened for a standard
  user in light and dark mode. Every control had a spoken name and Tab reached
  them in order. The first run showed unreadable labels in dark mode, now fixed.
- Windows 11 ARM64, a new account outside the Administrators group
  ([#146](https://github.com/blisspixel/privr/issues/146)): quick preview found
  exactly 5 files and 16 MiB, refusal changed nothing, and confirmation removed
  them and kept every sentinel. A file open in another process was skipped,
  reported, and removed once closed. A trace of every process start saw 5 privr
  runs, no approval prompt and no Disk Cleanup. Repeated with the published
  v0.18.0 archive after its checksum and attestation verified, with the same
  result.
- macOS 26 ([#150](https://github.com/blisspixel/privr/issues/150)): the same
  sequence with 3 files and 14 MiB. The runner account is an administrator, and
  no real application was reopened.
- Ubuntu 26.04, Firefox 162.0.1 in headless mode
  ([#148](https://github.com/blisspixel/privr/issues/148)): after cleanup the
  browser still sent its cookie and downloaded the cached file again. Firefox
  from Flatpak was measured (3.5 MB) and left alone by ordinary cleanup, and
  kept both cookie and cache. No signed-in GNOME desktop was involved.
- Chromium on Linux (Omarchy, disposable profile): same result as Firefox.
- v0.18.0 release build on Linux (Omarchy/Hyprland): a read-only check gave 2
  pass, 4 drift and 1 unknown, and the plan offered no changes. The cleanup
  preview changed nothing. Over MCP, `privr_apply` with `yes: true` from a client
  without forms was refused. `privr inspect scratch` counted a finished synthetic
  job and kept an active one.
- Windows x64 Temp, published v0.18.0, half the files eligible, files just
  created ([#164](https://github.com/blisspixel/privr/issues/164)):

  | Files | First preview | Median of 5 repeats | Delete half |
  |---|---|---|---|
  | 1,000 | 0.02 s | 0.01 s | 0.15 s |
  | 10,000 | 0.03 s | 0.03 s | 1.12 s |
  | 100,000 | 0.18 s | 0.15 s | 10.50 s |

  These read a warm file cache on a hosted machine with small files. A long-lived
  Temp folder on a cold disk is not measured.
- Windows x64 Temp deletion, 50,000 files, builds alternated, five rounds on each
  of two hosted machines, median seconds
  ([run](https://github.com/blisspixel/privr/actions/runs/53234244724)):

  | Build | 100 folders | 10,000 folders |
  |---|---|---|
  | v0.19.0 | 14.4 and 19.7 | 7.1 and 14.5 |
  | v0.19.1 | 16.1 and 19.6 | 29.9 and 36.0 |
  | v0.20.0 cleanup code | 9.2 and 10.8 | 5.2 and 7.9 |
- Windows 11 Enterprise 25H2 (26200) check: 33 native captures, two identical
  runs ([#180](https://github.com/blisspixel/privr/issues/180)).

**Offline cache persistence and regrowth harness (#189).**
- Implemented `privr::regrowth` and disposable paired-arm fixtures in
  `tests/cache_regrowth.rs` (see [CACHE_REGROWTH.md](CACHE_REGROWTH.md)): five
  paired untouched-vs-cleaned runs at 1 and 10 simulated uses across a
  synthetic offline Cargo workspace (`dev.residue.cargo-cache` plus read-only
  `privr inspect workspace` over a real `cargo check --offline` target) and a
  local Firefox cache fixture (`browser.residue.firefox-cache` plus read-only
  `privr inspect firefox`/`browsers` and SHA-256 protected profile sentinels).
- Reliably separated sustained savings (~95.2% retained) from tenfold-gap rapid
  regrowth (5.0% retained) in 5/5 paired runs and classified 100% immediate
  regrowth as `rapid_regrowth`; planted hard-link/shared-extent, background
  write, unsupported-counter, and noisy-ordering controls all fail closed to
  `uncertain`. Cleanup previews now explain that caches rebuild so lasting free
  space can be smaller than the preview; cleanup authority and consent stay
  unchanged.

**v0.12.0 to v0.14.0, Linux (Omarchy/Hyprland, isolated trials).**
- Isolated KDE `privr tidy --settings-only --yes` and `privr undo --yes`
  transitioned `PlasmaUserFeedback` `FeedbackLevel` from `16` to `0` and
  restored `16` cleanly.
- Isolated GNOME `dbus-run-session` `privr tidy --only gnome.telemetry.software-usage --yes`
  and `privr undo --yes` transitioned `send-software-usage-stats` from `true`
  to `false` and restored `true` cleanly.
- Live read-only `privr inspect flatpak` and `privr inspect browsers` completed
  without invoking Flatpak or a browser (measuring `Chromium cache: 1.85 GiB | 52273 files`
  on this host while excluding cookies, history, and site storage).

**v0.9.0, Linux (Omarchy/Hyprland, isolated trials).**
- In an isolated temp `$XDG_CONFIG_HOME`, `privr check`, `plan`, `apply --yes`,
  re-`check`, and `undo --yes` on `kde.user-feedback.global` updated
  `FeedbackLevel` from `32` (drift) to `0` (verified pass) and restored `32`,
  preserving comments and unrelated sections/keys in `PlasmaUserFeedback`.
- Against a disposable offline Cargo workspace (`cargo build --offline`),
  `privr inspect workspace --format json` matched `cargo clean --dry-run`
  (`24 files`, `4,619,479 B` / `4.4 MiB`), and refused with null totals under
  `CARGO_TARGET_DIR` (`configured`), an ancestor `.cargo/config.toml`
  (`configured`), missing `CACHEDIR.TAG` (`unknown`), and a symlinked `target`
  (`linked`) ([#151](https://github.com/blisspixel/privr/issues/151)).

**v0.8.0, Linux (Omarchy/Hyprland, isolated trials).**
- In an isolated ephemeral `dbus-run-session` with temporary XDG roots,
  `privr check`, `plan`, `apply --yes`, re-`check`, and `undo --yes` on
  `gnome.history.recent-files` transitioned `org.gnome.desktop.privacy
  remember-recent-files` from `true` (drift) to `false` (verified pass) and
  restored it to `true` cleanly.
- Against a disposable offline Chromium profile populated by `/usr/bin/chromium`
  in headless mode, `privr clean --target browser.residue.chromium-cache --yes`
  removed all 9 cache files (261 B) while preserving `Bookmarks` (matching
  SHA-256) and the `Default` profile databases intact. Full GNOME/KDE desktop
  and Flatpak/Snap comparisons ([#148](https://github.com/blisspixel/privr/issues/148))
  remain open.

**v0.7.0, Linux (Ryzen 7 7840U, tmpfs).** A synthetic home with 90,000 small
files across the Cargo, npm and pip caches previewed in 0.05 seconds with
parallel target scans, against 0.15 seconds for v0.6.0, warm cache, five runs
each. `privr tidy --files-only --yes` then removed all 90,000 files in 0.57
seconds, matched its estimate and left no journal. A pseudo-terminal run of
bare `privr` showed the numbered menu, and an out-of-range reply changed
nothing. These are Linux measurements only: Windows Temp timings for the
approved path ([#163](https://github.com/blisspixel/privr/issues/163),
[#164](https://github.com/blisspixel/privr/issues/164)) and a narrow
PowerShell menu run ([#162](https://github.com/blisspixel/privr/issues/162))
remain open.

The [Windows experiment](DESKTOP.md) starts three CLI previews when opened. The caches and privacy results can be reviewed while Temp is still running.
Only the CLI can change settings or remove files. Windows and Linux
disposable fixtures check preview, exclusion and redaction. A Linux
pseudo-terminal run checked decline, confirmation, a repeat estimate of
zero, a preserved Downloads sentinel and an untouched preexisting journal.

On Ubuntu a tiny offline Cargo build produced 23 entries. The first estimate
double-counted one hard-linked executable. After deduplication within each
Unix location, the 4,598,468-byte estimate matched an independent device and
inode tally and Cargo's rounded 4.4 MiB dry run. Custom and split output
overrides were skipped. The trial build took 0.10 seconds on that run.
These observations qualify neither a live workspace nor agent job ownership.

## 1. Trust the everyday path

### [#146](https://github.com/blisspixel/privr/issues/146) Windows without elevation

The README illustrates a local quick preview. Test the **installed release**
after checking the archive checksum and attestation. Repeat on a standard
account outside the Administrators group. A filtered administrator token
is useful additional evidence. Record these runs separately from hosted CI.

1. Check the account and token. Launch from a regular terminal. Observe child
   process starts throughout. No UAC request or Disk Cleanup process is expected.
2. Seed 1 MiB in a ten-day-old Temp file, 2 MiB in shaders, 8 MiB in a browser
   cache, 4 MiB in Cargo package downloads and 1 MiB in an app cache. Include
   fresh Temp, history, credentials, cookies, offline storage and Downloads
   sentinels outside the selection. Keep an empty installer folder.
3. Run `privr clean --quick --preview`. Expect 16 MiB across five files.
   Compare the bytes before and after. Request details and decline on a second
   run. The fixture must still match.
4. Confirm the same scope interactively. Reconcile the report with disk and
   the local journal. The next preview must find zero eligible files. Verify
   every sentinel and empty folder. Repeat with one disposable cache file
   open without delete sharing. Expect a skip and zero bytes removed for it.
5. A wrong count, missing sentinel, surprise prompt or unexpected child blocks
   qualification. Fix the adapter and repeat without increasing privileges.

**Partial evidence, v0.3.2, Windows x64.** The verified release ran with a
filtered administrator token at medium integrity. Preview and decline kept
all 16 hashes. Confirmation removed the five eligible files (16 MiB). The
journal agreed. Eleven protected hashes and the empty folder survived and
the repeat preview found zero. One locked file stayed with zero bytes removed.
No approval prompt appeared. Process sampling saw neither Consent nor Disk
Cleanup. The 2027-01-01 trial above closed the remaining gaps: a true standard
account and a trace of every process start.

### Settings on Windows Home and Pro

Test [Explorer visibility](https://support.microsoft.com/en-us/windows/experience/fileexplorer/file-explorer-in-windows)
one toggle at a time. Use a synthetic recent document and a pinned folder.
Reopen Explorer after each change and restoration. Compare pins, the other
toggle and what reappears. Hiding a row cannot establish deletion or a stop
to recording. Keep undocumented controls guided.

Test [clipboard history and roaming](https://learn.microsoft.com/en-us/uwp/api/Windows.ApplicationModel.DataTransfer.Clipboard)
independently. Exercise history off, history on with sync off, sync on,
policy denial, API failure and a restart. Verify ordinary paste and Win+V
manually with synthetic text. Never collect clipboard contents. An inactive
upload choice is meaningful only while sync is known off.

### [#147](https://github.com/blisspixel/privr/issues/147) Progress and outcomes

The terminal uses saved cleanup transitions. A running target is not counted
as complete. A failed checkpoint stops further cleanup. A stopped user phase
must never initiate the protected phase. Verify these cases separately.

| Fixture | Required evidence |
|---|---|
| Empty selection | No files removed. Empty interactive quick preview needs no approval. |
| One locked or denied file | Completed with skips, survivor present, bytes excluded from removal. |
| Declined UAC | Local result remains visible, protected targets listed as not run. |
| Backend error | Failed, error named, partial counts reconcile. |
| Interrupt during deletion | Interrupted, subsequent targets pending, journal matches remaining files. |
| Disk Cleanup | Distinguish approval from waiting on Windows. No percentage or per-file claim from free-space gain. |
| Pipe, JSON, dumb terminal | No animated frames in output. Compare schema and exit code with the existing contract. |

With the v0.3.2 Windows x64 release, Ctrl+Break during cleanup of 3,500
synthetic files yielded exit 4. The journal and JSON both reported eight
removed and 3,492 remained. These counts describe one run. Subsequent runs
must reconcile with disk regardless of when the interrupt arrives.

Exit codes continue to describe what ran. A decline can leave exit 0 with
`not_run_requires_elevation`. Consumers must check the skipped targets too.
Test real approval and decline separately in a disposable Windows VM.

## 2. Verify exactly one browser and one installation at a time

### [#149](https://github.com/blisspixel/privr/issues/149) Separate cache, history and storage

Start with one local Firefox profile, sync disabled, one browser build and one
packaging format. Use the [Firefox cache-only controls](https://support.mozilla.org/en-US/kb/how-clear-firefox-cache)
as the comparison. [Mozilla's cache removal API](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/browsingData/removeCache)
is an extension API. A separate privileged extension would expand the trust
boundary. Keep the native interface for operations the CLI cannot scope.

| Selection | Decision and test |
|---|---|
| Cached files | Seed cache from the app. Close it, preview, confirm, reopen. Expect only cached resources to reload. |
| Browsing or download history | Native review only. Explain account propagation. Preserve downloaded files. [Safari history](https://support.apple.com/guide/safari/sfri47acf5d6/mac) may sync through iCloud. |
| Cookies and site storage | Native review only. Warn about sign-out and unsynced work. No direct database or encrypted-store edits. |

The 0.6 synthetic Firefox test checks preview, deletion and a zero repeat
against ten protected files. This caught a Windows path outside `cache2`.
The Linux fixture treats the Flatpak location as a separate sentinel.
Cross-platform CLI and MCP fixtures now also separate `browser-cache`,
explicit-only `browser-history` (with cloud/iCloud sync warnings), and
explicit-only `browser-site-data` (with sign-out and unsynced-data risk
labels), verifying SHA-256 byte-identical preservation of planted history,
cookie, session, localStorage, IndexedDB, login, bookmark, extension, and
download sentinels during cache-only cleanup and fail-closed `handoff_required`
refusal on direct DB deletion.

Plant a bookmark, a test login, a local cookie, a history entry, a download,
a profile preference, an extension and offline site data. Check all from the
reopened app, including a second untouched profile. Repeat the preview.
If the browser or sync scope is ambiguous, do not claim local-only removal.
A synthetic directory test by itself cannot qualify a real profile.

### [#148](https://github.com/blisspixel/privr/issues/148) Linux desktop

Use a signed-in GNOME desktop with native Firefox and a separately installed
Firefox Flatpak. Establish packaging and profile ownership before resolving
the target. [Flatpak separates cache, configuration, state and data](https://docs.flatpak.org/en/latest/conventions.html).
The host XDG root alone cannot identify the sandbox's cache. Never scan all
application roots. Replay the browser fixture in both directions, including a
missing root, permission denial, linked ancestor and a second app's sentinel.
Reopen both apps and verify login, preferences and offline work. SSH verifies
CLI behavior only. Leave Snap and distribution package cleanup out of scope
until independently tested.

### [#150](https://github.com/blisspixel/privr/issues/150) macOS

On a stock non-admin account, verify the installed archive, preview, decline,
confirm and repeat. Distinguish missing, restricted and in-use targets. Keep
Full Disk Access off. Check Quick Look regeneration and protected app data.
Only then compare one optional opportunity against [Homebrew's dry run](https://docs.brew.sh/Manpage#cleanup-options-formulacask-)
with `brew cleanup -n` on a trusted disposable installation. Prefer the native
handoff. Verify installed tools still work. Exclude Xcode archives, simulators,
user data, snapshots and system logs.

### Settings verification alongside the desktop trials

1. **Windows**. Replay each writer, failed journal, policy shadowing,
   conflict and rollback with synthetic registry evidence. On disposable
   Home and Pro accounts repeat applicable changes through a released
   binary, independently check the governing UI, restart the affected
   application and check again. For [Edge diagnostics](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/DiagnosticData)
   compare the policy page after restart with the stored policy.
   A write or policy read alone cannot establish browser runtime behavior.
2. **Mac**. Start with [Analytics & Improvements](https://support.apple.com/guide/mac-help/mh27990/mac)
   and [Apple Advertising](https://support.apple.com/en-us/105131). Compare
   a personal account and a managed profile on supported OS versions.
   Capture only typed state, scope, lock status and version. Test refusal on
   absent or unreadable evidence. Keep manual checks grouped by pane until
   supported APIs and native fixtures establish effective state. Never use
   diagnostic history, private defaults keys or UI scripting as proof.
3. **Linux**. First qualify recent-file history in the signed-in GNOME
   session. Compare [the user override](https://docs.gtk.org/gio/method.Settings.get_user_value.html),
   the effective value and [whether changes are allowed](https://docs.gtk.org/gio/method.Settings.is_writable.html).
   Test locked, unset, SSH, sudo, no session bus, then sign out and back in.
   Restore a missing override by resetting it. Keep KDE feedback and Ubuntu
   Insights separate until their own source precedence is verified.

Each wave needs a failed write, a fresh read and a conflicting edit before
enabling automation. An unchecked item stays unresolved.

## 3. Prevent scratch buildup before adding a cleaner

### [#151](https://github.com/blisspixel/privr/issues/151) Owned scratch and build output

Start with a private, per-job directory created by one opted-in harness. The
owner records its identity, completion and whether the job is resumable. Move
approved deliverables out before closure. On a normal finish the harness can
retire its own scratch. After a crash, report candidates only. No process
arguments, contents or identifying paths belong in a report.

| Evidence | Inventory decision |
|---|---|
| Completed, non-resumable job, owner and identity verified, scratch only | Count disposable bytes for review. No deletion in this slice. |
| Killed or resumable task, stale timestamp, missing PID, kept artifact | Unknown until the owner proves closure. Preserve. |
| Active job, dirty worktree, source, credentials, receipts, conversation | Exclude regardless of age. |
| Missing, inaccessible, linked or replaced root | Distinguish the reason, skip and stop traversal. |
| Shared or external build output | Report only with explicit ownership evidence. Keep package downloads. |

`privr inspect scratch <ROOT>` implements the inventory side of this table for
one named root. The [owner receipt](CLI.md#job-scratch-receipts) is the only
evidence of closure. Synthetic fixtures cover each receipt state, a nested job,
a repository, links, a special file, an unreadable job, a sparse file, both
limits, and one file shared with an active job beside one shared only between
closed jobs. They also reopen and replace a job, and replace the root, during
inspection. Ownership and filesystem checks are tested with mismatched values,
not with a second account or mount. The check that the root belongs to the
person running the command exists on macOS
and Linux only. Bind mounts within one
filesystem are not detected, and reclaimable size is not available on Windows.
No known harness writes receipts yet. Removal is not planned without one.

Limit opt-in to one workspace or harness root. A folder called `target` is
insufficient. [Cargo separates final and intermediate paths](https://doc.rust-lang.org/cargo/reference/build-cache.html).
Compare inventory against [`cargo clean --dry-run`](https://doc.rust-lang.org/cargo/commands/cargo-clean.html)
only in a trusted synthetic workspace. Test default, relocated, split and
shared roots against a second project. Record estimated bytes separately
from a measured offline rebuild time. Never invoke Cargo on unknown workspaces.
Do not extend quick cleanup or accept arbitrary paths as deletion targets.

## 4. Desktop design and qualification

### Host consent

For [#88](https://github.com/blisspixel/privr/issues/88), record the client
version, protocol revision and [form support](https://modelcontextprotocol.io/specification/draft/client/elicitation).
With a disposable cache and protected sentinel, verify that dismiss and
decline keep both files. Fresh approval must remove only the reviewed file.
Record the visible form and observed disk result separately. Non-preview
clean requests ask on capable clients with or without TRIM. Test the TRIM
label using synthetic preview data only. A scripted client or a legacy
explicit yes cannot qualify this trial.

### Native shell

[#154](https://github.com/blisspixel/privr/issues/154) defines the first run,
[#152](https://github.com/blisspixel/privr/issues/152) covers appearance and
accessibility and [#153](https://github.com/blisspixel/privr/issues/153)
covers the shell. See the [design and trial plan](DESKTOP.md).
The Windows preview ships unsigned with each release, within
[decision 14](DECISIONS.md#14-no-webview-and-no-promise-of-three-native-applications).
