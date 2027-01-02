# Read-Only Post-Update Drift Workflow

Operating system updates can re-enable privacy settings, add new controls, or
change how a setting is stored. `privr` does not run a background watcher,
suppress OS updates, or remediate settings automatically. Instead, a fresh
read-only `privr check` establishes the current state and compares it against a
baseline or report file that you explicitly saved and control.

## Privacy and storage boundary

Per [PRIVACY.md](PRIVACY.md), the transaction journal is the only state record
`privr` keeps on its own. Saving a baseline file is an explicit opt-in operator
export to a path you choose:

- Default `privr check` remains strictly read-only and writes nothing to disk.
- `privr` creates no background service, resident agent, or separate history
  store.
- Reduced baselines (`--save-baseline`) hold only control IDs, titles, sections,
  outcomes, observed semantic states, timestamp, tool version, platform, OS
  version, edition, profile, and completeness. They omit source tables,
  usernames, SIDs, account/tenant/machine IDs, and unredacted profile paths.
- Replacing (`--save-baseline` writes atomically) or deleting your saved file
  removes the baseline completely.

## Step 1: Save an opt-in operator-owned baseline

Run a full read-only check with your chosen profile and export a reduced
baseline JSON file to a local path you own:

```powershell
# Windows (PowerShell)
New-Item -ItemType Directory -Force -Path "$HOME\privr-baselines" | Out-Null
privr check --all --save-baseline "$HOME\privr-baselines\baseline.json"
```

```bash
# Linux and macOS
mkdir -p "$HOME/.local/share/privr-baselines"
privr check --all --save-baseline "$HOME/.local/share/privr-baselines/baseline.json"
```

`--save-baseline` writes the file atomically (sibling temp file plus rename) and
refuses directories, symbolic links, and network or device paths. The command
still emits the normal check report (pure JSON when `--format json` is passed)
and returns the normal `check` exit code (`0`, `1`, or `3`). Full JSON reports
saved via `--format json` also remain accepted as comparison inputs.

## Step 2: Compare after an OS update

### Change-only comparison (`--since-baseline`)

Run a fresh read-only check against your saved baseline using change-only exit
codes:

```bash
privr check --all --since-baseline /path/to/baseline.json
```

Or machine-readable JSON:

```bash
privr check --all --since-baseline /path/to/baseline.json --format json
```

Exit codes for `--since-baseline` (also documented in [RESULTS.md](RESULTS.md#exit-codes)):

- `0`: complete comparison with no new drift, zero lost visibility, and zero
  removed controls, even when standing drift (`unchanged_drift`) remains.
- `1`: one or more controls drift that did not drift in the baseline, including
  ones the baseline had not established.
- `2`: missing, unreadable, oversized (> 1 MiB), malformed, tampered,
  unsupported-schema, or cross-platform baseline (fail closed).
- `3`: incomplete check, lost visibility, or removed prior controls.

So that a quiet exit `0` never reads as "private", both text and JSON output
always include the current host status (`current_status`), standing drift count
(`unchanged_drift` and `current_drift`), and baseline age (`baseline_age_secs`).
When `os_version` or `edition` changed, text output leads with the old-to-new
platform version banner before provenance and deltas.

### Full-drift comparison (`--compare`) and MCP parity

`privr check --compare /path/to/baseline.json` compares the same fields and
exits `1` whenever any drift (regressed or standing) is present.

The read-only MCP tool `privr_check` supports the exact same comparison loader
through its `compare` argument (accepting an absolute local file path up to
1 MiB or inline JSON). Both CLI (`--since-baseline` and `--compare`) and MCP
`privr_check` accept:

- reduced opt-in baselines (`kind: "privr_baseline"`, `schema: 1`);
- full schema 3 check reports;
- full schema 2 check reports saved by earlier `privr` versions.

Saving baselines stays CLI-only so MCP `privr_check` remains strictly read-only.
Unsupported schemas, tampered baseline fields, duplicate control IDs, and
cross-platform baselines fail closed rather than reading as "nothing changed".

### Reading the comparison output

Inspect these fields in the JSON comparison report:

- `mode`: `"since_baseline"` when invoked with `--since-baseline`.
- `platform_upgraded`: `true` when `os_version` or `edition` changed between
  `prior` and `current`.
- `profile_mismatch`: `true` when the saved baseline used a different profile
  than the current check.
- `baseline_age_secs`: elapsed seconds between `prior.timestamp` and
  `current.timestamp` (when parseable).
- `current_status` and `current_drift`: the current check's posture status and
  total drift count alongside `unchanged_drift`.
- `regressions`: controls that were `pass` in the baseline and are now `drift`.
- `remediations`: controls that were `drift` in the baseline and are now `pass`.
- `newly_applicable`: controls that did not apply or were absent previously and
  are now evaluated.
- `lost_visibility`: controls that were established (`pass`, `drift`, or
  `review`) in the baseline and became `unknown`, `not_checked`, or `error`.
- `removed`: controls present in the baseline and absent from the current
  report.
- `unchanged_pass` and `unchanged_drift`: standing counts that did not change.
- `complete`: `false` whenever any current control concealed its state or any
  prior control lost visibility or was removed.

Never treat `lost_visibility`, `removed`, `complete: false`, or an incompatible
baseline error as "nothing changed". If you want to apply fixes after reviewing
a regression, run `privr plan` and `privr apply` explicitly, then run
`privr check --all --save-baseline <file>` once the post-update state is
verified.

## Step 3: Optional native scheduler recipes

If you want periodic read-only checks without manual runs, use your operating
system's native scheduler. `privr` never installs, modifies, or starts these
jobs for you. With `--since-baseline`, exit `0` means no new drift or lost
visibility while exit `1`, `2`, or `3` signals new drift, an invalid baseline,
or incomplete check.

### Windows Task Scheduler

Save a small script (for example `C:\Users\<you>\privr-baselines\run-drift-check.ps1`):

```powershell
$baseline = Join-Path $HOME 'privr-baselines\baseline.json'
$log = Join-Path $HOME 'privr-baselines\last-compare.json'
& privr.exe check --all --since-baseline $baseline --format json | Set-Content -Encoding utf8 $log
exit $LASTEXITCODE
```

Register a daily unprivileged user task (adjust the path to `privr.exe` if it is
not on your user `PATH`):

```powershell
$action = New-ScheduledTaskAction `
  -Execute 'pwsh.exe' `
  -Argument "-NoProfile -File `"$HOME\privr-baselines\run-drift-check.ps1`""
$trigger = New-ScheduledTaskTrigger -Daily -At 09:00
Register-ScheduledTask -TaskName 'PrivrPostUpdateCheck' -Action $action -Trigger $trigger
```

Remove it with `Unregister-ScheduledTask -TaskName 'PrivrPostUpdateCheck'`.

### Linux systemd user timer

Create `~/.config/systemd/user/privr-drift-check.service`:

```ini
[Unit]
Description=Read-only privr privacy drift comparison

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'privr check --all --since-baseline "$HOME/.local/share/privr-baselines/baseline.json" --format json > "$HOME/.local/share/privr-baselines/last-compare.json"'
SuccessExitStatus=0
```

Create `~/.config/systemd/user/privr-drift-check.timer`:

```ini
[Unit]
Description=Daily read-only privr privacy drift comparison

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Enable with `systemctl --user enable --now privr-drift-check.timer`, and disable
with `systemctl --user disable --now privr-drift-check.timer`.

### macOS launchd user agent

Create `~/Library/LaunchAgents/local.privr.drift-check.plist` (replace
`/Users/YOU` with your home directory and adjust the `privr` path if needed):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>local.privr.drift-check</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/privr</string>
    <string>check</string>
    <string>--all</string>
    <string>--since-baseline</string>
    <string>/Users/YOU/.local/share/privr-baselines/baseline.json</string>
    <string>--format</string>
    <string>json</string>
  </array>
  <key>StandardOutPath</key>
  <string>/Users/YOU/.local/share/privr-baselines/last-compare.json</string>
  <key>StandardErrorPath</key>
  <string>/Users/YOU/.local/share/privr-baselines/last-compare.err</string>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>9</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
</dict>
</plist>
```

Load with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.privr.drift-check.plist`,
and unload with `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/local.privr.drift-check.plist`.

## Coverage limits and current constraints

- **Probed configuration, not runtime behavior:** A read-only check measures the
  configuration surfaces implemented in `privr`'s compiled catalogue. It cannot
  prove that an application or OS component honors a setting internally, nor
  detect telemetry mechanisms outside the catalogue.
- **No silent pass on missing evidence:** Controls that become unreadable or
  unsupported after an OS update appear under `lost_visibility` and set
  `complete: false` (exit `3`). On Windows, settings read at boot report their
  stored value without a pending-restart marker.
- **Standing drift vs change-only exit codes:** `privr check --compare` exits
  `1` whenever any drift exists (including standing `unchanged_drift`).
  `privr check --since-baseline` exits `0` when there is no new drift and
  completeness holds, even with standing drift, while always printing
  `current_status`, standing drift counts, and `baseline_age_secs` so standing
  drift is never hidden.
- **Live cumulative-update VM verification:** Offline unit, CLI, and MCP tests
  verify baseline export, schema 2/3 upgrade compatibility, change-only exit
  codes, OS upgrade banners, and fail-closed validation. End-to-end field
  validation across a live Windows cumulative update in a disposable VM remains
  an open verification step tracked in issue #181.
- **Platform maturity:** Windows checks are the most complete; Linux and macOS
  checks remain experimental (see [ROADMAP.md](../ROADMAP.md#current-state)).
