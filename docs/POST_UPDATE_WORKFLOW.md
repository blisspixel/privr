# Read-Only Post-Update Drift Workflow

Operating system updates can re-enable privacy settings, add new controls, or
change how a setting is stored. `privr` does not run a background watcher,
suppress OS updates, or remediate settings automatically. Instead, a fresh
read-only `privr check` establishes the current state and `--compare` compares
it against a report file that you saved and control.

## Privacy and storage boundary

Per [PRIVACY.md](PRIVACY.md), the transaction journal is the only state record
`privr` keeps on its own. Saving a baseline JSON file is an explicit operator
export to a path you choose:

- `privr` creates no background service, resident agent, or separate history
  store.
- JSON check reports omit usernames, SIDs, account/tenant/machine IDs, and
  unredacted profile paths.
- Replacing or deleting your saved baseline file removes it completely.

## Step 1: Save an operator-owned baseline

Run a full read-only check with your chosen profile and redirect the JSON output
to a local path you own:

```powershell
# Windows (PowerShell)
New-Item -ItemType Directory -Force -Path "$HOME\privr-baselines" | Out-Null
privr check --all --format json | Set-Content -Encoding utf8 "$HOME\privr-baselines\baseline.json"
```

```bash
# Linux and macOS
mkdir -p "$HOME/.local/share/privr-baselines"
privr check --all --format json > "$HOME/.local/share/privr-baselines/baseline.json"
```

Note that `privr check` exits `1` when standing drift exists and `3` when any
control could not be evaluated; the JSON report is still written to stdout.

## Step 2: Compare after an OS update

Run a fresh read-only check against your saved baseline:

```bash
privr check --all --compare /path/to/baseline.json --format json
```

The same comparison works through the read-only MCP tool `privr_check` by
passing the absolute local baseline file path (or inline JSON) in its `compare`
argument. Both CLI `--compare` and MCP `privr_check` accept current schema 3
and prior schema 2 reports and refuse unsupported older or newer formats rather
than misinterpreting them.

### Reading the comparison output

Inspect these fields in the JSON comparison report:

- `platform_upgraded`: `true` when `os_version` or `edition` changed between
  `prior` and `current`.
- `profile_mismatch`: `true` when the saved baseline used a different profile
  than the current check.
- `regressions`: controls that were `pass` in the baseline and are now `drift`.
- `remediations`: controls that were `drift` in the baseline and are now `pass`.
- `newly_applicable`: controls that did not apply or were absent previously and
  are now evaluated.
- `lost_visibility`: controls that were established (`pass`, `drift`, or
  `review`) in the baseline and became `unknown`, `not_checked`, or `error`.
- `removed`: controls present in the baseline and absent from the current
  report.
- `unchanged_pass` and `unchanged_drift`: standing counts that did not change.
- `complete`: `false` whenever any current control concealed its state
  (`unknown`, `not_checked`, or `error`).

Never treat `lost_visibility`, `complete: false`, or an incompatible-schema
error as "nothing changed". If you want to apply fixes after reviewing a
regression, run `privr plan` and `privr apply` explicitly, then save a fresh
baseline file once the post-update state is verified.

## Step 3: Optional native scheduler recipes

If you want periodic read-only checks without manual runs, use your operating
system's native scheduler. `privr` never installs, modifies, or starts these
jobs for you.

### Windows Task Scheduler

Save a small script (for example `C:\Users\<you>\privr-baselines\run-drift-check.ps1`):

```powershell
$baseline = Join-Path $HOME 'privr-baselines\baseline.json'
$log = Join-Path $HOME 'privr-baselines\last-compare.json'
& privr.exe check --all --compare $baseline --format json | Set-Content -Encoding utf8 $log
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
ExecStart=/bin/sh -c 'privr check --all --compare "$HOME/.local/share/privr-baselines/baseline.json" --format json > "$HOME/.local/share/privr-baselines/last-compare.json"'
SuccessExitStatus=0 1 3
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
    <string>--compare</string>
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
  `complete: false`. On Windows, settings read at boot report their stored value
  without a pending-restart marker.
- **Standing drift exit code:** Today, `privr check --compare` uses the standard
  check exit codes (`1` whenever any drift exists, including standing
  `unchanged_drift`, and `3` when incomplete). Automated scripts should inspect
  `regressions`, `lost_visibility`, `removed`, and `platform_upgraded` in the
  JSON output rather than alerting solely on a non-zero exit code.
- **Schema upgrades:** Saved reports are validated against supported comparison
  schemas (`schema: 2` or `schema: 3`). After a future `privr` release that
  retires an older schema, generate a fresh baseline file.
- **Platform maturity:** Windows checks are the most complete; Linux and macOS
  checks remain experimental (see [ROADMAP.md](../ROADMAP.md#current-state)).
