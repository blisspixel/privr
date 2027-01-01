# privr

**Clean up caches. Say no to optional telemetry. Check what actually changed.**

privr is an offline command-line tool for Windows, macOS, and Linux.
It previews local cleanup, checks privacy settings, and explains the evidence.
On Windows it can apply supported changes and check which policy wins.
On Linux, GNOME `org.gnome.desktop.privacy` and KDE `PlasmaUserFeedback`
user settings support verified apply and undo in an unprivileged live
session; other Linux and Mac settings are read-only. The short check groups
available manual steps by settings pane.
Cleanup permanently deletes files.

No telemetry, ads, account, or background service. Installation and updates
use the network.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/desktop-dark.png">
  <img src="docs/assets/desktop-light.png" width="820" alt="Windows preview with two privacy fixes and four caches selected. Older temporary files are optional.">
</picture>

[Windows desktop preview](docs/DESKTOP.md#windows-experiment) with sample
data. Download it from the [latest release](https://github.com/blisspixel/privr/releases/latest).
The commands below install the CLI.

<img src="docs/assets/cli.png" width="820" alt="privr tidy --preview --files-only ranks five sample files by size and changes nothing.">

The CLI preview includes the additional 12 MiB of old temporary files.
Use `--exclude temp` to match the window's default cleanup selection.

## Install

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/blisspixel/privr/main/install.ps1 | iex
```

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
```

The installers download the latest release, verify its checksum, and install
for your user only, with no admin rights. Keep it current with `privr update`.

Homebrew (macOS and Linux):

```sh
brew tap blisspixel/privr https://github.com/blisspixel/privr
brew install blisspixel/privr/privr
```

Scoop (Windows):

```powershell
scoop install https://raw.githubusercontent.com/blisspixel/privr/main/bucket/privr.json
```

For WinGet, building from source, verifying a download, or uninstalling, see
[docs/INSTALL.md](docs/INSTALL.md).

## Start here

```text
privr                         See a short privacy summary and choose an action
privr tidy                    Review quick cleanup and reversible fixes together
privr tidy --yes              Approve that same review without a prompt
privr check clipboard         Check history and sharing on Windows
privr check --details         See evidence for findings and review items
privr clean --quick           Review caches, and old temp files and crash dumps, then confirm
privr explain privacy         Get the setup checklist for this platform
privr plan                    Review supported privacy changes
privr apply                   Confirm changes, journal them, and check the result
privr undo                    Reverse the last settings change if it still matches
```

Run `privr tidy --preview` for a read-only estimate, largest first. Add
`--exclude dev` to keep package caches or `--files-only` to skip settings.
For a faster review on a machine with a large Temp folder, run
`privr tidy --exclude temp`. To review one target, try
`privr tidy --only dev.residue.cargo-cache`. Repeat `--only` to add another.
After changing the Edge diagnostics policy, restart Edge.
In a terminal, `privr tidy` asks once; `--yes` approves the same review
without asking. If a run stops before changing anything, it says so.
Successful interactive runs leave no history. Only settings can be undone,
for five minutes in that window or until exit, or with `privr undo` after an
unattended `--yes` run. Interrupted or failed changes can leave recovery
records. Regular `apply` and `clean` still keep their local journals.

For read-only storage estimates, use `privr inspect firefox`, `privr inspect
browsers`, `privr inspect workspace` from a Cargo project, `privr inspect
packages` or `privr inspect flatpak` on Linux, or `privr inspect homebrew` on a
Mac. `privr inspect scratch <ROOT>` measures finished job folders that an agent
or build tool marked as its own. These commands never invoke a browser, Flatpak, or package manager.

### Choose what to clean

Run `privr` without arguments to check first. At the numbered menu, press
Enter to exit without making changes. In a narrow window, warnings wrap
under the choice they describe. Typing `clean` here selects nothing.

For everyday cleanup, choose it from the numbered menu or run
`privr clean --quick`. Review the
estimate, press `d` for details or `y` to confirm permanent deletion.
This path needs no administrator prompt. To skip a long Temp scan, use
`privr clean -c caches`. Close affected apps first. If a file is in use,
privr leaves it in place. Add `--preview` to see the scope without deleting
anything. Run `privr explain residue` for all target IDs without a scan.

| Command | Scope |
|---|---|
| `privr clean --quick` | Browser, app, thumbnail, shader and developer caches, plus your temp files and crash dumps untouched for a week where supported. Skips command history, recent lists and system cleanup. |
| `privr clean -c browser` | Browser caches only (alias `-c browser-cache`). Keeps cookies, logins, site data, and browsing history byte-identical. |
| `privr clean -c browser-history --preview` | Explicit-only browsing and download history review with cloud/iCloud sync warnings and native browser UI handoff. Never edits browser DBs directly. |
| `privr clean -c browser-site-data --preview` | Explicit-only cookies, sessions, localStorage, and IndexedDB review with sign-out risk labeling and native browser UI handoff. |
| `privr clean -c dev` | Developer caches. You may need to download packages again. |
| `privr clean` | Thorough cleanup includes supported history, crash dumps, agent traces and, on Windows, system cleanup with one elevation prompt. |

**Windows thorough cleanup can empty the Recycle Bin and remove Windows.old
and update backups.** Use `--quick` for everyday cleanup. On Windows it limits
user Temp to writable files last modified at least a week ago and keeps the folders.
Caches can return as soon as applications reopen. Optional `--trim` maintenance cannot prove erasure.

### Keep optional sharing off

`strict` is the default. It targets optional diagnostic sharing, advertising
IDs and other tracking while keeping updates, encryption and malware protection.
Run `privr check --all` after changes. A setting Windows ignores can read back
exactly as written. Review and Unknown still need your attention.

See the [privacy setup guide](docs/PRIVACY_SETUP.md) for current settings,
[policy files](docs/POLICY.md) for exceptions, and [CLI reference](docs/CLI.md)
for selectors, JSON reports and noninteractive use. The optional
[MCP server](docs/AGENT_INTERFACE.md) disables cleanup and setting changes
by default. The [agent guide](skills/privr/SKILL.md) explains how to report
incomplete checks, including successful tool calls with missing evidence.

## Status

Windows is the most complete. privr checks clipboard history and sync without
reading copied items. When sync is off, both `check` and `explain` show
that automatic upload is inactive. The Windows desktop preview is a separate,
unsigned download. It checks on open, adapts to narrow windows and offers manual CLI updates.
Cleanup reports locked files and denied access separately. `privr tidy`
deletes without a second scan after approval and says plainly when a run
stopped before changing anything. Explorer visibility is a guided review. Linux and macOS checks and cleanup are
experimental. Over MCP, an agent cannot approve setting changes: the person
answers in their own client. See [current coverage and limits](ROADMAP.md#current-state)
and [release history](CHANGELOG.md).

## Use at your own risk

privr changes system settings and permanently deletes files. Cleanup cannot be
undone: emptied caches, the Recycle Bin, `Windows.old`, and update backups are
gone once cleaned. Read the preview before you confirm. privr is provided "as
is", without warranty of any kind, and the authors are not liable for any data
loss, breakage, or other damage from its use; see the [LICENSE](LICENSE)
(sections 7 and 8). privr reduces what your machine shares; it does not make you
anonymous.

## Learn more

- [CLI reference](docs/CLI.md), [install](docs/INSTALL.md), [policy files](docs/POLICY.md)
- [Safety model](docs/SAFETY.md), [threat model](docs/THREAT_MODEL.md), [privacy](docs/PRIVACY.md)
- [Design decisions](docs/DECISIONS.md), [architecture](docs/ARCHITECTURE.md), [roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md): evidence first; a setting is not supported
  because it appears in a tweak script.

## License

Apache-2.0. See [LICENSE](LICENSE).
