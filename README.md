# privr

**Clean up caches. Say no to optional telemetry. Check what actually changed.**

privr is an offline command-line tool for Windows, macOS, and Linux. It shows
what cleanup would delete, checks which privacy settings are in effect, and asks
before it changes anything. No telemetry, ads, account, or background
service. Only installing and updating use the network.

## Install

Paste one line. It needs no admin rights, and `privr` works in every new
terminal.

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/blisspixel/privr/main/install.ps1 | iex
```

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
```

Or give this sentence to your coding agent:

```text
Install privr by following https://raw.githubusercontent.com/blisspixel/privr/main/docs/AGENT_INSTALL.md and tell me what its check finds.
```

The installers download the latest release and verify its checksum. Keep it
current with `privr update`. For Homebrew, Scoop, WinGet, building from source or
uninstalling, see [docs/INSTALL.md](docs/INSTALL.md).

## Start here

```text
privr                     Check privacy settings, then choose what to do next
privr tidy --preview      See what cleanup would remove. Changes nothing
privr tidy                Review that list and any low-impact settings fixes, then confirm
```

**Deleted files cannot be restored.** Settings can, while they still have the
value privr wrote: `privr tidy` offers that for five minutes before it exits, and
`privr undo` reverses `privr apply`.

The check uses four words. **pass**: the setting matches the profile.
**drift**: it differs. **review**: look at it yourself. **unknown**: privr could
not tell, which never counts as passing.

| | Windows | Linux | macOS |
|---|---|---|---|
| Cleanup | Yes | Experimental | Experimental |
| Privacy checks | Yes | Experimental | Experimental |
| Changing settings | Yes, and checks which policy wins | GNOME privacy and KDE feedback settings only | No, it shows you where to look |

[Current coverage and limits](ROADMAP.md#current-state) has the details.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/desktop-dark.png">
  <img src="docs/assets/desktop-light.png" width="820" alt="Windows preview with two privacy fixes and four caches selected. Older temporary files are optional.">
</picture>

<img src="docs/assets/cli.png" width="820" alt="privr tidy --preview --files-only ranks five sample files by size and changes nothing.">

The window is an optional, unsigned
[Windows preview](docs/DESKTOP.md#windows-experiment), shown with sample data.
Download it from the
[latest release](https://github.com/blisspixel/privr/releases/latest). The
commands above install the CLI. The CLI picture includes 12 MiB of old temporary
files that the window leaves unselected.

## Clean up

| Command | What it covers |
|---|---|
| `privr clean --quick` | Browser, app, thumbnail, shader and developer caches, plus your temp files and crash dumps untouched for a week where supported. Skips command history, recent lists and system cleanup. |
| `privr clean -c caches` | Caches only, without the temp file scan. |
| `privr clean -c browser` | Browser caches only. Keeps cookies, logins and browsing history. |
| `privr clean -c dev` | Developer caches. You may need to download packages again. |
| `privr clean` | Everything above plus supported command history, recent activity and, on Windows, system cleanup with one administrator prompt. |

**On Windows, plain `privr clean` can empty the Recycle Bin and remove
`Windows.old` and update backups.** Use `--quick` for everyday cleanup.

Add `--preview` to any of these to see the scope without deleting. Close
affected apps first; files in use are left in place. Caches can return as soon
as apps reopen. privr never edits browser history or cookies: it
[points you to the browser](docs/CLI.md#clean-alias-purge) instead. `privr explain residue` lists
every cleanup target, and `privr inspect browsers` measures caches without
offering to delete them.

`privr tidy` combines quick cleanup with a few low-impact settings fixes.
`--exclude dev` keeps package caches, `--files-only` skips settings, and `--yes`
approves without asking.

## Keep optional sharing off

```text
privr check --details     Evidence behind each result, with setting IDs
privr explain <id>        What one setting does, what changing it costs, and sources
privr explain privacy     Steps to follow yourself on this platform
privr plan                Changes privr can make. Changes nothing
privr apply               Confirm those changes, make them, and check they took effect
privr undo                Reverse the last applied settings change
```

`check` compares against the `strict` profile by default. It targets optional
diagnostic sharing, advertising IDs and other tracking, and keeps updates,
encryption and malware protection. `plan` and `apply` offer the subset suited to
general use. Run `privr check --all` after changes.

See the [privacy setup guide](docs/PRIVACY_SETUP.md), [policy
files](docs/POLICY.md) for exceptions, and the [CLI reference](docs/CLI.md) for
JSON reports and scripts. An optional [MCP server](docs/AGENT_INTERFACE.md) lets
an agent read results; cleanup and setting changes are off by default. The
[agent guide](skills/privr/SKILL.md) covers reporting incomplete checks.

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
- [Design decisions](docs/DECISIONS.md), [architecture](docs/ARCHITECTURE.md), [roadmap](ROADMAP.md), [changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
