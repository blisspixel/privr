# privr

**Clean your machine and switch off the telemetry. Then prove it.**

privr is a small command-line tool for Windows, macOS, and Linux. It cleans the
caches, temp files, crash dumps, and activity traces that pile up, at least as
thoroughly as the built-in cleaners, without the bloat. It also checks and turns
off optional telemetry and data sharing, reads back the setting that is actually
in effect, and can undo every change it made.

No telemetry, no ads, no account, no background service, no web UI. It works
offline.

![privr check on Windows 11 (synthetic example output)](docs/assets/check.svg)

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
To build from source, verify a download, or uninstall, see
[docs/INSTALL.md](docs/INSTALL.md).

## Use

```text
privr                 See what your machine shares and what to do next
privr clean           Preview, confirm, and clean (one UAC prompt for system cleanup)
privr plan            Show the exact privacy changes privr would make
privr apply           Apply them, verified, with a journal
privr undo            Roll the last apply back
privr explain <id>    Evidence, tradeoffs, and sources for one setting or cleanup target
privr update          Update privr itself
```

Every command takes `--format json` for scripts and agents, `--help` for
details, and `--no-input` to never prompt. Full reference:
[docs/CLI.md](docs/CLI.md).

![privr clean preview (synthetic example output)](docs/assets/clean.svg)

## What it does

- **Cleans** browser, app, developer, and AI-agent caches, temp files, crash
  dumps, thumbnails, recent-file lists, and saved shell history. On Windows it
  also runs every Disk Cleanup handler (Windows Update cleanup, `Windows.old`,
  Recycle Bin, old drivers) and clears system temp and dumps. Locked files are
  skipped and counted. Downloads, documents, passwords, backups, and audit logs
  are never touched.
- **Hardens** with an opinionated default: the `strict` profile says no to
  optional telemetry, advertising IDs, tailored experiences, and activity
  upload, while keeping updates, encryption, and malware protection on.
  `baseline` and `restrictive` are one flag away, and policy files let you
  tune it.
- **Proves it.** privr reports the value in effect, not just the value written.
  Some widely copied tweaks do nothing on Home and Pro editions; privr says so
  instead of reporting a pass. Unknown is never reported as compliant.
- **Undoes it.** Every apply is journaled before it writes, verified after,
  and reversible with `privr undo`, which refuses if something else changed the
  setting since.
- **Works with agents.** `privr mcp` is a Model Context Protocol server:
  read-only by default, mutation only when you enable it, and a clean
  confirmed by you in your own app when it supports elicitation
  ([docs/AGENT_INTERFACE.md](docs/AGENT_INTERFACE.md)).

## Status

Windows is the most complete: check, plan, apply, rollback, and clean are
validated on Windows 11. Linux and macOS checks and cleanup are experimental.
Counts, maturity, and known issues are in [ROADMAP.md](ROADMAP.md#current-state);
release history is in [CHANGELOG.md](CHANGELOG.md).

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
