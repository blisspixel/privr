# Changelog

All notable changes to privr. Versions follow [Semantic Versioning](https://semver.org/);
while the major version is 0, a minor bump may change defaults or contracts.
What is planned lives in [ROADMAP.md](ROADMAP.md); this file records what shipped.

## Unreleased

### Changed
- The default profile is now `strict`. privr is opinionated toward refusing
  optional telemetry, so `check`, `plan`, `apply`, `simulate`, and the MCP tools
  evaluate against the level that says no to it. Pass `--profile baseline` for
  the previous default. No-argument `apply` still stays within its friction
  ceiling.

### Added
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

### Fixed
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
