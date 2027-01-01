# Native desktop design and trial plan

Design proposal for [#152](https://github.com/blisspixel/privr/issues/152),
[#153](https://github.com/blisspixel/privr/issues/153) and
[#154](https://github.com/blisspixel/privr/issues/154). The Windows window ships
as an unsigned preview with each release. The CLI remains standalone.

Open [the interactive review file](desktop-preview.html) locally. Its six
screens use sample data, kept in memory. No files are inspected. The
[Windows experiment](../desktop/windows) below uses real read-only CLI
previews.

The preview sets the outer window size from the viewport. Navigation stays
in place while the middle pane scrolls. The action bar stays visible as
details expand. Temporary files start unchecked. A delayed estimate never
selects them. After a simulated run, the next review retains skipped and
unstarted files. Each settings change has its own five-minute deadline.
A chipped shield marks work to review. The repaired shield marks completion
of the selected sample items only. Undo, skipped files and interrupted runs
do not show success. Try **Settings > Simulate a file in use** for a partial
result. Use **Reset samples** to restart the demonstration.

Settings also offers System, Light and Dark appearance and five accent
choices. System uses the browser's paired accent and text colors when
available, with a blue fallback. The preview neither reads color values into
script nor stores preferences on disk.

Run `node --test tests/desktop-preview.test.mjs` for the sample state tests.
Node is only used for these development checks.

## First run

1. On open, show Home immediately. Start one local quick estimate and
   privacy check in parallel. Show whichever finishes first. Never start a
   scheduler or ask for an account, notification access or elevation.
2. **Clean & protect** opens a combined review. **Cleanup** and **Privacy**
   also work separately. Keep the file estimate, exclusions, tradeoffs and
   settings visible. Deselect any category or setting. The primary button
   states the permanent file deletion and number of setting changes. This
   button is the confirmation. Never bind Enter on open to deletion.
3. Invalidate approval if selected estimates or settings change. Protected
   cleanup, history and destructive tradeoffs stay outside this action.
   Use the existing CLI for those advanced tasks.
4. Show completed categories and the current stage. Stop keeps completed
   work. Reconcile files removed, skips, denials and unstarted work. File
   sizes can differ from the disk-space change.
5. Offer settings undo for up to five minutes in this session. Closing
   ends undo. Successful runs leave no activity list. Failed or interrupted
   work may retain local recovery records. The demo timer is illustrative.

The design can be compared with [Windows storage recommendations](https://support.microsoft.com/en-us/windows/experience/storage-filemanagement/free-up-drive-space-in-windows),
[preview before deletion](https://docs.bleachbit.org/doc/general-usage/)
and [how reclaimed space differs from file size](https://web.daisydiskapp.com/guide/deleting-files).

## Windows experiment

Download `privr-desktop-<version>-x86_64-pc-windows-msvc.zip` from the
[latest release](https://github.com/blisspixel/privr/releases/latest), unpack it
and open `Privr.Preview.exe`. It needs the
[.NET 11 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/11.0),
which Windows offers to download if it is missing. The download is not
code-signed, so Windows can warn on first open.
[Verify it](INSTALL.md) like any other archive. The CLI is included.

The WPF window uses [Windows desktop controls and the system theme](https://learn.microsoft.com/en-us/dotnet/framework/wpf/controls/control-styles-and-templates).
It requires the .NET 11 Windows Desktop runtime. There is no webview, server,
startup entry or installer. To build it yourself, use a trusted checkout
with .NET SDK 11.0.101 or a later 11.0 SDK on Windows. Place the matching CLI
in the same trusted directory. The window never searches PATH for it.

```powershell
cargo build --release --locked
$target = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
Push-Location desktop/windows
dotnet build -c Release
Copy-Item -LiteralPath "$target/release/privr.exe" -Destination bin/Release/net11.0-windows
./bin/Release/net11.0-windows/Privr.Preview.exe
Pop-Location
```

At wide sizes, privacy and cleanup sit side by side. At narrow sizes they
stack above a fixed selection summary and confirmation instructions. The
system contrast theme takes precedence over accent and theme choices.
The shield is neutral until the review offers an action. Only the CLI can report a verified
change.

### Reproduce the README images

From `desktop/windows` after building the matching CLI as above, run the
following with a fresh output directory. The documentation build renders
the real WPF content offscreen with synthetic privacy findings. The CLI
image typesets the sibling executable's actual text output for the same
disposable files. No machine privacy settings are queried. The capture
switch is absent from normal builds.

```powershell
$out = Join-Path ([System.IO.Directory]::CreateTempSubdirectory()).FullName 'artifacts'
dotnet build -c Release -p:DefineConstants=DOCUMENTATION --artifacts-path $out
$bin = Join-Path $out 'bin/Privr.Preview/release'
Copy-Item -LiteralPath "$target/release/privr.exe" -Destination $bin
Start-Process -FilePath "$bin/Privr.Preview.exe" -ArgumentList '--capture-docs' -WindowStyle Hidden -Wait
Get-ChildItem -LiteralPath $bin -Filter '*.png'
```

### Review and approval

The window refuses elevated launches. Three owned child processes run
`tidy --preview --format json --no-input`. Privacy uses `--settings-only`.
Two `--files-only` calls separate caches (`--exclude temp`) from temporary
files (`--exclude caches`). Stop, Escape and window close cancel outstanding
read-only children. Missing privacy or cache results block review. Missing
or late Temp results never expand the action.

**Review in terminal** becomes available when privacy and caches finish
and at least one item is selected. Only checked targets reach the sibling
CLI as repeated `--only` arguments. The CLI resolves exact IDs against its
compiled catalog. Late Temp results require explicit selection. Skipped or
unselected targets stay out of the command, even after a fresh scan.
The window closes as the terminal opens. No approval flag or selected path
is forwarded for cleanup or settings changes. The terminal owns all changes and undo. This adds a second
scan. Moving consent into the window requires a tested plan binding first.

**Settings** changes appearance in memory. It shows the preview build,
sibling CLI version and CLI file modification date. The HTML update control
simulates a release with no network activity. In Windows, **Check for updates**
runs the sibling CLI's explicit GitHub release check. A published update
requires a separate click. Installation binds approval to the reviewed version,
checks the archive checksum and binary version, and invalidates the old review.
Updating the window itself means downloading the new archive.

`--self-test` loads the window without displaying it, checks malformed and
incompatible responses, tests pre-cancellation, and compares a disposable
three-byte Cargo cache and a two-byte aged Temp file with the CLI output.
A delayed completion test verifies early readiness, explicit selection,
reset after refresh and refusal on missing results. The first local x64
Release experiment used 189,440 bytes for the app host and assembly together,
excluding symbols,
configuration, the separate CLI and the shared runtime. This is a build
measurement only. Startup, shutdown, idle load, signing, assistive technology
and a clean standard-user installation remain qualification work.

## Appearance and accessibility

Use semantic system colors at runtime. Below are example sRGB values for the
static mock, replaced by platform contrast colors when active.

| Role | Light | Dark |
|---|---|---|
| Surface | `#FFFFFF` | `#17181A` |
| Text and primary button | `#17181A` | `#F4F5F6` |
| Secondary text | `#50545A` | `#B8BCC3` |
| Focus outline | `#1B5BBB` | `#90BAFF` |
| Partial, stopped, unknown | Text and icon | Text and icon |

Default to System, observe live changes, and honor higher contrast and reduced
motion ahead of overrides. Use the OS text style, 16 logical pixels as the
starting body size on Windows, with a scalable title and native button metrics.
Use monospace only for commands and identifiers. Check [Apple appearance changes](https://developer.apple.com/design/human-interface-guidelines/dark-mode),
[Windows text contrast](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/accessible-text-requirements)
and [GNOME typography](https://developer.gnome.org/hig/guidelines/typography.html).

Test Tab and Shift+Tab in reading order, Space for selection, Escape for
cancel, focus restoration on dialog close and no confirmation on initial
Enter. At 200% text and a narrow window, reflow the summary above the
buttons. Announce each stage change once, never each animation frame.
Inspect actual roles, names, state, focus and live announcements with
[Windows accessibility tools](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/accessibility-testing)
and Narrator, then VoiceOver and Orca on their respective platforms.
A hosted Windows machine checks names, Tab order and both color modes on each
trial run. No one has yet used it with a screen reader.

## Scope

Windows is the only desktop window planned. It stays a thin shell: one catalog,
one plan, and approval in the terminal. It runs without administrator rights, and
it adds no webview, local server, background agent or toolkit to the CLI.
