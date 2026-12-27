# Windows menu at 40 columns

The installed no-argument command used to send a 70-character advanced
choice to a 40-column console. The console could split a word anywhere.
The menu now breaks at spaces and indents the next line under the action.
The warning starts on its own line when it does not fit.

## Installed check

On 26 December 2026, a 40-column, 48-row Windows pseudoconsole running
PowerShell with profiles disabled displayed this menu with color disabled.
The numbers depend on the available actions.

```text
No changes made. Choose a number:
  1  Review everyday cleanup and privacy
     fixes together
  2  Preview privacy changes
  3  Preview everyday cleanup
     (no administrator needed)
  4  See check details
  5  Advanced: thorough cleanup
     (permanent, may ask for
     administrator)
Press Enter to exit:
```

To repeat, use a disposable Windows account. Install the checkout with
`cargo install --locked --path . --root <empty-directory>` and put its
`bin` first on the test shell's PATH. Verify the executable with
`Get-Command privr` and the width with `[Console]::WindowWidth`.
Leave `COLUMNS` unset. Use a temporary profile, local application data
and temporary directories. The settings check still reads the host.
Keep the report private.

Place two 1 KiB temporary files aged 14 days in each of `%TEMP%` and
`%LOCALAPPDATA%\Temp`, with one read-only file per pair. Start a fresh
`privr` without arguments for each row or input. Never approve a change.

| Input | Observed result |
| --- | --- |
| Enter, Ctrl+Z then Enter, `clean`, `purge`, `unknown`, `0`, `6` | Returned without selecting a change |
| Privacy preview, then `n` | A separate apply question appeared |
| Everyday cleanup preview, then `n` | A separate confirmation offered details |
| Check details, then `n` | Returned to a numbered menu before exit |
| Put a read-only file at the otherwise absent `%LOCALAPPDATA%\privr` in a fresh fixture, then type `clean` | Only privacy preview and details appeared. The blocking file stayed intact. |

All four files retained their bytes, last-write times and read-only flags.
No transaction files appeared in the test profile. These checks cover
navigation and refusal. They do not exercise deletion, elevation, or
progress rendering in a physical console.

Run `cargo test --locked menu::tests` for the layout and input checks
across all combinations of drift and journal availability at widths
40 through 88.
