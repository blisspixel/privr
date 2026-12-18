# Native desktop design and trial plan

Design proposal for [#152](https://github.com/blisspixel/privr/issues/152),
[#153](https://github.com/blisspixel/privr/issues/153) and
[#154](https://github.com/blisspixel/privr/issues/154). No desktop product or
toolkit has shipped. The CLI remains standalone. Keep the [release gates](../ROADMAP.md#later).

![Light and dark first run and partial results using synthetic values](assets/desktop-flow.svg)

Open [the interactive review file](desktop-preview.html) locally. The nine
screens use synthetic values in memory. They never run privr. This standalone
design artifact is excluded from the application and release binaries.

## First run

1. **Home.** Quick cleanup is primary. Privacy check starts an independent
   read-only audit. Wait for the user's choice before scanning. No login,
   startup task, notification permission, elevation or network request.
2. **Preview.** Show an estimate, purpose, exclusions and what stays. Let
   the person deselect groups. Recompute the plan on selection changes. Use
   familiar categories from [Windows storage recommendations](https://support.microsoft.com/en-us/windows/experience/storage-filemanagement/free-up-drive-space-in-windows)
   and keep [preview separate from deletion](https://docs.bleachbit.org/doc/general-usage/).
   Show the matched, copyable preview command in Details, such as
   `privr clean --quick --preview`. Never include approval flags.
3. **Confirm.** Label the action **Permanently delete selected files**.
   Default to Cancel. Keep the affected scope, estimate and irreversible
   effects visible. A changed plan invalidates approval. A separate
   protected cleanup explicitly names Recycle Bin and rollback loss and
   uses one scoped OS approval. Never retry a decline automatically.
4. **Run.** Show the actual category and completed target count. Cancel
   requests a safe stop and shows Stopping until the engine acknowledges it.
   Do not claim a stopped stage has undone previous work.
5. **Receipt.** Reconcile file totals, skipped, denied and unstarted targets.
   Separate file bytes removed from measured disk change, as in
   [DaisyDisk's explanation of reclaimed space](https://web.daisydiskapp.com/guide/deleting-files).
   Offer to recheck. Keep identifiers and technical diagnostics in Details.
6. **Privacy.** Show the settings that can be changed, then group remaining
   reviews and unknowns. Preview, approve and verify changes separately from
   cleanup. Offer undo only for reversible journaled settings. No privacy score.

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
Screenshots alone cannot close this gate.

## Spike after the CLI gate

Compare Windows platform controls with one compiled Rust candidate,
[Slint](https://docs.slint.dev/latest/docs/slint/reference/common/), using the
same synthetic flow. A custom renderer still needs a native-widget decision
even if it exposes accessible roles. Check platform feasibility against
[SwiftUI accessibility](https://developer.apple.com/videos/play/wwdc2021/10119/)
and [GTK accessibility](https://docs.gtk.org/gtk4/section-accessibility.html).
Record platform gaps explicitly. Do not add three separate implementations,
a webview, local server, background agent or toolkit dependency to the CLI.

Prefer a typed in-process library boundary. Use one catalog, selection,
snapshot, approval, executor, cancellation mechanism and receipt. Keep the
window unelevated. Only the existing narrowly scoped elevated helper can
perform approved machine work. Compare CLI and shell outputs on identical
fixtures for preview, decline, stale approval, confirmation, interruption,
locked file, failed journal and UAC decline. Compare semantic results after
excluding timestamps and transaction IDs. Verify the CLI JSON and exit codes
remain unchanged.

On the same Windows hardware record release artifact and installed sizes,
cold and warm time to first keyboard action, idle working set and CPU after
60 seconds, runtime redistribution, signing path and maintenance cost. Check
open handles, unexpected network traffic and shutdown. Test a clean install
through the first successful operation. Reject a candidate on missing keyboard
or assistive access, hidden work, expanded privilege or divergent results.
Retain CLI-only distribution if neither qualifies.
