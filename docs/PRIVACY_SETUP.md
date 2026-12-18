# Privacy setup and everyday cleanup

Reviewed 2026-12-18. Run `privr explain privacy` for the offline checklist on
this platform. Settings vary by build, edition and organization. Respect locked
settings. Keep security updates, encryption, audit logs and malware protection.

For one review, close affected apps and run `privr tidy`. It estimates
eligible cleanup and checks privacy locally. On eligible Windows hosts it
offers to turn off the advertising ID and limit Edge diagnostics to required
data. Use `--exclude dev` to keep packages. File deletion is permanent.
Only settings can be undone here, for up to five minutes in the same window.

## A routine you can repeat

1. Run `privr check --all` and `privr plan`. The default `strict` profile refuses
   optional sharing. Review the effects before `privr apply`. The plan covers
   supported settings only. Follow up on Review and Unknown manually.
2. Close affected apps, finish installs and save work. Run
   `privr clean --quick --preview`. For a narrower scope, try
   `privr clean -c browser --preview` or select an ID from `privr explain residue`.
3. Keep the same filters and drop `--preview` to confirm at a terminal.
   Run the preview again to see what remains. An open writer can recreate files.
   Use `--polite` alongside `--quick` to keep package downloads and thumbnails.
4. Recheck after system upgrades. `privr undo` can reverse supported settings
   if nothing else changed them. It cannot restore cleared data.

Clearing a cache saves space and can remove local copies. It cannot retract
a report already sent to a vendor. A rebuilt cache alone says nothing about
network sharing. Leave package archives in place when you need offline builds.

## Windows 11

- In **Settings > Privacy & security > Diagnostics & feedback**, turn off
  optional diagnostic data and Improve inking & typing where offered.
  [Microsoft explains the choices](https://support.microsoft.com/en-us/windows/privacy/diagnostics-feedback-and-privacy-in-windows).
  Home and Pro can still send required data. Keep an honored
  [Diagnostic data off setting](https://learn.microsoft.com/en-us/windows/privacy/configure-windows-diagnostic-data-in-your-organization)
  on editions that support it.
- Under **Privacy & security**, review **Recommendations & offers** or
  **General**. Turn off the advertising ID, personalized offers and suggested
  content where available. Older builds may call offers Tailored experiences.
  [Microsoft's personalization settings](https://support.microsoft.com/en-us/windows/privacy/privacy-settings-for-recommendations-offers-in-windows-11)
  cover separate switches.
- On supported devices, open **Privacy & security > Recall & snapshots** and
  turn off Save snapshots. [Existing snapshots have separate controls](https://support.microsoft.com/en-us/windows/ai/ai-features/manage-your-recall-snapshots-and-disk-space).
- Run `privr check clipboard`. If history and sync are off, no clipboard step
  remains. In **System > Clipboard**, disable sync across devices if on. Turn off local
  history too if you can do without Win+V. Ordinary copy and paste still work.
  [Microsoft's clipboard guide](https://support.microsoft.com/en-us/windows/apps/using-the-clipboard)
  explains manual and automatic sharing. A policy allowing history leaves a
  choice to the user. privr reads the status flags, never copied items.
- In **File Explorer > See more > Options > General > Privacy**, clear the
  recent-file and frequent-folder options separately and reopen Explorer.
  [Pinned folders stay visible and old entries may reappear](https://support.microsoft.com/en-us/windows/experience/fileexplorer/file-explorer-in-windows).
  Visibility tells you neither whether recording stopped nor whether history
  was deleted. Cleaning Jump Lists separately can remove pins.
- In **System > Storage > Storage Sense**, review temporary cleanup. Check the
  [Recycle Bin, Downloads and cloud file rules](https://support.microsoft.com/en-us/windows/experience/storage-filemanagement/manage-drive-space-with-storage-sense)
  before scheduling anything. privr limits user Temp to the standard local
  folder and [files unmodified for a week](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cleanmgr).
  The separate thorough system cleanup can remove rollback data.

## macOS

Under **System Settings > Privacy & Security > Analytics & Improvements**,
turn off [Share Mac Analytics and Share with app developers](https://support.apple.com/guide/mac-help/mh27990/mac)
and [Improve Siri & Dictation](https://support.apple.com/guide/mac-help/mh40584/mac)
where available. Under **Apple Advertising**, disable
[Personalized Ads](https://support.apple.com/en-us/105131). Local diagnostic
logs can still exist. Their presence cannot establish the sharing preference.
Where offered, review [iCloud analytics and assistive voice sample sharing](https://support.apple.com/guide/mac-help/mchl211c911f/mac)
in the same pane. Leave Background Security Improvements enabled.

Review **General > Storage**. [Apple's storage options](https://support.apple.com/guide/mac-help/change-storage-settings-mchl3d437fbc/mac)
can move files into iCloud or permanently empty Trash. Decide separately whether
either fits your needs. Avoid blanket deletion of Library, simulator devices,
archives, application support, or recovery data.

## Linux desktops

- **GNOME**. Open **Settings > Privacy & Security > File History & Trash**.
  Turn [File History](https://help.gnome.org/gnome-help/privacy-history-recent-off.html)
  off and review existing history separately. Choose a retention period for
  [automatic temporary file cleanup](https://help.gnome.org/gnome-help/privacy-purge.html).
  Leave automatic Trash removal off if you rely on recovery.
- **Ubuntu Desktop 26.04**. In Settings, review the
  [Ubuntu Insights sources and report previews](https://documentation.ubuntu.com/release-notes/26.04/changes-since-previous-interim/)
  and decline optional sharing. [Ubuntu Insights](https://github.com/ubuntu/ubuntu-insights#data-being-sent-if-consent-is-false)
  documents a minimal opt-out report. A missing cache or opt-in file proves
  nothing about consent.
- **KDE Plasma**. Search System Settings for
  [User Feedback](https://kde.org/announcements/plasma/5/5.18.0/) and choose
  no feedback. [Individual applications can opt in separately](https://develop.kde.org/docs/administration/kiosk/keys/).

Check preferences from the signed-in desktop. An SSH shell cannot verify a
desktop session. Use named targets under the
[XDG cache root](https://specifications.freedesktop.org/basedir/) and preserve
package databases, app state and system logs.

## Browsers

For less local storage in Firefox, configure clearing on exit and select
[only temporary cached files and pages](https://support.mozilla.org/en-US/kb/how-clear-firefox-cache).
Review [Chrome's categories](https://support.google.com/chrome/answer/2392709/clear-browsing-data-computer)
and [Edge sync](https://support.microsoft.com/en-us/edge/view-and-delete-browser-history-in-microsoft-edge)
before using browser clear-data tools. History deletion can propagate to other
devices. Cookies can keep you signed in and site storage can hold unsynced work.
privr's browser targets leave those categories alone.
