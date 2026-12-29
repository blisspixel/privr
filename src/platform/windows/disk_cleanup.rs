//! Drives the built-in Windows Disk Cleanup (`cleanmgr.exe /sagerun`) with
//! every registered handler selected, so `privr clean` covers at least what
//! Disk Cleanup covers, through Microsoft's own handlers.
//!
//! Disk Cleanup reads its selection from `StateFlagsNNNN` values under each
//! `VolumeCaches` handler key. privr writes its own slot, runs the sweep, then
//! restores each value it touched, so presets the owner saved in other slots
//! are never changed. The executable and every argument are fixed.

use std::path::{Path, PathBuf};

use crate::model::residue::{ResiduePurgeItem, ResidueSpec};

const VOLUME_CACHES: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VolumeCaches";

/// The `/sagerun` slot privr owns. Other slots are never read or written.
pub(crate) const SAGE_SLOT: u16 = 6421;

/// Handlers whose data is the owner's own files rather than system residue.
/// Disk Cleanup leaves both unselected by default.
pub(crate) const EXCLUDED_HANDLERS: &[&str] = &["DownloadsFolder", "User file versions"];

/// Whether a registered handler is selected for privr's sweep.
pub(crate) fn handler_selected(name: &str) -> bool {
    !EXCLUDED_HANDLERS
        .iter()
        .any(|excluded| excluded.eq_ignore_ascii_case(name))
}

fn state_flags_name() -> String {
    format!("StateFlags{SAGE_SLOT:04}")
}

/// Value meaning "selected for this /sagerun slot".
const SELECTED: u32 = 2;

fn failed(spec: &ResidueSpec, reason: String) -> ResiduePurgeItem {
    ResiduePurgeItem {
        id: spec.id.clone(),
        title: spec.title.clone(),
        category: spec.category,
        trade_off: spec.trade_off.clone(),
        files_removed: 0,
        bytes_reclaimed: 0,
        files_retained: 0,
        files_denied: 0,
        error: Some(reason),
        skipped_reason: None,
        risk: spec.risk,
        sync_warning: spec.sync_warning.clone(),
        native_handoff: spec.native_handoff.clone(),
    }
}

/// Free bytes on the volume, read through .NET with a fixed script.
fn free_bytes(drive_root: &Path) -> Option<u64> {
    let letter = drive_root
        .to_str()?
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)?;
    let script = format!(
        "$ProgressPreference = 'SilentlyContinue'; [System.IO.DriveInfo]::new('{letter}').AvailableFreeSpace"
    );
    let output = crate::platform::self_update::system_tool("WindowsPowerShell/v1.0/powershell")
        .and_then(|tool| {
            std::process::Command::new(tool)
                .env("PSModuleAnalysisCachePath", "nul")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()
        })
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

/// A handler value as it was before privr selected it, for exact restoration.
struct Prior {
    handler: String,
    value: Option<u32>,
}

fn select_handlers(flags: &str) -> Result<Vec<Prior>, String> {
    let root = windows_registry::LOCAL_MACHINE
        .open(VOLUME_CACHES)
        .map_err(|e| format!("cannot read Disk Cleanup handlers: {e}"))?;
    let names: Vec<String> = root
        .keys()
        .map_err(|e| format!("cannot list Disk Cleanup handlers: {e}"))?
        .collect();
    let mut priors = Vec::new();
    for name in names.into_iter().filter(|name| handler_selected(name)) {
        let key = match windows_registry::LOCAL_MACHINE.create(format!("{VOLUME_CACHES}\\{name}")) {
            Ok(key) => key,
            Err(e) => {
                restore_handlers(flags, &priors);
                return Err(format!(
                    "cannot select Disk Cleanup handler '{name}' (administrator rights required): {e}"
                ));
            }
        };
        let value = key.get_u32(flags).ok();
        if let Err(e) = key.set_u32(flags, SELECTED) {
            restore_handlers(flags, &priors);
            return Err(format!(
                "cannot select Disk Cleanup handler '{name}' (administrator rights required): {e}"
            ));
        }
        priors.push(Prior {
            handler: name,
            value,
        });
    }
    Ok(priors)
}

fn restore_handlers(flags: &str, priors: &[Prior]) {
    for prior in priors {
        let Ok(key) =
            windows_registry::LOCAL_MACHINE.create(format!("{VOLUME_CACHES}\\{}", prior.handler))
        else {
            continue;
        };
        let _ = match prior.value {
            Some(value) => key.set_u32(flags, value),
            None => key.remove_value(flags),
        };
    }
}

/// Runs a restore action exactly once when dropped, so registry values privr
/// changed are put back even if the code between selection and restoration
/// panics or returns early.
struct RestoreOnDrop<F: FnOnce()> {
    restore: Option<F>,
}

impl<F: FnOnce()> RestoreOnDrop<F> {
    fn new(restore: F) -> Self {
        Self {
            restore: Some(restore),
        }
    }
}

impl<F: FnOnce()> Drop for RestoreOnDrop<F> {
    fn drop(&mut self) {
        if let Some(restore) = self.restore.take() {
            restore();
        }
    }
}

fn cleanmgr_path() -> Option<PathBuf> {
    let path = super::residue::system_root()?
        .join("System32")
        .join("cleanmgr.exe");
    path.is_file().then_some(path)
}

/// Run Disk Cleanup with every system handler selected. Requires elevation.
pub fn run(spec: &ResidueSpec) -> ResiduePurgeItem {
    let Some(cleanmgr) = cleanmgr_path() else {
        return failed(
            spec,
            "Disk Cleanup (cleanmgr.exe) is not present on this Windows installation".to_owned(),
        );
    };
    let drive = super::residue::system_drive_root();
    let before = drive.as_deref().and_then(free_bytes);

    let flags = state_flags_name();
    let priors = match select_handlers(&flags) {
        Ok(priors) => priors,
        Err(reason) => return failed(spec, reason),
    };
    // Restores the owner's values on every exit from here, including a panic
    // or an early return, not only after cleanmgr returns normally.
    let restore = RestoreOnDrop::new(|| restore_handlers(&flags, &priors));
    let status = std::process::Command::new(&cleanmgr)
        .arg(format!("/sagerun:{SAGE_SLOT}"))
        .status();
    drop(restore);

    match status {
        Ok(status) if status.success() => {
            let after = drive.as_deref().and_then(free_bytes);
            let reclaimed = match (before, after) {
                (Some(before), Some(after)) => after.saturating_sub(before),
                _ => 0,
            };
            ResiduePurgeItem {
                id: spec.id.clone(),
                title: spec.title.clone(),
                category: spec.category,
                trade_off: spec.trade_off.clone(),
                files_removed: 0,
                bytes_reclaimed: reclaimed,
                files_retained: 0,
                files_denied: 0,
                error: None,
                skipped_reason: None,
                risk: spec.risk,
                sync_warning: spec.sync_warning.clone(),
                native_handoff: spec.native_handoff.clone(),
            }
        }
        Ok(status) => failed(
            spec,
            format!(
                "Disk Cleanup exited with code {}",
                status.code().unwrap_or(-1)
            ),
        ),
        Err(e) => failed(spec, format!("could not start Disk Cleanup: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_content_handlers_are_never_selected() {
        assert!(!handler_selected("DownloadsFolder"));
        assert!(!handler_selected("downloadsfolder"));
        assert!(!handler_selected("User file versions"));
    }

    #[test]
    fn system_handlers_are_selected() {
        for name in [
            "Update Cleanup",
            "Previous Installations",
            "Recycle Bin",
            "Temporary Setup Files",
            "Device Driver Packages",
            "Windows Defender",
            "Delivery Optimization Files",
            "Temporary Files",
        ] {
            assert!(handler_selected(name), "{name}");
        }
    }

    #[test]
    fn restore_guard_runs_once_on_normal_exit_early_return_and_panic() {
        use std::cell::Cell;

        let count = Cell::new(0);
        drop(RestoreOnDrop::new(|| count.set(count.get() + 1)));
        assert_eq!(count.get(), 1);

        fn early(count: &Cell<u32>) -> Option<()> {
            let _restore = RestoreOnDrop::new(|| count.set(count.get() + 1));
            None?;
            Some(())
        }
        assert_eq!(early(&count), None);
        assert_eq!(count.get(), 2);

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _restore = RestoreOnDrop::new(|| count.set(count.get() + 1));
            panic!("cleanmgr wait failed");
        }));
        assert!(panicked.is_err());
        assert_eq!(count.get(), 3);
    }

    #[test]
    fn privr_uses_one_fixed_four_digit_slot() {
        assert_eq!(state_flags_name(), "StateFlags6421");
    }
}
