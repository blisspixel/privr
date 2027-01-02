//! Platform adapters.
//!
//! Each platform module owns its own probing and its own effective-state
//! resolution, because precedence is platform-specific and control-specific.
//! The engine never learns any of it.
//!
//! Modules are gated by target rather than selected at runtime, so code for a
//! platform is not merely unreachable elsewhere, it is not compiled.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

pub mod cancellation;
pub mod elevation;
pub(crate) mod inventory;
pub(crate) mod self_update;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod unix_scan;
#[cfg(not(windows))]
pub(crate) mod xdg;

use crate::model::host::HostFacts;
use crate::model::residue::{
    NATIVE_HANDOFF_SKIPPED, ResiduePreviewItem, ResiduePurgeItem, ResidueSpec, TrimStatus,
};

/// Discover the facts this host presents.
///
/// On a platform whose adapters are not implemented, every fact is unknown.
/// That is the honest answer: it leaves every control undetermined rather than
/// reporting a machine as compliant that was never examined.
pub fn discover() -> HostFacts {
    #[cfg(windows)]
    {
        windows::discovery::discover()
    }
    #[cfg(target_os = "linux")]
    {
        linux::discovery::discover()
    }
    #[cfg(target_os = "macos")]
    {
        macos::discovery::discover()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        HostFacts::unknown(crate::model::host::Platform::current())
    }
}

/// Inspect several targets on a few worker threads, in the order given.
///
/// Targets are independent read-only walks, so a slow one (such as a large
/// Temp folder) no longer delays the rest. `progress` runs on the calling
/// thread with the finished count, the total and a target still running.
pub fn inspect_residue_targets(
    targets: &[(ResidueSpec, bool, Option<String>)],
    progress: impl FnMut(usize, usize, &ResidueSpec),
) -> Vec<ResiduePreviewItem> {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZero::get)
        .unwrap_or(1)
        .clamp(1, 4);
    inspect_with(targets, workers, progress, |spec, selected, reason| {
        inspect_residue_target(spec, selected, reason)
    })
}

enum Scan {
    Started(usize),
    Finished(usize, ResiduePreviewItem),
}

fn inspect_with(
    targets: &[(ResidueSpec, bool, Option<String>)],
    workers: usize,
    mut progress: impl FnMut(usize, usize, &ResidueSpec),
    inspect: impl Fn(&ResidueSpec, bool, Option<String>) -> ResiduePreviewItem + Sync,
) -> Vec<ResiduePreviewItem> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Unselected targets return at once without a walk; count only real work.
    let total = targets.iter().filter(|(_, selected, _)| *selected).count();
    let next = AtomicUsize::new(0);
    let mut results: Vec<Option<ResiduePreviewItem>> = targets.iter().map(|_| None).collect();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..workers.clamp(1, targets.len().max(1)) {
            let send = send.clone();
            let (next, inspect) = (&next, &inspect);
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    let Some((spec, selected, reason)) = targets.get(index) else {
                        break;
                    };
                    let _ = send.send(Scan::Started(index));
                    let item = inspect(spec, *selected, reason.clone());
                    if send.send(Scan::Finished(index, item)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(send);
        let mut finished = 0;
        let mut running = Vec::new();
        for event in receive {
            match event {
                Scan::Started(index) if targets[index].1 => running.push(index),
                Scan::Started(_) => {}
                Scan::Finished(index, item) => {
                    running.retain(|r| *r != index);
                    finished += usize::from(targets[index].1);
                    results[index] = Some(item);
                }
            }
            if let Some(&index) = running.first() {
                progress(finished, total, &targets[index].0);
            }
        }
    });
    // Every index is claimed exactly once and a worker panic propagates out
    // of the scope, so each slot is filled.
    results
        .into_iter()
        .map(|item| item.expect("every target inspected"))
        .collect()
}

/// Refuse unresolved user roots before inspecting or deleting a selected target.
pub(crate) fn validate_residue_roots(
    targets: &[(ResidueSpec, bool, Option<String>)],
) -> Result<(), String> {
    for (spec, selected, _) in targets {
        if !selected || spec.is_native_handoff() {
            continue;
        }
        #[cfg(target_os = "linux")]
        if let Err(reason) = linux::residue::validate_target_root(spec) {
            return Err(format!("{}: {reason}", spec.id));
        }
        #[cfg(target_os = "macos")]
        if xdg::home_dir().is_none() {
            return Err(format!("{}: no absolute HOME is available", spec.id));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = spec;
    }
    Ok(())
}

/// Inspect a residue target and return its preview item.
pub fn inspect_residue_target(
    spec: &ResidueSpec,
    selected: bool,
    retained_reason: Option<String>,
) -> ResiduePreviewItem {
    // A filter also limits inspection. The text summary still counts excluded
    // targets, but no metadata outside the requested categories is needed.
    if !selected {
        return ResiduePreviewItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            path_display: "(not inspected)".to_owned(),
            file_count: 0,
            size_bytes: 0,
            selected,
            retained_reason,
            requires_risk_ack: spec.requires_risk_ack,
            requires_elevation: spec.requires_elevation,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        };
    }
    // Native handoff targets never inspect, read, or mutate browser databases
    // or encrypted stores directly.
    if spec.is_native_handoff() {
        return ResiduePreviewItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            path_display: "(native browser UI handoff only)".to_owned(),
            file_count: 0,
            size_bytes: 0,
            selected,
            retained_reason: retained_reason.or_else(|| Some(NATIVE_HANDOFF_SKIPPED.to_owned())),
            requires_risk_ack: spec.requires_risk_ack,
            requires_elevation: spec.requires_elevation,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        };
    }
    #[cfg(windows)]
    {
        windows::residue::inspect_target(spec, selected, retained_reason)
    }
    #[cfg(target_os = "linux")]
    {
        linux::residue::inspect_target(spec, selected, retained_reason)
    }
    #[cfg(target_os = "macos")]
    {
        macos::residue::inspect_target(spec, selected, retained_reason)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        ResiduePreviewItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            path_display: "(unsupported platform)".to_owned(),
            file_count: 0,
            size_bytes: 0,
            selected,
            retained_reason,
            requires_risk_ack: spec.requires_risk_ack,
            requires_elevation: spec.requires_elevation,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        }
    }
}

/// Whether a file was last modified at least a week ago, the age Microsoft's
/// cleanmgr guidance uses for temporary files. An unreadable or future time is
/// never old.
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn settled(modified: Option<std::time::SystemTime>) -> bool {
    modified
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|age| age >= std::time::Duration::from_hours(7 * 24))
}

/// Execute purge for a residue target and return its result item.
pub fn purge_residue_target(
    spec: &ResidueSpec,
    cancellation: &cancellation::Cancellation,
) -> ResiduePurgeItem {
    // Native handoff targets never delete or modify files on disk.
    if spec.is_native_handoff() {
        return ResiduePurgeItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            files_removed: 0,
            bytes_reclaimed: 0,
            files_retained: 0,
            files_denied: 0,
            error: None,
            skipped_reason: Some(NATIVE_HANDOFF_SKIPPED.to_owned()),
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        };
    }
    #[cfg(windows)]
    {
        windows::residue::purge_target(spec, cancellation)
    }
    #[cfg(target_os = "linux")]
    {
        linux::residue::purge_target(spec, cancellation)
    }
    #[cfg(target_os = "macos")]
    {
        macos::residue::purge_target(spec, cancellation)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        ResiduePurgeItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            files_removed: 0,
            bytes_reclaimed: 0,
            files_retained: 0,
            files_denied: 0,
            error: Some("Platform does not support residue purge".to_owned()),
            skipped_reason: None,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        }
    }
}

/// Query hardware TRIM capability for the volume containing user data.
pub fn check_volume_trim_support() -> TrimStatus {
    #[cfg(windows)]
    {
        let drive = windows::residue::system_drive_letter();
        windows::residue::check_volume_trim_support(drive)
    }
    #[cfg(target_os = "linux")]
    {
        linux::residue::check_volume_trim_support()
    }
    #[cfg(target_os = "macos")]
    {
        macos::residue::check_volume_trim_support()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        TrimStatus {
            volume: "unknown".to_owned(),
            media_type: "Unknown".to_owned(),
            supported: false,
            executed: false,
            message: "Hardware TRIM is not supported on this platform".to_owned(),
        }
    }
}

/// Execute hardware TRIM / unmap across unallocated space.
pub fn execute_volume_trim() -> TrimStatus {
    #[cfg(windows)]
    {
        let drive = windows::residue::system_drive_letter();
        windows::residue::execute_volume_trim(drive)
    }
    #[cfg(target_os = "linux")]
    {
        linux::residue::execute_volume_trim()
    }
    #[cfg(target_os = "macos")]
    {
        macos::residue::execute_volume_trim()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        TrimStatus {
            volume: "unknown".to_owned(),
            media_type: "Unknown".to_owned(),
            supported: false,
            executed: false,
            message: "Hardware TRIM execution is not supported on this platform".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::host::Platform;

    #[test]
    fn discovery_reports_the_running_platform() {
        assert_eq!(discover().platform, Platform::current());
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn an_unimplemented_platform_admits_it_knows_nothing() {
        // The property that keeps an unported platform honest: no fact is
        // guessed, so no control can evaluate to a pass.
        let host = discover();
        assert!(host.version.is_unknown());
        assert!(host.edition.is_unknown());
        assert!(host.elevated.is_unknown());
    }
}

#[cfg(test)]
mod parallel_tests {
    use super::*;
    use crate::model::residue::ResidueCategory;

    fn spec(id: &str) -> ResidueSpec {
        ResidueSpec {
            id: id.to_owned(),
            title: id.to_owned(),
            category: ResidueCategory::AppCache,
            description: "fixture".to_owned(),
            trade_off: "fixture".to_owned(),
            polite_retained: false,
            requires_risk_ack: false,
            requires_elevation: false,
            risk: crate::model::residue::ResidueRisk::SafeCache,
            explicit_only: false,
            sync_warning: None,
            native_handoff: None,
        }
    }

    fn item(spec: &ResidueSpec, selected: bool, reason: Option<String>) -> ResiduePreviewItem {
        // Slow the first target so later ones finish first.
        if spec.id == "0" {
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        ResiduePreviewItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            path_display: String::new(),
            file_count: spec.id.parse().unwrap(),
            size_bytes: 0,
            selected,
            retained_reason: reason,
            requires_risk_ack: false,
            requires_elevation: false,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        }
    }

    #[test]
    fn parallel_inspection_keeps_order_and_counts_only_selected_work() {
        let targets: Vec<_> = (0..9)
            .map(|i| {
                (
                    spec(&i.to_string()),
                    i % 3 != 2,
                    (i == 4).then(|| "kept".into()),
                )
            })
            .collect();
        for workers in [1, 3, 16] {
            let mut seen = Vec::new();
            let items = inspect_with(
                &targets,
                workers,
                |done, total, _| seen.push((done, total)),
                item,
            );
            let ids: Vec<_> = items.iter().map(|i| i.id.clone()).collect();
            assert_eq!(ids, (0..9).map(|i| i.to_string()).collect::<Vec<_>>());
            assert_eq!(items[4].retained_reason.as_deref(), Some("kept"));
            assert!(!items[2].selected && items[1].selected);
            assert!(seen.iter().all(|(done, total)| *total == 6 && *done < 6));
        }
        assert!(inspect_with(&[], 4, |_, _, _| panic!("no progress"), item).is_empty());
    }
}
