//! Windows residue inspection and purge adapter.
//!
//! Provides lock-aware scanning and safe deletion of reviewed disposable caches
//! and temporary files. Symlinks and reparse points are never traversed. Locked
//! files are skipped without failing the overall operation.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use filepath::FilePath;

use crate::model::residue::{ResiduePreviewItem, ResiduePurgeItem, ResidueSpec, TrimStatus};

pub(super) const DISK_CLEANUP_TARGET: &str = "windows.system.disk-cleanup";

/// Internal target descriptor mapping a spec ID to filesystem locations and filters.
struct TargetPathRule {
    target_id: &'static str,
    path_display: &'static str,
    resolve_paths: fn() -> Vec<PathBuf>,
    file_filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|path| {
        path.is_absolute()
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    })
}

fn local_app_data() -> Option<PathBuf> {
    env_path("LOCALAPPDATA")
        .or_else(|| env_path("USERPROFILE").map(|p| p.join("AppData").join("Local")))
}

fn app_data() -> Option<PathBuf> {
    env_path("APPDATA")
        .or_else(|| env_path("USERPROFILE").map(|p| p.join("AppData").join("Roaming")))
}

fn user_profile() -> Option<PathBuf> {
    env_path("USERPROFILE")
}

// An arbitrary TEMP override can point at the user's documents or a drive
// root. Only the standard per-user location is in scope.
fn temp_paths() -> Vec<PathBuf> {
    local_app_data()
        .map(|root| root.join("Temp"))
        .into_iter()
        .collect()
}

const ERROR_REPORTS_TARGET: &str = "windows.residue.wer-reports";

type FileFilter = fn(&Path, &str, &fs::Metadata) -> bool;

// Microsoft's cleanmgr guidance excludes files modified within the last
// week. Both preview and deletion recheck metadata and fail closed on error.
fn old_user_temp(_: &Path, _: &str, metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && !metadata.permissions().readonly()
        && crate::platform::settled(metadata.modified().ok())
}

/// A crash dump or report nobody has touched for a week. A recent one may
/// still be wanted to find out why an application crashed.
fn old_crash_file(_: &Path, _: &str, metadata: &fs::Metadata) -> bool {
    metadata.is_file() && crate::platform::settled(metadata.modified().ok())
}

fn old_crash_dump(parent: &Path, name: &str, metadata: &fs::Metadata) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("dmp"))
        && old_crash_file(parent, name, metadata)
}

/// Whether everything in a report folder is at least a week old. A recent report
/// can include older files that an application attached, so a report goes as a
/// whole or stays as a whole. Anything unreadable or linked keeps it.
fn settled_report(folder: &Path, depth: usize) -> bool {
    let Ok(entries) = fs::read_dir(folder) else {
        return false;
    };
    let mut entries = entries.peekable();
    if entries.peek().is_none() {
        return fs::symlink_metadata(folder)
            .is_ok_and(|meta| crate::platform::settled(meta.modified().ok()));
    }
    entries.all(|entry| {
        let Ok(entry) = entry else { return false };
        let Ok(meta) = entry.metadata() else {
            return false;
        };
        if is_reparse_point_or_symlink(&meta) {
            false
        } else if meta.is_dir() {
            depth > 0 && settled_report(&entry.path(), depth - 1)
        } else {
            crate::platform::settled(meta.modified().ok())
        }
    })
}

/// The report folders cleanup may empty. A linked archive or queue is returned
/// itself, so the caller reports it as skipped like any other linked root.
fn settled_report_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for root in wer_report_paths() {
        if path_has_reparse_component(&root) {
            paths.push(root);
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        paths.extend(
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| is_real_dir_no_reparse(path) && settled_report(path, 8)),
        );
    }
    paths
}

/// Remove report folders that cleanup emptied, because their names identify the
/// application that crashed. The parent is held and guarded so it cannot lead
/// elsewhere, and removal fails, as it should, on a folder that is not empty.
/// Every folder that stays is counted, because its name stays too.
fn remove_emptied_reports(
    folders: &[PathBuf],
    cancellation: &crate::platform::cancellation::Cancellation,
) -> Purged {
    let mut totals = Purged::default();
    for folder in folders {
        if cancellation.requested() {
            break;
        }
        match fs::symlink_metadata(folder) {
            // A linked report location was already reported as skipped.
            Ok(meta) if is_reparse_point_or_symlink(&meta) => continue,
            Ok(_) => {}
            Err(error) => {
                totals.add(not_removed(&error));
                continue;
            }
        }
        let Some(parent) = folder.parent() else {
            continue;
        };
        match hold_and_guard(parent) {
            Ok(_held) => {
                if let Err(error) = fs::remove_dir(folder) {
                    let mut kept = not_removed(&error);
                    if kept != Purged::default() {
                        kept.left_alone = Some(LeftAlone::ReportName);
                    }
                    totals.add(kept);
                }
            }
            Err(error) => totals.add(left_alone(&error)),
        }
    }
    totals
}

fn crash_dump_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("CrashDumps"));
    }
    v
}

fn thumbnail_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("Microsoft").join("Windows").join("Explorer"));
    }
    v
}

fn thumbnail_filter(_parent: &Path, name: &str) -> bool {
    name.starts_with("thumbcache_") && name.ends_with(".db")
}

fn directx_shader_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("D3DSCache"));
    }
    v
}

fn is_real_dir_no_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !is_reparse_point_or_symlink(&m))
        .unwrap_or(false)
}

fn has_reparse_ancestor_under(base: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(base) else {
        return false;
    };
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if is_reparse_point_or_symlink(&m) => return true,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        }
    }
    false
}

fn chromium_user_data_cache_paths(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if !is_real_dir_no_reparse(user_data_dir) {
        return v;
    }

    // Top-level shared shader and GPU caches across profiles
    let top_caches = [
        "ShaderCache",
        "GrShaderCache",
        "GraphiteDawnCache",
        "GPUPersistentCache",
    ];
    for name in &top_caches {
        let p = user_data_dir.join(name);
        if is_real_dir_no_reparse(&p) {
            v.push(p);
        }
    }

    // Inspect profile subdirectories: "Default", "Profile *", "Guest Profile"
    if let Ok(entries) = fs::read_dir(user_data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_real_dir_no_reparse(&path) {
                continue;
            }
            let file_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => continue,
            };

            let is_profile = file_name == "Default"
                || file_name == "Guest Profile"
                || file_name.starts_with("Profile ");

            if is_profile {
                for sub in [
                    "Cache",
                    "Code Cache",
                    "GPUCache",
                    "DawnCache",
                    "DawnGraphiteCache",
                    "DawnWebGPUCache",
                ] {
                    let candidate = path.join(sub);
                    if !has_reparse_ancestor_under(user_data_dir, &candidate) {
                        v.push(candidate);
                    }
                }
            }
        }
    }
    v
}

fn edge_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let edge_user_data = lad.join("Microsoft").join("Edge").join("User Data");
        if !has_reparse_ancestor_under(&lad, &edge_user_data) {
            v.extend(chromium_user_data_cache_paths(&edge_user_data));
        }
    }
    v
}

fn chrome_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let chrome_user_data = lad.join("Google").join("Chrome").join("User Data");
        if !has_reparse_ancestor_under(&lad, &chrome_user_data) {
            v.extend(chromium_user_data_cache_paths(&chrome_user_data));
        }
    }
    v
}

fn discord_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ad) = app_data() {
        let discord = ad.join("discord");
        if is_real_dir_no_reparse(&discord) {
            v.push(discord.join("Cache"));
            v.push(discord.join("Code Cache"));
            v.push(discord.join("GPUCache"));
            v.push(discord.join("DawnCache"));
            v.push(discord.join("DawnGraphiteCache"));
            v.push(discord.join("DawnWebGPUCache"));
        }
    }
    v
}

fn claude_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ad) = app_data() {
        let claude_app = ad.join("Claude");
        if is_real_dir_no_reparse(&claude_app) {
            v.push(claude_app.join("Cache"));
            v.push(claude_app.join("Code Cache"));
        }
    }
    if let Some(up) = user_profile() {
        let claude_home = up.join(".claude");
        if is_real_dir_no_reparse(&claude_home) {
            v.push(claude_home.join("paste-cache"));
            v.push(claude_home.join("debug"));
            v.push(claude_home.join("shell-snapshots"));
        }
    }
    v
}

fn codex_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(up) = user_profile() {
        let codex_home = up.join(".codex");
        if is_real_dir_no_reparse(&codex_home) {
            v.push(codex_home);
        }
    }
    v
}

fn is_in_disposable_codex_dir(path: &Path) -> bool {
    let mut saw_codex = false;
    let mut after_codex_match = false;
    let mut any_match = false;
    for c in path.components() {
        let s = c.as_os_str();
        if s == ".codex" {
            saw_codex = true;
            after_codex_match = false;
            continue;
        }
        let is_disposable = s == ".tmp" || s == "cache" || s == "ambient-suggestions";
        if is_disposable {
            any_match = true;
            if saw_codex {
                after_codex_match = true;
            }
        }
    }
    if saw_codex {
        after_codex_match
    } else {
        any_match
    }
}

fn codex_log_filter(parent: &Path, name: &str) -> bool {
    is_in_disposable_codex_dir(parent) || (name.starts_with("sandbox.") && name.ends_with(".log"))
}

fn codex_recurse_filter(dir: &Path) -> bool {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == ".tmp"
        || name == "cache"
        || name == "ambient-suggestions"
        || is_in_disposable_codex_dir(dir)
}

fn recent_files_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ad) = app_data() {
        let recent = ad.join("Microsoft").join("Windows").join("Recent");
        v.push(recent.join("AutomaticDestinations"));
        v.push(recent.join("CustomDestinations"));
        v.push(recent);
    }
    v
}

fn recent_files_filter(_parent: &Path, name: &str) -> bool {
    name.ends_with(".lnk")
        || name.ends_with(".automaticDestinations-ms")
        || name.ends_with(".customDestinations-ms")
}

fn inetcache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("Microsoft").join("Windows").join("INetCache"));
    }
    v
}

fn vscode_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ad) = app_data() {
        let code = ad.join("Code");
        v.push(code.join("Cache"));
        v.push(code.join("CachedData"));
    }
    v
}

fn pip_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("pip").join("cache"));
    }
    v
}

fn npm_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("npm-cache").join("_cacache"));
    }
    if let Some(ad) = app_data() {
        let path = ad.join("npm-cache").join("_cacache");
        if !v.contains(&path) {
            v.push(path);
        }
    }
    v
}

fn local_low_app_data() -> Option<PathBuf> {
    local_app_data()
        .and_then(|p| p.parent().map(|appdata| appdata.join("LocalLow")))
        .or_else(|| user_profile().map(|p| p.join("AppData").join("LocalLow")))
}

fn cryptnet_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ll) = local_low_app_data() {
        let base = ll.join("Microsoft").join("CryptnetUrlCache");
        v.push(base.join("Content"));
        v.push(base.join("MetaData"));
    }
    v
}

fn wer_report_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let wer = lad.join("Microsoft").join("Windows").join("WER");
        v.push(wer.join("ReportArchive"));
        v.push(wer.join("ReportQueue"));
    }
    v
}

fn firefox_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let profiles = lad.join("Mozilla").join("Firefox").join("Profiles");
        if !has_reparse_ancestor_under(&lad, &profiles)
            && is_real_dir_no_reparse(&profiles)
            && let Ok(entries) = fs::read_dir(&profiles)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if is_real_dir_no_reparse(&path) {
                    v.push(path.join("cache2"));
                }
            }
        }
    }
    v
}

fn brave_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let brave_user_data = lad
            .join("BraveSoftware")
            .join("Brave-Browser")
            .join("User Data");
        if !has_reparse_ancestor_under(&lad, &brave_user_data) {
            v.extend(chromium_user_data_cache_paths(&brave_user_data));
        }
    }
    v
}

fn chromium_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let user_data = lad.join("Chromium").join("User Data");
        if !has_reparse_ancestor_under(&lad, &user_data) {
            v.extend(chromium_user_data_cache_paths(&user_data));
        }
    }
    v
}

fn delivery_optimization_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(
            lad.join("Microsoft")
                .join("Windows")
                .join("DeliveryOptimization")
                .join("Cache"),
        );
    }
    v
}

fn powershell_history_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(ad) = app_data() {
        v.push(
            ad.join("Microsoft")
                .join("Windows")
                .join("PowerShell")
                .join("PSReadLine")
                .join("ConsoleHost_history.txt"),
        );
    }
    v
}

fn activity_history_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        let cdp = lad.join("ConnectedDevicesPlatform");
        if is_real_dir_no_reparse(&cdp)
            && let Ok(entries) = fs::read_dir(&cdp)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if is_real_dir_no_reparse(&path) {
                    v.push(path);
                }
            }
        }
    }
    v
}

fn activity_history_filter(_parent: &Path, name: &str) -> bool {
    name.starts_with("ActivitiesCache.db")
}

fn cargo_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(up) = user_profile() {
        v.push(up.join(".cargo").join("registry").join("cache"));
    }
    v
}

fn icon_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("Microsoft").join("Windows").join("Explorer"));
        v.push(lad);
    }
    v
}

fn icon_cache_filter(_parent: &Path, name: &str) -> bool {
    (name.starts_with("iconcache_") && name.ends_with(".db")) || name == "IconCache.db"
}

fn nuget_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("NuGet").join("v3-cache"));
    }
    v
}

fn go_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lad) = local_app_data() {
        v.push(lad.join("go-build"));
    }
    v
}

/// The Windows directory, read from the machine registry rather than the
/// environment. Machine-scope cleanup runs elevated, so a caller-controlled
/// `%SystemRoot%` must never redirect deletion.
pub(super) fn system_root() -> Option<PathBuf> {
    let key = windows_registry::LOCAL_MACHINE
        .open("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .ok()?;
    validated_system_root(&key.get_string("SystemRoot").ok()?)
}

/// Accept only an absolute local `X:\Dir` path that is not a drive root.
fn validated_system_root(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim().trim_end_matches('\\');
    let bytes = raw.as_bytes();
    let well_formed = bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !raw.contains("..")
        && !raw.contains('/');
    well_formed.then(|| PathBuf::from(raw))
}

/// The root of the system volume, derived from the validated Windows directory.
pub(super) fn system_drive_root() -> Option<PathBuf> {
    let root = system_root()?;
    let drive = root.to_str()?.get(..3)?.to_owned();
    Some(PathBuf::from(drive))
}

fn system_temp_paths() -> Vec<PathBuf> {
    system_root().map(|r| r.join("Temp")).into_iter().collect()
}

fn update_download_paths() -> Vec<PathBuf> {
    system_root()
        .map(|r| r.join("SoftwareDistribution").join("Download"))
        .into_iter()
        .collect()
}

fn system_crash_dump_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(root) = system_root() {
        v.push(root.join("MEMORY.DMP"));
        v.push(root.join("Minidump"));
        v.push(root.join("LiveKernelReports"));
    }
    v
}

fn system_error_report_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(drive) = system_drive_root() {
        let wer = drive
            .join("ProgramData")
            .join("Microsoft")
            .join("Windows")
            .join("WER");
        v.push(wer.join("ReportArchive"));
        v.push(wer.join("ReportQueue"));
        v.push(wer.join("Temp"));
    }
    v
}

/// Locations Disk Cleanup removes that can be measured before it runs. Windows
/// Update Cleanup and driver package sizes are computed by Windows itself.
fn disk_cleanup_estimate_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(drive) = system_drive_root() {
        for name in [
            "Windows.old",
            "$Windows.~BT",
            "$Windows.~WS",
            "ESD",
            "$Recycle.Bin",
        ] {
            v.push(drive.join(name));
        }
    }
    v
}

static TARGET_RULES: &[TargetPathRule] = &[
    TargetPathRule {
        target_id: "windows.residue.temp",
        path_display: "%LOCALAPPDATA%\\Temp",
        resolve_paths: temp_paths,
        file_filter: Some(old_user_temp),
        recurse_filter: Some(|_| true),
    },
    TargetPathRule {
        target_id: "windows.residue.crash-dumps",
        path_display: "%LOCALAPPDATA%\\CrashDumps",
        resolve_paths: crash_dump_paths,
        file_filter: Some(old_crash_dump),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.thumbnail-cache",
        path_display: "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db",
        resolve_paths: thumbnail_cache_paths,
        file_filter: Some(|parent, name, _| thumbnail_filter(parent, name)),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.directx-shader",
        path_display: "%LOCALAPPDATA%\\D3DSCache",
        resolve_paths: directx_shader_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.edge-cache",
        path_display: "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache",
        resolve_paths: edge_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.chrome-cache",
        path_display: "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache",
        resolve_paths: chrome_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "app.residue.discord",
        path_display: "%APPDATA%\\discord\\Cache",
        resolve_paths: discord_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.claude",
        path_display: "%APPDATA%\\Claude\\Cache, ~/.claude/paste-cache",
        resolve_paths: claude_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.codex",
        path_display: "~/.codex/.tmp, cache, sandbox.*.log",
        resolve_paths: codex_cache_paths,
        file_filter: Some(|parent, name, _| codex_log_filter(parent, name)),
        recurse_filter: Some(codex_recurse_filter),
    },
    TargetPathRule {
        target_id: "windows.residue.recent-files",
        path_display: "%APPDATA%\\Microsoft\\Windows\\Recent (.lnk, Jump Lists)",
        resolve_paths: recent_files_paths,
        file_filter: Some(|parent, name, _| recent_files_filter(parent, name)),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.inetcache",
        path_display: "%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache",
        resolve_paths: inetcache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "editor.residue.vscode",
        path_display: "%APPDATA%\\Code\\Cache, CachedData",
        resolve_paths: vscode_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.pip-cache",
        path_display: "%LOCALAPPDATA%\\pip\\cache",
        resolve_paths: pip_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.npm-cache",
        path_display: "%LOCALAPPDATA%\\npm-cache\\_cacache, %APPDATA%\\npm-cache\\_cacache",
        resolve_paths: npm_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.cryptnet-cache",
        path_display: "%USERPROFILE%\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache",
        resolve_paths: cryptnet_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: ERROR_REPORTS_TARGET,
        path_display: "%LOCALAPPDATA%\\Microsoft\\Windows\\WER (ReportArchive, ReportQueue)",
        resolve_paths: settled_report_paths,
        file_filter: Some(old_crash_file),
        recurse_filter: Some(|_| true),
    },
    TargetPathRule {
        target_id: "browser.residue.firefox-cache",
        path_display: "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cache2",
        resolve_paths: firefox_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.brave-cache",
        path_display: "%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data\\*\\Cache",
        resolve_paths: brave_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.delivery-optimization",
        path_display: "%LOCALAPPDATA%\\Microsoft\\Windows\\DeliveryOptimization\\Cache",
        resolve_paths: delivery_optimization_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.powershell-history",
        path_display: "%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
        resolve_paths: powershell_history_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.activity-history",
        path_display: "%LOCALAPPDATA%\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db*",
        resolve_paths: activity_history_paths,
        file_filter: Some(|parent, name, _| activity_history_filter(parent, name)),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.cargo-cache",
        path_display: "~/.cargo/registry/cache",
        resolve_paths: cargo_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.chromium-cache",
        path_display: "%LOCALAPPDATA%\\Chromium\\User Data\\*\\Cache",
        resolve_paths: chromium_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.residue.icon-cache",
        path_display: "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\iconcache_*.db",
        resolve_paths: icon_cache_paths,
        file_filter: Some(|parent, name, _| icon_cache_filter(parent, name)),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.nuget-cache",
        path_display: "%LOCALAPPDATA%\\NuGet\\v3-cache",
        resolve_paths: nuget_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.go-cache",
        path_display: "%LOCALAPPDATA%\\go-build",
        resolve_paths: go_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.system.temp",
        path_display: "%SystemRoot%\\Temp",
        resolve_paths: system_temp_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.system.update-download",
        path_display: "%SystemRoot%\\SoftwareDistribution\\Download",
        resolve_paths: update_download_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.system.crash-dumps",
        path_display: "%SystemRoot%\\MEMORY.DMP, Minidump, LiveKernelReports",
        resolve_paths: system_crash_dump_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "windows.system.error-reports",
        path_display: "%ProgramData%\\Microsoft\\Windows\\WER",
        resolve_paths: system_error_report_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: DISK_CLEANUP_TARGET,
        path_display: "cleanmgr /sagerun (every handler except Downloads and File History)",
        resolve_paths: disk_cleanup_estimate_paths,
        file_filter: None,
        recurse_filter: None,
    },
];

/// Traversal depth for cleanup. Reparse points are never followed, so depth
/// only bounds genuinely nested trees such as package caches.
const MAX_DEPTH: usize = 64;

fn find_rule(id: &str) -> Option<&'static TargetPathRule> {
    TARGET_RULES.iter().find(|r| r.target_id == id)
}

/// Determine whether metadata represents a symlink, NTFS junction, or reparse point.
fn is_reparse_point_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0000_0400) != 0
}

const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const DELETE: u32 = 0x0001_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Delete writable files directly. Only clear a read-only cache attribute through
/// a checked handle to a single-link file. Other names can live outside the
/// selected cache. Restore the original attributes if deletion fails.
/// On Windows set_readonly(false) only changes FILE_ATTRIBUTE_READONLY.
#[allow(clippy::permissions_set_readonly_false)]
fn remove_leaf(meta: &fs::Metadata, path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    if !meta.permissions().readonly() {
        return fs::remove_file(path);
    }
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let current = file.metadata()?;
    if !current.is_file()
        || is_reparse_point_or_symlink(&current)
        || !current.permissions().readonly()
        || winapi_util::file::information(&file)?.number_of_links() != 1
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let mut perms = current.permissions();
    perms.set_readonly(false);
    file.set_permissions(perms)?;
    if let Err(error) = fs::remove_file(path) {
        let _ = file.set_permissions(current.permissions());
        return Err(error);
    }
    Ok(())
}

/// Opens a directory so that it cannot be renamed, moved, or deleted while
/// the returned handle is held, after verifying through that handle that it
/// is a real directory and not a junction, symlink, or other reparse point.
///
/// This alone does not stop an empty directory from being turned into a
/// junction in place. `HeldFolder::guard` does.
fn pin_directory(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    require_real_directory(&file)?;
    Ok(file)
}

fn require_real_directory(file: &fs::File) -> std::io::Result<()> {
    let meta = file.metadata()?;
    if is_reparse_point_or_symlink(&meta) || !meta.is_dir() {
        return Err(not_the_reviewed_folder());
    }
    Ok(())
}

fn not_the_reviewed_folder() -> std::io::Error {
    std::io::Error::other("folder is a link or is not where it was expected")
}

/// Where the system says an open handle is. A failure here means the folder is
/// skipped, and must never look like a folder that is already gone.
fn real_location(file: &fs::File) -> std::io::Result<PathBuf> {
    file.path().map_err(|_| not_the_reviewed_folder())
}

/// A folder that cleanup may empty.
///
/// An elevated cleanup walks folders such as `C:\Windows\Temp`, where a
/// standard user can create and change subfolders. Deleting there by path is
/// only safe while every folder on the path is known to stay what it was.
/// Deletion relative to a folder handle would need `unsafe` code, which this
/// crate forbids, and `std::fs::remove_dir_all` stops at the first locked file
/// and cannot filter or count. So three facts are established instead:
///
/// 1. The folder is pinned: its handle refuses rename and delete, and was
///    checked to be a real directory.
/// 2. It is where it was expected. `real` is the location the system reports
///    for the open handle, never a path resolved again, and it must lie
///    directly in the parent's `real` location, up to the volume root. Folders
///    above it contain a pinned folder, so they can neither move nor be empty.
/// 3. Before anything in it is deleted, it is guarded: see `guard`.
struct HeldFolder {
    path: PathBuf,
    real: PathBuf,
    pin: fs::File,
}

impl HeldFolder {
    /// Hold a folder after checking every folder above it.
    fn open(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let parent = path.parent().ok_or_else(not_the_reviewed_folder)?;
        if !path.is_absolute() {
            return Err(not_the_reviewed_folder());
        }
        let mut current = PathBuf::new();
        let mut above: Option<PathBuf> = None;
        for component in parent.components() {
            current.push(component.as_os_str());
            if matches!(component, std::path::Component::Prefix(_)) {
                continue;
            }
            let folder = fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&current)?;
            require_real_directory(&folder)?;
            let real = real_location(&folder)?;
            if above.is_some_and(|above| real.parent() != Some(above.as_path())) {
                return Err(not_the_reviewed_folder());
            }
            above = Some(real);
        }
        Self::open_in(&above.ok_or_else(not_the_reviewed_folder)?, path)
    }

    /// Hold a folder that must lie directly in the real folder `parent`.
    fn open_in(parent: &Path, path: &Path) -> std::io::Result<Self> {
        let pin = pin_directory(path)?;
        let real = real_location(&pin)?;
        if real.parent() != Some(parent) {
            return Err(not_the_reviewed_folder());
        }
        Ok(Self {
            path: path.to_owned(),
            real,
            pin,
        })
    }

    /// Keep the folder from being turned into a link while it is emptied.
    ///
    /// Windows only lets an empty directory become a junction or symlink. The
    /// guard is a new file that nobody else can delete or rename, because it is
    /// open without sharing. It counts only if the system places the open file
    /// itself directly in this folder. Had the folder led elsewhere at that
    /// moment, the guard would be reported there, and nothing is deleted.
    /// Windows removes the guard when it is closed, even after a crash.
    fn guard(&self) -> std::io::Result<Guard> {
        use std::os::windows::fs::OpenOptionsExt;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut attempts = 0;
        let (name, file) = loop {
            let name = format!(
                "{GUARD_PREFIX}{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let opened = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .access_mode(DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES)
                .share_mode(0)
                .attributes(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(&name));
            match opened {
                Ok(file) => break (name, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                    attempts += 1;
                }
                // The folder is held, so it is there, yet it was not cleaned.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(not_the_reviewed_folder());
                }
                Err(e) => return Err(e),
            }
        };
        if real_location(&file)? != self.real.join(&name) {
            return Err(not_the_reviewed_folder());
        }
        // The folder can no longer change, so this answer stays true.
        require_real_directory(&self.pin)?;
        Ok(Guard { name, _file: file })
    }
}

/// Names of guard files start with this.
const GUARD_PREFIX: &str = ".privr-hold-";

struct Guard {
    name: String,
    _file: fs::File,
}

/// Hold and guard a folder in which a single entry is to be removed.
fn hold_and_guard(path: &Path) -> std::io::Result<(Guard, HeldFolder)> {
    let folder = HeldFolder::open(path)?;
    let guard = folder.guard()?;
    Ok((guard, folder))
}

/// Why cleanup left a whole folder alone. The most useful reason sorts last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LeftAlone {
    ReportName,
    NotHeld,
    DiskFull,
}

impl LeftAlone {
    fn reason(self) -> &'static str {
        match self {
            Self::ReportName => {
                "skipped: an error report folder could not be removed, so its name remains"
            }
            Self::NotHeld => {
                "skipped: a folder could not be held safely in place, so it was left alone"
            }
            Self::DiskFull => {
                "skipped: the disk is full, so the empty file that holds a folder safely in place could not be created; free a little space and run cleanup again"
            }
        }
    }
}

fn skip_reason(linked: bool, left_alone: Option<LeftAlone>) -> Option<String> {
    let linked = linked.then_some(crate::model::residue::LINKED_ROOT_SKIPPED);
    let reasons: Vec<_> = linked
        .into_iter()
        .chain(left_alone.map(LeftAlone::reason))
        .collect();
    (!reasons.is_empty()).then(|| reasons.join("; also "))
}

/// What a cleanup removed, and what it did not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Purged {
    removed: usize,
    bytes: u64,
    retained: usize,
    denied: usize,
    left_alone: Option<LeftAlone>,
}

impl Purged {
    fn retained() -> Self {
        Self {
            retained: 1,
            ..Self::default()
        }
    }

    fn denied() -> Self {
        Self {
            denied: 1,
            ..Self::default()
        }
    }

    fn add(&mut self, more: Self) {
        self.removed += more.removed;
        self.bytes = self.bytes.saturating_add(more.bytes);
        self.retained += more.retained;
        self.denied += more.denied;
        self.left_alone = self.left_alone.max(more.left_alone);
    }
}

/// A guard that survived a power loss. Never counted or shown.
fn is_leftover_guard(name: &std::ffi::OsStr, meta: &fs::Metadata) -> bool {
    meta.is_file()
        && meta.len() == 0
        && name
            .to_str()
            .is_some_and(|name| name.starts_with(GUARD_PREFIX))
}

/// Whether any existing component of an absolute path, from the volume root
/// down to the path itself, is a junction, symlink, or other reparse point.
/// A component that cannot be inspected counts as a link (fail closed).
fn path_has_reparse_component(path: &Path) -> bool {
    use std::path::Component;
    if !path.is_absolute() {
        return true;
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return true,
            Component::Normal(segment) => {
                current.push(segment);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if is_reparse_point_or_symlink(&meta) => return true,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
                    Err(_) => return true,
                }
            }
        }
    }
    false
}

#[cfg(test)]
type PinHook = std::sync::Arc<dyn Fn(&Path) + Send + Sync>;

#[cfg(test)]
thread_local! {
    /// Test hook run right after a directory is pinned, before it is listed.
    /// Helper threads take it over from the thread that starts them.
    static AFTER_PIN: std::cell::RefCell<Option<PinHook>> =
        const { std::cell::RefCell::new(None) };
}

fn after_pin(_path: &Path) {
    #[cfg(test)]
    if let Some(hook) = AFTER_PIN.with(|hook| hook.borrow().clone()) {
        hook(_path);
    }
}

/// Recursively scans a path counting files and bytes without following reparse points or symlinks.
fn scan_path(
    path: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    is_root_dir: bool,
    max_depth: usize,
) -> (usize, u64) {
    scan_path_under(path, path, filter, recurse_filter, is_root_dir, max_depth)
}

fn scan_path_under(
    target_root: &Path,
    path: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    _is_root_dir: bool,
    max_depth: usize,
) -> (usize, u64) {
    if max_depth == 0 {
        return (0, 0);
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };

    if is_reparse_point_or_symlink(&meta) {
        return (0, 0);
    }

    if meta.is_file() {
        if let Some(f) = filter {
            let parent = path.parent().unwrap_or(path);
            let rel_parent = parent.strip_prefix(target_root).unwrap_or(Path::new(""));
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !f(rel_parent, name, &meta) {
                return (0, 0);
            }
        }
        return (1, meta.len());
    }

    if meta.is_dir() {
        let mut count = 0;
        let mut bytes = 0;

        let entries = match fs::read_dir(path) {
            Ok(e) => e,
            Err(_) => return (0, 0),
        };

        let rel_dir = path.strip_prefix(target_root).unwrap_or(Path::new(""));
        for entry in entries.flatten() {
            // Windows returns these attributes with the directory listing.
            // Avoid reopening every file. Recheck directories before descent.
            let entry_meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };

            if is_reparse_point_or_symlink(&entry_meta) {
                continue;
            }

            if is_leftover_guard(&entry.file_name(), &entry_meta) {
                continue;
            }

            if entry_meta.is_file() {
                if let Some(f) = filter {
                    let name = entry.file_name();
                    let name_str = name.to_str().unwrap_or("");
                    if !f(rel_dir, name_str, &entry_meta) {
                        continue;
                    }
                }
                count += 1;
                bytes += entry_meta.len();
            } else if entry_meta.is_dir() {
                let entry_path = entry.path();
                let rel_entry = entry_path.strip_prefix(target_root).unwrap_or(&entry_path);
                let allow_recurse = match recurse_filter {
                    Some(rf) => rf(rel_entry),
                    None => filter.is_none(),
                };
                if allow_recurse {
                    let (sub_count, sub_bytes) = scan_path_under(
                        target_root,
                        &entry_path,
                        filter,
                        recurse_filter,
                        false,
                        max_depth - 1,
                    );
                    count += sub_count;
                    bytes += sub_bytes;
                }
            }
        }

        return (count, bytes);
    }

    (0, 0)
}

/// Count files under every root not reached through a junction, symlink, or
/// other reparse point, and say whether any root was skipped for that reason.
fn scan_roots(
    paths: Vec<PathBuf>,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
) -> ((usize, u64), bool) {
    let mut totals = (0usize, 0u64);
    let mut linked = false;
    for p in paths {
        if path_has_reparse_component(&p) {
            linked = true;
            continue;
        }
        let (c, b) = scan_path(&p, filter, recurse_filter, true, MAX_DEPTH);
        totals.0 += c;
        totals.1 = totals.1.saturating_add(b);
    }
    (totals, linked)
}

/// Purge every root not reached through a link, and say whether any root was
/// skipped for that reason. `purge_path` checks each root itself as well.
fn purge_roots(
    paths: Vec<PathBuf>,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> (Purged, bool) {
    let mut totals = Purged::default();
    let mut linked = false;
    for p in paths {
        if cancellation.requested() {
            break;
        }
        if path_has_reparse_component(&p) {
            linked = true;
            continue;
        }
        totals.add(purge_path(
            &p,
            filter,
            recurse_filter,
            true,
            MAX_DEPTH,
            cancellation,
        ));
    }
    (totals, linked)
}

/// Inspects a residue target and returns its preview.
pub fn inspect_target(
    spec: &ResidueSpec,
    selected: bool,
    retained_reason: Option<String>,
) -> ResiduePreviewItem {
    let rule = find_rule(&spec.id);
    let mut linked = false;
    let (path_display, file_count, size_bytes) = match rule {
        Some(r) => {
            let ((total_count, total_bytes), skipped) =
                scan_roots((r.resolve_paths)(), r.file_filter, r.recurse_filter);
            linked = skipped;
            (r.path_display.to_owned(), total_count, total_bytes)
        }
        None => ("(unknown location)".to_owned(), 0, 0),
    };

    ResiduePreviewItem {
        id: spec.id.clone(),
        title: spec.title.clone(),
        category: spec.category,
        trade_off: spec.trade_off.clone(),
        path_display,
        file_count,
        size_bytes,
        selected,
        retained_reason: crate::model::residue::preview_reason(retained_reason, linked),
        requires_risk_ack: spec.requires_risk_ack,
        requires_elevation: spec.requires_elevation,
        risk: spec.risk,
        sync_warning: spec.sync_warning.clone(),
        native_handoff: spec.native_handoff.clone(),
    }
}

/// Threads that may empty separate folders at once. Deleting is bound by the
/// file system, so more than a few only adds contention.
const MAX_PURGE_THREADS: usize = 4;

/// What stays the same for every folder of one target.
struct Walk<'a> {
    target_root: &'a Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    cancellation: &'a crate::platform::cancellation::Cancellation,
    /// Set when a thread panics, so that the others stop too.
    failed: AtomicBool,
}

impl Walk<'_> {
    fn stopped(&self) -> bool {
        self.cancellation.requested() || self.failed.load(Ordering::SeqCst)
    }
}

struct StopOthersOnPanic<'a>(&'a AtomicBool);

impl Drop for StopOthersOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

/// Recursively removes files and empty directories within a target, handling locked files cleanly.
///
/// A resolved root reached through a junction, symlink, or other reparse
/// point anywhere along its path (for example `%LOCALAPPDATA%\pip` linked to
/// another drive) is skipped entirely: its contents are not the reviewed
/// location.
fn purge_path(
    path: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    is_target_root: bool,
    max_depth: usize,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> Purged {
    if cancellation.requested() {
        return Purged::default();
    }
    // `purge_roots` reports links it finds, so this one appeared since.
    if path_has_reparse_component(path) {
        return left_alone(&not_the_reviewed_folder());
    }
    if max_depth == 0 {
        return Purged::retained();
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(error) => return not_removed(&error),
    };
    if meta.is_dir() {
        return match HeldFolder::open(path) {
            Ok(folder) => {
                let walk = Walk {
                    target_root: path,
                    filter,
                    recurse_filter,
                    cancellation,
                    failed: AtomicBool::new(false),
                };
                let threads = std::thread::available_parallelism()
                    .map_or(1, std::num::NonZero::get)
                    .min(MAX_PURGE_THREADS);
                purge_folder(&walk, folder, is_target_root, max_depth, threads)
            }
            Err(error) => left_alone(&error),
        };
    }
    if !meta.is_file() {
        return left_alone(&not_the_reviewed_folder());
    }
    // A single file, such as a history file. Its folder is held and guarded.
    let Some(parent) = path.parent() else {
        return Purged::retained();
    };
    match hold_and_guard(parent) {
        Ok(_held) => purge_file(path, Path::new(""), filter),
        Err(error) => left_alone(&error),
    }
}

/// How something that could not be removed is counted.
fn not_removed(error: &std::io::Error) -> Purged {
    match error.kind() {
        std::io::ErrorKind::NotFound => Purged::default(),
        std::io::ErrorKind::PermissionDenied => Purged::denied(),
        _ => Purged::retained(),
    }
}

/// How a folder that could not be held or guarded is counted and explained. Only
/// one that is already gone counts as nothing.
fn left_alone(error: &std::io::Error) -> Purged {
    use std::io::ErrorKind;
    let mut totals = not_removed(error);
    totals.left_alone = match error.kind() {
        ErrorKind::NotFound => None,
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Some(LeftAlone::DiskFull),
        _ => Some(LeftAlone::NotHeld),
    };
    totals
}

/// Delete one file if it is still a regular file that the filter selects. The
/// caller holds the guard of its folder.
fn purge_file(path: &Path, rel_dir: &Path, filter: Option<FileFilter>) -> Purged {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(error) => return not_removed(&error),
    };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // Links are skipped while listing, so this one appeared since.
    if is_reparse_point_or_symlink(&meta) {
        return Purged::retained();
    }
    if !meta.is_file() || filter.is_some_and(|f| !f(rel_dir, name, &meta)) {
        return Purged::default();
    }
    match remove_leaf(&meta, path) {
        Ok(()) => Purged {
            removed: 1,
            bytes: meta.len(),
            ..Purged::default()
        },
        Err(error) => not_removed(&error),
    }
}

/// Empty a held folder. The listing only suggests names: whatever it says is
/// checked again once the folder is guarded, and nothing is deleted before.
/// A folder that cannot be guarded is left alone and counted as not cleaned.
///
/// Subfolders come after the files, while this folder is still held and
/// guarded.
fn purge_folder(
    walk: &Walk<'_>,
    folder: HeldFolder,
    is_target_root: bool,
    max_depth: usize,
    threads: usize,
) -> Purged {
    let &Walk {
        target_root,
        filter,
        recurse_filter,
        ..
    } = walk;
    if walk.stopped() {
        return Purged::default();
    }
    if max_depth == 0 {
        return Purged::retained();
    }
    let path = folder.path.clone();
    after_pin(&path);

    let mut totals = Purged::default();
    let entries = match fs::read_dir(&path) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Purged::denied(),
        Err(_) => return Purged::retained(),
    };

    let rel_dir = path.strip_prefix(target_root).unwrap_or(Path::new(""));
    let mut guard: Option<Guard> = None;
    let mut subfolders = Vec::new();
    for entry in entries {
        if walk.stopped() {
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                totals.denied += 1;
                continue;
            }
            Err(_) => {
                totals.retained += 1;
                continue;
            }
        };
        let name = entry.file_name();
        if guard
            .as_ref()
            .is_some_and(|guard| name == guard.name.as_str())
        {
            continue;
        }
        let entry_path = path.join(&name);
        // Listing metadata may only exclude an entry, or send the walk into a
        // folder that is then checked through its own handle.
        let listed = entry.metadata().ok();
        let leftover = listed
            .as_ref()
            .is_some_and(|meta| is_leftover_guard(&name, meta));
        let mut descend = false;
        if let Some(meta) = &listed {
            if is_reparse_point_or_symlink(meta) {
                continue;
            }
            if meta.is_dir() {
                let rel_entry = entry_path.strip_prefix(target_root).unwrap_or(&entry_path);
                descend = match recurse_filter {
                    Some(rf) => rf(rel_entry),
                    None => filter.is_none(),
                };
                if !descend {
                    continue;
                }
            } else if !leftover
                && filter.is_some_and(|f| !f(rel_dir, name.to_str().unwrap_or(""), meta))
            {
                continue;
            }
        }
        // A rule with a filter keeps every folder, so it deletes nothing here
        // on behalf of a subfolder. Every other step does.
        if guard.is_none() && (!descend || filter.is_none()) {
            match folder.guard() {
                Ok(held) => guard = Some(held),
                Err(error) => {
                    totals.add(left_alone(&error));
                    break;
                }
            }
        }
        if leftover {
            let _ = fs::remove_file(&entry_path);
        } else if descend {
            subfolders.push(entry_path);
        } else {
            totals.add(purge_file(&entry_path, rel_dir, filter));
        }
    }

    totals.add(purge_subfolders(
        walk,
        &folder,
        &subfolders,
        max_depth - 1,
        threads,
    ));

    // Closing the guard deletes it, and releasing the pin lets the now-empty
    // folder itself be removed.
    drop(guard);
    drop(folder);

    // Preserve the target root and all directories under file-only
    // rules. In particular, installers may rely on empty Temp folders.
    // Otherwise the caller guards the parent, so this name cannot lead
    // elsewhere, and removing a directory never follows a junction.
    if !walk.stopped()
        && !is_target_root
        && filter.is_none()
        && totals.retained == 0
        && totals.denied == 0
    {
        let _ = fs::remove_dir(&path);
    }
    totals
}

/// Empty the subfolders of a folder that the caller keeps held and guarded
/// until this returns. The first level with several of them is split between
/// threads, and everything below it stays on the thread that took it. Every
/// subfolder goes through the same checks on any thread.
fn purge_subfolders(
    walk: &Walk<'_>,
    parent: &HeldFolder,
    subfolders: &[PathBuf],
    max_depth: usize,
    threads: usize,
) -> Purged {
    let workers = threads.min(subfolders.len());
    let threads_below = if workers > 1 { 1 } else { threads };
    let next = AtomicUsize::new(0);
    let work = || {
        let _stop = StopOthersOnPanic(&walk.failed);
        let mut totals = Purged::default();
        while !walk.stopped() {
            let Some(path) = subfolders.get(next.fetch_add(1, Ordering::Relaxed)) else {
                break;
            };
            totals.add(match HeldFolder::open_in(&parent.real, path) {
                Ok(child) => purge_folder(walk, child, false, max_depth, threads_below),
                Err(error) => left_alone(&error),
            });
        }
        totals
    };
    if workers <= 1 {
        return work();
    }
    std::thread::scope(|scope| {
        let mut helpers = Vec::new();
        for _ in 1..workers {
            #[cfg(test)]
            let hook = AFTER_PIN.with(|hook| hook.borrow().clone());
            let helper = std::thread::Builder::new().spawn_scoped(scope, || {
                #[cfg(test)]
                AFTER_PIN.with(|own| *own.borrow_mut() = hook);
                work()
            });
            // Without a helper, the other threads empty its share.
            let Ok(helper) = helper else { break };
            helpers.push(helper);
        }
        let mut totals = work();
        for helper in helpers {
            match helper.join() {
                Ok(more) => totals.add(more),
                // A partial count must never pass for a finished cleanup.
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        totals
    })
}

/// Executes the purge operation for a single target spec.
pub fn purge_target(
    spec: &ResidueSpec,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> ResiduePurgeItem {
    if spec.id == DISK_CLEANUP_TARGET {
        return super::disk_cleanup::run(spec);
    }
    let rule = find_rule(&spec.id);
    match rule {
        Some(r) => {
            let paths = (r.resolve_paths)();
            let reports = if spec.id == ERROR_REPORTS_TARGET {
                paths.clone()
            } else {
                Vec::new()
            };
            let (mut totals, linked) =
                purge_roots(paths, r.file_filter, r.recurse_filter, cancellation);
            totals.add(remove_emptied_reports(&reports, cancellation));

            ResiduePurgeItem {
                id: spec.id.clone(),
                title: spec.title.clone(),
                category: spec.category,
                trade_off: spec.trade_off.clone(),
                files_removed: totals.removed,
                bytes_reclaimed: totals.bytes,
                files_retained: totals.retained,
                files_denied: totals.denied,
                error: None,
                skipped_reason: skip_reason(linked, totals.left_alone),
                risk: spec.risk,
                sync_warning: spec.sync_warning.clone(),
                native_handoff: spec.native_handoff.clone(),
            }
        }
        None => ResiduePurgeItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            files_removed: 0,
            bytes_reclaimed: 0,
            files_retained: 0,
            files_denied: 0,
            error: Some("No adapter rule configured for target".to_owned()),
            skipped_reason: None,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        },
    }
}

/// Helper to determine the primary Windows system drive letter.
pub fn system_drive_letter() -> char {
    if let Some(ch) = std::env::var("SystemDrive")
        .ok()
        .and_then(|drive| drive.chars().find(|c| c.is_ascii_alphabetic()))
    {
        return ch.to_ascii_uppercase();
    }
    if let Some(ch) = std::env::var("USERPROFILE")
        .ok()
        .and_then(|profile| profile.chars().find(|c| c.is_ascii_alphabetic()))
    {
        return ch.to_ascii_uppercase();
    }
    'C'
}

// Compare storage identifiers without returning them to privr. A disk
// number alone does not identify a physical device on a virtual volume.
fn volume_media(letter: char) -> Option<&'static str> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let tool =
        crate::platform::self_update::system_tool("WindowsPowerShell/v1.0/powershell").ok()?;
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $part = @(Get-Partition -DriveLetter '{letter}'); \
         if ($part.Count -ne 1) {{exit 1}}; \
         $disk = @(Get-Disk -Number $part[0].DiskNumber); \
         if ($disk.Count -ne 1 -or [string]::IsNullOrWhiteSpace($disk[0].UniqueId)) {{exit 1}}; \
         $match = @(Get-PhysicalDisk | Where-Object UniqueId -eq $disk[0].UniqueId); \
         if ($match.Count -ne 1) {{exit 1}}; \
         [Console]::Write($match[0].MediaType.ToString())"
    );
    let mut child = Command::new(&tool)
        .env("PSModuleAnalysisCachePath", "nul")
        .env("PSModulePath", tool.with_file_name("Modules"))
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return exact_media(&child.wait_with_output().ok()?.stdout);
            }
            Ok(Some(_)) => return None,
            Ok(None) if start.elapsed() < Duration::from_secs(8) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn exact_media(output: &[u8]) -> Option<&'static str> {
    match output {
        b"SSD" => Some("SSD"),
        b"HDD" => Some("HDD"),
        _ => None,
    }
}

/// Check whether the volume containing user data supports hardware TRIM.
pub fn check_volume_trim_support(drive_letter: char) -> TrimStatus {
    let drive_letter = drive_letter.to_ascii_uppercase();
    if !drive_letter.is_ascii_alphabetic() {
        return TrimStatus {
            volume: format!("{drive_letter}:"),
            media_type: "Unknown".to_owned(),
            supported: false,
            executed: false,
            message: "Invalid drive letter specified".to_owned(),
        };
    }
    let drive_str = format!("{drive_letter}:");
    let media = volume_media(drive_letter);
    let supported = media == Some("SSD");
    let msg = match media {
        Some("SSD") => "Solid-state drive detected. A retrim request may still be refused.",
        Some("HDD") => "Rotational media detected. Skipping TRIM.",
        _ => "Storage media type unverified. Skipping TRIM.",
    };

    TrimStatus {
        volume: drive_str,
        media_type: media.unwrap_or("Unknown").to_owned(),
        supported,
        executed: false,
        message: msg.to_owned(),
    }
}

/// Execute hardware TRIM across the volume's unallocated clusters.
pub fn execute_volume_trim(drive_letter: char) -> TrimStatus {
    let mut status = check_volume_trim_support(drive_letter);
    if !status.supported {
        return status;
    }

    let drive_arg = format!("{drive_letter}:");
    use std::process::Stdio;
    status.executed = crate::platform::self_update::system_tool("defrag")
        .and_then(|tool| {
            std::process::Command::new(tool)
                .args([&drive_arg, "/L"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
        })
        .is_ok_and(|result| result.success());
    status.message = if status.executed {
        "Windows completed the retrim request. Data erasure cannot be verified."
    } else {
        "Windows retrim failed. Check volume support and permissions."
    }
    .to_owned();
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn counts(totals: Purged) -> (usize, u64, usize, usize) {
        (totals.removed, totals.bytes, totals.retained, totals.denied)
    }

    /// The counts alone, which is all most tests are about.
    fn purge_path(
        path: &Path,
        filter: Option<FileFilter>,
        recurse_filter: Option<fn(&Path) -> bool>,
        is_target_root: bool,
        max_depth: usize,
        cancellation: &crate::platform::cancellation::Cancellation,
    ) -> (usize, u64, usize, usize) {
        counts(super::purge_path(
            path,
            filter,
            recurse_filter,
            is_target_root,
            max_depth,
            cancellation,
        ))
    }

    #[test]
    fn thumbnail_and_icon_filters_remove_and_count_only_their_own_files() {
        let root = std::env::temp_dir().join(format!(
            "privr-explorer-filters-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&root).unwrap();
        for (name, size) in [
            ("thumbcache_32.db", 10usize),
            ("thumbcache_96.db", 20),
            ("thumbcache_idx.db", 30),
            ("iconcache_16.db", 400),
            ("iconcache_32.db", 500),
            ("ExplorerStartupLog.etl", 7),
        ] {
            fs::write(root.join(name), vec![0u8; size]).unwrap();
        }
        let cancel = crate::platform::cancellation::Cancellation::default();
        let thumbs = purge_path(
            &root,
            Some(|parent, name, _| thumbnail_filter(parent, name)),
            None,
            true,
            MAX_DEPTH,
            &cancel,
        );
        assert_eq!((thumbs.0, thumbs.1), (3, 60));
        assert!(root.join("iconcache_16.db").exists());
        let icons = purge_path(
            &root,
            Some(|parent, name, _| icon_cache_filter(parent, name)),
            None,
            true,
            MAX_DEPTH,
            &cancel,
        );
        assert_eq!((icons.0, icons.1), (2, 900));
        assert!(root.join("ExplorerStartupLog.etl").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn system_root_accepts_only_an_absolute_local_windows_directory() {
        assert_eq!(
            validated_system_root("C:\\WINDOWS"),
            Some(PathBuf::from("C:\\WINDOWS"))
        );
        assert_eq!(
            validated_system_root("D:\\Windows\\"),
            Some(PathBuf::from("D:\\Windows"))
        );
        // Elevated deletion must never be redirected to a drive root, a
        // relative path, a UNC share, or a traversal.
        for bad in [
            "",
            "C:\\",
            "C:",
            "Windows",
            "\\\\server\\share\\Windows",
            "C:\\Windows\\..\\Users",
            "C:/Windows",
            "%SystemRoot%",
        ] {
            assert_eq!(validated_system_root(bad), None, "{bad}");
        }
    }

    #[test]
    fn user_scope_targets_no_longer_reach_machine_locations() {
        for path in crash_dump_paths()
            .into_iter()
            .chain(wer_report_paths())
            .chain(temp_paths())
        {
            let text = path.to_string_lossy().to_ascii_lowercase();
            assert!(!text.contains("minidump"), "{text}");
            assert!(!text.contains("programdata"), "{text}");
        }
    }

    #[test]
    fn system_drive_letter_is_alphabetic() {
        let drive = system_drive_letter();
        assert!(drive.is_ascii_alphabetic());
        assert!(drive.is_ascii_uppercase());
    }

    #[test]
    fn trim_rejects_inconsistent_or_unexpected_media_output() {
        assert_eq!(exact_media(b"SSD"), Some("SSD"));
        assert_eq!(exact_media(b"HDD"), Some("HDD"));
        for value in [
            "",
            "Not SSD",
            "unknown",
            "SSD\nHDD",
            "SSD\nSSD",
            "SSD error",
        ] {
            assert_eq!(exact_media(value.as_bytes()), None);
        }
    }

    #[test]
    fn trim_support_rejects_non_alphabetic_character() {
        let status = check_volume_trim_support('?');
        assert!(!status.supported);
        assert!(!status.executed);
        assert_eq!(status.media_type, "Unknown");
        assert!(status.message.contains("Invalid drive letter"));
    }

    #[test]
    fn codex_disposable_filtering_and_recursion() {
        let codex_root = Path::new(r"C:\Users\Test\.codex");
        let tmp_nested = codex_root.join(".tmp").join("session-abc");
        let cache_nested = codex_root.join("cache").join("models");
        let ambient = codex_root.join("ambient-suggestions");
        let skills = codex_root.join("skills");
        let sessions = codex_root.join("sessions");

        assert!(is_in_disposable_codex_dir(&tmp_nested));
        assert!(is_in_disposable_codex_dir(&cache_nested));
        assert!(is_in_disposable_codex_dir(&ambient));
        assert!(!is_in_disposable_codex_dir(&skills));
        assert!(!is_in_disposable_codex_dir(&sessions));

        assert!(codex_recurse_filter(&codex_root.join(".tmp")));
        assert!(codex_recurse_filter(&tmp_nested));
        assert!(codex_recurse_filter(&codex_root.join("cache")));
        assert!(codex_recurse_filter(&cache_nested));
        assert!(codex_recurse_filter(&ambient));
        assert!(!codex_recurse_filter(&skills));
        assert!(!codex_recurse_filter(&sessions));

        assert!(codex_log_filter(codex_root, "sandbox.2026-11-01.log"));
        assert!(!codex_log_filter(codex_root, "config.json"));
        assert!(!codex_log_filter(codex_root, "other.log"));
        assert!(codex_log_filter(&tmp_nested, "output.bin"));
        assert!(codex_log_filter(&cache_nested, "weights.dat"));
    }

    #[test]
    fn scan_and_purge_codex_preserves_configs_and_skills() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "privr-codex-test-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let tmp_dir = root.join(".tmp").join("nested");
        let cache_dir = root.join("cache");
        let skills_dir = root.join("skills");

        fs::create_dir_all(&tmp_dir).expect("create tmp dir");
        fs::create_dir_all(&cache_dir).expect("create cache dir");
        fs::create_dir_all(&skills_dir).expect("create skills dir");

        let disposable_tmp_file = tmp_dir.join("scratch.tmp");
        let disposable_cache_file = cache_dir.join("weights.bin");
        let disposable_log_file = root.join("sandbox.test.log");
        let preserved_config_file = root.join("config.json");
        let preserved_skill_file = skills_dir.join("my_skill.md");

        fs::write(&disposable_tmp_file, "temp data").expect("write file");
        fs::write(&disposable_cache_file, "cached weights").expect("write file");
        fs::write(&disposable_log_file, "sandbox log").expect("write file");
        fs::write(&preserved_config_file, "{\"key\":\"val\"}").expect("write file");
        fs::write(&preserved_skill_file, "# Skill").expect("write file");

        let (count, bytes) = scan_path(
            &root,
            Some(|parent, name, _| codex_log_filter(parent, name)),
            Some(codex_recurse_filter),
            true,
            8,
        );
        assert_eq!(count, 3, "should count exactly 3 disposable files");
        assert!(bytes > 0);

        let (rem, rem_bytes, ret, den) = purge_path(
            &root,
            Some(|parent, name, _| codex_log_filter(parent, name)),
            Some(codex_recurse_filter),
            true,
            8,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(rem, 3);
        assert_eq!(rem_bytes, bytes);
        assert_eq!(ret, 0);
        assert_eq!(den, 0);

        assert!(!disposable_tmp_file.exists());
        assert!(!disposable_cache_file.exists());
        assert!(!disposable_log_file.exists());

        assert!(preserved_config_file.exists());
        assert!(preserved_skill_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn local_low_and_cryptnet_resolvers() {
        if let Some(ll) = local_low_app_data() {
            assert!(ll.to_string_lossy().contains("LocalLow"));
        }
        let crypt_paths = cryptnet_cache_paths();
        if !crypt_paths.is_empty() {
            assert!(
                crypt_paths
                    .iter()
                    .any(|p| p.to_string_lossy().contains("Content"))
            );
            assert!(
                crypt_paths
                    .iter()
                    .any(|p| p.to_string_lossy().contains("MetaData"))
            );
        }
    }

    #[test]
    fn wer_report_resolvers() {
        let wer_paths = wer_report_paths();
        if !wer_paths.is_empty() {
            assert!(
                wer_paths
                    .iter()
                    .any(|p| p.to_string_lossy().contains("ReportArchive"))
            );
            assert!(
                wer_paths
                    .iter()
                    .any(|p| p.to_string_lossy().contains("ReportQueue"))
            );
        }
    }

    #[test]
    fn activity_history_filter_and_cargo_resolvers() {
        assert!(activity_history_filter(
            Path::new("dummy"),
            "ActivitiesCache.db"
        ));
        assert!(activity_history_filter(
            Path::new("dummy"),
            "ActivitiesCache.db-wal"
        ));
        assert!(activity_history_filter(
            Path::new("dummy"),
            "ActivitiesCache.db-shm"
        ));
        assert!(!activity_history_filter(Path::new("dummy"), "other.txt"));

        let cargo_paths = cargo_cache_paths();
        assert_eq!(cargo_paths.len(), 1);
        assert!(cargo_paths[0].to_string_lossy().contains(".cargo"));
    }

    #[test]
    fn icon_cache_filter_and_package_resolvers() {
        assert!(icon_cache_filter(Path::new("dummy"), "iconcache_32.db"));
        assert!(icon_cache_filter(Path::new("dummy"), "iconcache_idx.db"));
        assert!(icon_cache_filter(Path::new("dummy"), "IconCache.db"));
        assert!(!icon_cache_filter(Path::new("dummy"), "thumbcache_32.db"));
        assert!(!icon_cache_filter(Path::new("dummy"), "other.txt"));

        let icon_paths = icon_cache_paths();
        assert!(!icon_paths.is_empty());

        let nuget_paths = nuget_cache_paths();
        assert_eq!(nuget_paths.len(), 1);
        assert!(nuget_paths[0].to_string_lossy().contains("NuGet"));

        let go_paths = go_cache_paths();
        assert_eq!(go_paths.len(), 1);
        assert!(go_paths[0].to_string_lossy().contains("go-build"));
    }

    #[test]
    fn chromium_cache_paths_resolves_profile_caches() {
        let temp = std::env::temp_dir().join(format!("privr-chrometest-{}", std::process::id()));
        let default_profile = temp.join("Default");
        let profile_1 = temp.join("Profile 1");
        let other_dir = temp.join("System Profile");
        let _ = fs::create_dir_all(default_profile.join("Cache"));
        let _ = fs::create_dir_all(profile_1.join("Code Cache"));
        let _ = fs::create_dir_all(temp.join("ShaderCache"));
        let _ = fs::create_dir_all(other_dir);

        let paths = chromium_user_data_cache_paths(&temp);
        let path_strs: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        assert!(path_strs.iter().any(|p| p.contains("ShaderCache")));
        assert!(
            path_strs
                .iter()
                .any(|p| p.contains("Default") && p.contains("Cache"))
        );
        assert!(
            path_strs
                .iter()
                .any(|p| p.contains("Profile 1") && p.contains("Code Cache"))
        );

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn codex_filter_ignores_disposable_names_above_codex_root() {
        let root = Path::new(r"C:\Users\cache\.codex");
        assert!(!is_in_disposable_codex_dir(root));
        assert!(!codex_log_filter(root, "config.json"));
        assert!(!codex_log_filter(root, "auth.json"));
        assert!(!codex_recurse_filter(&root.join("skills")));
        assert!(!codex_recurse_filter(&root.join("sessions")));
        assert!(is_in_disposable_codex_dir(&root.join("cache")));
        assert!(codex_log_filter(&root.join("cache"), "temp.dat"));
        assert!(codex_log_filter(root, "sandbox.1.log"));
    }

    #[test]
    fn chromium_resolver_skips_ntfs_junction_profile() {
        let base = std::env::temp_dir().join(format!("privr-junc-res-{}", std::process::id()));
        let outside = base.join("outside");
        let user_data = base.join("User Data");
        let junction_profile = user_data.join("Profile 9");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(outside.join("Cache")).expect("create outside cache");
        fs::write(outside.join("Cache").join("keep.bin"), b"keep").expect("write keep");
        fs::create_dir_all(&user_data).expect("create user data");

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction_profile.to_str().unwrap(),
                outside.to_str().unwrap(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success());

        let paths = chromium_user_data_cache_paths(&user_data);
        assert!(
            paths.is_empty(),
            "junction profile must not be traversed: {paths:?}"
        );
        assert!(outside.join("Cache").join("keep.bin").exists());

        let _ = fs::remove_dir(&junction_profile);
        let _ = fs::remove_dir_all(&base);
    }

    /// A fresh, empty test directory under the temp folder.
    fn fresh_base(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("privr-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test base");
        base
    }

    fn make_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link.to_str().unwrap(),
                target.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J should succeed in temp dir");
    }

    fn no_cancel() -> crate::platform::cancellation::Cancellation {
        crate::platform::cancellation::Cancellation::default()
    }

    #[test]
    fn purge_cannot_be_redirected_by_swapping_a_folder_for_a_junction_mid_walk() {
        let base = fresh_base("swap");
        let root = base.join("root");
        let victim = root.join("x");
        let outside = base.join("outside");
        fs::create_dir_all(&victim).expect("create victim dir");
        fs::create_dir_all(&outside).expect("create outside dir");
        fs::write(victim.join("f.bin"), b"cache").expect("write cache file");
        fs::write(outside.join("keep.bin"), b"keep").expect("write keep file");

        let rename_results = Arc::new(Mutex::new(Vec::new()));
        let swapped = Arc::new(AtomicBool::new(false));
        {
            let victim = victim.clone();
            let root = root.clone();
            let outside = outside.clone();
            let rename_results = rename_results.clone();
            let swapped = swapped.clone();
            AFTER_PIN.with(|hook| {
                *hook.borrow_mut() = Some(Arc::new(move |path: &Path| {
                    if path != victim {
                        return;
                    }
                    // The attacker moves the folder away and puts a junction
                    // to a protected location in its place, after the walk
                    // checked it and before it is listed.
                    let moved = root.join("x-moved");
                    let renamed = fs::rename(&victim, &moved);
                    rename_results.lock().unwrap().push(renamed.is_ok());
                    if renamed.is_ok() {
                        make_junction(&victim, &outside);
                        swapped.store(true, Ordering::SeqCst);
                    }
                    // Renaming the pinned parent must fail as well.
                    let parent_renamed = fs::rename(&root, root.with_file_name("root-moved"));
                    rename_results.lock().unwrap().push(parent_renamed.is_ok());
                }));
            });
        }

        let (removed, _, _, _) = purge_path(&root, None, None, true, 8, &no_cancel());
        AFTER_PIN.with(|hook| *hook.borrow_mut() = None);

        assert!(
            outside.join("keep.bin").exists(),
            "a junction swapped in mid-walk must never lead deletion outside the root"
        );
        assert_eq!(
            *rename_results.lock().unwrap(),
            vec![false, false],
            "pinned directories on the walk path must not be renamable"
        );
        assert!(!swapped.load(Ordering::SeqCst));
        assert_eq!(removed, 1);
        assert!(!victim.join("f.bin").exists());

        if swapped.load(Ordering::SeqCst) {
            let _ = fs::remove_dir(&victim);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_never_follows_a_junction_pre_placed_in_a_nested_folder() {
        let base = fresh_base("nested-junction");
        let root = base.join("root");
        let nested = root.join("a").join("b");
        let outside = base.join("outside");
        fs::create_dir_all(&nested).expect("create nested");
        fs::create_dir_all(outside.join("deep")).expect("create outside");
        fs::write(nested.join("cache.bin"), b"cache").expect("write cache");
        fs::write(outside.join("keep.bin"), b"keep").expect("write keep");
        fs::write(outside.join("deep").join("keep.bin"), b"keep").expect("write keep");
        make_junction(&nested.join("link"), &outside);

        let (removed, _, _, _) = purge_path(&root, None, None, true, 8, &no_cancel());

        assert_eq!(removed, 1);
        assert!(outside.join("keep.bin").exists());
        assert!(outside.join("deep").join("keep.bin").exists());

        let _ = fs::remove_dir(nested.join("link"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_and_scan_skip_a_root_reached_through_a_junction() {
        let base = fresh_base("root-junction");
        let outside = base.join("outside");
        let linked_parent = base.join("pip");
        fs::create_dir_all(outside.join("cache")).expect("create outside cache");
        fs::write(outside.join("cache").join("keep.bin"), b"keep").expect("write keep");
        make_junction(&linked_parent, &outside);

        // The root is a real folder, but an ancestor is a junction.
        let via_ancestor = linked_parent.join("cache");
        assert!(path_has_reparse_component(&via_ancestor));
        let (removed, ..) = purge_path(&via_ancestor, None, None, true, 8, &no_cancel());
        assert_eq!(removed, 0);
        // The root itself is the junction.
        assert!(path_has_reparse_component(&linked_parent));
        let totals = super::purge_path(&linked_parent, None, None, true, 8, &no_cancel());
        assert_eq!(counts(totals), (0, 0, 1, 0), "a late link is reported");
        assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
        assert!(outside.join("cache").join("keep.bin").exists());

        // A plain folder under a link-free temp path is still cleaned.
        let plain = base.join("plain");
        fs::create_dir_all(&plain).expect("create plain");
        fs::write(plain.join("cache.bin"), b"cache").expect("write cache");
        if !path_has_reparse_component(&plain) {
            let (removed, ..) = purge_path(&plain, None, None, true, 8, &no_cancel());
            assert_eq!(removed, 1);
        }
        assert!(path_has_reparse_component(Path::new("relative\\path")));

        let _ = fs::remove_dir(&linked_parent);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_root_skipped_for_a_junction_is_reported_not_silently_empty() {
        let base = fresh_base("report-junction");
        let outside = base.join("outside");
        let linked = base.join("linked");
        let plain = base.join("plain");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("keep.bin"), b"keep").expect("write keep");
        fs::create_dir_all(&plain).expect("create plain");
        fs::write(plain.join("cache.bin"), b"cache").expect("write cache");
        make_junction(&linked, &outside);
        if path_has_reparse_component(&plain) {
            // The temp directory itself is linked; nothing here is testable.
            let _ = fs::remove_dir(&linked);
            let _ = fs::remove_dir_all(&base);
            return;
        }

        assert_eq!(scan_roots(vec![plain.clone()], None, None), ((1, 5), false));
        assert_eq!(
            scan_roots(vec![linked.clone(), plain.clone()], None, None),
            ((1, 5), true)
        );
        let (totals, skipped) = purge_roots(
            vec![linked.clone(), plain.clone()],
            None,
            None,
            &no_cancel(),
        );
        assert_eq!(counts(totals), (1, 5, 0, 0));
        assert!(skipped, "the junction root is reported as skipped");
        assert!(outside.join("keep.bin").exists());
        assert!(!plain.join("cache.bin").exists());

        let _ = fs::remove_dir(&linked);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_still_skips_and_counts_a_locked_file_and_cleans_the_rest() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = fresh_base("locked");
        let root = base.join("root");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        let locked_path = sub.join("locked.bin");
        fs::write(&locked_path, b"locked").expect("write locked");
        fs::write(sub.join("free.bin"), b"free").expect("write free");
        fs::write(root.join("top.bin"), b"top").expect("write top");
        // Hold the file open without delete sharing, as a running app would.
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&locked_path)
            .expect("lock file");

        let (removed, _, retained, denied) = purge_path(&root, None, None, true, 8, &no_cancel());
        drop(lock);

        assert_eq!(removed, 2);
        assert_eq!(retained + denied, 1);
        assert!(locked_path.exists());
        assert!(sub.exists(), "a folder holding a locked file is kept");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_only_link_outside_the_selection_stays_protected() {
        let base = fresh_base("linked-readonly");
        let root = base.join("cache");
        fs::create_dir_all(&root).expect("cache");
        let outside = base.join("keep");
        fs::write(&outside, b"protected").expect("fixture");
        let inside = root.join("cached");
        fs::hard_link(&outside, &inside).expect("second name");
        let original = fs::metadata(&outside).expect("metadata").permissions();
        let mut protected = original.clone();
        protected.set_readonly(true);
        fs::set_permissions(&outside, protected).expect("protect");
        let (removed, bytes, ..) = purge_path(&root, None, None, true, 8, &no_cancel());
        assert_eq!((removed, bytes), (0, 0));
        assert!(inside.exists());
        assert!(
            fs::metadata(&outside)
                .expect("survivor")
                .permissions()
                .readonly()
        );
        fs::set_permissions(&outside, original).expect("restore");
        fs::remove_dir_all(base).expect("fixture cleanup");
    }

    #[test]
    fn a_failed_delete_restores_the_read_only_attribute() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = fresh_base("protected-locked");
        let path = base.join("locked");
        fs::write(&path, b"locked").expect("fixture");
        let original = fs::metadata(&path).expect("metadata").permissions();
        let mut protected = original.clone();
        protected.set_readonly(true);
        fs::set_permissions(&path, protected).expect("protect");
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .expect("hold file");
        assert!(remove_leaf(&lock.metadata().expect("metadata"), &path).is_err());
        assert!(
            lock.metadata()
                .expect("still locked")
                .permissions()
                .readonly()
        );
        drop(lock);
        fs::set_permissions(&path, original).expect("restore");
        fs::remove_dir_all(base).expect("fixture cleanup");
    }

    #[test]
    fn purge_clears_read_only_through_a_handle_and_removes_the_file() {
        let base = fresh_base("readonly");
        let root = base.join("root");
        fs::create_dir_all(&root).expect("create root");
        let file = root.join("ro.bin");
        fs::write(&file, b"ro").expect("write");
        let mut perms = fs::metadata(&file).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file, perms).expect("set readonly");

        let (removed, ..) = purge_path(&root, None, None, true, 8, &no_cancel());
        assert_eq!(removed, 1);
        assert!(!file.exists());

        let _ = fs::remove_dir_all(&base);
    }

    fn names_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_single_file_target_leaves_its_neighbours_and_no_guard() {
        let base = fresh_base("single");
        let file = base.join("history.txt");
        fs::write(&file, b"history").expect("file");
        fs::write(base.join("keep.txt"), b"keep").expect("keep");
        let totals = purge_path(&file, None, None, true, MAX_DEPTH, &no_cancel());
        assert_eq!(totals, (1, 7, 0, 0));
        assert_eq!(names_in(&base), ["keep.txt"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cleanup_removes_emptied_subfolders_and_nothing_outside_the_target() {
        let base = fresh_base("inside");
        let root = base.join("root");
        fs::create_dir_all(root.join("one").join("two")).expect("folders");
        fs::create_dir_all(base.join("beside")).expect("folder");
        for file in ["a.bin", "one/b.bin", "one/two/c.bin"] {
            fs::write(root.join(file), b"cache").expect("cache");
        }
        fs::write(base.join("beside").join("keep.bin"), b"keep").expect("keep");
        fs::write(base.join("keep.bin"), b"keep").expect("keep");
        let totals = purge_path(&root, None, None, true, MAX_DEPTH, &no_cancel());
        assert_eq!(totals, (3, 15, 0, 0));
        assert!(names_in(&root).is_empty());
        assert_eq!(names_in(&base), ["beside", "keep.bin", "root"]);
        assert_eq!(names_in(&base.join("beside")), ["keep.bin"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stopping_early_leaves_no_guard_behind() {
        let base = fresh_base("stopped");
        let root = base.join("root");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).expect("folders");
        fs::write(sub.join("a.bin"), b"cache").expect("cache");
        let cancel = no_cancel();
        let guards = Arc::new(AtomicUsize::new(0));
        {
            let (cancel, guards) = (cancel.clone(), guards.clone());
            let (root, sub) = (root.clone(), sub.clone());
            AFTER_PIN.with(|hook| {
                *hook.borrow_mut() = Some(Arc::new(move |path: &Path| {
                    if path == sub {
                        guards.store(names_in(&root).len() - 1, Ordering::SeqCst);
                        cancel.cancel();
                    }
                }));
            });
        }
        let totals = purge_path(&root, None, None, true, MAX_DEPTH, &cancel);
        AFTER_PIN.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(
            guards.load(Ordering::SeqCst),
            1,
            "the parent was guarded when it stopped"
        );
        assert_eq!(totals, (0, 0, 0, 0));
        assert_eq!(names_in(&root), ["sub"]);
        assert_eq!(names_in(&sub), ["a.bin"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_guard_or_folder_that_is_elsewhere_is_refused() {
        let base = fresh_base("elsewhere");
        let (here, there) = (base.join("here"), base.join("there"));
        fs::create_dir_all(here.join("sub")).expect("here");
        fs::create_dir_all(there.join("sub")).expect("there");
        let held = HeldFolder::open(&here).expect("held");
        assert!(held.guard().is_ok());
        assert!(HeldFolder::open_in(&held.real, &here.join("sub")).is_ok());
        assert!(HeldFolder::open_in(&held.real, &there.join("sub")).is_err());
        // The pinned folder and the path used for the guard disagree, as they
        // would if the folder had led elsewhere at that moment.
        let mixed = HeldFolder {
            path: there.clone(),
            real: held.real.clone(),
            pin: held.pin.try_clone().expect("handle"),
        };
        assert!(mixed.guard().is_err());
        assert_eq!(names_in(&there), ["sub"], "the refused guard is gone");
        // Cleanup skips such a folder and reports it.
        fs::write(there.join("keep.bin"), b"keep").expect("keep");
        let cancel = no_cancel();
        let totals = purge_folder(&walk(&there, None, &cancel), mixed, true, MAX_DEPTH, 1);
        assert_eq!(counts(totals), (0, 0, 1, 0));
        assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
        assert_eq!(names_in(&there), ["keep.bin", "sub"]);
        // Folders above a held one can neither move nor be swapped.
        let below = HeldFolder::open(&here.join("sub")).expect("held");
        drop(held);
        assert!(fs::rename(&here, base.join("moved")).is_err());
        drop(below);
        assert!(fs::rename(&here, base.join("moved")).is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    fn icacls(folder: &Path, change: &[&str]) {
        let status = std::process::Command::new("icacls")
            .arg(folder)
            .args(change)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("icacls");
        assert!(status.success());
    }

    /// No new files for anyone. Deleting what is there stays allowed.
    fn refuse_new_files(folder: &Path) {
        icacls(folder, &["/deny", "*S-1-1-0:(WD)"]);
    }

    fn allow_new_files(folder: &Path) {
        icacls(folder, &["/remove:d", "*S-1-1-0"]);
    }

    #[test]
    fn a_single_file_stays_when_its_folder_cannot_be_guarded() {
        let base = fresh_base("single-no-guard");
        let file = base.join("history.txt");
        fs::write(&file, b"history").expect("file");
        refuse_new_files(&base);
        let totals = super::purge_path(&file, None, None, true, MAX_DEPTH, &no_cancel());
        allow_new_files(&base);
        assert_eq!(counts(totals), (0, 0, 0, 1));
        assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
        assert!(file.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn report_folders_are_removed_only_under_a_guard_and_counted_if_they_stay() {
        let base = fresh_base("reports");
        let (empty, full) = (base.join("empty"), base.join("full"));
        fs::create_dir_all(&empty).expect("folder");
        fs::create_dir_all(&full).expect("folder");
        fs::write(full.join("report.wer"), b"new").expect("file");
        let reports = [empty.clone(), full.clone(), base.join("gone")];

        refuse_new_files(&base);
        let totals = remove_emptied_reports(&reports, &no_cancel());
        allow_new_files(&base);
        assert_eq!(counts(totals), (0, 0, 0, 2));
        assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
        assert!(empty.exists());

        let totals = remove_emptied_reports(&reports, &no_cancel());
        assert_eq!(counts(totals), (0, 0, 1, 0));
        assert_eq!(totals.left_alone, Some(LeftAlone::ReportName));
        assert_eq!(names_in(&base), ["full"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_guard_in_use_is_empty_and_cannot_be_opened_moved_or_deleted() {
        let base = fresh_base("unshared");
        let held = HeldFolder::open(&base).expect("held");
        let guard = held.guard().expect("guard");
        let path = base.join(&guard.name);
        assert_eq!(fs::symlink_metadata(&path).expect("guard").len(), 0);
        assert!(fs::File::open(&path).is_err());
        assert!(fs::rename(&path, base.join("moved")).is_err());
        assert!(fs::remove_file(&path).is_err());
        assert_eq!(names_in(&base), [guard.name.as_str()]);
        drop((guard, held));
        assert!(names_in(&base).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn every_folder_above_must_lie_in_the_one_before_it() {
        let base = fresh_base("above");
        fs::create_dir_all(base.join("here")).expect("here");
        fs::create_dir_all(base.join("there").join("sub")).expect("there");
        assert!(HeldFolder::open(&base.join("there").join("sub")).is_ok());
        // Real folders all the way, but the path does not go straight down.
        let detour = base.join("here").join("..").join("there").join("sub");
        assert!(detour.is_dir());
        assert!(HeldFolder::open(&detour).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_folder_that_was_skipped_is_always_counted_and_explained() {
        let base = fresh_base("explained");
        // A guard that finds no folder is a skip, not "nothing to remove".
        let held = HeldFolder::open(&base).expect("held");
        let missing = HeldFolder {
            path: base.join("missing"),
            real: held.real.join("missing"),
            pin: held.pin.try_clone().expect("handle"),
        };
        let error = missing.guard().err().expect("no folder");
        assert_eq!(counts(left_alone(&error)), (0, 0, 1, 0));
        drop((held, missing));
        let _ = fs::remove_dir_all(&base);

        // ERROR_DISK_FULL
        let full = left_alone(&std::io::Error::from_raw_os_error(112));
        assert_eq!(counts(full), (0, 0, 1, 0));
        assert_eq!(full.left_alone, Some(LeftAlone::DiskFull));
        let reason = skip_reason(false, full.left_alone).expect("reason");
        assert!(reason.contains("the disk is full"), "{reason}");

        let linked = crate::model::residue::LINKED_ROOT_SKIPPED;
        assert_eq!(skip_reason(false, None), None);
        assert_eq!(skip_reason(true, None).as_deref(), Some(linked));
        let both = skip_reason(true, Some(LeftAlone::NotHeld)).expect("reason");
        assert!(both.starts_with(linked) && both.contains("left alone"));
    }

    #[test]
    fn a_folder_that_refuses_a_guard_is_kept_and_reported() {
        let base = fresh_base("no-guard");
        let root = base.join("root");
        let refusing = root.join("refusing");
        fs::create_dir_all(&refusing).expect("folder");
        fs::write(refusing.join("a.bin"), b"cache").expect("cache");
        fs::write(root.join("b.bin"), b"cache").expect("cache");
        refuse_new_files(&refusing);
        let totals = super::purge_path(&root, None, None, true, MAX_DEPTH, &no_cancel());
        allow_new_files(&refusing);
        assert_eq!(counts(totals), (1, 5, 0, 1));
        assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
        assert!(refusing.join("a.bin").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn guards_are_never_counted_or_left_behind() {
        let base = fresh_base("guards");
        let root = base.join("root");
        fs::create_dir_all(&root).expect("folder");
        fs::write(root.join("a.bin"), b"cache").expect("cache");
        // What a power loss could leave, and a user file with a similar name.
        fs::write(root.join(".privr-hold-1-1"), b"").expect("leftover");
        fs::write(root.join(".privr-hold-mine"), b"x").expect("user file");
        assert_eq!(scan_path(&root, None, None, true, MAX_DEPTH), (2, 6));
        let totals = purge_path(&root, None, None, true, MAX_DEPTH, &no_cancel());
        assert_eq!(totals, (2, 6, 0, 0));
        assert!(names_in(&root).is_empty());

        // A folder with nothing to clean is not written to at all.
        fs::write(root.join("keep.bin"), b"keep").expect("keep");
        let before = fs::metadata(&root).expect("metadata").modified().unwrap();
        let keep: FileFilter = |_, _, _| false;
        let totals = purge_path(&root, Some(keep), None, true, MAX_DEPTH, &no_cancel());
        assert_eq!(totals, (0, 0, 0, 0));
        let after = fs::metadata(&root).expect("metadata").modified().unwrap();
        assert_eq!(before, after);
        let _ = fs::remove_dir_all(&base);
    }

    /// A walk that enters every folder.
    fn walk<'a>(
        root: &'a Path,
        filter: Option<FileFilter>,
        cancellation: &'a crate::platform::cancellation::Cancellation,
    ) -> Walk<'a> {
        Walk {
            target_root: root,
            filter,
            recurse_filter: Some(|_| true),
            cancellation,
            failed: AtomicBool::new(false),
        }
    }

    fn purge_on(threads: usize, walk: &Walk<'_>) -> Purged {
        let folder = HeldFolder::open(walk.target_root).expect("held");
        purge_folder(walk, folder, true, MAX_DEPTH, threads)
    }

    fn set_hook(hook: impl Fn(&Path) + Send + Sync + 'static) {
        AFTER_PIN.with(|own| *own.borrow_mut() = Some(Arc::new(hook)));
    }

    fn clear_hook() {
        AFTER_PIN.with(|own| *own.borrow_mut() = None);
    }

    /// Folders of small files, as `root/d<folder>/<file>.bin`.
    fn fill(root: &Path, folders: usize, files: usize) {
        for folder in 0..folders {
            let dir = root.join(format!("d{folder}"));
            fs::create_dir_all(&dir).expect("folder");
            for file in 0..files {
                fs::write(dir.join(format!("{file}.bin")), b"cache").expect("file");
            }
        }
    }

    fn files_under(path: &Path) -> (usize, u64) {
        scan_path(path, None, None, true, MAX_DEPTH)
    }

    #[test]
    fn several_threads_count_exactly_what_one_thread_counts() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = fresh_base("same-counts");
        let mut results = Vec::new();
        for threads in [1, MAX_PURGE_THREADS] {
            let root = base.join(format!("root-{threads}"));
            // One folder alone at the top, so the split happens below it.
            let top = root.join("only");
            fill(&top, 24, 20);
            let mut held = Vec::new();
            for folder in 0..24 {
                let dir = top.join(format!("d{folder}"));
                fs::create_dir_all(dir.join("deep")).expect("folder");
                fs::write(dir.join("deep").join("a.bin"), b"deep").expect("file");
                if folder % 2 == 1 {
                    // Two names for one file, in folders emptied together.
                    let other = top.join(format!("d{}", folder - 1));
                    fs::hard_link(other.join("7.bin"), dir.join("linked.bin")).expect("link");
                    let protected = other.join("9.bin");
                    fs::hard_link(&protected, dir.join("protected.bin")).expect("link");
                    let mut permissions = fs::metadata(&protected).expect("meta").permissions();
                    permissions.set_readonly(true);
                    fs::set_permissions(&protected, permissions).expect("protect");
                }
                if folder % 5 == 0 {
                    let lock = fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ)
                        .open(dir.join("3.bin"))
                        .expect("lock");
                    held.push(lock);
                }
            }
            let refusing = top.join("d23");
            refuse_new_files(&refusing);
            let (files, bytes) = files_under(&root);
            let cancel = no_cancel();
            let totals = purge_on(threads, &walk(&root, None, &cancel));
            allow_new_files(&refusing);
            drop(held);
            let (left, left_bytes) = files_under(&root);
            assert_eq!(totals.removed, files - left);
            assert_eq!(totals.bytes, bytes - left_bytes);
            assert_eq!(totals.left_alone, Some(LeftAlone::NotHeld));
            // Protected pairs and locked files hold their folders in place.
            assert_eq!(names_in(&top).len(), 24);
            assert!(!top.join("d0").join("deep").exists());
            results.push(totals);
        }
        assert_eq!(results[0], results[1]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_parent_stays_held_and_guarded_until_every_thread_is_done() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = fresh_base("parent-held");
        let root = base.join("root");
        fill(&root, 16, 1);
        let seen = Arc::new(Mutex::new(Vec::new()));
        // Two threads meet here each time, so this proves that they overlap.
        let meet = Arc::new(std::sync::Barrier::new(2));
        set_hook({
            let (seen, root) = (seen.clone(), root.clone());
            move |path| {
                if path == root {
                    return;
                }
                meet.wait();
                let guarded = names_in(&root)
                    .iter()
                    .any(|name| name.starts_with(GUARD_PREFIX));
                // Permission to delete is refused while the folder is held.
                let held = fs::OpenOptions::new()
                    .access_mode(DELETE)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&root)
                    .is_err();
                let thread = std::thread::current().id();
                seen.lock().unwrap().push((thread, guarded, held));
            }
        });
        let cancel = no_cancel();
        let totals = purge_on(2, &walk(&root, None, &cancel));
        clear_hook();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 16);
        assert!(seen.iter().all(|(_, guarded, held)| *guarded && *held));
        assert!(seen.iter().any(|(thread, ..)| *thread != seen[0].0));
        assert_eq!(counts(totals), (16, 80, 0, 0));
        assert!(names_in(&root).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn no_more_threads_run_than_allowed_even_in_nested_folders() {
        let base = fresh_base("bounded");
        let root = base.join("root");
        for folder in 0..8 {
            fill(&root.join(format!("top{folder}")), 6, 1);
        }
        let seen = Arc::new(Mutex::new(std::collections::HashSet::new()));
        set_hook({
            let seen = seen.clone();
            move |_| {
                seen.lock().unwrap().insert(std::thread::current().id());
            }
        });
        let cancel = no_cancel();
        let totals = purge_on(3, &walk(&root, None, &cancel));
        clear_hook();
        assert!(seen.lock().unwrap().len() <= 3);
        assert_eq!(totals.removed, 48);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_panic_on_any_thread_stops_the_others_and_is_never_swallowed() {
        let base = fresh_base("panic");
        // Once on a helper thread and once on the thread that started it.
        for on_helper in [true, false] {
            let root = base.join(format!("root-{on_helper}"));
            fill(&root, 200, 1);
            let caller = std::thread::current().id();
            set_hook({
                let root = root.clone();
                move |path| {
                    if path == root {
                        return;
                    }
                    if (std::thread::current().id() != caller) == on_helper {
                        std::panic::resume_unwind(Box::new("fixture"));
                    }
                    // Slow enough that only a stopped walk leaves most behind.
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            });
            let cancel = no_cancel();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                purge_on(2, &walk(&root, None, &cancel))
            }));
            clear_hook();
            assert!(result.is_err(), "a partial count is not a result");
            assert!(files_under(&root).0 > 100, "the other thread stopped");
            assert!(
                names_in(&root)
                    .iter()
                    .all(|name| !name.starts_with(GUARD_PREFIX))
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_filter_is_asked_again_just_before_each_removal() {
        static ASKED: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());
        // Selects every file while listing, and none of them afterwards, as if
        // each had changed in between.
        let only_once: FileFilter = |folder, name, _| {
            let file = (folder.to_owned(), name.to_owned());
            let mut asked = ASKED.lock().unwrap();
            let first = !asked.contains(&file);
            asked.push(file);
            first
        };
        let base = fresh_base("recheck");
        let root = base.join("root");
        fill(&root, 8, 3);
        let cancel = no_cancel();
        let totals = purge_on(4, &walk(&root, Some(only_once), &cancel));
        assert_eq!(counts(totals), (0, 0, 0, 0));
        assert_eq!(files_under(&root), (24, 120));
        assert_eq!(ASKED.lock().unwrap().len(), 48);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cancelling_several_threads_stops_soon_with_exact_totals() {
        let base = fresh_base("parallel-cancel");
        let root = base.join("root");
        fill(&root, 40, 25);
        let cancel = no_cancel();
        let pins = Arc::new(AtomicUsize::new(0));
        set_hook({
            let (pins, cancel) = (pins.clone(), cancel.clone());
            move |_| {
                // The root, then nine folders.
                if pins.fetch_add(1, Ordering::SeqCst) == 9 {
                    cancel.cancel();
                }
            }
        });
        let totals = purge_on(4, &walk(&root, None, &cancel));
        clear_hook();
        let (left, left_bytes) = files_under(&root);
        assert_eq!(counts(totals), (1000 - left, 5000 - left_bytes, 0, 0));
        assert!(pins.load(Ordering::SeqCst) <= 10 + 3);
        assert!(left >= (40 - 12) * 25);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn bench_steps() {
        fn empty(path: &Path) {
            for n in 0..5 {
                purge_file(&path.join(format!("{n}.bin")), Path::new(""), None);
            }
        }
        fn list(path: &Path) -> usize {
            fs::read_dir(path).unwrap().count()
        }
        let steps: [(&str, fn(&HeldFolder, &Path)); 7] = [
            ("pin, list, empty", |_, path| {
                let _pin = pin_directory(path).unwrap();
                list(path);
                empty(path);
            }),
            ("hold, list, empty", |held, path| {
                let _held = HeldFolder::open_in(&held.real, path).unwrap();
                list(path);
                empty(path);
            }),
            ("hold, list, guard, no emptying", |held, path| {
                let folder = HeldFolder::open_in(&held.real, path).unwrap();
                list(path);
                let _guard = folder.guard().unwrap();
            }),
            ("hold, list, guard, empty", |held, path| {
                let folder = HeldFolder::open_in(&held.real, path).unwrap();
                list(path);
                let _guard = folder.guard().unwrap();
                empty(path);
            }),
            ("hold, guard while listing, empty", |held, path| {
                let folder = HeldFolder::open_in(&held.real, path).unwrap();
                let mut listing = fs::read_dir(path).unwrap();
                listing.next();
                let _guard = folder.guard().unwrap();
                empty(path);
                drop(listing);
            }),
            (
                "hold, list, plain file with a long name, empty",
                |held, path| {
                    let _held = HeldFolder::open_in(&held.real, path).unwrap();
                    list(path);
                    let long = path.join(".privr-plain-1234-5678");
                    fs::write(&long, b"").unwrap();
                    empty(path);
                    fs::remove_file(&long).unwrap();
                },
            ),
            (
                "hold, list, plain file with a short name, empty",
                |held, path| {
                    let _held = HeldFolder::open_in(&held.real, path).unwrap();
                    list(path);
                    fs::write(path.join("g"), b"").unwrap();
                    empty(path);
                    fs::remove_file(path.join("g")).unwrap();
                },
            ),
        ];
        let run = |name: &str, threads: usize, step: &(dyn Fn(&HeldFolder, &Path) + Sync)| {
            let base = fresh_base("steps");
            fill(&base, 3000, 5);
            std::thread::sleep(std::time::Duration::from_secs(1));
            let held = HeldFolder::open(&base).expect("held");
            let next = AtomicUsize::new(0);
            let start = std::time::Instant::now();
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| {
                        loop {
                            let n = next.fetch_add(1, Ordering::Relaxed);
                            if n >= 3000 {
                                break;
                            }
                            step(&held, &base.join(format!("d{n}")));
                        }
                    });
                }
            });
            let each = start.elapsed().as_secs_f64() * 1e6 / 3000.0;
            println!("STEP {name}, {threads} threads: {each:.0} us a folder");
            drop(held);
            let _ = fs::remove_dir_all(&base);
        };
        for (name, step) in &steps {
            for threads in [1, 4] {
                run(name, threads, step);
            }
        }
    }
}
