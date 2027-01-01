//! macOS residue inspection and purge adapter.
//!
//! Provides symlink-safe scanning and deletion of reviewed disposable caches
//! and temporary files across standard macOS Library locations. Symlinks are never
//! followed, and target root directories are strictly preserved.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::model::residue::{ResiduePreviewItem, ResiduePurgeItem, ResidueSpec, TrimStatus};

/// Relative parent, file name and modification time.
type FileFilter = fn(&Path, &str, Option<SystemTime>) -> bool;

/// Internal target descriptor mapping a spec ID to filesystem locations and filters.
struct TargetPathRule {
    target_id: &'static str,
    path_display: &'static str,
    resolve_paths: fn() -> Vec<PathBuf>,
    file_filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
}

use crate::platform::xdg::home_dir;

fn user_library() -> Option<PathBuf> {
    home_dir().map(|h| h.join("Library"))
}

fn user_caches() -> Option<PathBuf> {
    user_library().map(|lib| lib.join("Caches"))
}

fn safari_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let p = caches.join("com.apple.Safari");
        if is_real_dir_no_symlink(&p) {
            v.push(p);
        }
    }
    v
}

fn is_real_dir_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

use crate::platform::xdg::{has_symlink_ancestor_under, link_free_root};

/// Whether a resolved target root is reached through a symlink.
///
/// See [`link_free_root`]. If `~/Library/Caches/pip` links to another volume,
/// its contents are not the reviewed location and the root is skipped.
#[cfg(test)]
fn root_has_symlink_component_under(home: Option<&Path>, path: &Path) -> bool {
    link_free_root(home, path).is_none()
}

fn chromium_profile_cache_paths(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if !is_real_dir_no_symlink(user_data_dir) {
        return v;
    }

    let top_caches = [
        "ShaderCache",
        "GrShaderCache",
        "GraphiteDawnCache",
        "GPUPersistentCache",
    ];
    for name in &top_caches {
        let p = user_data_dir.join(name);
        if is_real_dir_no_symlink(&p) {
            v.push(p);
        }
    }

    if let Ok(entries) = fs::read_dir(user_data_dir) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if is_real_dir_no_symlink(&entry_path) {
                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();
                if name == "Default" || name.starts_with("Profile ") || name == "Guest Profile" {
                    for sub in ["Cache", "Code Cache", "GPUCache"] {
                        let candidate = entry_path.join(sub);
                        if is_real_dir_no_symlink(&candidate) {
                            v.push(candidate);
                        }
                    }
                }
            }
        }
    }
    v
}

fn chrome_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let chrome_dir = caches.join("Google").join("Chrome");
        if !has_symlink_ancestor_under(&caches, &chrome_dir) {
            v.extend(chromium_profile_cache_paths(&chrome_dir));
        }
    }
    v
}

fn brave_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let brave_dir = caches.join("BraveSoftware").join("Brave-Browser");
        if !has_symlink_ancestor_under(&caches, &brave_dir) {
            v.extend(chromium_profile_cache_paths(&brave_dir));
        }
    }
    v
}

fn edge_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let edge_dir = caches.join("Microsoft Edge");
        if !has_symlink_ancestor_under(&caches, &edge_dir) {
            v.extend(chromium_profile_cache_paths(&edge_dir));
        }
    }
    v
}

fn firefox_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let ff_dir = caches.join("Firefox").join("Profiles");
        if !has_symlink_ancestor_under(&caches, &ff_dir)
            && is_real_dir_no_symlink(&ff_dir)
            && let Ok(entries) = fs::read_dir(&ff_dir)
        {
            for entry in entries.flatten() {
                let profile_dir = entry.path();
                if is_real_dir_no_symlink(&profile_dir) {
                    let cache2 = profile_dir.join("cache2");
                    if is_real_dir_no_symlink(&cache2) {
                        v.push(cache2);
                    }
                }
            }
        }
    }
    v
}

fn claude_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        let claude_home = home.join(".claude");
        if is_real_dir_no_symlink(&claude_home) {
            v.push(claude_home.join("cache"));
            v.push(claude_home.join("paste-cache"));
            v.push(claude_home.join("shell-snapshots"));
        }
    }
    if let Some(caches) = user_caches() {
        let claude_caches = caches.join("Claude");
        if is_real_dir_no_symlink(&claude_caches) {
            v.push(claude_caches);
        }
    }
    v
}

fn is_in_disposable_codex_dir(path: &Path) -> bool {
    let mut saw_codex = false;
    let mut after_codex_match = false;
    let mut any_match = false;
    for c in path.components() {
        let s = c.as_os_str().to_string_lossy();
        if s == ".codex" {
            saw_codex = true;
            after_codex_match = false;
            continue;
        }
        let is_disposable =
            s == ".tmp" || s == "cache" || s == "ambient-suggestions" || s == "logs";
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

fn codex_recurse_filter(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    if name == "skills" || name == "sessions" || name == "auth" || name == "config" {
        return false;
    }
    if name == ".tmp" || name == "cache" || name == "ambient-suggestions" || name == "logs" {
        return true;
    }
    is_in_disposable_codex_dir(path)
}

fn codex_log_filter(parent: &Path, name: &str, _: Option<SystemTime>) -> bool {
    if is_in_disposable_codex_dir(parent) {
        return true;
    }
    name.starts_with("sandbox.") && name.ends_with(".log")
}

fn codex_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        let codex_home = home.join(".codex");
        if is_real_dir_no_symlink(&codex_home) {
            v.push(codex_home);
        }
    }
    v
}

fn vscode_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let code_dir = caches.join("com.microsoft.VSCode");
        if is_real_dir_no_symlink(&code_dir) {
            v.push(code_dir);
        }
    }
    v
}

fn discord_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let discord_dir = caches.join("com.hnc.Discord");
        if is_real_dir_no_symlink(&discord_dir) {
            v.push(discord_dir);
        }
    }
    v
}

fn cargo_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        v.push(home.join(".cargo").join("registry").join("cache"));
    }
    v
}

fn npm_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        v.push(home.join(".npm").join("_cacache"));
    }
    v
}

fn pip_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        v.push(caches.join("pip"));
    }
    v
}

fn go_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        v.push(caches.join("go-build"));
    }
    v
}

fn powershell_history_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(data) = crate::platform::xdg::user_root("XDG_DATA_HOME", ".local/share") {
        v.push(
            data.join("powershell")
                .join("PSReadLine")
                .join("ConsoleHost_history.txt"),
        );
    }
    v
}

fn diagnostic_report_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(lib) = user_library() {
        let diag = lib.join("Logs").join("DiagnosticReports");
        if diag.is_dir() {
            v.push(diag);
        }
    }
    v
}

fn diagnostic_report_filter(_: &Path, name: &str, modified: Option<SystemTime>) -> bool {
    (name.ends_with(".ips") || name.ends_with(".crash") || name.ends_with(".diag"))
        && crate::platform::settled(modified)
}

fn quicklook_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(caches) = user_caches() {
        let ql = caches.join("com.apple.QuickLook.thumbnailcache");
        if ql.is_dir() {
            v.push(ql);
        }
    }
    v
}

/// Traversal depth for cleanup. Symlinks are never followed, so depth only
/// bounds genuinely nested trees such as package caches.
const MAX_DEPTH: usize = 64;

static TARGET_RULES: &[TargetPathRule] = &[
    TargetPathRule {
        target_id: "browser.residue.safari-cache",
        path_display: "~/Library/Caches/com.apple.Safari",
        resolve_paths: safari_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.chrome-cache",
        path_display: "~/Library/Caches/Google/Chrome",
        resolve_paths: chrome_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.firefox-cache",
        path_display: "~/Library/Caches/Firefox/Profiles/*/cache2",
        resolve_paths: firefox_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.brave-cache",
        path_display: "~/Library/Caches/BraveSoftware/Brave-Browser",
        resolve_paths: brave_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.edge-cache",
        path_display: "~/Library/Caches/Microsoft Edge",
        resolve_paths: edge_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.claude",
        path_display: "~/.claude/cache and ~/Library/Caches/Claude",
        resolve_paths: claude_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.codex",
        path_display: "~/.codex/.tmp, cache, logs",
        resolve_paths: codex_cache_paths,
        file_filter: Some(codex_log_filter),
        recurse_filter: Some(codex_recurse_filter),
    },
    TargetPathRule {
        target_id: "editor.residue.vscode",
        path_display: "~/Library/Caches/com.microsoft.VSCode",
        resolve_paths: vscode_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "app.residue.discord",
        path_display: "~/Library/Caches/com.hnc.Discord",
        resolve_paths: discord_cache_paths,
        file_filter: None,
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
        target_id: "dev.residue.npm-cache",
        path_display: "~/.npm/_cacache",
        resolve_paths: npm_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.pip-cache",
        path_display: "~/Library/Caches/pip",
        resolve_paths: pip_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.go-cache",
        path_display: "~/Library/Caches/go-build",
        resolve_paths: go_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "macos.residue.powershell-history",
        path_display: "$XDG_DATA_HOME/powershell/PSReadLine/ConsoleHost_history.txt",
        resolve_paths: powershell_history_paths,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "macos.residue.diagnostic-reports",
        path_display: "~/Library/Logs/DiagnosticReports (*.ips, *.crash)",
        resolve_paths: diagnostic_report_paths,
        file_filter: Some(diagnostic_report_filter),
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "macos.residue.quicklook",
        path_display: "~/Library/Caches/com.apple.QuickLook.thumbnailcache",
        resolve_paths: quicklook_cache_paths,
        file_filter: None,
        recurse_filter: None,
    },
];

fn find_rule(id: &str) -> Option<&'static TargetPathRule> {
    TARGET_RULES.iter().find(|r| r.target_id == id)
}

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
    if max_depth == 0 || !path.exists() {
        return (0, 0);
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };

    if meta.file_type().is_symlink() {
        return (0, 0);
    }

    if meta.is_file() {
        if let Some(f) = filter {
            let parent = path.parent().unwrap_or(path);
            let rel_parent = parent.strip_prefix(target_root).unwrap_or(Path::new(""));
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !f(rel_parent, name, meta.modified().ok()) {
                return (0, 0);
            }
        }
        return (1, meta.len());
    }

    if meta.is_dir() {
        let mut count = 0;
        let mut bytes: u64 = 0;

        let entries = match fs::read_dir(path) {
            Ok(e) => e,
            Err(_) => return (0, 0),
        };

        let rel_dir = path.strip_prefix(target_root).unwrap_or(Path::new(""));
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let entry_meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            if entry_meta.file_type().is_symlink() {
                continue;
            }

            if entry_meta.is_file() {
                if let Some(f) = filter {
                    let name = entry.file_name();
                    let name_str = name.to_str().unwrap_or("");
                    if !f(rel_dir, name_str, entry_meta.modified().ok()) {
                        continue;
                    }
                }
                count += 1;
                bytes = bytes.saturating_add(entry_meta.len());
            } else if entry_meta.is_dir() {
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
                    bytes = bytes.saturating_add(sub_bytes);
                }
            }
        }

        return (count, bytes);
    }

    (0, 0)
}

fn purge_path(
    path: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    is_target_root: bool,
    max_depth: usize,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> (usize, u64, usize, usize) {
    purge_path_under(
        path,
        path,
        filter,
        recurse_filter,
        is_target_root,
        max_depth,
        cancellation,
    )
}

fn purge_path_under(
    target_root: &Path,
    path: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    is_target_root: bool,
    max_depth: usize,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> (usize, u64, usize, usize) {
    if cancellation.requested() {
        return (0, 0, 0, 0);
    }
    if max_depth == 0 {
        return (0, 0, 1, 0);
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (0, 0, 0, 0),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return (0, 0, 0, 1),
        Err(_) => return (0, 0, 1, 0),
    };

    if meta.file_type().is_symlink() {
        return (0, 0, 0, 0);
    }

    if meta.is_file() {
        if let Some(f) = filter {
            let parent = path.parent().unwrap_or(path);
            let rel_parent = parent.strip_prefix(target_root).unwrap_or(Path::new(""));
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !f(rel_parent, name, meta.modified().ok()) {
                return (0, 0, 0, 0);
            }
        }
        return purge_pinned_file(path);
    }

    if meta.is_dir() {
        // Pin the directory itself. O_NOFOLLOW refuses a symlink swapped in
        // after the check above; everything below is resolved relative to
        // pinned descriptors, never by full path.
        let dir = match nix::dir::Dir::open(path, pinned_dir_flags(), nix::sys::stat::Mode::empty())
        {
            Ok(dir) => dir,
            Err(error) => return open_error_counts(error),
        };
        let rel_dir = path
            .strip_prefix(target_root)
            .unwrap_or(Path::new(""))
            .to_path_buf();
        let (removed, bytes, retained, denied) = purge_pinned_dir(
            dir,
            &rel_dir,
            filter,
            recurse_filter,
            max_depth,
            cancellation,
        );

        if !cancellation.requested()
            && !is_target_root
            && filter.is_none()
            && retained == 0
            && denied == 0
        {
            let _ = fs::remove_dir(path);
        }

        return (removed, bytes, retained, denied);
    }

    (0, 0, 0, 0)
}

/// Flags for opening a directory that must not be reached through a link.
fn pinned_dir_flags() -> nix::fcntl::OFlag {
    use nix::fcntl::OFlag;
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Counters for a directory that could not be opened as pinned.
fn open_error_counts(error: nix::errno::Errno) -> (usize, u64, usize, usize) {
    use nix::errno::Errno;
    match error {
        Errno::ENOENT | Errno::ELOOP | Errno::ENOTDIR => (0, 0, 0, 0),
        Errno::EACCES | Errno::EPERM => (0, 0, 0, 1),
        _ => (0, 0, 1, 0),
    }
}

/// Remove a single file by pinning its parent directory and using `fstatat` + `unlinkat`.
fn purge_pinned_file(path: &Path) -> (usize, u64, usize, usize) {
    use nix::errno::Errno;
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{Mode, SFlag, fstatat};
    use nix::unistd::{UnlinkatFlags, unlinkat};
    let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) else {
        return (0, 0, 1, 0);
    };
    let dir = match nix::dir::Dir::open(parent, pinned_dir_flags(), Mode::empty()) {
        Ok(dir) => dir,
        Err(error) => return open_error_counts(error),
    };
    let stat = match fstatat(&dir, file_name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::ENOENT) => return (0, 0, 0, 0),
        Err(Errno::EACCES | Errno::EPERM) => return (0, 0, 0, 1),
        Err(_) => return (0, 0, 1, 0),
    };
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    if kind != SFlag::S_IFREG {
        return (0, 0, 0, 0);
    }
    let len = if stat.st_nlink == 1 {
        u64::try_from(stat.st_size).unwrap_or(0)
    } else {
        0
    };
    match unlinkat(&dir, file_name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) => (1, len, 0, 0),
        Err(Errno::ENOENT) => (0, 0, 0, 0),
        Err(Errno::EACCES | Errno::EPERM) => (0, 0, 0, 1),
        Err(_) => (0, 0, 1, 0),
    }
}

/// Modification time of a file examined through a pinned directory.
fn modified_at(stat: &nix::sys::stat::FileStat) -> Option<SystemTime> {
    let seconds = u64::try_from(stat.st_mtime).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
}

/// Purge the contents of a pinned directory using `fstatat(AT_SYMLINK_NOFOLLOW)`
/// and `unlinkat` relative to the open descriptor.
fn purge_pinned_dir(
    mut dir: nix::dir::Dir,
    rel_dir: &Path,
    filter: Option<FileFilter>,
    recurse_filter: Option<fn(&Path) -> bool>,
    max_depth: usize,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> (usize, u64, usize, usize) {
    use nix::errno::Errno;
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{Mode, SFlag, fstatat};
    use nix::unistd::{UnlinkatFlags, unlinkat};
    use std::ffi::{CString, OsStr};
    use std::os::unix::ffi::OsStrExt;

    let mut removed = 0;
    let mut bytes: u64 = 0;
    let mut retained = 0;
    let mut denied = 0;

    let mut names: Vec<CString> = Vec::new();
    for entry in dir.iter() {
        if cancellation.requested() {
            break;
        }
        match entry {
            Ok(entry) => {
                let name = entry.file_name();
                let raw = name.to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                names.push(name.to_owned());
            }
            Err(Errno::EACCES | Errno::EPERM) => {
                denied += 1;
                break;
            }
            Err(_) => {
                retained += 1;
                break;
            }
        }
    }

    for name in names {
        if cancellation.requested() {
            break;
        }
        let os_name = OsStr::from_bytes(name.to_bytes());
        let stat = match fstatat(&dir, name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => continue,
            Err(Errno::EACCES | Errno::EPERM) => {
                denied += 1;
                continue;
            }
            Err(_) => {
                retained += 1;
                continue;
            }
        };
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());

        if kind == SFlag::S_IFREG {
            if let Some(f) = filter
                && !f(rel_dir, os_name.to_str().unwrap_or(""), modified_at(&stat))
            {
                continue;
            }
            let len = if stat.st_nlink == 1 {
                u64::try_from(stat.st_size).unwrap_or(0)
            } else {
                0
            };
            match unlinkat(&dir, name.as_c_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) => {
                    removed += 1;
                    bytes = bytes.saturating_add(len);
                }
                Err(Errno::ENOENT) => {}
                Err(Errno::EACCES | Errno::EPERM) => denied += 1,
                Err(_) => retained += 1,
            }
        } else if kind == SFlag::S_IFDIR {
            let rel_entry = rel_dir.join(os_name);
            let allow_recurse = match recurse_filter {
                Some(rf) => rf(&rel_entry),
                None => filter.is_none(),
            };
            if !allow_recurse {
                continue;
            }
            if cancellation.requested() {
                break;
            }
            if max_depth == 1 {
                retained += 1;
                continue;
            }
            let (sub_rem, sub_bytes, sub_ret, sub_den) = match nix::dir::Dir::openat(
                &dir,
                name.as_c_str(),
                pinned_dir_flags(),
                Mode::empty(),
            ) {
                Ok(child) => purge_pinned_dir(
                    child,
                    &rel_entry,
                    filter,
                    recurse_filter,
                    max_depth - 1,
                    cancellation,
                ),
                Err(error) => open_error_counts(error),
            };
            removed += sub_rem;
            bytes = bytes.saturating_add(sub_bytes);
            retained += sub_ret;
            denied += sub_den;
            if !cancellation.requested() && filter.is_none() && sub_ret == 0 && sub_den == 0 {
                let _ = unlinkat(&dir, name.as_c_str(), UnlinkatFlags::RemoveDir);
            }
        }
    }

    (removed, bytes, retained, denied)
}

/// Inspects a residue target and returns its preview.
pub fn inspect_target(
    spec: &ResidueSpec,
    selected: bool,
    retained_reason: Option<String>,
) -> ResiduePreviewItem {
    let rule = find_rule(&spec.id);
    let home = home_dir();
    let mut linked = false;
    let (path_display, file_count, size_bytes) = match rule {
        Some(r) => {
            let paths = (r.resolve_paths)();
            let mut total_count = 0;
            let mut total_bytes: u64 = 0;
            for p in paths {
                let Some(p) = link_free_root(home.as_deref(), &p) else {
                    linked = true;
                    continue;
                };
                let (c, b) = scan_path(&p, r.file_filter, r.recurse_filter, true, MAX_DEPTH);
                total_count += c;
                total_bytes = total_bytes.saturating_add(b);
            }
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

/// Executes the purge operation for a single target spec.
pub fn purge_target(
    spec: &ResidueSpec,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> ResiduePurgeItem {
    let rule = find_rule(&spec.id);
    match rule {
        Some(r) => {
            let paths = (r.resolve_paths)();
            let mut total_removed = 0;
            let mut total_bytes: u64 = 0;
            let mut total_retained = 0;
            let mut total_denied = 0;
            let mut linked = false;
            let home = home_dir();

            for p in paths {
                let Some(p) = link_free_root(home.as_deref(), &p) else {
                    linked = true;
                    continue;
                };
                let (rem, b, ret, den) = purge_path(
                    &p,
                    r.file_filter,
                    r.recurse_filter,
                    true,
                    MAX_DEPTH,
                    cancellation,
                );
                total_removed += rem;
                total_bytes = total_bytes.saturating_add(b);
                total_retained += ret;
                total_denied += den;
            }

            ResiduePurgeItem {
                id: spec.id.clone(),
                title: spec.title.clone(),
                category: spec.category,
                trade_off: spec.trade_off.clone(),
                files_removed: total_removed,
                bytes_reclaimed: total_bytes,
                files_retained: total_retained,
                files_denied: total_denied,
                error: None,
                skipped_reason: linked
                    .then(|| crate::model::residue::LINKED_ROOT_SKIPPED.to_owned()),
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

/// No supported manual operation or media probe on macOS.
pub fn check_volume_trim_support() -> TrimStatus {
    TrimStatus {
        volume: "/".to_owned(),
        media_type: "Unknown".to_owned(),
        supported: false,
        executed: false,
        message: "Manual TRIM is unavailable on macOS. Drive status is unknown.".to_owned(),
    }
}

pub fn execute_volume_trim() -> TrimStatus {
    check_volume_trim_support()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_trim_does_not_claim_a_drive_type_or_success() {
        let result = execute_volume_trim();
        assert_eq!(result.media_type, "Unknown");
        assert!(!result.supported && !result.executed);
    }

    #[test]
    fn macos_rules_have_valid_path_display() {
        for rule in TARGET_RULES {
            assert!(!rule.target_id.is_empty());
            assert!(!rule.path_display.is_empty());
        }
    }

    #[test]
    fn diagnostic_reports_filter_matches_expected_extensions() {
        let day = std::time::Duration::from_hours(24);
        let old = Some(SystemTime::now() - day * 8);
        let matches = |name, modified| diagnostic_report_filter(Path::new(""), name, modified);
        for name in ["crash.ips", "app.crash", "trace.diag"] {
            assert!(matches(name, old), "{name}");
            assert!(!matches(name, Some(SystemTime::now() - day * 6)), "{name}");
            assert!(!matches(name, Some(SystemTime::now() + day)), "{name}");
            assert!(!matches(name, None), "{name}");
        }
        assert!(!matches("data.txt", old));
        assert!(!matches("report.json", old));
    }

    #[test]
    fn scan_and_purge_codex_preserves_configs_and_skills_macos() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "privr-codex-macos-test-{}-{nanos}-{seq}",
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
            Some(codex_log_filter),
            Some(codex_recurse_filter),
            true,
            8,
        );
        assert_eq!(count, 3, "should count exactly 3 disposable files");
        assert!(bytes > 0);

        let (rem, rem_bytes, ret, den) = purge_path(
            &root,
            Some(codex_log_filter),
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
    fn resolved_roots_reached_through_a_symlink_are_skipped() {
        use std::os::unix::fs::symlink;
        // Canonicalize so the system's own /var link is not part of the test.
        let temp = fs::canonicalize(std::env::temp_dir()).expect("canonical temp");
        let base = temp.join(format!("privr-macos-root-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(home.join("real").join("cache")).expect("create real cache");
        fs::create_dir_all(outside.join("Caches").join("pip")).expect("create outside");
        fs::write(outside.join("Caches").join("pip").join("keep.bin"), b"keep")
            .expect("write keep");
        symlink(&outside, home.join("Library")).expect("link Library");
        symlink(&outside, home.join("pip-link")).expect("link root");

        let via_ancestor = home.join("Library").join("Caches").join("pip");
        assert!(root_has_symlink_component_under(Some(&home), &via_ancestor));
        assert!(root_has_symlink_component_under(
            Some(&home),
            &home.join("pip-link")
        ));
        assert!(!root_has_symlink_component_under(
            Some(&home),
            &home.join("real").join("cache")
        ));
        // Outside home the whole path from / is checked.
        assert!(root_has_symlink_component_under(None, &via_ancestor));
        assert!(!root_has_symlink_component_under(None, &home.join("real")));
        assert!(root_has_symlink_component_under(
            Some(&home),
            Path::new("relative")
        ));
        assert!(outside.join("Caches").join("pip").join("keep.bin").exists());

        let _ = fs::remove_dir_all(&base);
    }

    fn unique_temp_base(label: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp = fs::canonicalize(std::env::temp_dir()).expect("canonical temp");
        let base = temp.join(format!(
            "privr-macos-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        base
    }

    #[test]
    fn file_filtered_rules_keep_subdirectories() {
        let base = unique_temp_base("purge-filtered-dirs");
        let root = base.join("codex");
        fs::create_dir_all(root.join(".tmp").join("session").join("empty")).expect("create tmp");
        fs::create_dir_all(root.join("cache")).expect("create cache");
        fs::write(root.join(".tmp").join("session").join("a.bin"), b"aa").expect("write");
        fs::write(root.join("cache").join("b.bin"), b"bbb").expect("write");

        let result = purge_path(
            &root,
            Some(codex_log_filter),
            Some(codex_recurse_filter),
            true,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (2, 5, 0, 0));
        assert!(!root.join(".tmp").join("session").join("a.bin").exists());
        assert!(!root.join("cache").join("b.bin").exists());
        assert!(root.join(".tmp").join("session").join("empty").is_dir());
        assert!(root.join("cache").is_dir());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hard_linked_files_reclaim_no_bytes() {
        let base = unique_temp_base("purge-hardlink");
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(&root).expect("create root");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("shared.bin"), b"shared").expect("write shared");
        fs::hard_link(outside.join("shared.bin"), root.join("linked.bin")).expect("hard link");
        fs::write(root.join("own.bin"), b"own").expect("write own");

        let result = purge_path(
            &root,
            None,
            None,
            true,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (2, 3, 0, 0), "only the sole-link file frees bytes");
        assert_eq!(
            fs::read(outside.join("shared.bin")).expect("read"),
            b"shared"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
