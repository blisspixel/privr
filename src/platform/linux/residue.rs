//! Linux residue inspection and purge adapter.
//!
//! Provides symlink-safe scanning and deletion of reviewed disposable caches
//! and temporary files across standard XDG locations. Symlinks are never
//! followed, and target root directories are strictly preserved.

use std::fs;
use std::path::{Path, PathBuf};

use crate::model::residue::{ResiduePreviewItem, ResiduePurgeItem, ResidueSpec, TrimStatus};

/// Internal target descriptor mapping a spec ID to filesystem locations and filters.
struct TargetPathRule {
    target_id: &'static str,
    path_display: &'static str,
    resolve_paths: fn() -> Vec<PathBuf>,
    root: UserRoot,
    file_filter: Option<fn(&Path, &str) -> bool>,
    recurse_filter: Option<fn(&Path) -> bool>,
}

enum UserRoot {
    Home,
    Cache,
    Config,
    Data,
    HomeOrConfig,
    HomeOrCache,
}

impl UserRoot {
    fn available(&self) -> bool {
        match self {
            Self::Home => home_dir().is_some(),
            Self::Cache => xdg_cache_home().is_some(),
            Self::Config => xdg_config_home().is_some(),
            Self::Data => xdg_data_home().is_some(),
            Self::HomeOrConfig => home_dir().is_some() || xdg_config_home().is_some(),
            Self::HomeOrCache => home_dir().is_some() || xdg_cache_home().is_some(),
        }
    }
}

const INVALID_ROOT: &str = "Cannot resolve target: no absolute user root is available";

use crate::platform::xdg::home_dir;

fn xdg_cache_home() -> Option<PathBuf> {
    crate::platform::xdg::user_root("XDG_CACHE_HOME", ".cache")
}

fn xdg_config_home() -> Option<PathBuf> {
    crate::platform::xdg::user_root("XDG_CONFIG_HOME", ".config")
}

fn xdg_data_home() -> Option<PathBuf> {
    crate::platform::xdg::user_root("XDG_DATA_HOME", ".local/share")
}

fn thumbnail_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(cache) = xdg_cache_home() {
        let thumb_root = cache.join("thumbnails");
        v.push(thumb_root.join("normal"));
        v.push(thumb_root.join("large"));
        v.push(thumb_root.join("x-large"));
        v.push(thumb_root.join("xx-large"));
        v.push(thumb_root.join("fail"));
    }
    v
}

fn mesa_shader_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(cache) = xdg_cache_home() {
        // Legacy Mesa directory, Mesa 24+ single-file fossilize DB, and RADV.
        v.push(cache.join("mesa_shader_cache"));
        v.push(cache.join("mesa_shader_cache_db"));
        v.push(cache.join("radv_builtin_shaders"));
    }
    v
}

fn recent_files_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(data) = xdg_data_home() {
        v.push(data.join("recently-used.xbel"));
    }
    v
}

fn powershell_history_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(data) = xdg_data_home() {
        v.push(
            data.join("powershell")
                .join("PSReadLine")
                .join("ConsoleHost_history.txt"),
        );
    }
    v
}

fn is_real_dir_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

use crate::platform::xdg::{has_symlink_ancestor_under, link_free_root};

/// Whether a resolved target root is reached through a symlink.
///
/// See [`link_free_root`]. If `~/.cache` or `~/.cache/pip` links to another
/// location, its contents are not the reviewed location and the root is
/// skipped. Relative roots and roots with `..` are always skipped.
#[cfg(test)]
fn root_has_symlink_component_under(home: Option<&Path>, path: &Path) -> bool {
    link_free_root(home, path).is_none()
}

/// Count files under every root that is not reached through a symlink, and
/// say whether any root was skipped for that reason.
fn scan_roots(
    home: Option<&Path>,
    paths: Vec<PathBuf>,
    filter: Option<fn(&Path, &str) -> bool>,
    recurse_filter: Option<fn(&Path) -> bool>,
) -> ((usize, u64), bool) {
    let mut totals: (usize, u64) = (0, 0);
    let mut linked = false;
    let mut seen_hardlinks = std::collections::HashSet::new();
    for p in paths {
        let Some(root) = link_free_root(home, &p) else {
            linked = true;
            continue;
        };
        let (c, b) = scan_path_under(
            &root,
            &root,
            filter,
            recurse_filter,
            true,
            MAX_DEPTH,
            &mut seen_hardlinks,
        );
        totals.0 += c;
        totals.1 = totals.1.saturating_add(b);
    }
    (totals, linked)
}

/// Purge every root that is not reached through a symlink, and say whether
/// any root was skipped for that reason.
fn purge_roots(
    home: Option<&Path>,
    paths: Vec<PathBuf>,
    filter: Option<fn(&Path, &str) -> bool>,
    recurse_filter: Option<fn(&Path) -> bool>,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> ((usize, u64, usize, usize), bool) {
    let mut totals = (0, 0, 0, 0);
    let mut linked = false;
    for p in paths {
        let Some(root) = link_free_root(home, &p) else {
            linked = true;
            continue;
        };
        let (rem, b, ret, den) =
            purge_path(&root, filter, recurse_filter, true, MAX_DEPTH, cancellation);
        totals.0 += rem;
        totals.1 += b;
        totals.2 += ret;
        totals.3 += den;
    }
    (totals, linked)
}

fn chromium_profile_cache_paths(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if is_symlink_path(user_data_dir) {
        v.push(user_data_dir.to_path_buf());
        return v;
    }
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
        if is_real_dir_no_symlink(&p) || is_symlink_path(&p) {
            v.push(p);
        }
    }

    if let Ok(entries) = fs::read_dir(user_data_dir) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if name == "Default" || name.starts_with("Profile ") || name == "Guest Profile" {
                if is_symlink_path(&entry_path) {
                    v.push(entry_path);
                } else if is_real_dir_no_symlink(&entry_path) {
                    for sub in [
                        "Cache",
                        "Code Cache",
                        "GPUCache",
                        "DawnCache",
                        "DawnGraphiteCache",
                        "DawnWebGPUCache",
                    ] {
                        let candidate = entry_path.join(sub);
                        if is_real_dir_no_symlink(&candidate) || is_symlink_path(&candidate) {
                            v.push(candidate);
                        }
                    }
                }
            }
        }
    }
    v
}

fn resolve_chromium_cache_under(cache: &Path, browser_dir: PathBuf) -> Vec<PathBuf> {
    if has_symlink_ancestor_under(cache, &browser_dir) {
        vec![browser_dir]
    } else {
        chromium_profile_cache_paths(&browser_dir)
    }
}

fn chrome_cache_paths() -> Vec<PathBuf> {
    let Some(cache) = xdg_cache_home() else {
        return Vec::new();
    };
    resolve_chromium_cache_under(&cache, cache.join("google-chrome"))
}

fn chromium_cache_paths() -> Vec<PathBuf> {
    let Some(cache) = xdg_cache_home() else {
        return Vec::new();
    };
    resolve_chromium_cache_under(&cache, cache.join("chromium"))
}

fn brave_cache_paths() -> Vec<PathBuf> {
    let Some(cache) = xdg_cache_home() else {
        return Vec::new();
    };
    resolve_chromium_cache_under(&cache, cache.join("BraveSoftware").join("Brave-Browser"))
}

fn edge_cache_paths() -> Vec<PathBuf> {
    let Some(cache) = xdg_cache_home() else {
        return Vec::new();
    };
    resolve_chromium_cache_under(&cache, cache.join("microsoft-edge"))
}

fn firefox_cache_paths_under(cache: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let ff_dir = cache.join("mozilla").join("firefox");
    if has_symlink_ancestor_under(cache, &ff_dir) {
        v.push(ff_dir);
        return v;
    }
    if is_real_dir_no_symlink(&ff_dir)
        && let Ok(entries) = fs::read_dir(&ff_dir)
    {
        for entry in entries.flatten() {
            let profile_dir = entry.path();
            if is_symlink_path(&profile_dir) {
                v.push(profile_dir);
            } else if is_real_dir_no_symlink(&profile_dir) {
                let cache2 = profile_dir.join("cache2");
                if is_real_dir_no_symlink(&cache2) || is_symlink_path(&cache2) {
                    v.push(cache2);
                }
            }
        }
    }
    v
}

fn firefox_cache_paths() -> Vec<PathBuf> {
    let Some(cache) = xdg_cache_home() else {
        return Vec::new();
    };
    firefox_cache_paths_under(&cache)
}

fn claude_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        let claude_home = home.join(".claude");
        if is_symlink_path(&claude_home) {
            v.push(claude_home);
        } else if is_real_dir_no_symlink(&claude_home) {
            v.push(claude_home.join("cache"));
            v.push(claude_home.join("paste-cache"));
            v.push(claude_home.join("shell-snapshots"));
        }
    }
    if let Some(cfg) = xdg_config_home() {
        let claude_cfg = cfg.join("Claude");
        if is_symlink_path(&claude_cfg) {
            v.push(claude_cfg);
        } else if is_real_dir_no_symlink(&claude_cfg) {
            v.push(claude_cfg.join("Cache"));
            v.push(claude_cfg.join("Code Cache"));
            v.push(claude_cfg.join("GPUCache"));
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
        let is_disposable = matches!(
            s.as_ref(),
            ".tmp" | "cache" | "ambient-suggestions" | "logs" | "Cache" | "Code Cache" | "GPUCache"
        );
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
    if matches!(
        name.as_ref(),
        ".tmp" | "cache" | "ambient-suggestions" | "logs" | "Cache" | "Code Cache" | "GPUCache"
    ) {
        return true;
    }
    is_in_disposable_codex_dir(path)
}

fn codex_log_filter(parent: &Path, name: &str) -> bool {
    if is_in_disposable_codex_dir(parent) {
        return true;
    }
    name.starts_with("sandbox.") && name.ends_with(".log")
}

fn codex_desktop_cache_paths_under(cache: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let codex_cache = cache.join("Codex");
    if has_symlink_ancestor_under(cache, &codex_cache) {
        v.push(codex_cache);
        return v;
    }
    if !is_real_dir_no_symlink(&codex_cache) {
        return v;
    }
    let default_dir = codex_cache.join("Default");
    if is_symlink_path(&default_dir) {
        v.push(default_dir);
    } else if is_real_dir_no_symlink(&default_dir) {
        v.push(default_dir.clone());
        let partitions = default_dir.join("Partitions");
        if is_symlink_path(&partitions) {
            v.push(partitions);
        } else if is_real_dir_no_symlink(&partitions)
            && let Ok(entries) = fs::read_dir(&partitions)
        {
            for entry in entries.flatten() {
                let part_path = entry.path();
                if is_symlink_path(&part_path) || is_real_dir_no_symlink(&part_path) {
                    v.push(part_path);
                }
            }
        }
    }
    v
}

fn codex_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = home_dir() {
        let codex_home = home.join(".codex");
        if is_real_dir_no_symlink(&codex_home) || is_symlink_path(&codex_home) {
            v.push(codex_home);
        }
    }
    if let Some(cache) = xdg_cache_home() {
        v.extend(codex_desktop_cache_paths_under(&cache));
    }
    v
}

fn vscode_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(cfg) = xdg_config_home() {
        let code_dir = cfg.join("Code");
        if is_symlink_path(&code_dir) {
            v.push(code_dir);
        } else if is_real_dir_no_symlink(&code_dir) {
            v.push(code_dir.join("Cache"));
            v.push(code_dir.join("CachedData"));
            v.push(code_dir.join("CachedExtensionVSIXs"));
            v.push(code_dir.join("Code Cache"));
            v.push(code_dir.join("GPUCache"));
        }
    }
    v
}

fn discord_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(cfg) = xdg_config_home() {
        let discord_dir = cfg.join("discord");
        if is_symlink_path(&discord_dir) {
            v.push(discord_dir);
        } else if is_real_dir_no_symlink(&discord_dir) {
            v.push(discord_dir.join("Cache"));
            v.push(discord_dir.join("Code Cache"));
            v.push(discord_dir.join("GPUCache"));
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
    if let Some(cache) = xdg_cache_home() {
        v.push(cache.join("pip"));
    }
    v
}

fn go_cache_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(cache) = xdg_cache_home() {
        v.push(cache.join("go-build"));
    }
    v
}

/// Traversal depth for cleanup. Symlinks are never followed, so depth only
/// bounds genuinely nested trees such as package caches.
const MAX_DEPTH: usize = 64;

static TARGET_RULES: &[TargetPathRule] = &[
    TargetPathRule {
        target_id: "linux.residue.thumbnails",
        path_display: "$XDG_CACHE_HOME/thumbnails/*",
        resolve_paths: thumbnail_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "linux.residue.mesa-shader",
        path_display: "$XDG_CACHE_HOME/mesa_shader_cache",
        resolve_paths: mesa_shader_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "linux.residue.recent-files",
        path_display: "$XDG_DATA_HOME/recently-used.xbel",
        resolve_paths: recent_files_paths,
        root: UserRoot::Data,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "linux.residue.powershell-history",
        path_display: "$XDG_DATA_HOME/powershell/PSReadLine/ConsoleHost_history.txt",
        resolve_paths: powershell_history_paths,
        root: UserRoot::Data,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.firefox-cache",
        path_display: "$XDG_CACHE_HOME/mozilla/firefox/*/cache2",
        resolve_paths: firefox_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.chrome-cache",
        path_display: "$XDG_CACHE_HOME/google-chrome/*/Cache",
        resolve_paths: chrome_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.chromium-cache",
        path_display: "$XDG_CACHE_HOME/chromium/*/Cache",
        resolve_paths: chromium_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.brave-cache",
        path_display: "$XDG_CACHE_HOME/BraveSoftware/Brave-Browser/*/Cache",
        resolve_paths: brave_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "browser.residue.edge-cache",
        path_display: "$XDG_CACHE_HOME/microsoft-edge/*/Cache",
        resolve_paths: edge_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.claude",
        path_display: "~/.claude/cache and $XDG_CONFIG_HOME/Claude/Cache",
        resolve_paths: claude_cache_paths,
        root: UserRoot::HomeOrConfig,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "ai.residue.codex",
        path_display: "~/.codex/.tmp, cache, logs and $XDG_CACHE_HOME/Codex",
        resolve_paths: codex_cache_paths,
        root: UserRoot::HomeOrCache,
        file_filter: Some(codex_log_filter),
        recurse_filter: Some(codex_recurse_filter),
    },
    TargetPathRule {
        target_id: "editor.residue.vscode",
        path_display: "$XDG_CONFIG_HOME/Code/Cache and CachedData",
        resolve_paths: vscode_cache_paths,
        root: UserRoot::Config,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "app.residue.discord",
        path_display: "$XDG_CONFIG_HOME/discord/Cache",
        resolve_paths: discord_cache_paths,
        root: UserRoot::Config,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.cargo-cache",
        path_display: "~/.cargo/registry/cache",
        resolve_paths: cargo_cache_paths,
        root: UserRoot::Home,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.npm-cache",
        path_display: "~/.npm/_cacache",
        resolve_paths: npm_cache_paths,
        root: UserRoot::Home,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.pip-cache",
        path_display: "$XDG_CACHE_HOME/pip",
        resolve_paths: pip_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
    TargetPathRule {
        target_id: "dev.residue.go-cache",
        path_display: "$XDG_CACHE_HOME/go-build",
        resolve_paths: go_cache_paths,
        root: UserRoot::Cache,
        file_filter: None,
        recurse_filter: None,
    },
];

fn find_rule(id: &str) -> Option<&'static TargetPathRule> {
    TARGET_RULES.iter().find(|r| r.target_id == id)
}

pub(crate) fn validate_target_root(spec: &ResidueSpec) -> Result<(), &'static str> {
    match find_rule(&spec.id) {
        Some(rule) if rule.root.available() => Ok(()),
        Some(_) => Err(INVALID_ROOT),
        None => Err("No adapter rule configured for target"),
    }
}

#[cfg(test)]
fn scan_path(
    path: &Path,
    filter: Option<fn(&Path, &str) -> bool>,
    recurse_filter: Option<fn(&Path) -> bool>,
    is_root_dir: bool,
    max_depth: usize,
) -> (usize, u64) {
    let mut seen_hardlinks = std::collections::HashSet::new();
    scan_path_under(
        path,
        path,
        filter,
        recurse_filter,
        is_root_dir,
        max_depth,
        &mut seen_hardlinks,
    )
}

fn counted_file_bytes(
    meta: &fs::Metadata,
    seen_hardlinks: &mut std::collections::HashSet<(u64, u64)>,
) -> u64 {
    use std::os::unix::fs::MetadataExt;
    if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
        0
    } else {
        meta.len()
    }
}

fn scan_path_under(
    target_root: &Path,
    path: &Path,
    filter: Option<fn(&Path, &str) -> bool>,
    recurse_filter: Option<fn(&Path) -> bool>,
    _is_root_dir: bool,
    max_depth: usize,
    seen_hardlinks: &mut std::collections::HashSet<(u64, u64)>,
) -> (usize, u64) {
    if max_depth == 0 {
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
            if !f(rel_parent, name) {
                return (0, 0);
            }
        }
        return (1, counted_file_bytes(&meta, seen_hardlinks));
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
                    if !f(rel_dir, name_str) {
                        continue;
                    }
                }
                count += 1;
                bytes = bytes.saturating_add(counted_file_bytes(&entry_meta, seen_hardlinks));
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
                        seen_hardlinks,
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
    filter: Option<fn(&Path, &str) -> bool>,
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
    filter: Option<fn(&Path, &str) -> bool>,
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
            if !f(rel_parent, name) {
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
///
/// A symlink (`ELOOP`) or a non-directory (`ENOTDIR`) in place of the
/// directory is skipped like any other link, and a vanished entry is ignored.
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

/// Purge the contents of a pinned directory.
///
/// `rel_dir` is the directory relative to the target root, as the filters
/// expect. Entries are classified with `fstatat(AT_SYMLINK_NOFOLLOW)` and
/// removed with `unlinkat` relative to `dir`, so a component swapped for a
/// symlink cannot redirect deletion outside the tree. Emptied subdirectories
/// are removed only when the rule has no file filter, matching the preview.
fn purge_pinned_dir(
    mut dir: nix::dir::Dir,
    rel_dir: &Path,
    filter: Option<fn(&Path, &str) -> bool>,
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

    // Collect names first so the directory stream borrow ends before the
    // descriptor is used for the *at calls below.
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
                && !f(rel_dir, os_name.to_str().unwrap_or(""))
            {
                continue;
            }
            // A file with other hard links frees no space when this link goes.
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
    if let Some(rule) = rule
        && !rule.root.available()
    {
        return ResiduePreviewItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            path_display: rule.path_display.to_owned(),
            file_count: 0,
            size_bytes: 0,
            selected: false,
            retained_reason: Some(INVALID_ROOT.to_owned()),
            requires_risk_ack: spec.requires_risk_ack,
            requires_elevation: spec.requires_elevation,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        };
    }
    let mut linked = false;
    let (path_display, file_count, size_bytes) = match rule {
        Some(r) => {
            let ((total_count, total_bytes), skipped) = scan_roots(
                home_dir().as_deref(),
                (r.resolve_paths)(),
                r.file_filter,
                r.recurse_filter,
            );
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

/// Executes the purge operation for a single target spec.
pub fn purge_target(
    spec: &ResidueSpec,
    cancellation: &crate::platform::cancellation::Cancellation,
) -> ResiduePurgeItem {
    let rule = find_rule(&spec.id);
    match rule {
        Some(r) if !r.root.available() => ResiduePurgeItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            files_removed: 0,
            bytes_reclaimed: 0,
            files_retained: 0,
            files_denied: 0,
            error: Some(INVALID_ROOT.to_owned()),
            skipped_reason: None,
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        },
        Some(r) => {
            let ((total_removed, total_bytes, total_retained, total_denied), linked) = purge_roots(
                home_dir().as_deref(),
                (r.resolve_paths)(),
                r.file_filter,
                r.recurse_filter,
                cancellation,
            );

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

// A successful fstrim dry run skips the discard ioctl. Require independent
// block queue evidence before offering a request. Do not infer an SSD model.
fn queue_allows_discard(rotational: &str, limit: &str) -> bool {
    rotational.trim() == "0" && limit.trim().parse::<u64>().is_ok_and(|n| n > 0)
}

const MAX_MOUNTINFO_BYTES: usize = 1024 * 1024;

/// Parse the active root mount's `(fstype, source)` from `/proc/self/mountinfo`.
///
/// Only accepts plain `/dev/...` block-device paths without traversal or escape
/// sequences; virtual filesystems or unusual mount sources fail closed.
fn root_mount_from_mountinfo(content: &str) -> Option<(String, String)> {
    let mut active = None;
    for line in content.lines() {
        let (left, right) = line.split_once(" - ")?;
        let mut left_fields = left.split_ascii_whitespace();
        let mount_point = left_fields.nth(4)?;
        if mount_point != "/" {
            continue;
        }
        let mut right_fields = right.split_ascii_whitespace();
        let fstype = right_fields.next()?;
        let source = right_fields.next()?;
        if !source.starts_with("/dev/") || source.contains("..") || source.contains('\\') {
            active = None;
            continue;
        }
        active = Some((fstype.to_owned(), source.to_owned()));
    }
    active
}

fn block_path_allows_discard(block_path: &Path, sys_devices_root: &Path) -> std::io::Result<bool> {
    let mut block = fs::canonicalize(block_path)?;
    if !block.starts_with(sys_devices_root) {
        return Ok(false);
    }
    if block.join("partition").try_exists()? {
        block.pop();
    }
    let queue = block.join("queue");
    Ok(queue_allows_discard(
        &fs::read_to_string(queue.join("rotational"))?,
        &fs::read_to_string(queue.join("discard_max_bytes"))?,
    ))
}

fn btrfs_devices_for_block(
    sys_btrfs_root: &Path,
    sys_devices_root: &Path,
    target_block: &Path,
) -> std::io::Result<Option<Vec<PathBuf>>> {
    for entry in fs::read_dir(sys_btrfs_root)? {
        let devices_dir = entry?.path().join("devices");
        if !devices_dir.is_dir() {
            continue;
        }
        let mut resolved = Vec::new();
        let mut matched = false;
        let mut valid = true;
        for dev_entry in fs::read_dir(&devices_dir)? {
            let Ok(canonical) = fs::canonicalize(dev_entry?.path()) else {
                valid = false;
                break;
            };
            if !canonical.starts_with(sys_devices_root) {
                valid = false;
                break;
            }
            if canonical == target_block {
                matched = true;
            }
            resolved.push(canonical);
        }
        if matched {
            if !valid || resolved.is_empty() {
                return Ok(None);
            }
            return Ok(Some(resolved));
        }
    }
    Ok(None)
}

fn read_bounded_mountinfo() -> std::io::Result<String> {
    use std::io::Read;
    let file = fs::File::open("/proc/self/mountinfo")?;
    let mut bytes = Vec::new();
    file.take(MAX_MOUNTINFO_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MOUNTINFO_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mountinfo exceeds size limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 mountinfo"))
}

fn root_discard_capable() -> std::io::Result<bool> {
    use nix::sys::stat::{major, minor};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let sys_devices = Path::new("/sys/devices");
    let dev = fs::metadata("/")?.dev();
    let maj = major(dev);
    let min = minor(dev);
    if maj != 0 {
        return block_path_allows_discard(
            Path::new(&format!("/sys/dev/block/{maj}:{min}")),
            sys_devices,
        );
    }

    // Anonymous st_dev (major 0), such as Btrfs (including Btrfs over dm-crypt).
    // Resolve the active root mount from mountinfo and verify every backing
    // device in the Btrfs volume before reporting discard capability.
    let mountinfo = read_bounded_mountinfo()?;
    let Some((fstype, source)) = root_mount_from_mountinfo(&mountinfo) else {
        return Ok(false);
    };
    if fstype != "btrfs" {
        return Ok(false);
    }
    let source_meta = fs::metadata(&source)?;
    if !source_meta.file_type().is_block_device() {
        return Ok(false);
    }
    let rdev = source_meta.rdev();
    let target_block = fs::canonicalize(format!("/sys/dev/block/{}:{}", major(rdev), minor(rdev)))?;
    if !target_block.starts_with(sys_devices) {
        return Ok(false);
    }
    let Some(devices) =
        btrfs_devices_for_block(Path::new("/sys/fs/btrfs"), sys_devices, &target_block)?
    else {
        return Ok(false);
    };
    for device in devices {
        if !block_path_allows_discard(&device, sys_devices)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn fstrim(dry_run: bool) -> bool {
    use std::process::{Command, Stdio};
    let Some(tool) = ["/usr/sbin/fstrim", "/sbin/fstrim", "/usr/bin/fstrim"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
    else {
        return false;
    };
    let mut cmd = Command::new(tool);
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.arg("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub fn check_volume_trim_support() -> TrimStatus {
    let capable = root_discard_capable().unwrap_or(false);
    let supported = capable && fstrim(true);
    TrimStatus {
        volume: "/".to_owned(),
        media_type: if capable { "Non-rotational" } else { "Unknown" }.to_owned(),
        supported,
        executed: false,
        message: if supported {
            "The root device advertises discard. The filesystem may still refuse a TRIM request."
        } else {
            "Root device or fstrim eligibility unverified. Skipping TRIM."
        }
        .to_owned(),
    }
}

pub fn execute_volume_trim() -> TrimStatus {
    let mut status = check_volume_trim_support();
    if status.supported {
        status.executed = fstrim(false);
        status.message = if status.executed {
            "fstrim completed on /. Data erasure cannot be verified."
        } else {
            "fstrim failed on /. Check filesystem support and permissions."
        }
        .to_owned();
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_needs_nonrotational_media_and_a_positive_kernel_limit() {
        assert!(queue_allows_discard("0\n", "4096\n"));
        for (media, limit) in [
            ("1", "4096"),
            ("0", "0"),
            ("", "4096"),
            ("0", "-1"),
            ("0", "?"),
        ] {
            assert!(!queue_allows_discard(media, limit));
        }
    }

    #[test]
    fn mountinfo_parser_resolves_active_btrfs_root_and_rejects_virtual_sources() {
        let sample = "\
31 37 0:29 / /proc rw,nosuid - proc proc rw
37 2 0:34 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw,ssd,discard=async
215 37 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw
";
        assert_eq!(
            root_mount_from_mountinfo(sample),
            Some(("btrfs".to_owned(), "/dev/mapper/root".to_owned()))
        );

        let stacked = "\
1 0 0:1 / / rw - tmpfs tmpfs rw
2 1 0:34 /@ / rw - btrfs /dev/nvme0n1p2 rw
";
        assert_eq!(
            root_mount_from_mountinfo(stacked),
            Some(("btrfs".to_owned(), "/dev/nvme0n1p2".to_owned()))
        );

        let virtual_root = "1 0 0:1 / / rw - overlay overlay rw\n";
        assert_eq!(root_mount_from_mountinfo(virtual_root), None);

        let traversal = "1 0 0:1 / / rw - btrfs /dev/../etc/passwd rw\n";
        assert_eq!(root_mount_from_mountinfo(traversal), None);
    }

    #[test]
    fn btrfs_discard_requires_every_backing_device_to_allow_discard() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "privr-btrfs-discard-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test dir");
        let sys_root = fs::canonicalize(&base).expect("canonical test dir");
        let sys_devices = sys_root.join("devices");
        let dm0 = sys_devices.join("virtual/block/dm-0");
        let sda = sys_devices.join("pci0/sda");
        let sda1 = sda.join("sda1");
        fs::create_dir_all(dm0.join("queue")).unwrap();
        fs::write(dm0.join("queue/rotational"), "0\n").unwrap();
        fs::write(dm0.join("queue/discard_max_bytes"), "2199023255040\n").unwrap();
        fs::create_dir_all(sda.join("queue")).unwrap();
        fs::create_dir_all(&sda1).unwrap();
        fs::write(sda1.join("partition"), "1\n").unwrap();
        fs::write(sda.join("queue/rotational"), "1\n").unwrap();
        fs::write(sda.join("queue/discard_max_bytes"), "0\n").unwrap();

        let sys_btrfs = sys_root.join("fs/btrfs");
        let devices_dir = sys_btrfs.join("1111-2222/devices");
        fs::create_dir_all(&devices_dir).unwrap();
        symlink(&dm0, devices_dir.join("dm-0")).unwrap();

        // Single non-rotational discard-capable device succeeds.
        let found = btrfs_devices_for_block(&sys_btrfs, &sys_devices, &dm0)
            .unwrap()
            .expect("matched btrfs volume");
        assert_eq!(found.len(), 1);
        assert!(
            found
                .iter()
                .all(|d| block_path_allows_discard(d, &sys_devices).unwrap())
        );

        // Adding a rotational backing device to the same Btrfs volume fails closed.
        symlink(&sda1, devices_dir.join("sda1")).unwrap();
        let found_mixed = btrfs_devices_for_block(&sys_btrfs, &sys_devices, &dm0)
            .unwrap()
            .expect("matched mixed btrfs volume");
        assert_eq!(found_mixed.len(), 2);
        assert!(
            !found_mixed
                .iter()
                .all(|d| block_path_allows_discard(d, &sys_devices).unwrap())
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn linux_rules_have_valid_path_display() {
        for rule in TARGET_RULES {
            assert!(!rule.target_id.is_empty());
            assert!(!rule.path_display.is_empty());
        }
    }

    #[test]
    fn codex_disposable_filtering_and_recursion_linux() {
        let codex_root = Path::new("/home/user/.codex");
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
    fn scan_and_purge_codex_preserves_configs_and_skills_linux() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "privr-codex-linux-test-{}-{nanos}-{seq}",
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
    fn chromium_profile_cache_resolver_linux() {
        let temp =
            std::env::temp_dir().join(format!("privr-chrometest-linux-{}", std::process::id()));
        let default_profile = temp.join("Default");
        let profile_1 = temp.join("Profile 1");
        let other_dir = temp.join("System Profile");
        let _ = fs::create_dir_all(default_profile.join("Cache"));
        let _ = fs::create_dir_all(profile_1.join("Code Cache"));
        let _ = fs::create_dir_all(temp.join("ShaderCache"));
        let _ = fs::create_dir_all(other_dir);

        let paths = chromium_profile_cache_paths(&temp);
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
    fn symlinked_browser_cache_roots_are_reported_and_never_followed() {
        use std::os::unix::fs::symlink;

        let base = unique_temp_base("browser-links");
        let home = base.join("home");
        let cache = home.join(".cache");
        let outside = base.join("outside");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(outside.join("Default/Cache")).unwrap();
        fs::write(outside.join("Default/Cache/keep.bin"), b"keep").unwrap();

        // Symlinked browser root (~/.cache/google-chrome -> outside).
        let chrome_link = cache.join("google-chrome");
        symlink(&outside, &chrome_link).unwrap();
        let chrome_paths = resolve_chromium_cache_under(&cache, chrome_link);
        assert_eq!(
            scan_roots(Some(&home), chrome_paths, None, None),
            ((0, 0), true)
        );

        // Symlinked Firefox profile cache2 directory.
        let ff_profile = cache.join("mozilla/firefox/default.profile");
        fs::create_dir_all(&ff_profile).unwrap();
        symlink(outside.join("Default/Cache"), ff_profile.join("cache2")).unwrap();
        let ff_paths = firefox_cache_paths_under(&cache);
        assert_eq!(
            scan_roots(Some(&home), ff_paths.clone(), None, None),
            ((0, 0), true)
        );
        let ((removed, _, _, _), linked) = purge_roots(
            Some(&home),
            ff_paths,
            None,
            None,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(removed, 0);
        assert!(linked);
        assert!(outside.join("Default/Cache/keep.bin").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn codex_desktop_cache_cleans_only_web_caches_and_preserves_other_files() {
        let base = unique_temp_base("codex-desktop");
        let home = base.join("home");
        let cache = home.join(".cache");
        let default = cache.join("Codex/Default");
        let partition = default.join("Partitions/codex-browser-app");

        fs::create_dir_all(default.join("Cache/Cache_Data")).unwrap();
        fs::create_dir_all(default.join("Code Cache/js")).unwrap();
        fs::create_dir_all(partition.join("Cache/Cache_Data")).unwrap();
        fs::create_dir_all(default.join("OtherState")).unwrap();

        fs::write(default.join("Cache/Cache_Data/f_0001"), b"12345").unwrap();
        fs::write(default.join("Code Cache/js/chunk.bin"), b"6789").unwrap();
        fs::write(partition.join("Cache/Cache_Data/p_0001"), b"abc").unwrap();
        fs::write(default.join("OtherState/keep.db"), b"keep").unwrap();
        fs::write(partition.join("Cookies"), b"keep-cookie").unwrap();

        let paths = codex_desktop_cache_paths_under(&cache);
        let ((count, bytes), linked) = scan_roots(
            Some(&home),
            paths.clone(),
            Some(codex_log_filter),
            Some(codex_recurse_filter),
        );
        assert_eq!((count, bytes, linked), (3, 12, false));

        let ((removed, rem_bytes, retained, denied), linked) = purge_roots(
            Some(&home),
            paths,
            Some(codex_log_filter),
            Some(codex_recurse_filter),
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(
            (removed, rem_bytes, retained, denied, linked),
            (3, 12, 0, 0, false)
        );
        assert!(!default.join("Cache/Cache_Data/f_0001").exists());
        assert!(!default.join("Code Cache/js/chunk.bin").exists());
        assert!(!partition.join("Cache/Cache_Data/p_0001").exists());
        assert!(default.join("OtherState/keep.db").exists());
        assert!(partition.join("Cookies").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn preview_counts_hardlinked_cache_inode_bytes_once_matching_purge() {
        let base = unique_temp_base("hardlink-bytes");
        let home = base.join("home");
        let root = home.join(".cache/pip");
        fs::create_dir_all(&root).unwrap();
        let first = root.join("blob-a.whl");
        let second = root.join("blob-b.whl");
        fs::write(&first, b"0123456789").unwrap();
        fs::hard_link(&first, &second).unwrap();

        let ((count, bytes), linked) = scan_roots(Some(&home), vec![root.clone()], None, None);
        assert_eq!((count, bytes, linked), (2, 10, false));

        let ((removed, rem_bytes, retained, denied), linked) = purge_roots(
            Some(&home),
            vec![root],
            None,
            None,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(
            (removed, rem_bytes, retained, denied, linked),
            (2, 10, 0, 0, false)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cleanup_roots_reached_through_a_symlink_are_skipped_for_preview_and_purge() {
        use std::os::unix::fs::symlink;
        let temp = fs::canonicalize(std::env::temp_dir()).expect("canonical temp");
        let base = temp.join(format!("privr-linux-root-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let outside = base.join("outside");

        // Outside data that must never be counted or removed.
        fs::create_dir_all(outside.join("pip")).expect("create outside pip");
        fs::create_dir_all(outside.join("_cacache")).expect("create outside npm");
        fs::write(outside.join("pip").join("keep.bin"), b"keep").expect("write keep");
        fs::write(outside.join("_cacache").join("keep.bin"), b"keep").expect("write keep");
        fs::write(outside.join("secret.txt"), b"keep").expect("write secret");

        // A real cache root whose tree contains links to the outside data.
        let real = home.join(".cargo").join("registry").join("cache");
        fs::create_dir_all(real.join("nested")).expect("create real root");
        fs::write(real.join("crate.bin"), b"cache").expect("write cache");
        fs::write(real.join("nested").join("more.bin"), b"cache").expect("write cache");
        symlink(outside.join("secret.txt"), real.join("link-file")).expect("link file");
        symlink(&outside, real.join("nested").join("link-dir")).expect("link dir");

        // An ancestor link (~/.cache -> outside) and a root link
        // (~/.npm/_cacache -> outside/_cacache).
        symlink(&outside, home.join(".cache")).expect("link .cache");
        fs::create_dir_all(home.join(".npm")).expect("create .npm");
        symlink(outside.join("_cacache"), home.join(".npm").join("_cacache"))
            .expect("link _cacache");
        let via_ancestor = home.join(".cache").join("pip");
        let via_root = home.join(".npm").join("_cacache");

        assert!(root_has_symlink_component_under(Some(&home), &via_ancestor));
        assert!(root_has_symlink_component_under(Some(&home), &via_root));
        assert!(!root_has_symlink_component_under(Some(&home), &real));
        assert!(root_has_symlink_component_under(None, &via_ancestor));
        assert!(!root_has_symlink_component_under(None, &real));
        assert!(root_has_symlink_component_under(
            Some(&home),
            Path::new("relative")
        ));
        assert!(root_has_symlink_component_under(
            Some(&home),
            &home.join("x").join("..").join(".cargo")
        ));

        let roots = || vec![via_ancestor.clone(), via_root.clone(), real.clone()];
        assert_eq!(
            scan_roots(Some(&home), roots(), None, None),
            ((2, 10), true)
        );
        assert_eq!(
            scan_roots(Some(&home), vec![real.clone()], None, None),
            ((2, 10), false)
        );
        let ((removed, bytes, retained, denied), linked) = purge_roots(
            Some(&home),
            roots(),
            None,
            None,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!((removed, bytes, retained, denied), (2, 10, 0, 0));
        assert!(linked, "the skipped linked roots are reported");
        assert!(!real.join("crate.bin").exists());
        assert!(!real.join("nested").join("more.bin").exists());
        assert!(real.is_dir(), "target root is preserved");
        // Links inside the tree are neither followed nor their targets removed.
        assert!(outside.join("pip").join("keep.bin").exists());
        assert!(outside.join("_cacache").join("keep.bin").exists());
        assert!(outside.join("secret.txt").exists());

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
            "privr-linux-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        base
    }

    #[test]
    fn purge_never_follows_a_symlinked_subdirectory() {
        use std::os::unix::fs::symlink;
        let base = unique_temp_base("purge-link-dir");
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(outside.join("deep")).expect("create outside");
        fs::write(outside.join("keep.bin"), b"keep").expect("write keep");
        fs::write(outside.join("deep").join("keep.bin"), b"keep").expect("write keep");
        fs::create_dir_all(root.join("sub")).expect("create root");
        fs::write(root.join("sub").join("cache.bin"), b"cache").expect("write cache");
        symlink(&outside, root.join("linked")).expect("link dir");
        symlink(&outside, root.join("sub").join("linked")).expect("link nested dir");

        let result = purge_path(
            &root,
            None,
            None,
            true,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (1, 5, 0, 0));
        assert!(outside.join("keep.bin").exists());
        assert!(outside.join("deep").join("keep.bin").exists());
        // The links themselves are left alone, which keeps their parent.
        assert!(
            fs::symlink_metadata(root.join("linked"))
                .expect("link kept")
                .file_type()
                .is_symlink()
        );
        assert!(!root.join("sub").join("cache.bin").exists());
        assert!(root.is_dir(), "target root is preserved");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_directory_replaced_by_a_symlink_cannot_redirect_deletion() {
        use std::os::unix::fs::symlink;
        let base = unique_temp_base("purge-swap");
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(outside.join("nested")).expect("create outside");
        fs::write(outside.join("victim.bin"), b"victim").expect("write victim");
        fs::write(outside.join("nested").join("victim.bin"), b"victim").expect("write victim");
        fs::create_dir_all(&root).expect("create root");

        // Where a cache directory is expected, a symlink now points outside.
        symlink(&outside, root.join("Cache")).expect("swap dir for link");
        let flags = pinned_dir_flags();
        let pinned =
            nix::dir::Dir::open(&root, flags, nix::sys::stat::Mode::empty()).expect("open root");
        // Opening the swapped component through the pinned parent refuses the link.
        let child = nix::dir::Dir::openat(&pinned, "Cache", flags, nix::sys::stat::Mode::empty());
        // Linux reports ENOTDIR for O_DIRECTORY | O_NOFOLLOW on a link;
        // other kernels report ELOOP. Both are skipped, never followed.
        let error = child.expect_err("the link is refused");
        assert!(matches!(
            error,
            nix::errno::Errno::ELOOP | nix::errno::Errno::ENOTDIR
        ));
        assert_eq!(
            open_error_counts(error),
            (0, 0, 0, 0),
            "a swapped link is skipped, never counted as removed"
        );
        let result = purge_pinned_dir(
            pinned,
            Path::new(""),
            None,
            None,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (0, 0, 0, 0));

        // A root that was swapped for a link after resolution is refused too.
        let swapped_root = base.join("swapped-root");
        symlink(&outside, &swapped_root).expect("link root");
        assert!(matches!(
            nix::dir::Dir::open(&swapped_root, flags, nix::sys::stat::Mode::empty()).err(),
            Some(nix::errno::Errno::ELOOP | nix::errno::Errno::ENOTDIR)
        ));
        assert_eq!(
            purge_path(
                &swapped_root,
                None,
                None,
                true,
                MAX_DEPTH,
                &crate::platform::cancellation::Cancellation::default(),
            ),
            (0, 0, 0, 0)
        );

        assert!(outside.join("victim.bin").exists());
        assert!(outside.join("nested").join("victim.bin").exists());
        let _ = fs::remove_dir_all(&base);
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
        // The preview names files only, so no directory is removed.
        assert!(root.join(".tmp").join("session").join("empty").is_dir());
        assert!(root.join(".tmp").join("session").is_dir());
        assert!(root.join("cache").is_dir());

        // Unfiltered rules still remove emptied subdirectories.
        let plain = base.join("plain");
        fs::create_dir_all(plain.join("a").join("b")).expect("create plain");
        fs::write(plain.join("a").join("b").join("c.bin"), b"c").expect("write");
        let result = purge_path(
            &plain,
            None,
            None,
            true,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (1, 1, 0, 0));
        assert!(!plain.join("a").exists());
        assert!(plain.is_dir(), "target root is preserved");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn subdirectories_past_the_depth_limit_are_retained() {
        let base = unique_temp_base("purge-depth");
        let root = base.join("root");
        fs::create_dir_all(root.join("a").join("b")).expect("create tree");
        fs::write(root.join("top.bin"), b"t").expect("write");
        fs::write(root.join("a").join("b").join("deep.bin"), b"d").expect("write");

        let result = purge_path(
            &root,
            None,
            None,
            true,
            2,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (1, 1, 1, 0));
        assert!(root.join("a").join("b").join("deep.bin").exists());
        assert!(
            root.join("a").is_dir(),
            "a parent with retained content stays"
        );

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
        assert!(!root.join("linked.bin").exists());
        assert_eq!(
            fs::read(outside.join("shared.bin")).expect("read"),
            b"shared"
        );

        // A hard-linked file root is removed but frees nothing either.
        fs::hard_link(outside.join("shared.bin"), base.join("file-root.bin")).expect("link");
        let result = purge_path(
            &base.join("file-root.bin"),
            None,
            None,
            true,
            MAX_DEPTH,
            &crate::platform::cancellation::Cancellation::default(),
        );
        assert_eq!(result, (1, 0, 0, 0));
        assert!(outside.join("shared.bin").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
