//! Bounded metadata-only inventory outside the cleanup catalog. The one content
//! read checks the standard cache tag prefix. No tools or manifests are executed.
use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::Inspection;
use crate::model::inventory::{Inventory, Location, State};

pub(crate) mod scratch;

type Check<T> = Result<T, State>;
const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
const MAX_ENTRIES: u64 = 250_000;
const MAX_DEPTH: usize = 48;

fn reason(err: io::Error) -> State {
    match err.kind() {
        io::ErrorKind::NotFound => State::Missing,
        io::ErrorKind::PermissionDenied => State::Denied,
        _ => State::Unknown,
    }
}

fn metadata(p: &Path) -> Check<Metadata> {
    let m = fs::symlink_metadata(p).map_err(reason)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(State::Linked);
        }
    }
    if m.is_symlink() {
        return Err(State::Linked);
    }
    Ok(m)
}

fn directory(p: &Path) -> Check<()> {
    if !p.is_absolute() {
        return Err(State::Unknown);
    }
    let mut at = PathBuf::new();
    for part in p.components() {
        if matches!(part, Component::ParentDir) {
            return Err(State::Unknown);
        }
        #[cfg(windows)]
        if let Component::Prefix(prefix) = part {
            use std::path::Prefix;
            if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                return Err(State::Unknown);
            }
        }
        at.push(part);
        if matches!(part, Component::Normal(_)) && !metadata(&at)?.is_dir() {
            return Err(State::Unknown);
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Count {
    #[cfg(unix)]
    linked: std::collections::HashSet<(u64, u64)>,
    visited: u64,
    files: u64,
    bytes: u64,
}

impl Count {
    fn visit(&mut self) -> Check<()> {
        self.visited += 1;
        if self.visited > MAX_ENTRIES {
            return Err(State::Limit);
        }
        Ok(())
    }
    fn walk(&mut self, p: &Path, depth: usize) -> Check<()> {
        if depth > MAX_DEPTH {
            return Err(State::Limit);
        }
        directory(p)?;
        for entry in fs::read_dir(p).map_err(reason)? {
            self.visit()?;
            let path = entry.map_err(reason)?.path();
            let m = metadata(&path)?;
            if m.is_file() {
                self.files += 1;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if m.nlink() > 1 && !self.linked.insert((m.dev(), m.ino())) {
                        continue;
                    }
                }
                self.bytes = self.bytes.checked_add(m.len()).ok_or(State::Limit)?;
            } else if m.is_dir() {
                self.walk(&path, depth + 1)?;
            } else {
                return Err(State::Unknown);
            }
        }
        Ok(())
    }
}

fn location(title: &'static str, result: Check<Count>) -> Location {
    match result {
        Ok(c) => Location {
            title,
            state: State::Measured,
            files: Some(c.files),
            bytes: Some(c.bytes),
        },
        Err(state) => Location {
            title,
            state,
            files: None,
            bytes: None,
        },
    }
}

fn firefox(root: Option<PathBuf>) -> Check<Count> {
    let root = root.ok_or(State::Unknown)?;
    directory(&root)?;
    let mut total = Count::default();
    let mut found = false;
    for entry in fs::read_dir(root).map_err(reason)? {
        total.visit()?;
        let profile = entry.map_err(reason)?.path();
        if !metadata(&profile)?.is_dir() {
            continue;
        }
        let cache = profile.join("cache2");
        match directory(&cache) {
            Err(State::Missing) => continue,
            result => result?,
        }
        total.walk(&cache, 0)?;
        found = true;
    }
    if !found {
        return Err(State::Missing);
    }
    Ok(total)
}

fn browser_locations() -> Vec<Location> {
    #[cfg(windows)]
    let root =
        std::env::var_os("LOCALAPPDATA").map(|v| PathBuf::from(v).join("Mozilla/Firefox/Profiles"));
    #[cfg(target_os = "macos")]
    let root = super::xdg::home_dir().map(|p| p.join("Library/Caches/Firefox/Profiles"));
    #[cfg(target_os = "linux")]
    let root = super::xdg::user_root("XDG_CACHE_HOME", ".cache").map(|p| p.join("mozilla/firefox"));
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let root = None;
    let local = location("Firefox host cache", firefox(root.clone()));
    #[cfg(target_os = "linux")]
    {
        let sandbox = super::xdg::home_dir()
            .map(|p| p.join(".var/app/org.mozilla.firefox/cache/mozilla/firefox"));
        if root == sandbox && root.is_some() {
            return vec![location(
                "Firefox overlapping locations",
                Err(State::Unknown),
            )];
        }
        vec![local, location("Firefox Flatpak cache", firefox(sandbox))]
    }
    #[cfg(not(target_os = "linux"))]
    vec![local]
}

// Cargo reads both spellings from every ancestor and from Cargo home.
// A config could redirect outputs. Do not parse it or try to resolve it.
fn check_config(base: &Path) -> Check<()> {
    match directory(base) {
        Err(State::Missing) => return Ok(()),
        result => result?,
    }
    for name in ["config", "config.toml"] {
        match metadata(&base.join(name)) {
            Err(State::Missing) => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(State::Configured),
        }
    }
    Ok(())
}

fn cargo_home() -> Check<PathBuf> {
    if let Some(home) = std::env::var_os("CARGO_HOME") {
        return Ok(PathBuf::from(home));
    }
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(|home| PathBuf::from(home).join(".cargo"))
        .ok_or(State::Unknown)
}

fn workspace(root: &Path, custom: bool) -> Check<Count> {
    directory(root)?;
    if !metadata(&root.join("Cargo.toml"))?.is_file() {
        return Err(State::Unknown);
    }
    if custom {
        return Err(State::Configured);
    }
    for parent in root.ancestors() {
        check_config(&parent.join(".cargo"))?;
    }
    check_config(&cargo_home()?)?;
    let target = root.join("target");
    directory(&target)?;
    let tag = target.join("CACHEDIR.TAG");
    match metadata(&tag) {
        Err(State::Missing) => return Err(State::Unknown),
        Ok(m) if m.is_file() => (),
        Ok(_) => return Err(State::Unknown),
        Err(e) => return Err(e),
    }
    let mut prefix = [0; TAG.len()];
    fs::File::open(tag)
        .map_err(reason)?
        .read_exact(&mut prefix)
        .map_err(reason)?;
    if prefix != TAG {
        return Err(State::Unknown);
    }
    let mut count = Count::default();
    count.walk(&target, 0)?;
    Ok(count)
}

fn brew() -> Check<Count> {
    #[cfg(target_os = "macos")]
    {
        if std::env::var_os("HOMEBREW_CACHE").is_some() {
            return Err(State::Configured);
        }
        let home = super::xdg::home_dir().ok_or(State::Unknown)?;
        let mut count = Count::default();
        count.walk(&home.join("Library/Caches/Homebrew/downloads"), 0)?;
        Ok(count)
    }
    #[cfg(not(target_os = "macos"))]
    Err(State::Unsupported)
}

#[cfg(any(windows, test))]
fn chromium_profile_caches(root: Option<PathBuf>) -> Check<Count> {
    let root = root.ok_or(State::Unknown)?;
    directory(&root)?;
    let mut total = Count::default();
    let mut found = false;
    for entry in fs::read_dir(&root).map_err(reason)? {
        total.visit()?;
        let profile = entry.map_err(reason)?.path();
        if !metadata(&profile)?.is_dir() {
            continue;
        }
        for sub in ["Cache", "Code Cache", "GPUCache"] {
            let cache = profile.join(sub);
            match directory(&cache) {
                Err(State::Missing) => continue,
                result => result?,
            }
            total.walk(&cache, 0)?;
            found = true;
        }
    }
    if !found {
        return Err(State::Missing);
    }
    Ok(total)
}

fn all_browser_locations() -> Vec<Location> {
    let mut locations = browser_locations();
    #[cfg(target_os = "linux")]
    {
        let cache = super::xdg::user_root("XDG_CACHE_HOME", ".cache");
        locations.push(location(
            "Chrome cache",
            measure_dir(cache.as_ref().map(|c| c.join("google-chrome"))),
        ));
        locations.push(location(
            "Chromium cache",
            measure_dir(cache.as_ref().map(|c| c.join("chromium"))),
        ));
        locations.push(location(
            "Brave cache",
            measure_dir(
                cache
                    .as_ref()
                    .map(|c| c.join("BraveSoftware/Brave-Browser")),
            ),
        ));
        locations.push(location(
            "Edge cache",
            measure_dir(cache.as_ref().map(|c| c.join("microsoft-edge"))),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let caches = super::xdg::home_dir().map(|p| p.join("Library/Caches"));
        locations.push(location(
            "Safari cache",
            measure_dir(caches.as_ref().map(|c| c.join("com.apple.Safari"))),
        ));
        locations.push(location(
            "Chrome cache",
            measure_dir(caches.as_ref().map(|c| c.join("Google/Chrome"))),
        ));
        locations.push(location(
            "Brave cache",
            measure_dir(
                caches
                    .as_ref()
                    .map(|c| c.join("BraveSoftware/Brave-Browser")),
            ),
        ));
        locations.push(location(
            "Edge cache",
            measure_dir(caches.as_ref().map(|c| c.join("Microsoft Edge"))),
        ));
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        locations.push(location(
            "Edge cache",
            chromium_profile_caches(local.as_ref().map(|p| p.join("Microsoft/Edge/User Data"))),
        ));
        locations.push(location(
            "Chrome cache",
            chromium_profile_caches(local.as_ref().map(|p| p.join("Google/Chrome/User Data"))),
        ));
        locations.push(location(
            "Chromium cache",
            chromium_profile_caches(local.as_ref().map(|p| p.join("Chromium/User Data"))),
        ));
        locations.push(location(
            "Brave cache",
            chromium_profile_caches(
                local
                    .as_ref()
                    .map(|p| p.join("BraveSoftware/Brave-Browser/User Data")),
            ),
        ));
    }
    locations
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn measure_dir(path: Option<PathBuf>) -> Check<Count> {
    let path = path.ok_or(State::Unknown)?;
    let mut count = Count::default();
    count.walk(&path, 0)?;
    Ok(count)
}

#[cfg(any(target_os = "linux", test))]
fn flatpak_app_caches(root: Option<PathBuf>) -> Check<Count> {
    let root = root.ok_or(State::Unknown)?;
    directory(&root)?;
    let mut count = Count::default();
    for entry in fs::read_dir(&root).map_err(reason)? {
        count.visit()?;
        let app_dir = entry.map_err(reason)?.path();
        if !metadata(&app_dir)?.is_dir() {
            continue;
        }
        let cache = app_dir.join("cache");
        match metadata(&cache) {
            Ok(m) if m.is_dir() => count.walk(&cache, 0)?,
            Ok(_) => return Err(State::Unknown),
            Err(State::Missing) => continue,
            Err(state) => return Err(state),
        }
    }
    Ok(count)
}

fn flatpak_locations() -> Vec<Location> {
    #[cfg(target_os = "linux")]
    {
        let home = super::xdg::home_dir();
        let cache = super::xdg::user_root("XDG_CACHE_HOME", ".cache");
        vec![
            location(
                "Flatpak app caches",
                flatpak_app_caches(home.map(|h| h.join(".var").join("app"))),
            ),
            location(
                "Flatpak user cache",
                measure_dir(cache.map(|c| c.join("flatpak"))),
            ),
        ]
    }
    #[cfg(not(target_os = "linux"))]
    vec![location("Linux Flatpak caches", Err(State::Unsupported))]
}

fn package_locations() -> Vec<Location> {
    #[cfg(target_os = "linux")]
    {
        let cache = super::xdg::user_root("XDG_CACHE_HOME", ".cache");
        vec![
            location(
                "pacman package cache",
                measure_dir(Some(PathBuf::from("/var/cache/pacman/pkg"))),
            ),
            location(
                "yay AUR cache",
                measure_dir(cache.as_ref().map(|c| c.join("yay"))),
            ),
            location(
                "paru AUR cache",
                measure_dir(cache.as_ref().map(|c| c.join("paru"))),
            ),
            location(
                "APT archive cache",
                measure_dir(Some(PathBuf::from("/var/cache/apt/archives"))),
            ),
            location(
                "DNF cache",
                measure_dir(Some(PathBuf::from("/var/cache/dnf"))),
            ),
            location(
                "DNF5 cache",
                measure_dir(Some(PathBuf::from("/var/cache/libdnf5"))),
            ),
        ]
    }
    #[cfg(not(target_os = "linux"))]
    vec![location("Linux package caches", Err(State::Unsupported))]
}

pub(crate) fn inspect(scope: Inspection) -> Inventory {
    let (locations, guidance) = match scope {
        Inspection::Firefox => (
            browser_locations(),
            "Cache only. For one profile use Firefox Settings > Privacy & Security > Cookies and Site Data > Clear Data. Select only temporary cached files and pages. History may sync. Cookies and site data can sign you out or erase offline work.",
        ),
        Inspection::Browsers => (
            all_browser_locations(),
            "Read-only HTTP and shader cache estimates only. Cookies, logins, browsing history, bookmarks, and persistent site storage are excluded. Use each browser's own Clear Data dialog when clearing history or site storage because history may sync and clearing cookies signs you out.",
        ),
        Inspection::Workspace => {
            let custom = [
                "CARGO_TARGET_DIR",
                "CARGO_BUILD_TARGET_DIR",
                "CARGO_BUILD_BUILD_DIR",
            ]
            .iter()
            .any(|s| std::env::var_os(s).is_some());
            let output = std::env::current_dir()
                .map_err(reason)
                .and_then(|p| workspace(&p, custom));
            (
                vec![location("Local Cargo target", output)],
                "Only the local tagged directory is measured. Ownership, active jobs and rebuild time are unverified. Keep scratch and shared output. In a trusted project compare with cargo clean --dry-run.",
            )
        }
        Inspection::Homebrew => (
            vec![location("Homebrew downloads", brew())],
            "Total cached downloads can exceed removable bytes. On a trusted Mac compare with brew cleanup -n. No package manager was run.",
        ),
        Inspection::Packages => (
            package_locations(),
            "Read-only estimates of standard Linux package caches. No package manager was run and nothing was deleted. Use your distribution's own tool to prune safely (for example 'paccache -rk2', 'sudo apt-get clean', or 'sudo dnf clean packages').",
        ),
        Inspection::Flatpak => (
            flatpak_locations(),
            "Read-only estimates of sandboxed Flatpak app caches (~/.var/app/*/cache) and user Flatpak cache. App config and data directories are not measured or touched. No flatpak command was run and nothing was deleted.",
        ),
        // A scratch root is never guessed. Without one there is nothing to measure.
        Inspection::Scratch => (
            vec![location("Job scratch", Err(State::Unknown))],
            "Name one harness-owned scratch root.",
        ),
    };
    Inventory {
        schema: 1,
        measurement: if cfg!(windows) {
            "Logical file sizes. Hard links can count twice."
        } else {
            "Logical file sizes. Hard links within each location count once."
        },
        locations,
        guidance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_results_are_never_reported_as_empty() {
        assert_eq!(
            reason(io::ErrorKind::PermissionDenied.into()),
            State::Denied
        );
        assert_eq!(reason(io::ErrorKind::Other.into()), State::Unknown);
        assert_eq!(directory(Path::new("relative")), Err(State::Unknown));
        assert_eq!(firefox(None).unwrap_err(), State::Unknown);
        let mut count = Count {
            visited: MAX_ENTRIES,
            ..Count::default()
        };
        assert_eq!(count.visit(), Err(State::Limit));
        assert_eq!(
            count.walk(Path::new("never-read"), MAX_DEPTH + 1),
            Err(State::Limit)
        );
        let unknown = location("Example", Err(State::Limit));
        assert_eq!(unknown.bytes, None);
        assert_eq!(unknown.files, None);
        assert_eq!(measure_dir(None).unwrap_err(), State::Unknown);
        let report = inspect(Inspection::Packages);
        assert_eq!(report.schema, 1);
        assert!(!report.locations.is_empty());
        assert!(report.guidance.contains("No package manager was run"));
        let flatpak = inspect(Inspection::Flatpak);
        assert_eq!(flatpak.schema, 1);
        assert!(!flatpak.locations.is_empty());
        assert!(flatpak.guidance.contains("No flatpak command was run"));
        let browsers = inspect(Inspection::Browsers);
        assert_eq!(browsers.schema, 1);
        assert!(browsers.locations.len() >= 2);
        assert!(
            browsers
                .guidance
                .contains("Cookies, logins, browsing history")
        );
    }

    #[test]
    fn chromium_profile_caches_excludes_cookies_and_history() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let root = base.join(format!("privr-chromium-inv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let default_profile = root.join("Default");
        fs::create_dir_all(default_profile.join("Cache")).unwrap();
        fs::create_dir_all(default_profile.join("Code Cache")).unwrap();
        fs::write(default_profile.join("Cache/f_0001"), b"1234").unwrap();
        fs::write(default_profile.join("Code Cache/js.bin"), b"56789").unwrap();
        // Protected profile databases must never be counted.
        fs::write(default_profile.join("Cookies"), b"session-cookie").unwrap();
        fs::write(default_profile.join("History"), b"browsing-history").unwrap();
        fs::write(default_profile.join("Login Data"), b"encrypted-logins").unwrap();

        let count = chromium_profile_caches(Some(root.clone())).unwrap();
        assert_eq!(count.files, 2);
        assert_eq!(count.bytes, 9);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn flatpak_app_caches_measures_only_cache_subdirs_and_rejects_links() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let root = base.join(format!("privr-flatpak-inv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let app_a = root.join("org.example.AppA");
        let app_b = root.join("org.example.AppB");
        fs::create_dir_all(app_a.join("cache/sub")).unwrap();
        fs::create_dir_all(app_a.join("config")).unwrap();
        fs::create_dir_all(app_a.join("data")).unwrap();
        fs::create_dir_all(&app_b).unwrap();
        fs::write(app_a.join("cache/a.bin"), b"12345").unwrap();
        fs::write(app_a.join("cache/sub/b.bin"), b"678").unwrap();
        // Config and data must never be counted.
        fs::write(app_a.join("config/prefs.ini"), b"secret-prefs").unwrap();
        fs::write(app_a.join("data/db.sqlite"), b"important-data").unwrap();

        let count = flatpak_app_caches(Some(root.clone())).unwrap();
        assert_eq!(count.files, 2);
        assert_eq!(count.bytes, 8);
        assert_eq!(
            flatpak_app_caches(Some(root.join("missing"))).unwrap_err(),
            State::Missing
        );
        assert_eq!(flatpak_app_caches(None).unwrap_err(), State::Unknown);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(app_a.join("config"), app_b.join("cache")).unwrap();
            assert_eq!(
                flatpak_app_caches(Some(root.clone())).unwrap_err(),
                State::Linked
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
