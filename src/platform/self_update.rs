//! Executable placement for `privr update`.
//!
//! Windows refuses to overwrite a running executable but permits renaming it.
//! Before `cargo install` or a release download replaces the running binary,
//! the binary is renamed to a sibling `<name>.old`, restored if the
//! replacement fails, and removed on a later run. Other platforms replace the
//! file by an atomic rename within its directory and need none of this.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGED_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Whether the running executable must be moved aside before installing.
pub(crate) const MOVE_ASIDE_REQUIRED: bool = cfg!(windows);

/// Oldest TLS version accepted for update downloads, as `curl`'s flag and name.
///
/// The `curl` that macOS ships (8.7.1, `SecureTransport` and `LibreSSL`) exits 4
/// on `--tlsv1.3`, although it negotiates TLS 1.3 when the server offers it.
pub(crate) const TLS_MINIMUM: (&str, &str) = if cfg!(target_os = "macos") {
    ("--tlsv1.2", "TLSv1.2")
} else {
    ("--tlsv1.3", "TLSv1.3")
};

/// The user's home directory, when it is an absolute path.
pub(crate) fn home_dir() -> Option<PathBuf> {
    let variable = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    absolute(std::env::var_os(variable))
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| path.is_absolute())
}

/// Directory `cargo install` writes binaries to, following Cargo's
/// documented precedence: `CARGO_INSTALL_ROOT`, then `CARGO_HOME`, then
/// `~/.cargo`. An `install.root` set in Cargo configuration is not read.
pub(crate) fn cargo_bin_dir(
    install_root: Option<OsString>,
    cargo_home: Option<OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    absolute(install_root)
        .or_else(|| absolute(cargo_home))
        .or_else(|| home.map(|home| home.join(".cargo")))
        .map(|root| root.join("bin"))
}

/// [`cargo_bin_dir`] from the process environment.
pub(crate) fn cargo_bin_dir_from_env() -> Option<PathBuf> {
    cargo_bin_dir(
        std::env::var_os("CARGO_INSTALL_ROOT"),
        std::env::var_os("CARGO_HOME"),
        home_dir(),
    )
}

/// Sibling path that holds the previous executable during an install.
pub(crate) fn old_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().map(OsString::from).unwrap_or_default();
    name.push(".old");
    exe.with_file_name(name)
}

/// Whether `exe` lives in `bin_dir`, so `cargo install` would replace it.
pub(crate) fn is_in_dir(exe: &Path, bin_dir: &Path) -> bool {
    let Some(parent) = exe.parent() else {
        return false;
    };
    match (parent.canonicalize(), bin_dir.canonicalize()) {
        (Ok(parent), Ok(bin_dir)) => parent == bin_dir,
        _ => false,
    }
}

/// A package manager that owns the running executable. Replacing a file it
/// owns would leave its records describing a version that is no longer there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageManager {
    Homebrew,
    Scoop,
    WinGet,
}

impl PackageManager {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Homebrew => "Homebrew",
            Self::Scoop => "Scoop",
            Self::WinGet => "WinGet",
        }
    }

    /// The command that updates privr through this manager.
    pub(crate) fn update_command(self) -> &'static str {
        match self {
            Self::Homebrew => "brew update && brew upgrade privr",
            Self::Scoop => "scoop update; scoop update privr",
            // privr is not in the public WinGet repository, so WinGet has no
            // newer version to find by name.
            Self::WinGet => {
                "winget install --manifest packaging/winget (from an updated checkout of privr)"
            }
        }
    }
}

/// The package manager that installed `exe`, judged by the directory layout
/// each one uses. Links are resolved first, since all three put a link or a
/// launcher on `PATH`; the unresolved path is judged too.
pub(crate) fn package_manager(exe: &Path) -> Option<PackageManager> {
    let resolved = exe.canonicalize().ok();
    resolved
        .as_deref()
        .and_then(manager_of_path)
        .or_else(|| manager_of_path(exe))
}

fn manager_of_path(exe: &Path) -> Option<PackageManager> {
    let parts: Vec<String> = exe
        .parent()?
        .components()
        .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let adjacent = |first: &str, second: &str| {
        parts
            .windows(2)
            .any(|pair| pair[0] == first && pair[1] == second)
    };
    // <prefix>/Cellar/privr/<version>/bin/privr
    if adjacent("cellar", "privr") {
        return Some(PackageManager::Homebrew);
    }
    // <root>\WinGet\Packages\blisspixel.privr_<source>\..., or the same package
    // directory under a configured root, or the link in <root>\WinGet\Links.
    if adjacent("winget", "packages")
        || adjacent("winget", "links")
        || parts
            .iter()
            .any(|part| part.starts_with("blisspixel.privr_"))
    {
        return Some(PackageManager::WinGet);
    }
    // <root>\apps\privr\<version or current>\privr.exe. "apps" is a common
    // directory name, so Scoop's own record beside the binary is required.
    let version_dir = exe.parent()?;
    let scoop_layout = parts.len() >= 3 && parts[parts.len() - 3..][..2] == ["apps", "privr"];
    let scoop_record = ["install.json", "scoop-install.json"]
        .iter()
        .any(|name| version_dir.join(name).is_file());
    (scoop_layout && scoop_record).then_some(PackageManager::Scoop)
}

/// A running executable that was renamed aside.
#[derive(Debug)]
pub(crate) struct MovedAside {
    exe: PathBuf,
    old: PathBuf,
}

impl MovedAside {
    /// Put the previous executable back. Returns `Ok(false)` when a new file
    /// already occupies the original path, which is then left in place.
    pub(crate) fn restore(self) -> io::Result<bool> {
        if self.exe.exists() {
            return Ok(false);
        }
        fs::rename(&self.old, &self.exe).map(|()| true)
    }
}

/// Rename `exe` to its `.old` sibling, replacing any stale copy.
pub(crate) fn move_aside(exe: &Path) -> io::Result<MovedAside> {
    let old = old_path(exe);
    match fs::remove_file(&old) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(exe, &old)?;
    Ok(MovedAside {
        exe: exe.to_path_buf(),
        old,
    })
}

/// Unique sibling path a replacement executable is staged at before the swap.
fn staged_path(exe: &Path) -> PathBuf {
    let seq = STAGED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = OsString::from(".");
    name.push(exe.file_name().unwrap_or_default());
    name.push(format!(".new.{}.{seq}", std::process::id()));
    exe.with_file_name(name)
}

#[cfg(unix)]
fn target_unix_mode(exe: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(exe)
        .map(|meta| (meta.mode() & 0o777) | 0o100)
        .unwrap_or(0o755)
}

fn open_staged_file(staged: &Path, #[cfg(unix)] mode: u32) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0x8000;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(any(
            all(
                target_os = "linux",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ),
            target_os = "macos"
        ))]
        opts.custom_flags(O_NOFOLLOW);
    }

    opts.open(staged)
}

fn stage_replacement(exe: &Path, new: &Path, staged: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let mode = target_unix_mode(exe);
    #[cfg(not(unix))]
    let _ = exe;

    let mut src = fs::File::open(new)?;
    let mut dst = open_staged_file(
        staged,
        #[cfg(unix)]
        mode,
    )?;
    io::copy(&mut src, &mut dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dst.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    dst.sync_all()?;
    Ok(())
}

/// Why replacing the running executable failed.
#[derive(Debug)]
pub(crate) struct ReplaceFailure {
    /// Operator-facing explanation, including what happened to the previous
    /// executable.
    pub(crate) note: String,
    /// The previous executable is still at its original path.
    pub(crate) previous_intact: bool,
}

/// Replace `exe` with a copy of `new`.
///
/// The copy is staged beside `exe` so the final step is a rename within one
/// directory. On Windows the running executable is moved aside first and
/// restored if the swap fails. On other platforms the rename is atomic, so
/// `exe` is either the previous or the new file, never a partial one.
pub(crate) fn replace_executable(exe: &Path, new: &Path) -> Result<(), ReplaceFailure> {
    let staged = staged_path(exe);
    let unchanged = |what: &str, error: io::Error| ReplaceFailure {
        note: format!("{what} failed ({error}); the previous executable was not changed"),
        previous_intact: true,
    };
    if let Err(error) = stage_replacement(exe, new, &staged) {
        let _ = fs::remove_file(&staged);
        return Err(unchanged("staging the new executable", error));
    }
    if !MOVE_ASIDE_REQUIRED {
        return fs::rename(&staged, exe).map_err(|error| {
            let _ = fs::remove_file(&staged);
            unchanged("replacing the executable", error)
        });
    }
    let moved = match move_aside(exe) {
        Ok(moved) => moved,
        Err(error) => {
            let _ = fs::remove_file(&staged);
            return Err(unchanged(
                "moving the running executable aside (close other privr processes and retry)",
                error,
            ));
        }
    };
    if let Err(error) = fs::rename(&staged, exe) {
        let _ = fs::remove_file(&staged);
        let (restored, previous_intact) = match moved.restore() {
            Ok(true) => ("the previous executable was restored", true),
            Ok(false) => (
                "a file already occupies the executable path; the previous one was kept with an .old suffix",
                false,
            ),
            Err(_) => (
                "could not restore the previous executable; it remains with an .old suffix",
                false,
            ),
        };
        return Err(ReplaceFailure {
            note: format!("replacing the executable failed ({error}); {restored}"),
            previous_intact,
        });
    }
    Ok(())
}

/// Create a new, empty, owner-only directory for update downloads.
pub(crate) fn create_scratch_dir() -> io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("privr-update-{}-{nanos}-{seq}", std::process::id()));
    // `create` fails if the path exists, so a planted directory is never used.
    private_dir_builder().create(&dir)?;
    Ok(dir)
}

#[cfg(unix)]
fn private_dir_builder() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn private_dir_builder() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

/// Accept only an absolute local `X:\Dir` path that is not a drive root.
#[cfg(any(windows, test))]
fn validated_windows_system_root(raw: &str) -> Option<PathBuf> {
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

/// Resolve the Windows directory from the machine registry rather than the
/// mutable `SystemRoot` environment variable, falling back to `C:\Windows`
/// only when the registry value cannot be read.
#[cfg(windows)]
fn windows_system_root() -> PathBuf {
    windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .ok()
        .and_then(|key| key.get_string("SystemRoot").ok())
        .and_then(|raw| validated_windows_system_root(&raw))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

#[cfg(windows)]
fn is_non_reparse_file(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_file()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    })
}

/// A system tool invoked with fixed arguments, by `privr update`, elevation,
/// cleanup, and TRIM.
///
/// `name` is the tool's path below `System32` without `.exe`, using `/`
/// between folders (for example `WindowsPowerShell/v1.0/powershell`). On
/// Windows only the copy shipped in `System32` is used, so a same-named file
/// in the executable's own directory, the working directory, or `PATH` is
/// never run; when that copy is missing this fails closed with an error
/// instead of falling back to a bare name. Elsewhere the tool's file name is
/// resolved from `PATH`, as `git` and `cargo` are.
pub(crate) fn system_tool(name: &str) -> io::Result<PathBuf> {
    if name.is_empty()
        || name.contains('\\')
        || name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "system tool name must be a plain relative name",
        ));
    }
    #[cfg(windows)]
    {
        let root = windows_system_root();
        let mut tool = root.join("System32");
        for part in name.split('/') {
            tool.push(part);
        }
        tool.set_extension("exe");
        if is_non_reparse_file(&tool) {
            return Ok(tool);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("the Windows system copy of {name}.exe is missing"),
        ))
    }
    #[cfg(not(windows))]
    Ok(PathBuf::from(name.rsplit('/').next().unwrap_or(name)))
}

/// Best effort: remove a `.old` executable left by an earlier update.
pub(crate) fn remove_stale() {
    if !MOVE_ASIDE_REQUIRED {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = fs::remove_file(old_path(&exe));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_manager_layouts_are_recognized() {
        for (path, expected) in [
            (
                "/opt/homebrew/Cellar/privr/0.19.0/bin/privr",
                Some(PackageManager::Homebrew),
            ),
            (
                "/home/linuxbrew/.linuxbrew/Cellar/privr/0.19.0_1/bin/privr",
                Some(PackageManager::Homebrew),
            ),
            (
                "C:/Users/u/AppData/Local/Microsoft/WinGet/Packages/blisspixel.privr__DefaultSource/privr-0.19.0-x86_64-pc-windows-msvc/privr.exe",
                Some(PackageManager::WinGet),
            ),
            (
                "C:/Program Files/WinGet/Links/privr.exe",
                Some(PackageManager::WinGet),
            ),
            (
                "D:/portable/blisspixel.privr_Microsoft.Winget.Source_8wekyb3d8bbwe/privr.exe",
                Some(PackageManager::WinGet),
            ),
            ("/home/u/.local/bin/privr", None),
            ("/home/u/.cargo/bin/privr", None),
            ("/usr/local/bin/privr", None),
            ("C:/Users/u/AppData/Local/Programs/privr/privr.exe", None),
            // The Scoop layout without Scoop's record is an ordinary directory.
            ("D:/apps/privr/current/privr.exe", None),
        ] {
            assert_eq!(package_manager(Path::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn scoop_is_recognized_by_its_layout_and_record() {
        for record in ["install.json", "scoop-install.json"] {
            let root = create_scratch_dir().expect("scratch");
            let app = root.join("apps").join("privr").join("0.19.0");
            fs::create_dir_all(&app).expect("app dir");
            let exe = app.join("privr.exe");
            fs::write(&exe, b"x").expect("exe");
            assert_eq!(package_manager(&exe), None);
            fs::write(app.join(record), b"{}").expect("record");
            assert_eq!(package_manager(&exe), Some(PackageManager::Scoop));
            fs::remove_dir_all(&root).expect("cleanup");
        }
    }

    #[cfg(unix)]
    #[test]
    fn homebrew_is_recognized_through_its_link() {
        let root = create_scratch_dir().expect("scratch");
        let keg = root.join("Cellar").join("privr").join("0.19.0").join("bin");
        fs::create_dir_all(&keg).expect("keg");
        fs::create_dir(root.join("bin")).expect("bin");
        fs::write(keg.join("privr"), b"x").expect("exe");
        let link = root.join("bin").join("privr");
        std::os::unix::fs::symlink(keg.join("privr"), &link).expect("link");
        assert_eq!(package_manager(&link), Some(PackageManager::Homebrew));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn cargo_bin_dir_follows_cargo_precedence_and_requires_absolute_roots() {
        let root = std::env::temp_dir();
        let install = root.join("install");
        let cargo_home = root.join("cargo-home");
        let home = root.join("home");
        assert_eq!(
            cargo_bin_dir(
                Some(install.clone().into()),
                Some(cargo_home.clone().into()),
                Some(home.clone())
            ),
            Some(install.join("bin"))
        );
        assert_eq!(
            cargo_bin_dir(
                Some("relative".into()),
                Some(cargo_home.clone().into()),
                Some(home.clone())
            ),
            Some(cargo_home.join("bin"))
        );
        assert_eq!(
            cargo_bin_dir(None, Some("".into()), Some(home.clone())),
            Some(home.join(".cargo").join("bin"))
        );
        assert_eq!(cargo_bin_dir(None, None, None), None);
    }

    #[test]
    fn old_path_is_a_sibling_with_old_suffix() {
        let exe = std::env::temp_dir().join("bin").join("privr.exe");
        assert_eq!(
            old_path(&exe),
            std::env::temp_dir().join("bin").join("privr.exe.old")
        );
    }

    #[test]
    fn move_aside_and_restore_round_trip_in_a_temporary_directory() {
        let dir = std::env::temp_dir().join(format!(
            "privr-self-update-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create dir");
        let exe = dir.join("privr.exe");
        fs::write(&exe, b"previous").expect("write exe");
        fs::write(old_path(&exe), b"stale").expect("write stale");
        assert!(is_in_dir(&exe, &dir));
        assert!(!is_in_dir(&exe, &dir.join("other")));

        let moved = move_aside(&exe).expect("move aside");
        assert!(!exe.exists());
        assert_eq!(fs::read(old_path(&exe)).expect("old"), b"previous");
        assert!(moved.restore().expect("restore"));
        assert_eq!(fs::read(&exe).expect("restored"), b"previous");

        // A new binary written by a partial install is never overwritten.
        let moved = move_aside(&exe).expect("move aside again");
        fs::write(&exe, b"new").expect("write new");
        assert!(!moved.restore().expect("restore skipped"));
        assert_eq!(fs::read(&exe).expect("new kept"), b"new");

        fs::remove_dir_all(&dir).expect("clean up");
    }

    fn has_staged_files(dir: &Path, exe_name: &str) -> bool {
        let prefix = format!(".{exe_name}.new");
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
    }

    #[test]
    fn replace_executable_swaps_in_a_copy_and_leaves_no_staging_file() {
        let dir = create_scratch_dir().expect("scratch");
        let exe = dir.join("privr.exe");
        let new = dir.join("download");
        fs::write(&exe, b"previous").expect("write exe");
        fs::write(&new, b"replacement").expect("write new");

        replace_executable(&exe, &new).expect("replace");
        assert_eq!(fs::read(&exe).expect("read exe"), b"replacement");
        assert!(!has_staged_files(&dir, "privr.exe"));
        assert!(
            new.exists(),
            "the source of the copy is left for the caller"
        );
        if MOVE_ASIDE_REQUIRED {
            assert_eq!(fs::read(old_path(&exe)).expect("old"), b"previous");
        }
        fs::remove_dir_all(&dir).expect("clean up");
    }

    /// A replacement that cannot be staged never touches the executable.
    #[test]
    fn replace_executable_failure_leaves_the_previous_executable_in_place() {
        let dir = create_scratch_dir().expect("scratch");
        let exe = dir.join("privr.exe");
        fs::write(&exe, b"previous").expect("write exe");

        let failure = replace_executable(&exe, &dir.join("missing")).expect_err("must fail");
        assert!(failure.previous_intact);
        assert!(failure.note.contains("not changed"), "{}", failure.note);
        assert_eq!(fs::read(&exe).expect("read exe"), b"previous");
        assert!(!has_staged_files(&dir, "privr.exe"));
        assert!(!old_path(&exe).exists());
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    #[cfg(unix)]
    fn replace_executable_ignores_planted_predictable_staging_symlink() {
        use std::os::unix::fs::symlink;

        let dir = create_scratch_dir().expect("scratch");
        let exe = dir.join("privr");
        let new = dir.join("download");
        let sentinel = dir.join("sentinel");
        let planted_link = dir.join(".privr.new");

        fs::write(&exe, b"previous").expect("write exe");
        fs::write(&new, b"replacement").expect("write new");
        fs::write(&sentinel, b"untouched").expect("write sentinel");
        symlink(&sentinel, &planted_link).expect("plant symlink");

        replace_executable(&exe, &new).expect("replace must succeed");
        assert_eq!(fs::read(&exe).expect("read exe"), b"replacement");
        assert_eq!(
            fs::read(&sentinel).expect("read sentinel"),
            b"untouched",
            "planted symlink target must never be overwritten"
        );
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    #[cfg(unix)]
    fn replace_executable_preserves_restrictive_unix_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = create_scratch_dir().expect("scratch");
        let exe = dir.join("privr");
        let new = dir.join("download");
        fs::write(&exe, b"previous").expect("write exe");
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        fs::write(&new, b"replacement").expect("write new");

        replace_executable(&exe, &new).expect("replace");
        let meta = fs::symlink_metadata(&exe).expect("metadata");
        assert_eq!(
            meta.mode() & 0o777,
            0o700,
            "0o700 binary must retain 0o700 permissions after replacement"
        );
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn validated_windows_system_root_accepts_only_local_drive_directories() {
        assert_eq!(
            validated_windows_system_root(r"C:\Windows"),
            Some(PathBuf::from(r"C:\Windows"))
        );
        assert_eq!(
            validated_windows_system_root(r"D:\Windows\"),
            Some(PathBuf::from(r"D:\Windows"))
        );
        for bad in [
            "",
            r"C:\",
            r"\\attacker\share\Windows",
            r"C:\Windows\..\Evil",
            r"C:/Windows",
            "relative",
        ] {
            assert_eq!(validated_windows_system_root(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn scratch_directories_are_new_and_distinct() {
        let first = create_scratch_dir().expect("first");
        let second = create_scratch_dir().expect("second");
        assert_ne!(first, second);
        assert!(fs::read_dir(&first).expect("read").next().is_none());
        fs::remove_dir_all(&first).expect("clean up");
        fs::remove_dir_all(&second).expect("clean up");
    }

    #[test]
    fn system_tool_prefers_the_windows_system_copy() {
        if cfg!(windows) {
            match system_tool("curl") {
                Ok(curl) => {
                    assert!(curl.is_absolute());
                    assert!(curl.ends_with(Path::new("System32").join("curl.exe")));
                }
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::NotFound),
            }
            let powershell = system_tool("WindowsPowerShell/v1.0/powershell")
                .expect("Windows ships Windows PowerShell in System32");
            assert!(powershell.is_absolute());
            assert!(
                powershell.ends_with(
                    Path::new("System32")
                        .join("WindowsPowerShell")
                        .join("v1.0")
                        .join("powershell.exe")
                )
            );
        } else {
            assert_eq!(
                system_tool("curl").expect("PATH name"),
                PathBuf::from("curl")
            );
        }
    }

    #[test]
    fn system_tool_fails_closed_instead_of_returning_a_bare_name() {
        if cfg!(windows) {
            let missing = system_tool("privr-no-such-system-tool")
                .expect_err("a missing System32 tool must not resolve through PATH");
            assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        }
        for bad in ["", "../cmd", "a//b", "./cmd", "dir\\cmd", "/abs"] {
            assert!(system_tool(bad).is_err(), "{bad:?}");
        }
    }
}
