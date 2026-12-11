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

/// Whether the running executable must be moved aside before installing.
pub(crate) const MOVE_ASIDE_REQUIRED: bool = cfg!(windows);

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

/// Sibling path a replacement executable is staged at before the swap.
fn staged_path(exe: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(exe.file_name().unwrap_or_default());
    name.push(".new");
    exe.with_file_name(name)
}

#[cfg(unix)]
fn make_executable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> io::Result<()> {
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
    let _ = fs::remove_file(&staged);
    let staging = fs::copy(new, &staged)
        .and_then(|_| make_executable(&staged))
        .and_then(|()| fs::OpenOptions::new().write(true).open(&staged)?.sync_all());
    if let Err(error) = staging {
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
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!("privr-update-{}-{nanos}", std::process::id()));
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
    if cfg!(windows) {
        let root = absolute(std::env::var_os("SystemRoot"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let mut tool = root.join("System32");
        for part in name.split('/') {
            tool.push(part);
        }
        tool.set_extension("exe");
        if tool.is_file() {
            return Ok(tool);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("the Windows system copy of {name}.exe is missing"),
        ));
    }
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

    #[test]
    fn replace_executable_swaps_in_a_copy_and_leaves_no_staging_file() {
        let dir = create_scratch_dir().expect("scratch");
        let exe = dir.join("privr.exe");
        let new = dir.join("download");
        fs::write(&exe, b"previous").expect("write exe");
        fs::write(&new, b"replacement").expect("write new");

        replace_executable(&exe, &new).expect("replace");
        assert_eq!(fs::read(&exe).expect("read exe"), b"replacement");
        assert!(!staged_path(&exe).exists());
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
        assert!(!staged_path(&exe).exists());
        assert!(!old_path(&exe).exists());
        fs::remove_dir_all(&dir).expect("clean up");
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
