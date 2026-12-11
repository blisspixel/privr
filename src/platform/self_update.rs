//! Executable placement for `privr update`.
//!
//! Windows refuses to overwrite a running executable but permits renaming it.
//! Before `cargo install` replaces the running binary, the binary is renamed to
//! a sibling `<name>.old`, restored if the install fails, and removed on a
//! later run. Other platforms replace the file by rename and need none of this.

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
}
