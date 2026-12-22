//! Absolute user roots for Unix storage. Invalid overrides use the home default.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(crate) fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| {
        path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir))
    })
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    absolute(std::env::var_os("HOME"))
}

pub(crate) fn resolve(
    value: Option<OsString>,
    home: Option<OsString>,
    default: &str,
) -> Option<PathBuf> {
    absolute(value).or_else(|| absolute(home).map(|root| root.join(default)))
}

pub(crate) fn user_root(variable: &str, default: &str) -> Option<PathBuf> {
    resolve(
        std::env::var_os(variable),
        std::env::var_os("HOME"),
        default,
    )
}

/// Whether any existing component of `target` below `base` is a symlink. A
/// component that cannot be inspected, or a `target` outside `base`, counts as
/// a link (fail closed).
pub(crate) fn has_symlink_ancestor_under(base: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(base) else {
        return true;
    };
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        }
    }
    false
}

/// The path to clean for a resolved cleanup root, or `None` when the root is
/// reached through a symlink and must be skipped.
///
/// Below the home directory every component from home down to the root is
/// checked, and no link there is ever followed. A root elsewhere (such as a
/// relocated `XDG_CACHE_HOME`) is checked from `/`. Relative roots and roots
/// with `..` are always skipped.
///
/// Only the home directory itself may be resolved: when home is reached
/// through a link, as on Fedora Silverblue where `/home` links to
/// `/var/home`, a root written under either spelling of home is accepted if
/// every component below the real home is a real directory. The returned path
/// is then spelled under the real home, so cleaning never traverses a link.
pub(crate) fn link_free_root(home: Option<&Path>, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    if let Some(home) = home
        && fs::symlink_metadata(home).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && let Ok(real_home) = fs::canonicalize(home)
    {
        let below = match path.strip_prefix(&real_home) {
            Ok(rel) => Some(rel.to_path_buf()),
            Err(_) => path
                .strip_prefix(home)
                .ok()
                .map(Path::to_path_buf)
                .or_else(|| {
                    // A real directory, not itself a link, whose resolved form
                    // is the real home: another spelling of home through a
                    // link above it.
                    path.ancestors()
                        .skip(1)
                        .filter(|alias| alias.parent().is_some())
                        .find(|alias| {
                            fs::symlink_metadata(alias)
                                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                                && fs::canonicalize(alias).is_ok_and(|real| real == real_home)
                        })
                        .and_then(|alias| path.strip_prefix(alias).ok())
                        .map(Path::to_path_buf)
                }),
        };
        if let Some(rel) = below {
            let root = real_home.join(rel);
            return (!has_symlink_ancestor_under(&real_home, &root)).then_some(root);
        }
    }
    (!has_symlink_ancestor_under(Path::new("/"), path)).then(|| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_home_reached_through_a_link_accepts_either_spelling_but_no_link_below_it() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("privr-xdg-home-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        // Fedora Silverblue layout: /home links to /var/home.
        let real_home = base.join("var").join("home").join("u");
        fs::create_dir_all(real_home.join(".cache").join("pip")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        symlink(base.join("var").join("home"), base.join("home")).unwrap();
        symlink(
            base.join("outside"),
            real_home.join(".cache").join("linked"),
        )
        .unwrap();
        let real_home = fs::canonicalize(&real_home).unwrap();
        let alias_home = fs::canonicalize(&base).unwrap().join("home").join("u");

        for home in [&real_home, &alias_home] {
            for root in [&real_home, &alias_home] {
                // A legitimate cache written under either spelling of home is
                // kept, and is cleaned through the real home.
                assert_eq!(
                    link_free_root(Some(home), &root.join(".cache").join("pip")),
                    Some(real_home.join(".cache").join("pip")),
                    "home {home:?}, root {root:?}"
                );
                // A link below home is never followed under either spelling.
                assert_eq!(
                    link_free_root(Some(home), &root.join(".cache").join("linked").join("x")),
                    None,
                    "home {home:?}, root {root:?}"
                );
            }
        }
        // Without the home anchor, the alias is a link from `/` and skipped.
        assert_eq!(
            link_free_root(None, &alias_home.join(".cache").join("pip")),
            None
        );
        assert_eq!(
            link_free_root(Some(&real_home), Path::new("relative")),
            None
        );
        assert_eq!(
            link_free_root(Some(&real_home), &real_home.join("x").join("..")),
            None
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn overrides_and_home_defaults_must_be_absolute() {
        for default in [".cache", ".config", ".local/share"] {
            for invalid in [None, Some(""), Some("relative/root")] {
                assert_eq!(
                    resolve(
                        invalid.map(Into::into),
                        Some("/home/fixture".into()),
                        default
                    ),
                    Some(PathBuf::from("/home/fixture").join(default))
                );
                for home in [None, Some(""), Some("relative/home")] {
                    assert_eq!(
                        resolve(invalid.map(Into::into), home.map(Into::into), default),
                        None
                    );
                }
            }
            for home in [None, Some(""), Some("relative/home"), Some("/home/fixture")] {
                assert_eq!(
                    resolve(
                        Some("/absolute/override".into()),
                        home.map(Into::into),
                        default
                    ),
                    Some(PathBuf::from("/absolute/override"))
                );
            }
        }
    }
}
