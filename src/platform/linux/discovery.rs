//! Linux host discovery.
//!
//! Establishes facts about the Linux host: kernel, distribution, desktop
//! session, container environment, and privilege level.
//!
//! Follows the principle that every undetermined fact resolves to `Unknown`
//! rather than an optimistic default, preventing unverified platforms from
//! falsely reporting as compliant.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use crate::model::host::{
    Architecture, ContainerKind, Fact, HostFacts, OsVersion, Platform, SessionFacts, WriteModel,
};

const MAX_DISCOVERY_BYTES: usize = 64 * 1024;

/// Display and machine-readable fields from the authoritative os-release file.
#[derive(Default)]
struct OsRelease {
    id: Option<String>,
    id_like: Vec<String>,
    version_id: Option<String>,
    pretty_name: Option<String>,
    name: Option<String>,
}

fn parse_os_release(content: &str) -> OsRelease {
    let mut release = OsRelease::default();
    if content.len() > MAX_DISCOVERY_BYTES
        || content.chars().any(|ch| ch.is_control() && ch != '\n')
    {
        return release;
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        // A malformed later assignment must not revive an earlier value.
        let val = release_value(raw_val);
        match key {
            "ID" => {
                release.id = val.filter(|value| valid_id(value));
            }
            // Space-separated parent identifiers. One malformed entry voids
            // the whole declaration rather than leaving a partial ancestry.
            "ID_LIKE" => {
                release.id_like = val
                    .map(|value| {
                        value
                            .split(' ')
                            .filter(|entry| !entry.is_empty())
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .filter(|entries| entries.iter().all(|entry| valid_id(entry)))
                    .unwrap_or_default();
            }
            "VERSION_ID" => release.version_id = val,
            "PRETTY_NAME" => release.pretty_name = val.filter(|value| !value.is_empty()),
            "NAME" => release.name = val.filter(|value| !value.is_empty()),
            _ => {}
        }
    }
    release
}

/// The os-release identifier alphabet: lowercase letters, digits, `.`, `_`,
/// and `-`.
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || b"._-".contains(&ch))
}

/// Decode a single literal assignment without expansion or shell execution.
fn release_value(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let quote = raw.chars().next().filter(|ch| *ch == '\'' || *ch == '"');
    let body = match quote {
        Some(quote) => raw.strip_prefix(quote)?.strip_suffix(quote)?,
        None => raw,
    };
    let mut value = String::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch.is_control() {
            return None;
        }
        if ch == '\\' && quote != Some('\'') {
            let next = chars.next()?;
            if quote == Some('"') && !matches!(next, '$' | '`' | '"' | '\\') {
                value.push('\\');
            }
            value.push(next);
        } else {
            if Some(ch) == quote
                || (quote != Some('\'') && matches!(ch, '$' | '`'))
                || (quote.is_none() && (ch.is_whitespace() || matches!(ch, '\'' | '"')))
            {
                return None;
            }
            value.push(ch);
        }
    }
    Some(value)
}

fn read_bounded(path: &str) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_DISCOVERY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_DISCOVERY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "discovery file exceeds limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "discovery file is not UTF-8"))
}

fn os_release_from(mut read: impl FnMut(&str) -> io::Result<String>) -> Option<OsRelease> {
    let content = match read("/etc/os-release") {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            read("/usr/lib/os-release").ok()?
        }
        Err(_) => return None,
    };
    Some(parse_os_release(&content))
}

fn read_os_release() -> Option<OsRelease> {
    os_release_from(read_bounded)
}

fn version(release: Option<&OsRelease>) -> Fact<OsVersion> {
    let Some(rel) = release else {
        return Fact::Unknown;
    };
    let Some(ver_str) = &rel.version_id else {
        return Fact::Unknown;
    };
    let components: Option<Vec<u32>> = ver_str
        .split('.')
        .map(|component| {
            if component.is_empty() || !component.bytes().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            component.parse::<u32>().ok()
        })
        .collect();
    let Some(components) = components else {
        return Fact::Unknown;
    };
    let display = rel
        .pretty_name
        .clone()
        .or_else(|| rel.name.clone())
        .unwrap_or_else(|| ver_str.clone());
    Fact::Known(OsVersion::new(components, display))
}

fn distribution(release: Option<&OsRelease>) -> Fact<String> {
    release
        .and_then(|r| r.id.clone())
        .map_or(Fact::Unknown, Fact::Known)
}

/// Declared ancestry, kept only alongside a known identifier.
fn distribution_like(release: Option<&OsRelease>) -> Vec<String> {
    release
        .filter(|r| r.id.is_some())
        .map(|r| r.id_like.clone())
        .unwrap_or_default()
}

fn architecture() -> Fact<Architecture> {
    match std::env::consts::ARCH {
        "x86_64" => Fact::Known(Architecture::X86_64),
        "aarch64" => Fact::Known(Architecture::Aarch64),
        "x86" => Fact::Known(Architecture::X86),
        _ => Fact::Known(Architecture::Other),
    }
}

fn container() -> Fact<ContainerKind> {
    if std::env::var("WSL_DISTRO_NAME").is_ok()
        || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
    {
        return Fact::Known(ContainerKind::WindowsSubsystem);
    }
    if Path::new("/.dockerenv").exists() || Path::new("/run/systemd/container").exists() {
        return Fact::Known(ContainerKind::Container);
    }
    Fact::Known(ContainerKind::None)
}

fn write_model() -> Fact<WriteModel> {
    if Path::new("/run/ostree-booted").exists() {
        Fact::Known(WriteModel::Transactional)
    } else if Path::new("/etc/NIXOS").exists() {
        Fact::Known(WriteModel::Declarative)
    } else {
        Fact::Known(WriteModel::Mutable)
    }
}

// XDG_CURRENT_DESKTOP is a colon-separated list, often "ubuntu:GNOME".
// Keep only recognized names. Never echo arbitrary environment text into reports.
fn desktop_from(names: &str) -> Fact<String> {
    let mut recognized = None;
    for name in names.split(':') {
        let token = match name.to_ascii_lowercase().as_str() {
            "gnome" => "gnome",
            "kde" => "kde",
            "xfce" => "xfce",
            "lxqt" => "lxqt",
            "lxde" => "lxde",
            "mate" => "mate",
            "x-cinnamon" | "cinnamon" => "x-cinnamon",
            "budgie" | "budgie-desktop" => "budgie",
            "pantheon" => "pantheon",
            "cosmic" => "cosmic",
            "hyprland" => "hyprland",
            "sway" => "sway",
            "niri" => "niri",
            "river" => "river",
            "labwc" => "labwc",
            "wayfire" => "wayfire",
            "i3" => "i3",
            "openbox" => "openbox",
            "awesome" => "awesome",
            "bspwm" => "bspwm",
            "qtile" => "qtile",
            "deepin" => "deepin",
            "enlightenment" => "enlightenment",
            _ => continue,
        };
        if recognized.is_some_and(|previous| previous != token) {
            return Fact::Unknown;
        }
        recognized = Some(token);
    }
    recognized.map_or(Fact::Unknown, |name| Fact::Known(name.to_owned()))
}

fn session_from(get: impl Fn(&str) -> Option<String>) -> SessionFacts {
    let desktop = desktop_from(&get("XDG_CURRENT_DESKTOP").unwrap_or_default());
    let session_type = match get("XDG_SESSION_TYPE")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        kind @ ("wayland" | "x11" | "tty" | "mir") => Fact::Known(kind.to_owned()),
        _ => Fact::Unknown,
    };
    let present = |key| get(key).is_some_and(|value| !value.trim().is_empty());
    let display = present("WAYLAND_DISPLAY") || present("DISPLAY");
    let graphical = matches!(
        session_type.known().map(String::as_str),
        Some("wayland" | "x11")
    );
    // A desktop label alone can survive SSH, sudo, or a terminated session.
    // Do not infer desktop access from it or from display forwarding.
    //
    // Under SSH or sudo the environment does not describe the intended user's
    // desktop, and sudo usually strips the desktop label as well, so whether
    // a session exists cannot be told. A desktop label without a display is a
    // stale or detached session, equally unconfirmable. Only an environment
    // with no desktop label, no display, and no remote or elevated hop is
    // read as having no live session. Calling an unconfirmed session absent
    // would make desktop controls not applicable and hide their drift.
    let live_session = if present("SSH_CONNECTION") || present("SSH_TTY") || present("SUDO_USER") {
        Fact::Unknown
    } else if display && graphical && present("DBUS_SESSION_BUS_ADDRESS") {
        Fact::Known(true)
    } else if !display && desktop.is_unknown() && !present("XDG_CURRENT_DESKTOP") {
        Fact::Known(false)
    } else {
        Fact::Unknown
    };
    SessionFacts {
        live_session,
        desktop,
        session_type,
        can_act_as_user: Fact::Unknown,
    }
}

fn session() -> SessionFacts {
    session_from(|name| std::env::var(name).ok())
}

/// Reduce procfs's real/effective/saved/filesystem UID record immediately.
/// No user identifier or other status field leaves discovery.
fn privilege_from_status(content: &str) -> Fact<bool> {
    if content.len() > MAX_DISCOVERY_BYTES {
        return Fact::Unknown;
    }
    let mut records = content.lines().filter_map(|line| line.strip_prefix("Uid:"));
    let Some(record) = records.next() else {
        return Fact::Unknown;
    };
    if records.next().is_some() {
        return Fact::Unknown;
    }
    let ids: Option<Vec<u32>> = record
        .split_ascii_whitespace()
        .map(|field| {
            if field.is_empty() || !field.bytes().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            field.parse().ok()
        })
        .collect();
    match ids.as_deref() {
        Some([_, effective, _, _]) => Fact::Known(*effective == 0),
        _ => Fact::Unknown,
    }
}

fn elevated() -> Fact<bool> {
    read_bounded("/proc/self/status")
        .map(|content| privilege_from_status(&content))
        .unwrap_or(Fact::Unknown)
}

/// Discover facts for the current Linux host.
pub fn discover() -> HostFacts {
    let rel = read_os_release();
    HostFacts {
        platform: Platform::Linux,
        version: version(rel.as_ref()),
        architecture: architecture(),
        edition: Fact::NotPresent,
        distribution: distribution(rel.as_ref()),
        distribution_like: distribution_like(rel.as_ref()),
        managed: Fact::Unknown,
        write_model: write_model(),
        container: container(),
        session: session(),
        elevated: elevated(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_tokens_and_graphical_session_evidence_are_distinct() {
        assert_eq!(
            desktop_from("ubuntu:GNOME"),
            Fact::Known("gnome".to_owned())
        );
        assert_eq!(desktop_from("KDE:kde"), Fact::Known("kde".to_owned()));
        for label in ["", "notgnome", "GNOME:KDE", "private-canary"] {
            assert_eq!(desktop_from(label), Fact::Unknown);
        }
        let session = |display: &str, bus: &str, extra: &str| {
            session_from(|key| match key {
                "XDG_CURRENT_DESKTOP" => Some("ubuntu:GNOME".to_owned()),
                "XDG_SESSION_TYPE" => Some("wayland".to_owned()),
                "WAYLAND_DISPLAY" => Some(display.to_owned()),
                "DBUS_SESSION_BUS_ADDRESS" => Some(bus.to_owned()),
                key if key == extra => Some("synthetic".to_owned()),
                _ => None,
            })
        };
        assert_eq!(session("", "bus", "").live_session, Fact::Unknown);
        assert_eq!(session("display", "", "").live_session, Fact::Unknown);
        for extra in ["SSH_CONNECTION", "SSH_TTY", "SUDO_USER"] {
            assert_eq!(session("display", "bus", extra).live_session, Fact::Unknown);
            assert_eq!(session("", "", extra).live_session, Fact::Unknown);
        }
        assert_eq!(
            session("display", "bus", "").live_session,
            Fact::Known(true)
        );
        assert_eq!(session("display", "bus", "").can_act_as_user, Fact::Unknown);
        // No desktop label, no display, and no remote or elevated hop.
        assert_eq!(session_from(|_| None).live_session, Fact::Known(false));
        // An unrecognized label is still a label, so absence is not confirmed.
        let labelled =
            session_from(|key| (key == "XDG_CURRENT_DESKTOP").then(|| "private-canary".to_owned()));
        assert_eq!(labelled.live_session, Fact::Unknown);
        // sudo strips the label, but the hop still leaves the session unknown.
        let sudo = session_from(|key| (key == "SUDO_USER").then(|| "synthetic".to_owned()));
        assert_eq!(sudo.live_session, Fact::Unknown);
    }

    #[test]
    fn sudo_on_a_gnome_desktop_reports_gnome_controls_unknown_not_skipped() {
        use crate::model::outcome::Outcome;
        use crate::report::Report;

        let mut host = crate::test_context::host("debian", "gnome");
        host.session = session_from(|key| match key {
            "XDG_CURRENT_DESKTOP" => Some("GNOME".to_owned()),
            "XDG_SESSION_TYPE" => Some("wayland".to_owned()),
            "WAYLAND_DISPLAY" => Some("wayland-0".to_owned()),
            "DBUS_SESSION_BUS_ADDRESS" => Some("synthetic".to_owned()),
            "SUDO_USER" => Some("synthetic".to_owned()),
            _ => None,
        });
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        let report =
            Report::build_with_context(&context, Some("strict"), None, &[], &["gnome".to_owned()]);
        assert!(!report.results.is_empty());
        for result in &report.results {
            assert!(result.id.starts_with("gnome."), "{}", result.id);
            assert_eq!(result.outcome, Outcome::Unknown, "{}", result.id);
        }
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 3);
    }

    #[test]
    fn parse_os_release_extracts_fields() {
        let sample = r#"
NAME="Ubuntu"
VERSION="24.04 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 24.04 LTS"
VERSION_ID="24.04"
"#;
        let parsed = parse_os_release(sample);
        assert_eq!(parsed.id.as_deref(), Some("ubuntu"));
        assert_eq!(parsed.version_id.as_deref(), Some("24.04"));
        assert_eq!(parsed.pretty_name.as_deref(), Some("Ubuntu 24.04 LTS"));
    }

    #[test]
    fn version_decodes_standard_versions() {
        let sample = OsRelease {
            id: Some("fedora".to_string()),
            id_like: Vec::new(),
            version_id: Some("40".to_string()),
            pretty_name: Some("Fedora Linux 40".to_string()),
            name: Some("Fedora".to_string()),
        };
        let ver = version(Some(&sample));
        assert!(matches!(ver, Fact::Known(ref v) if v.components == vec![40]));
    }

    #[test]
    fn empty_display_fields_fall_back_without_erasing_a_known_numeric_version() {
        let release = parse_os_release("ID=example\nVERSION_ID=1.2\nPRETTY_NAME=\"\"\nNAME=\"\"\n");
        assert_eq!(
            version(Some(&release)),
            Fact::Known(OsVersion::new(vec![1, 2], "1.2"))
        );
    }

    #[test]
    fn discovery_reads_bound_bytes_reject_invalid_utf8_and_support_release_symlinks() {
        let directory = crate::journal::TestDirectory::new();
        let file = directory.0.join("release");
        let path = file.to_str().expect("synthetic path");
        fs::write(&file, b"ID=example\n").expect("fixture");
        assert_eq!(read_bounded(path).expect("bounded read"), "ID=example\n");
        let link = directory.0.join("release-link");
        std::os::unix::fs::symlink(&file, &link).expect("release symlink");
        assert_eq!(
            read_bounded(link.to_str().expect("synthetic path"))
                .expect("supported release symlink"),
            "ID=example\n"
        );
        fs::write(&file, [0xff]).expect("invalid bytes");
        assert_eq!(
            read_bounded(path).expect_err("invalid UTF-8").kind(),
            io::ErrorKind::InvalidData
        );
        fs::write(&file, vec![b'x'; MAX_DISCOVERY_BYTES + 1]).expect("oversized fixture");
        assert_eq!(
            read_bounded(path).expect_err("byte limit").kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(&file).expect("remove fixture");
        assert_eq!(
            read_bounded(path).expect_err("missing file").kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn declared_ancestry_is_parsed_only_when_every_entry_is_an_identifier() {
        let release = parse_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\n");
        assert_eq!(
            distribution_like(Some(&release)),
            ["rhel", "centos", "fedora"]
        );
        let release = parse_os_release("ID=devuan\nID_LIKE=debian\n");
        assert_eq!(distribution_like(Some(&release)), ["debian"]);
        for raw in [
            "\"debian Ubuntu\"",
            "\"debian ../x\"",
            "debian ubuntu",
            "\"$X\"",
            "\"\"",
        ] {
            let release = parse_os_release(&format!("ID=example\nID_LIKE={raw}\n"));
            assert!(distribution_like(Some(&release)).is_empty(), "{raw}");
        }
        // Ancestry never stands in for an identifier that could not be read.
        let release = parse_os_release("ID=\"Bad\"\nID_LIKE=debian\n");
        assert!(distribution_like(Some(&release)).is_empty());
        assert!(distribution_like(None).is_empty());
    }

    #[test]
    fn a_debian_derivative_reports_popcon_drift_not_not_applicable() {
        use crate::model::outcome::Outcome;
        use crate::platform::linux::exposure::{
            ExposureRecords, LayerBody, PopconFiles, text_file,
        };
        use crate::report::Report;

        let release = parse_os_release("ID=devuan\nID_LIKE=debian\n");
        let mut host = crate::test_context::host("devuan", "gnome");
        host.distribution = distribution(Some(&release));
        host.distribution_like = distribution_like(Some(&release));
        let records = ExposureRecords {
            popcon: Some(PopconFiles {
                installed: true,
                default_conf: text_file(b"PARTICIPATE=\"no\"\n"),
                etc_main: text_file(b"PARTICIPATE=\"yes\"\n"),
                etc_dropin: LayerBody::Absent,
            }),
            ..ExposureRecords::default()
        };
        let reader = crate::test_context::reader_with_exposure([], records);
        let context = crate::test_context::context(&host, &reader);
        let id = "debian.popularity-contest.participation".to_owned();
        let report = Report::build_with_context(&context, Some("baseline"), None, &[id], &[]);
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].outcome, Outcome::Drift);
    }

    #[test]
    fn rolling_distribution_is_known_without_inventing_a_numeric_version() {
        let release = parse_os_release("NAME=\"Omarchy\"\nID=omarchy\nID_LIKE=arch\n");
        assert_eq!(distribution(Some(&release)), Fact::Known("omarchy".into()));
        assert_eq!(version(Some(&release)), Fact::Unknown);
    }

    #[test]
    fn malformed_version_components_never_become_a_partial_version() {
        for value in ["", "rolling", "24.bad.04", "1..2", "-1", "+1", "4294967296"] {
            let release = parse_os_release(&format!("ID=example\nVERSION_ID=\"{value}\"\n"));
            assert_eq!(version(Some(&release)), Fact::Unknown, "{value}");
        }
    }

    #[test]
    fn release_values_are_literals_with_matching_quotes_and_escapes() {
        assert_eq!(
            release_value("\"Example \\\"Linux\\\"\""),
            Some("Example \"Linux\"".into())
        );
        assert_eq!(
            release_value("Example\\ Linux"),
            Some("Example Linux".into())
        );
        assert_eq!(
            release_value("'Literal $NAME'"),
            Some("Literal $NAME".into())
        );
        for raw in [
            "\"unclosed",
            "'unclosed",
            "\"one\"\"two\"",
            "$NAME",
            "`id`",
            "bad\\",
            "two words",
        ] {
            assert_eq!(release_value(raw), None, "{raw}");
        }
    }

    #[test]
    fn malformed_or_oversized_release_does_not_supply_host_facts() {
        for content in [
            "ID=arch\nNAME=bad\u{1b}[31m\n".to_owned(),
            "x".repeat(MAX_DISCOVERY_BYTES + 1),
        ] {
            let release = parse_os_release(&content);
            assert_eq!(distribution(Some(&release)), Fact::Unknown);
            assert_eq!(version(Some(&release)), Fact::Unknown);
        }
        for id in ["", "Arch", "../arch", "arch linux"] {
            let release = parse_os_release(&format!("ID=\"{id}\"\n"));
            assert_eq!(distribution(Some(&release)), Fact::Unknown, "{id}");
        }
    }

    #[test]
    fn last_release_assignment_wins_even_when_malformed() {
        let release = parse_os_release("ID=old\nID=new\nVERSION_ID=1\nVERSION_ID=\"bad\n");
        assert_eq!(distribution(Some(&release)), Fact::Known("new".into()));
        assert_eq!(version(Some(&release)), Fact::Unknown);
    }

    #[test]
    fn vendor_release_is_read_only_when_admin_release_is_missing() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidData,
            io::ErrorKind::Other,
        ] {
            let mut paths = Vec::new();
            let release = os_release_from(|path| {
                paths.push(path.to_owned());
                Err(io::Error::from(kind))
            });
            assert!(release.is_none());
            assert_eq!(paths, ["/etc/os-release"]);
        }
        let mut paths = Vec::new();
        let release = os_release_from(|path| {
            paths.push(path.to_owned());
            if path == "/etc/os-release" {
                Err(io::Error::from(io::ErrorKind::NotFound))
            } else {
                Ok("ID=vendor\n".to_owned())
            }
        })
        .expect("vendor fallback");
        assert_eq!(distribution(Some(&release)), Fact::Known("vendor".into()));
        assert_eq!(paths, ["/etc/os-release", "/usr/lib/os-release"]);
    }

    #[test]
    fn present_admin_release_excludes_vendor_even_when_empty_or_malformed() {
        for content in ["", "ID=\"unclosed\n", "ID=admin\n"] {
            let mut paths = Vec::new();
            let release = os_release_from(|path| {
                paths.push(path.to_owned());
                Ok(content.to_owned())
            })
            .expect("present authoritative file");
            assert_eq!(paths, ["/etc/os-release"]);
            assert_ne!(distribution(Some(&release)), Fact::Known("vendor".into()));
        }
    }

    #[test]
    fn privilege_uses_effective_uid_instead_of_real_saved_or_filesystem_uid() {
        for (status, expected) in [
            ("Uid:\t1000\t0\t1000\t1000\n", true),
            ("Uid:\t0\t1000\t0\t0\n", false),
            ("Uid:\t1000\t1000\t1000\t1000\n", false),
            ("Uid:\t0\t0\t0\t0\n", true),
        ] {
            assert_eq!(privilege_from_status(status), Fact::Known(expected));
        }
    }

    #[test]
    fn invalid_uid_records_remain_unknown() {
        for status in [
            "",
            "Name:\texample\n",
            "Uid: 0 0 0\n",
            "Uid: 0 0 0 0 0\n",
            "Uid: 0 -1 0 0\n",
            "Uid: 0 +0 0 0\n",
            "Uid: 0 root 0 0\n",
            "Uid: 0 4294967296 0 0\n",
            "Uid: 0 0 0 0\nUid: 0 0 0 0\n",
            "Uid: 0 0\0 0 0\n",
        ] {
            assert_eq!(privilege_from_status(status), Fact::Unknown, "{status:?}");
        }
        assert_eq!(
            privilege_from_status(&"x".repeat(MAX_DISCOVERY_BYTES + 1)),
            Fact::Unknown
        );
    }

    #[test]
    fn modern_wayland_and_x11_compositors_are_recognized_without_echoing_unknown_names() {
        for (raw, expected) in [
            ("Hyprland", "hyprland"),
            ("sway", "sway"),
            ("niri", "niri"),
            ("COSMIC", "cosmic"),
            ("ubuntu:GNOME", "gnome"),
            ("Budgie-Desktop", "budgie"),
            ("Cinnamon", "x-cinnamon"),
        ] {
            assert_eq!(desktop_from(raw), Fact::Known(expected.to_owned()), "{raw}");
        }
        assert_eq!(desktop_from("Hyprland:GNOME"), Fact::Unknown);
        assert_eq!(desktop_from("my-private-wm"), Fact::Unknown);
    }
}
