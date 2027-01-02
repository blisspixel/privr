//! Desktop-independent network exposure and thumbnail observations.
//!
//! NetworkManager configuration is a drop-in merge. avahi-daemon reads one
//! file with its own parser. systemd-resolved is read from its D-Bus
//! properties. Thumbnail presence is the cache directory itself.
//! Recorded observations never fall back to the live machine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::evidence::Reader;
use super::systemd::{self, ConfigurationFile, DirectoryListing};
use crate::engine::evaluate::{Resolution, SemanticState, Uncertainty};
use crate::model::evidence::{RawValue, ValueKind};
use crate::model::host::ManagementSource;

const MAX_COMMAND_BYTES: usize = 256 * 1024;
const MAX_WALK_ENTRIES: usize = 10_000;
const MAX_URI_BYTES: usize = 200;

#[derive(Clone, Debug)]
pub enum LayerBody {
    Absent,
    File(ConfigurationFile),
    Directory {
        listing: DirectoryListing,
        files: BTreeMap<Vec<u8>, ConfigurationFile>,
    },
    Unreadable(Uncertainty),
}

#[derive(Clone, Debug)]
pub struct NmFiles {
    pub installed: bool,
    pub vendor_main: LayerBody,
    pub vendor_dropin: LayerBody,
    pub run_dropin: LayerBody,
    pub etc_main: LayerBody,
    pub etc_dropin: LayerBody,
    pub intern: LayerBody,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    Active,
    Inactive,
    Unknown(Uncertainty),
}

#[derive(Clone, Debug)]
pub struct AvahiFiles {
    pub installed: bool,
    pub active: Activity,
    pub vendor_main: LayerBody,
    pub vendor_dropin: LayerBody,
    pub run_dropin: LayerBody,
    pub etc_main: LayerBody,
    pub etc_dropin: LayerBody,
}

#[derive(Clone, Debug)]
pub enum ResolvedRecord {
    NotPresent,
    Unreadable(Uncertainty),
    Values {
        llmnr: String,
        mdns: String,
        links_llmnr: Vec<String>,
        links_mdns: Vec<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ThumbnailRecord {
    Absent,
    Unreadable(Uncertainty),
    Present(u64),
    PresentAtLeast { bytes: u64, entries: usize },
}

#[derive(Clone, Debug)]
pub struct PopconFiles {
    pub installed: bool,
    pub default_conf: LayerBody,
    pub etc_main: LayerBody,
    pub etc_dropin: LayerBody,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NmRuntime {
    pub enabled: bool,
    pub available: bool,
    pub uri: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NmRuntimeRecord {
    NotRunning,
    Unreadable(Uncertainty),
    Loaded(NmRuntime),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GSettingsKey {
    RememberRecentFiles,
    RememberAppUsage,
    ReportTechnicalProblems,
    SendSoftwareUsageStats,
}

impl GSettingsKey {
    fn schema_and_key(self) -> (&'static str, &'static str) {
        match self {
            Self::RememberRecentFiles => ("org.gnome.desktop.privacy", "remember-recent-files"),
            Self::RememberAppUsage => ("org.gnome.desktop.privacy", "remember-app-usage"),
            Self::ReportTechnicalProblems => {
                ("org.gnome.desktop.privacy", "report-technical-problems")
            }
            Self::SendSoftwareUsageStats => {
                ("org.gnome.desktop.privacy", "send-software-usage-stats")
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GSettingsRecord {
    Value { enabled: bool, writable: bool },
    SchemaMissing,
    Unreadable(Uncertainty),
}

#[derive(Clone, Debug)]
pub struct KdeFeedbackFiles {
    /// `$XDG_CONFIG_HOME/PlasmaUserFeedback`, read by KConfig.
    pub user: LayerBody,
    /// `/etc/xdg/PlasmaUserFeedback`, read by KConfig.
    pub system_kiosk: LayerBody,
    /// `$XDG_CONFIG_HOME/KDE/UserFeedback.conf`, read by QSettings before the
    /// administrator file.
    pub user_force_off: LayerBody,
    /// `/etc/xdg/KDE/UserFeedback.conf`, read by QSettings.
    pub admin_force_off: LayerBody,
    /// `$XDG_CONFIG_HOME/KDE.conf`, which QSettings reads after the user
    /// `UserFeedback.conf` and before any system file.
    pub user_organization: LayerBody,
    /// `/etc/xdg/KDE.conf`, which QSettings reads last.
    pub admin_organization: LayerBody,
    /// Every `kdeglobals` and `system.kdeglobals` present, and `kde5rc`.
    /// KConfig merges them below `PlasmaUserFeedback`.
    pub globals: Vec<LayerBody>,
    /// Whether another `XDG_CONFIG_DIRS` directory holds one of these files.
    pub other_config_dir: bool,
}

impl Default for KdeFeedbackFiles {
    fn default() -> Self {
        Self {
            user: LayerBody::Absent,
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            user_organization: LayerBody::Absent,
            admin_organization: LayerBody::Absent,
            globals: Vec::new(),
            other_config_dir: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ExposureRecords {
    pub network_manager: Option<NmFiles>,
    pub nm_runtime: Option<NmRuntimeRecord>,
    pub avahi: Option<AvahiFiles>,
    pub avahi_config_newer: Option<bool>,
    pub resolved: Option<ResolvedRecord>,
    pub thumbnails: Option<ThumbnailRecord>,
    pub popcon: Option<PopconFiles>,
    pub gsettings: BTreeMap<GSettingsKey, GSettingsRecord>,
    /// What the user stored, apart from any default. A missing key is unknown.
    pub gsettings_stored: BTreeMap<GSettingsKey, StoredBool>,
    pub kde_feedback: Option<KdeFeedbackFiles>,
}

pub fn popcon(files: &PopconFiles) -> Resolution {
    if !files.installed {
        return noted(
            Resolution::determined(disabled(), ManagementSource::Default),
            "popularity-contest command is absent; daily survey submission does not run.",
        );
    }
    match popcon_participation(files) {
        Ok(state) => state,
        Err(reason) => Resolution::uncertain(reason, ManagementSource::LocalPolicy),
    }
}

pub fn network_manager(reader: &Reader) -> Resolution {
    let files = reader.network_manager();
    let runtime = reader.nm_runtime();
    if let Some(NmRuntimeRecord::Loaded(rt)) = runtime {
        return nm_from_runtime(&rt, files.as_ref());
    }
    match files {
        None => uncertain(Uncertainty::Undetermined),
        Some(files) if !files.installed => not_installed("NetworkManager is not installed."),
        Some(files) => match runtime {
            Some(NmRuntimeRecord::Unreadable(reason)) => {
                // Never pass from files when the running daemon could not be
                // queried: a file edit may not have been reloaded yet.
                match connectivity(&files) {
                    Ok(res) if res.state.as_ref().is_some_and(|s| s == &enabled()) => res,
                    _ => uncertain(reason),
                }
            }
            Some(NmRuntimeRecord::NotRunning) | None => match connectivity(&files) {
                Ok(state) => state,
                Err(reason) => uncertain(reason),
            },
            Some(NmRuntimeRecord::Loaded(_)) => unreachable!(),
        },
    }
}

fn nm_from_runtime(rt: &NmRuntime, files: Option<&NmFiles>) -> Resolution {
    let file_state = files
        .and_then(|f| connectivity(f).ok())
        .and_then(|r| r.state);
    if rt.available && rt.enabled {
        let uri_note = match publishable_uri(rt.uri.trim()) {
            Ok(uri) if !uri.is_empty() => format!(" (connectivity uri {uri})"),
            _ => String::new(),
        };
        let stale_note = if file_state.as_ref().is_some_and(|s| s == &disabled()) {
            "; on-disk configuration disables checking but has not been reloaded"
        } else {
            ""
        };
        noted(
            Resolution::determined(enabled(), ManagementSource::LocalPolicy),
            format!("loaded daemon enables checking{uri_note}{stale_note}"),
        )
    } else {
        let reload_note = if file_state.as_ref().is_some_and(|s| s == &enabled()) {
            "; on-disk configuration enables checking on reload"
        } else {
            ""
        };
        let reason = if !rt.available {
            "connectivity check unavailable in loaded daemon"
        } else {
            "loaded daemon reports connectivity checking disabled"
        };
        noted(
            Resolution::determined(disabled(), ManagementSource::LocalPolicy),
            format!("{reason}{reload_note}"),
        )
    }
}

pub fn avahi(reader: &Reader) -> Resolution {
    match reader.avahi() {
        None => uncertain(Uncertainty::Undetermined),
        Some(files) if !files.installed => not_installed("avahi-daemon is not installed."),
        Some(files) => match publishing(&files, reader.avahi_config_newer()) {
            Ok(state) => state,
            Err(reason) => uncertain(reason),
        },
    }
}

pub fn gsettings(
    reader: &Reader,
    host: &crate::model::host::HostFacts,
    key: GSettingsKey,
) -> Resolution {
    match reader.gsettings(key, host) {
        None => uncertain(Uncertainty::Undetermined),
        Some(GSettingsRecord::SchemaMissing) => {
            undetermined_with("GNOME privacy schema is not installed on this host.")
        }
        Some(GSettingsRecord::Unreadable(reason)) => uncertain(reason),
        Some(GSettingsRecord::Value {
            enabled: is_enabled,
            writable,
        }) => {
            let state = if is_enabled { enabled() } else { disabled() };
            if writable {
                let res = Resolution::determined(state, ManagementSource::User);
                if is_enabled && reader.gsettings_stored(key).is_none() {
                    let mut res = noted(res, STORED_VALUE_UNKNOWN);
                    res.write_guard = Some(crate::engine::evaluate::WriteGuard::OriginalUnknown);
                    res
                } else {
                    res
                }
            } else {
                let mut res = noted(
                    Resolution::determined(state, ManagementSource::LocalPolicy),
                    "locked by dconf administrator policy",
                );
                res.write_guard =
                    Some(crate::engine::evaluate::WriteGuard::ShadowedByMachinePolicy);
                res
            }
        }
    }
}

/// What the user's own settings database holds for a boolean key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredBool {
    /// Nothing, so a default is in effect.
    Unset,
    Value(bool),
}

const STORED_VALUE_UNKNOWN: &str = "cannot tell your own stored value from a default, so a change could not be undone exactly. This needs the dconf command (package dconf-cli on Debian and Ubuntu) and a dconf profile whose first entry is a user database.";

/// Apply a user-scope GNOME privacy GSettings toggle (`false`) with preimage
/// journaling and out-of-band readback verification.
///
/// Refuses under root, outside a confirmed live session, or when locked by
/// dconf administrator policy.
pub fn apply_gsettings(
    reader: &Reader,
    host: &crate::model::host::HostFacts,
    key: GSettingsKey,
    prepare: &mut crate::catalog::PrepareOperation<'_>,
) -> Result<(), String> {
    use crate::model::host::Fact;
    if host.session.live_session != Fact::Known(true) || host.elevated != Fact::Known(false) {
        return Err(
            "Refused: GSettings changes require an unprivileged live desktop session.".to_owned(),
        );
    }
    let (schema, name) = key.schema_and_key();
    match reader.gsettings(key, host) {
        Some(GSettingsRecord::Value {
            enabled: true,
            writable: true,
        }) => {}
        Some(GSettingsRecord::Value {
            writable: false, ..
        }) => {
            return Err("Refused: setting is locked by dconf administrator policy.".to_owned());
        }
        Some(GSettingsRecord::Value { enabled: false, .. }) => {
            return Err("Refused: setting is already disabled.".to_owned());
        }
        _ => {
            return Err(
                "Refused: could not establish current GSettings state before writing.".to_owned(),
            );
        }
    }
    if !matches!(reader, Reader::Live) {
        return Err("Refused: cannot write to a recorded GSettings fixture.".to_owned());
    }
    let preimage = match reader
        .gsettings_stored(key)
        .ok_or_else(|| format!("Refused: {STORED_VALUE_UNKNOWN}"))?
    {
        StoredBool::Unset => None,
        StoredBool::Value(true) => Some(RawValue::new(ValueKind::Bool, vec![1])),
        StoredBool::Value(false) => {
            return Err("Refused: your stored value is off but is not in effect.".to_owned());
        }
    };
    prepare(crate::catalog::AppliedOp {
        target_key: format!("gsettings:{schema}:{name}"),
        preimage,
        postimage: RawValue::new(ValueKind::Bool, vec![0]),
        created: None,
    })?;
    write_live_gsettings_bool(key, StoredBool::Value(false))
}

/// Restore a user-scope GNOME privacy GSettings toggle only when current state
/// still matches the recorded postimage and remains writable.
pub fn rollback_gsettings(
    reader: &Reader,
    host: &crate::model::host::HostFacts,
    key: GSettingsKey,
    op: &crate::journal::OperationJournal,
) -> Result<bool, String> {
    use crate::model::host::Fact;
    if host.session.live_session != Fact::Known(true) || host.elevated != Fact::Known(false) {
        return Err(
            "Refused: GSettings rollback requires an unprivileged live desktop session.".to_owned(),
        );
    }
    let (schema, name) = key.schema_and_key();
    let expected_key = format!("gsettings:{schema}:{name}");
    if op.target_key != expected_key {
        return Err(format!(
            "Refused: journal target '{}' does not match '{expected_key}'.",
            op.target_key
        ));
    }
    let expected_post = decode_bool_value(&op.postimage)
        .ok_or_else(|| "Refused: journal postimage is not a boolean.".to_owned())?;
    // No preimage means no value was stored, so a default was in effect. Undo
    // removes the stored value instead of pinning that default.
    let original = match &op.preimage {
        Some(value) => StoredBool::Value(
            decode_bool_value(value)
                .ok_or_else(|| "Refused: journal preimage is not a boolean.".to_owned())?,
        ),
        None => StoredBool::Unset,
    };
    let (enabled, writable) = match reader.gsettings(key, host) {
        Some(GSettingsRecord::Value { enabled, writable }) => (enabled, writable),
        _ => {
            return Err("Refused: could not read current GSettings state for rollback.".to_owned());
        }
    };
    let stored = reader.gsettings_stored(key);
    // An unverified operation that never took effect needs no write and must
    // not block rolling back earlier operations in the same transaction.
    if !op.verified && (stored == Some(original) || enabled != expected_post) {
        return Ok(false);
    }
    if !writable {
        return Err("Conflict: setting is now locked by dconf administrator policy.".to_owned());
    }
    let conflict =
        || Err("Conflict: setting was modified externally since privr changed it.".to_owned());
    if enabled != expected_post {
        return conflict();
    }
    match stored {
        Some(stored) if stored == StoredBool::Value(expected_post) => {}
        Some(_) => return conflict(),
        None => {
            return Err(
                "Refused: cannot tell whether privr's change is still stored. This needs the dconf command (package dconf-cli on Debian and Ubuntu) and a dconf profile whose first entry is a user database."
                    .to_owned(),
            );
        }
    }
    if !matches!(reader, Reader::Live) {
        return Err("Refused: cannot write to a recorded GSettings fixture.".to_owned());
    }
    write_live_gsettings_bool(key, original)?;
    Ok(true)
}

fn decode_bool_value(value: &RawValue) -> Option<bool> {
    if value.kind != ValueKind::Bool || value.bytes.len() != 1 {
        return None;
    }
    match value.bytes[0] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Store `value`, or remove the stored value, and confirm it. A stored value
/// must also be in force. After a removal whichever default applies is.
fn write_live_gsettings_bool(key: GSettingsKey, value: StoredBool) -> Result<(), String> {
    let (schema, name) = key.schema_and_key();
    let Some(binary) = ["/usr/bin/gsettings", "/bin/gsettings"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        return Err("Cannot locate gsettings binary.".to_owned());
    };
    let arguments: &[&str] = match value {
        StoredBool::Value(true) => &["set", schema, name, "true"],
        StoredBool::Value(false) => &["set", schema, name, "false"],
        StoredBool::Unset => &["reset", schema, name],
    };
    // Capture stdout/stderr so GLib/dconf diagnostics never leak into JSON or
    // MCP stdio streams.
    let output = Command::new(binary)
        .args(arguments)
        .output()
        .map_err(|_| "Failed to invoke gsettings.".to_owned())?;
    if !output.status.success() {
        return Err("gsettings returned a non-zero exit status.".to_owned());
    }
    if read_live_gsettings_stored(key) != Some(value) {
        return Err("The stored GSettings value did not match after writing.".to_owned());
    }
    let StoredBool::Value(effective) = value else {
        return Ok(());
    };
    let readback = Command::new(binary)
        .args(["get", schema, name])
        .output()
        .map_err(|_| "Failed to verify GSettings value after writing.".to_owned())?;
    if !readback.status.success() || readback.stdout.len() > MAX_COMMAND_BYTES {
        return Err("Could not read back GSettings value after writing.".to_owned());
    }
    let observed = parse_gsettings_bool(&String::from_utf8_lossy(&readback.stdout));
    if observed != Some(effective) {
        return Err("GSettings readback did not match the written value.".to_owned());
    }
    Ok(())
}

pub fn kde_feedback(files: &KdeFeedbackFiles) -> Resolution {
    match evaluate_kde_feedback(files) {
        Ok(res) => res,
        Err(reason) => uncertain(reason),
    }
}

fn evaluate_kde_feedback(files: &KdeFeedbackFiles) -> Result<Resolution, Uncertainty> {
    let force_off = kde_force_off(files)?;
    if force_off == Some(ManagementSource::User) {
        return Ok(noted(
            Resolution::determined(disabled(), ManagementSource::User),
            "A user KDE feedback file (UserFeedback.conf or KDE.conf) sets Enabled=false, which turns feedback off for every KDE application.",
        ));
    }
    if files.other_config_dir {
        return Ok(undetermined_with(
            "Another directory in XDG_CONFIG_DIRS also holds KDE feedback settings. Only /etc/xdg and the user files were read, so the effective setting is not established.",
        ));
    }
    if force_off.is_some() {
        return Ok(kde_policy_locked(
            disabled(),
            "KDE administrator UserFeedback.conf or KDE.conf sets Enabled=false (global force-off).",
        ));
    }
    let system = parse_kde_layer(&files.system_kiosk)?;
    let user = parse_kde_layer(&files.user)?;
    if kde_globals_decide(files, system, user)? {
        return Ok(undetermined_with(
            "A kdeglobals file also sets or locks the Plasma feedback level. KDE merges it with PlasmaUserFeedback, so the effective level is not established.",
        ));
    }

    if system.locked {
        return Ok(match system.level {
            None => kde_policy_locked(
                disabled(),
                "KDE Kiosk locks Plasma global feedback without setting a level, so the default (off) applies; review individual KDE applications separately.",
            ),
            Some(0) => kde_policy_locked(
                disabled(),
                "KDE Kiosk locks Plasma global feedback to off; review individual KDE applications separately.",
            ),
            Some(_) => kde_policy_locked(
                enabled(),
                "KDE Kiosk locks Plasma global feedback to an active telemetry level.",
            ),
        });
    }

    let (level, source) = if let Some(level) = user.level {
        (level, ManagementSource::User)
    } else if let Some(level) = system.level {
        (level, ManagementSource::LocalPolicy)
    } else {
        (0, ManagementSource::Default)
    };

    if level > 0 {
        return Ok(noted(
            Resolution::determined(enabled(), source),
            format!("PlasmaUserFeedback sets FeedbackLevel={level}."),
        ));
    }

    Ok(noted(
        Resolution::determined(disabled(), source),
        "Plasma global feedback is off (FeedbackLevel=0 or default); individual KDE apps may still configure feedback separately.",
    ))
}

fn kde_policy_locked(state: SemanticState, note: &str) -> Resolution {
    let mut resolution = noted(
        Resolution::determined(state, ManagementSource::LocalPolicy),
        note,
    );
    resolution.write_guard = Some(crate::engine::evaluate::WriteGuard::ShadowedByMachinePolicy);
    resolution
}

/// Which layer, if any, turns KUserFeedback off for every application.
///
/// `Provider::isEnabled` reads `Enabled` in group `UserFeedback` through
/// `QSettings("KDE", "UserFeedback")`. That searches the application file and
/// then the organization file `KDE.conf` for the user, and then the same two
/// for the system. The first file that sets the value decides, so a user
/// `Enabled=true` undoes an administrator force-off.
fn kde_force_off(files: &KdeFeedbackFiles) -> Result<Option<ManagementSource>, Uncertainty> {
    for (layer, source) in [
        (&files.user_force_off, ManagementSource::User),
        (&files.user_organization, ManagementSource::User),
        (&files.admin_force_off, ManagementSource::LocalPolicy),
        (&files.admin_organization, ManagementSource::LocalPolicy),
    ] {
        if let Some(value) = parse_kde_provider_enabled(layer)? {
            return Ok((!value).then_some(source));
        }
    }
    Ok(None)
}

/// Whether a `kdeglobals` file decides the Plasma level, or blocks the files
/// that would.
///
/// KConfig reads the system `kdeglobals`, the system `PlasmaUserFeedback`, the
/// user `kdeglobals`, and the user `PlasmaUserFeedback`, in that order. A lock
/// in `kdeglobals` always matters. An unlocked level matters unless the user
/// `PlasmaUserFeedback` sets one and no system lock makes KConfig ignore it.
fn kde_globals_decide(
    files: &KdeFeedbackFiles,
    system: KdeLevel,
    user: KdeLevel,
) -> Result<bool, Uncertainty> {
    for layer in &files.globals {
        let global = parse_kde_layer(layer)?;
        if global.global_locked
            || (global.level.is_some() && (user.level.is_none() || system.locked))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The next line as `QConfFileSettingsPrivate::readIniLine` splits it, and the
/// position of its first unquoted `=`. Quotes and backslashes can carry a line
/// past a newline, and an unquoted `;` ends it.
fn qsettings_line<'a>(text: &'a str, position: &mut usize) -> Option<(&'a str, Option<usize>)> {
    let bytes = text.as_bytes();
    let space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\r' | b'\n');
    let mut start = *position;
    while start < bytes.len() && space(bytes[start]) {
        start += 1;
    }
    let mut equals = None;
    let mut quoted = false;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        match byte {
            b'=' if !quoted && equals.is_none() => equals = Some(index - 1),
            b'"' => quoted = !quoted,
            b'\n' | b'\r' if !quoted => {
                index -= 1;
                break;
            }
            b'\\' if index < bytes.len() => {
                let next = bytes[index];
                index += 1;
                if let (b'\n', Some(b'\r')) | (b'\r', Some(b'\n')) = (next, bytes.get(index)) {
                    index += 1;
                }
            }
            b';' if index == start + 1 => {
                while index < bytes.len() && !matches!(bytes[index], b'\n' | b'\r') {
                    index += 1;
                }
                while index < bytes.len() && space(bytes[index]) {
                    index += 1;
                }
                start = index;
            }
            b';' if !quoted => {
                index -= 1;
                break;
            }
            _ => {}
        }
    }
    *position = index;
    (index > start)
        .then(|| text.get(start..index))
        .flatten()
        .map(|line| (line, equals.map(|equals| equals - start)))
}

/// Decode a QSettings group or key name: `\` separates groups, `%XX` and
/// `%UXXXX` are code points.
fn qsettings_name(name: &str) -> String {
    let mut decoded = String::new();
    let mut rest = name;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        let digits = match ch {
            '\\' => {
                decoded.push('/');
                continue;
            }
            '%' => match rest.strip_prefix('U') {
                Some(after) => after.get(..4).map(|digits| (digits, 5)),
                None => rest.get(..2).map(|digits| (digits, 2)),
            },
            _ => None,
        };
        let code = digits
            .filter(|(digits, _)| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .and_then(|(digits, used)| {
                let code = u32::from_str_radix(digits, 16)
                    .ok()
                    .and_then(char::from_u32)?;
                Some((code, used))
            });
        match code {
            Some((code, used)) => {
                decoded.push(code);
                rest = &rest[used..];
            }
            None => decoded.push(ch),
        }
    }
    decoded
}

/// The `Enabled` value in the `UserFeedback` group, decoded as QSettings and
/// `QVariant::toBool` do: only empty, `0`, and `false` are false. An encoded
/// spelling of the name, and escapes, lists, or typed values, stay malformed.
fn parse_kde_provider_enabled(layer: &LayerBody) -> Result<Option<bool>, Uncertainty> {
    let Some(text) = kde_layer_text(layer)? else {
        return Ok(None);
    };
    // QSettings skips a UTF-8 byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut plain_group = false;
    let mut prefix = String::new();
    let mut found = None;
    let mut position = 0;
    while let Some((line, equals)) = qsettings_line(text, &mut position) {
        if let Some(rest) = line.strip_prefix('[') {
            let (group, _) = rest.split_once(']').ok_or(Uncertainty::Malformed)?;
            let group = group.trim_ascii();
            plain_group = group == "UserFeedback";
            prefix = if group.eq_ignore_ascii_case("general") {
                String::new()
            } else {
                format!("{}/", qsettings_name(group))
            };
            continue;
        }
        let Some(equals) = equals else {
            continue;
        };
        let key = line[..equals].trim_ascii();
        if format!("{prefix}{}", qsettings_name(key)) != "UserFeedback/Enabled" {
            continue;
        }
        if !plain_group || key != "Enabled" {
            return Err(Uncertainty::Malformed);
        }
        let value = line[equals + 1..].trim_ascii();
        let value = value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(value);
        if value.starts_with('@') || value.contains(['\\', ',', '"']) {
            return Err(Uncertainty::Malformed);
        }
        found = Some(!(value.is_empty() || value == "0" || value.eq_ignore_ascii_case("false")));
    }
    Ok(found)
}

const KDE_TARGET_KEY: &str = "kde:PlasmaUserFeedback:Global:FeedbackLevel";

fn kde_current_level(files: &KdeFeedbackFiles) -> Result<(u32, bool), String> {
    match kde_force_off(files)
        .map_err(|_| "Refused: could not read KDE UserFeedback.conf or KDE.conf.".to_owned())?
    {
        Some(ManagementSource::User) => {
            return Err("Refused: a user KDE feedback file already turns feedback off.".to_owned());
        }
        _ if files.other_config_dir => {
            return Err(
                "Refused: another XDG_CONFIG_DIRS directory holds KDE feedback settings."
                    .to_owned(),
            );
        }
        Some(_) => return Ok((0, true)),
        None => {}
    }
    let system = parse_kde_layer(&files.system_kiosk)
        .map_err(|_| "Refused: could not read /etc/xdg/PlasmaUserFeedback.".to_owned())?;
    let user = parse_kde_layer(&files.user)
        .map_err(|_| "Refused: could not read user PlasmaUserFeedback.".to_owned())?;
    if kde_globals_decide(files, system, user)
        .map_err(|_| "Refused: could not read kdeglobals.".to_owned())?
    {
        return Err("Refused: kdeglobals also sets or locks the KDE feedback level.".to_owned());
    }
    if system.locked {
        return Ok((system.level.unwrap_or(0), true));
    }
    if user.locked {
        return Err(
            "Refused: the user PlasmaUserFeedback marks this setting immutable.".to_owned(),
        );
    }
    Ok((user.level.or(system.level).unwrap_or(0), false))
}

/// Whether the user's own file, rather than a system-wide one, sets the level.
fn kde_user_level_stored(files: &KdeFeedbackFiles) -> bool {
    parse_kde_layer(&files.user).is_ok_and(|parsed| parsed.level.is_some())
}

/// What storing a level has to create in the user's file, if anything.
fn kde_created(user: &LayerBody) -> Option<crate::journal::Created> {
    use crate::journal::Created;
    match user {
        LayerBody::Absent | LayerBody::File(ConfigurationFile::Absent) => Some(Created::File),
        LayerBody::File(ConfigurationFile::Regular(text))
            if !String::from_utf8_lossy(&text.bytes).lines().any(|line| {
                kconfig_header(line.trim_ascii()).is_ok_and(|header| header.global)
            }) =>
        {
            Some(Created::Group)
        }
        _ => None,
    }
}

/// Update `[Global]\nFeedbackLevel=<level>` while preserving unrelated
/// sections, keys, and comments.
///
/// It finds the group and the key with the same functions as the probe, so
/// every spelling the probe accepts is replaced. Text that would not read back
/// as `level` is an error, before anything is written.
fn set_kde_feedback_level(existing: &str, level: u32) -> Result<String, Uncertainty> {
    let mut out = Vec::new();
    let mut in_global = false;
    let mut saw_global = false;
    let mut replaced = false;
    let mut insert_at = None;
    for raw_line in existing.lines() {
        let line = raw_line.trim_ascii();
        if line.starts_with('[') {
            if in_global && !replaced {
                insert_at = Some(out.len());
            }
            in_global = kconfig_header(line)?.global;
            saw_global |= in_global;
        } else if in_global && !line.starts_with('#') && kde_level_entry(line)?.is_some() {
            if !replaced {
                out.push(format!("FeedbackLevel={level}"));
                replaced = true;
            }
            continue;
        }
        out.push(raw_line.to_owned());
    }
    if !replaced {
        if let Some(idx) = insert_at {
            out.insert(idx, format!("FeedbackLevel={level}"));
        } else if saw_global {
            out.push(format!("FeedbackLevel={level}"));
        } else {
            if !out.is_empty() && !out.last().is_some_and(String::is_empty) {
                out.push(String::new());
            }
            out.push("[Global]".to_owned());
            out.push(format!("FeedbackLevel={level}"));
        }
    }
    let mut rendered = out.join("\n");
    rendered.push('\n');
    if parse_kde_feedback_level(&rendered)?.level != Some(level) {
        return Err(Uncertainty::Malformed);
    }
    Ok(rendered)
}

/// Remove `FeedbackLevel` from `[Global]`, and with `drop_group` the group too
/// when that leaves it empty. It finds both the way the probe does.
fn remove_kde_feedback_level(existing: &str, drop_group: bool) -> Result<String, Uncertainty> {
    let header = |line: &str| line.trim_ascii().starts_with('[');
    let lines: Vec<&str> = existing.lines().collect();
    let mut out: Vec<&str> = Vec::new();
    let mut start = 0;
    while start < lines.len() {
        let end = (start + 1..lines.len())
            .find(|&index| header(lines[index]))
            .unwrap_or(lines.len());
        let group = &lines[start..end];
        if header(group[0]) && kconfig_header(group[0].trim_ascii())?.global {
            let mut kept = vec![group[0]];
            for &line in &group[1..] {
                let entry = line.trim_ascii();
                if entry.starts_with('#') || kde_level_entry(entry)?.is_none() {
                    kept.push(line);
                }
            }
            if !drop_group || kept[1..].iter().any(|line| !line.trim().is_empty()) {
                out.extend(kept);
            } else if end == lines.len() && out.last().is_some_and(|line| line.is_empty()) {
                // The blank line that separated the group from the one before.
                out.pop();
            }
        } else {
            out.extend(group);
        }
        start = end;
    }
    let mut rendered = out.join("\n");
    if !rendered.is_empty() {
        rendered.push('\n');
    }
    if parse_kde_feedback_level(&rendered)?.level.is_some() {
        return Err(Uncertainty::Malformed);
    }
    Ok(rendered)
}

fn live_kde_user_config_path() -> Result<PathBuf, String> {
    let config_root = crate::platform::xdg::user_root("XDG_CONFIG_HOME", ".config")
        .ok_or_else(|| "Refused: cannot resolve XDG_CONFIG_HOME or HOME.".to_owned())?;
    let home = crate::platform::xdg::home_dir();
    let config_root = crate::platform::xdg::link_free_root(home.as_deref(), &config_root)
        .ok_or_else(|| "Refused: config directory passes through a symbolic link.".to_owned())?;
    let path = config_root.join("PlasmaUserFeedback");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(
                "Refused: PlasmaUserFeedback is a symbolic link or non-regular file.".to_owned(),
            );
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("Refused: cannot inspect PlasmaUserFeedback metadata.".to_owned()),
    }
    Ok(path)
}

/// Undo a level privr added where the user had none, along with the file or
/// group privr `created` for it, unless something else is in them now.
fn remove_kde_feedback_level_at(
    path: &Path,
    created: Option<crate::journal::Created>,
) -> Result<(), String> {
    edit_kde_feedback_at(path, KdeEdit::Remove(created), |path| {
        std::fs::read_to_string(path)
    })
}

fn write_kde_feedback_level_at(path: &Path, level: u32) -> Result<(), String> {
    edit_kde_feedback_at(path, KdeEdit::Store(level), |path| {
        std::fs::read_to_string(path)
    })
}

#[derive(Clone, Copy)]
enum KdeEdit {
    Store(u32),
    /// Remove the stored level and what was created to hold it.
    Remove(Option<crate::journal::Created>),
}

/// Edit the file, then read it back with `read_back`. When the result cannot
/// be confirmed, the previous content is put back, so a failed write never
/// leaves an edit that the journal does not describe.
fn edit_kde_feedback_at(
    path: &Path,
    edit: KdeEdit,
    read_back: impl Fn(&Path) -> std::io::Result<String>,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .ok_or_else(|| "Refused: PlasmaUserFeedback has no parent directory.".to_owned())?;
    let mode = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(
                "Refused: PlasmaUserFeedback is a symbolic link or non-regular file.".to_owned(),
            );
        }
        Ok(meta) => meta.mode() & 0o777,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0o600,
        Err(_) => return Err("Failed to inspect existing PlasmaUserFeedback.".to_owned()),
    };
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound && matches!(edit, KdeEdit::Store(_)) =>
        {
            None
        }
        Err(_) => return Err("Failed to read existing PlasmaUserFeedback.".to_owned()),
    };
    let text = existing.as_deref().unwrap_or_default();
    let (updated, level) = match edit {
        KdeEdit::Store(level) => (set_kde_feedback_level(text, level), Some(level)),
        KdeEdit::Remove(created) => (remove_kde_feedback_level(text, created.is_some()), None),
    };
    let updated = updated.map_err(|_| {
        "Refused: PlasmaUserFeedback uses syntax privr cannot edit safely.".to_owned()
    })?;
    std::fs::create_dir_all(parent)
        .map_err(|_| "Failed to prepare user config directory.".to_owned())?;
    // Out-of-band readback verification.
    let remove_file =
        updated.is_empty() && matches!(edit, KdeEdit::Remove(Some(crate::journal::Created::File)));
    let confirmed = if remove_file {
        std::fs::remove_file(path)
            .map_err(|_| "Failed to remove PlasmaUserFeedback.".to_owned())?;
        matches!(read_back(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
    } else {
        replace_kde_file(path, parent, mode, &updated)?;
        read_back(path)
            .ok()
            .and_then(|text| parse_kde_feedback_level(&text).ok())
            .is_some_and(|parsed| parsed.level == level)
    };
    if confirmed {
        return Ok(());
    }
    let restored = match &existing {
        Some(text) => replace_kde_file(path, parent, mode, text).is_ok(),
        None => std::fs::remove_file(path).is_ok(),
    };
    Err(if restored {
        "PlasmaUserFeedback readback did not match the change. The previous file was restored."
    } else {
        "PlasmaUserFeedback readback did not match the change, and the previous file could not be restored."
    }
    .to_owned())
}

fn replace_kde_file(path: &Path, parent: &Path, mode: u32, content: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static KDE_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: i32 = 0x8000;
    #[cfg(target_arch = "x86_64")]
    const O_NOFOLLOW: i32 = 0x20000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    compile_error!("Unsupported Linux target_arch for O_NOFOLLOW");

    let seq = KDE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".PlasmaUserFeedback.privr.{}.{seq}.tmp",
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp)
        .map_err(|_| "Failed to create temporary PlasmaUserFeedback file.".to_owned())?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(content.as_bytes()))
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            "Failed to write temporary PlasmaUserFeedback file.".to_owned()
        })?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        "Failed to replace PlasmaUserFeedback atomically.".to_owned()
    })
}

/// Apply user-scope `FeedbackLevel=0` in `$XDG_CONFIG_HOME/PlasmaUserFeedback`
/// with preimage journaling, atomic replacement, and out-of-band verification.
pub fn apply_kde_feedback(
    reader: &Reader,
    host: &crate::model::host::HostFacts,
    prepare: &mut crate::catalog::PrepareOperation<'_>,
) -> Result<(), String> {
    use crate::model::host::Fact;
    if host.session.live_session != Fact::Known(true) || host.elevated != Fact::Known(false) {
        return Err(
            "Refused: KDE feedback changes require an unprivileged live desktop session."
                .to_owned(),
        );
    }
    let files = reader
        .kde_feedback()
        .ok_or_else(|| "Refused: could not read KDE feedback configuration.".to_owned())?;
    let (level, locked) = kde_current_level(&files)?;
    if locked {
        return Err("Refused: KDE feedback is locked by administrator Kiosk policy.".to_owned());
    }
    if level == 0 {
        return Err("Refused: KDE Plasma global feedback is already disabled.".to_owned());
    }
    if !matches!(reader, Reader::Live) {
        return Err("Refused: cannot write to a recorded KDE feedback fixture.".to_owned());
    }
    prepare(crate::catalog::AppliedOp {
        target_key: KDE_TARGET_KEY.to_owned(),
        preimage: kde_user_level_stored(&files).then(|| RawValue::u32(level)),
        postimage: RawValue::u32(0),
        created: kde_created(&files.user),
    })?;
    write_kde_feedback_level_at(&live_kde_user_config_path()?, 0)
}

/// Restore user-scope `FeedbackLevel` only when current state still matches
/// the recorded postimage and is not Kiosk-locked.
pub fn rollback_kde_feedback(
    reader: &Reader,
    host: &crate::model::host::HostFacts,
    op: &crate::journal::OperationJournal,
) -> Result<bool, String> {
    use crate::model::host::Fact;
    if host.session.live_session != Fact::Known(true) || host.elevated != Fact::Known(false) {
        return Err(
            "Refused: KDE feedback rollback requires an unprivileged live desktop session."
                .to_owned(),
        );
    }
    if op.target_key != KDE_TARGET_KEY {
        return Err(format!(
            "Refused: journal target '{}' does not match '{KDE_TARGET_KEY}'.",
            op.target_key
        ));
    }
    let expected_post = op
        .postimage
        .as_u32()
        .ok_or_else(|| "Refused: journal postimage is not a u32 level.".to_owned())?;
    let restore_to = op
        .preimage
        .as_ref()
        .map(|value| {
            value
                .as_u32()
                .ok_or_else(|| "Refused: journal preimage is not a u32 level.".to_owned())
        })
        .transpose()?;
    let files = reader
        .kde_feedback()
        .ok_or_else(|| "Refused: could not read KDE feedback configuration.".to_owned())?;
    let (level, locked) = kde_current_level(&files)?;
    let stored = kde_user_level_stored(&files);
    if !op.verified && restore_to.map_or(!stored, |earlier| level == earlier) {
        return Ok(false);
    }
    if locked {
        return Err(
            "Conflict: KDE feedback is now locked by administrator Kiosk policy.".to_owned(),
        );
    }
    if level != expected_post || !stored {
        return Err(
            "Conflict: PlasmaUserFeedback was modified externally since privr changed it."
                .to_owned(),
        );
    }
    if !matches!(reader, Reader::Live) {
        return Err("Refused: cannot write to a recorded KDE feedback fixture.".to_owned());
    }
    let path = live_kde_user_config_path()?;
    match restore_to {
        Some(level) => write_kde_feedback_level_at(&path, level)?,
        None => remove_kde_feedback_level_at(&path, op.created)?,
    }
    Ok(true)
}

/// One `PlasmaUserFeedback` layer as KConfig reads it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct KdeLevel {
    level: Option<u32>,
    /// A Kiosk `[$i]` marker on the file, the group, or the key. Layers read
    /// later are then ignored, even when this one sets no level.
    locked: bool,
    /// The same marker, counted only where it covers group `Global`.
    global_locked: bool,
}

fn kde_layer_text(layer: &LayerBody) -> Result<Option<&str>, Uncertainty> {
    match layer {
        LayerBody::Absent
        | LayerBody::File(ConfigurationFile::Absent | ConfigurationFile::Mask) => Ok(None),
        LayerBody::Unreadable(reason) | LayerBody::File(ConfigurationFile::Uncertain(reason)) => {
            Err(*reason)
        }
        LayerBody::Directory { .. } => Err(Uncertainty::Malformed),
        LayerBody::File(file) => validated_keyfile_text(file),
    }
}

fn parse_kde_layer(layer: &LayerBody) -> Result<KdeLevel, Uncertainty> {
    match kde_layer_text(layer)? {
        Some(text) => parse_kde_feedback_level(text),
        None => Ok(KdeLevel::default()),
    }
}

/// Decode the escapes KConfig accepts in group and key names.
fn kconfig_name(name: &str) -> String {
    let mut decoded = String::new();
    let mut rest = name;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let hex = rest
            .strip_prefix('x')
            .and_then(|after| after.get(..2))
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        let (value, used) = match (rest.chars().next(), hex) {
            (_, Some(value)) => (char::from(value), 3),
            (Some('s'), _) => (' ', 1),
            (Some('t'), _) => ('\t', 1),
            (Some('n'), _) => ('\n', 1),
            (Some('r'), _) => ('\r', 1),
            (Some('\\'), _) => ('\\', 1),
            _ => ('\\', 0),
        };
        decoded.push(value);
        rest = &rest[used..];
    }
    decoded
}

/// Whether `raw` names `expected`. An encoded spelling of it is malformed.
fn kconfig_names(raw: &str, expected: &str) -> Result<bool, Uncertainty> {
    if raw == expected {
        Ok(true)
    } else if raw.contains('\\') && kconfig_name(raw) == expected {
        Err(Uncertainty::Malformed)
    } else {
        Ok(false)
    }
}

struct KconfigHeader {
    /// The header names group `Global`.
    global: bool,
    /// The header ends in `[$i]`.
    marked: bool,
    /// The header is only `[$i]`, which locks the whole file.
    file: bool,
}

/// Read a KConfig group header such as `[Global][$i]`.
fn kconfig_header(line: &str) -> Result<KconfigHeader, Uncertainty> {
    let mut parts = Vec::new();
    let mut rest = line.strip_prefix('[').ok_or(Uncertainty::Malformed)?;
    let marked = loop {
        let (part, tail) = rest.split_once(']').ok_or(Uncertainty::Malformed)?;
        if part == "$i" && tail.is_empty() {
            break true;
        }
        parts.push(part);
        match tail.strip_prefix('[') {
            Some(next) => rest = next,
            None => break false,
        }
    };
    Ok(KconfigHeader {
        global: match parts[..] {
            [name] => kconfig_names(name, "Global")?,
            _ => false,
        },
        marked,
        file: marked && parts.is_empty(),
    })
}

/// Split a `FeedbackLevel` entry into its options and value. Other keys are
/// `None`. The probe and the writer both use this.
fn kde_level_entry(line: &str) -> Result<Option<(&str, Option<&str>)>, Uncertainty> {
    let (key, value) = match line.split_once('=') {
        Some((key, value)) => (key.trim_ascii(), Some(value.trim_ascii())),
        None => (line, None),
    };
    let (name, options) = key.split_at(key.find('[').unwrap_or(key.len()));
    Ok(kconfig_names(name, "FeedbackLevel")?.then_some((options, value)))
}

/// Read `FeedbackLevel` from group `Global` by the rules in KConfig's
/// `kconfigini.cpp`. `[$i]` may mark the file, the group, or the key, and an
/// immutable entry is not replaced by a later duplicate. Deleted (`[$d]`),
/// localized, and encoded entries are not decoded and stay malformed.
fn parse_kde_feedback_level(text: &str) -> Result<KdeLevel, Uncertainty> {
    let mut file_locked = false;
    let mut group_locked = false;
    let mut in_global = false;
    let mut global_locked = false;
    let mut entry_locked = false;
    let mut level = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let header = kconfig_header(line)?;
            file_locked |= header.file;
            in_global = header.global;
            group_locked = file_locked || header.marked;
            global_locked |= in_global && group_locked;
            continue;
        }
        if !in_global {
            continue;
        }
        let Some((mut options, value)) = kde_level_entry(line)? else {
            continue;
        };
        let mut key_locked = group_locked;
        while !options.is_empty() {
            let (option, rest) = options
                .strip_prefix("[$")
                .and_then(|inner| inner.split_once(']'))
                .ok_or(Uncertainty::Malformed)?;
            if option.contains('d') {
                return Err(Uncertainty::Malformed);
            }
            key_locked |= option.contains('i');
            options = rest;
        }
        let value: u32 = value
            .and_then(|value| value.parse().ok())
            .ok_or(Uncertainty::Malformed)?;
        if !entry_locked {
            level = Some(value);
            entry_locked = key_locked;
        }
    }
    let global_locked = global_locked || entry_locked;
    Ok(KdeLevel {
        level,
        locked: file_locked || global_locked,
        global_locked,
    })
}

pub fn resolved_llmnr(reader: &Reader) -> Resolution {
    resolved(reader, true)
}

pub fn resolved_mdns(reader: &Reader) -> Resolution {
    resolved(reader, false)
}

pub fn thumbnails(reader: &Reader) -> Resolution {
    match reader.thumbnails() {
        None => uncertain(Uncertainty::Undetermined),
        Some(ThumbnailRecord::Absent) => thumbnail_not_established(
            "The thumbnail directory is absent. The standard stores generated previews there. Absence is not evidence that generation is off.",
        ),
        // An empty directory has no preview files. Creating it, or clearing it,
        // does not disable the thumbnailer that will write the next preview.
        Some(ThumbnailRecord::Present(0)) => thumbnail_not_established(
            "The thumbnail directory holds no preview files. That is not evidence that generation is off.",
        ),
        Some(ThumbnailRecord::Present(bytes)) => noted(
            Resolution::determined(enabled(), ManagementSource::User),
            format!("FreeDesktop thumbnail directory holds {bytes} bytes."),
        ),
        Some(ThumbnailRecord::PresentAtLeast { bytes, entries }) => noted(
            Resolution::determined(enabled(), ManagementSource::User),
            format!(
                "FreeDesktop thumbnail directory holds at least {bytes} bytes in the first {entries} entries."
            ),
        ),
        Some(ThumbnailRecord::Unreadable(reason)) => uncertain(reason),
    }
}

fn thumbnail_not_established(note: &str) -> Resolution {
    noted(
        Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::Unknown),
        note,
    )
}

fn resolved(reader: &Reader, llmnr: bool) -> Resolution {
    let Some(record) = reader.resolved() else {
        return uncertain(Uncertainty::Undetermined);
    };
    match record {
        ResolvedRecord::NotPresent => {
            not_installed("systemd-resolved is not available on the system bus.")
        }
        ResolvedRecord::Unreadable(reason) => uncertain(reason),
        ResolvedRecord::Values {
            llmnr: global_llmnr,
            mdns: global_mdns,
            links_llmnr,
            links_mdns,
        } => {
            let (global, links) = if llmnr {
                (global_llmnr, links_llmnr)
            } else {
                (global_mdns, links_mdns)
            };
            match multicast_state(&global, &links) {
                Ok((off, note)) => noted(
                    Resolution::determined(
                        if off { disabled() } else { enabled() },
                        ManagementSource::LocalPolicy,
                    ),
                    note,
                ),
                Err(reason) => uncertain(reason),
            }
        }
    }
}

fn connectivity(files: &NmFiles) -> Result<Resolution, Uncertainty> {
    let NmLayers {
        files: selected,
        intern,
    } = ordered_nm(files)?;
    let mut values: BTreeMap<String, (String, ManagementSource)> = BTreeMap::new();
    for (file, source) in selected {
        for (key, value) in nm_user_connectivity_assignments(&file)? {
            if matches!(key.as_str(), "enabled" | "uri" | "interval") {
                values.insert(key, (value, source));
            }
        }
    }
    let intern_hidden = match intern {
        NmIntern::Absent => None,
        NmIntern::Hidden(reason) => Some(reason),
        NmIntern::Present(intern_file) => {
            apply_nm_intern_connectivity(&intern_file, &mut values)?;
            None
        }
    };
    let enabled_flag = match values.get("enabled") {
        Some((value, _)) => Some(parse_bool(value)?),
        None => None,
    };
    let interval_zero = match values.get("interval") {
        Some((value, _)) => parse_u32(value)? == 0,
        None => false,
    };
    let uri = match values.get("uri") {
        Some((value, source)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some((publishable_uri(trimmed)?.to_owned(), *source))
            }
        }
        None => None,
    };
    let checking = enabled_flag != Some(false) && uri.is_some() && !interval_zero;
    let (source, note) = if enabled_flag == Some(false) {
        let source = values
            .get("enabled")
            .map(|(_, source)| *source)
            .unwrap_or(ManagementSource::Default);
        let uri_note = uri
            .as_ref()
            .map(|(uri, _)| format!("; uri {uri}"))
            .unwrap_or_default();
        (source, format!("connectivity enabled false{uri_note}"))
    } else if interval_zero {
        (
            values
                .get("interval")
                .map(|(_, source)| *source)
                .unwrap_or(ManagementSource::Default),
            "connectivity interval 0".to_owned(),
        )
    } else if let Some((uri, source)) = uri {
        (source, format!("connectivity uri {uri}"))
    } else {
        (
            ManagementSource::Default,
            "connectivity uri unset".to_owned(),
        )
    };
    if let Some(reason) = intern_hidden {
        if !checking {
            return Err(reason);
        }
        return Ok(noted(
            Resolution::uncertain(reason, ManagementSource::LocalPolicy),
            format!(
                "readable configuration enables checking ({note}); the runtime override file could not be read"
            ),
        ));
    }
    Ok(noted(
        Resolution::determined(if checking { enabled() } else { disabled() }, source),
        note,
    ))
}

/// Groups avahi-daemon accepts. Any other group makes the daemon refuse
/// to load its configuration (avahi-daemon/main.c `load_config_file`).
const AVAHI_GROUPS: &[&str] = &["server", "publish", "wide-area", "reflector", "rlimits"];

/// Keys avahi-daemon accepts in `[publish]`. Any other key, including a
/// known key with trailing whitespace before `=`, makes it refuse to load.
const AVAHI_PUBLISH_KEYS: &[&str] = &[
    "publish-addresses",
    "publish-hinfo",
    "publish-workstation",
    "publish-domain",
    "publish-resolv-conf-dns-servers",
    "disable-publishing",
    "disable-user-service-publishing",
    "add-service-cookie",
    "publish-dns-servers",
    "publish-a-on-ipv6",
    "publish-aaaa-on-ipv4",
];

/// avahi-daemon/ini-file-parser.c reads lines with `fgets` into a 1024-byte
/// buffer. A longer line is split into two, which this decoder does not
/// model.
const AVAHI_MAX_LINE_BYTES: usize = 1022;

/// Publish settings decide whether the daemon announces this host.
///
/// avahi-daemon reads exactly one file, `/etc/avahi/avahi-daemon.conf` (or
/// the file named by `-f`). Upstream has no vendor file and no drop-in
/// directory. When such a layer is present anyway, a distribution build may
/// read it, so the result is undetermined rather than guessed.
///
/// Only `disable-publishing` turns announcements off. `publish-addresses`,
/// `publish-hinfo`, and `publish-workstation` stop the host records, but
/// static service files and D-Bus clients still publish services. A
/// stopped daemon has not been shown to be configured off: the next start
/// uses these settings, so it stays unknown unless publishing is disabled.
fn publishing(files: &AvahiFiles, config_newer: Option<bool>) -> Result<Resolution, Uncertainty> {
    if let Activity::Unknown(reason) = files.active {
        return Err(reason);
    }
    let unread_layer = [
        &files.vendor_main,
        &files.vendor_dropin,
        &files.run_dropin,
        &files.etc_dropin,
    ]
    .into_iter()
    .any(avahi_layer_present);
    if unread_layer {
        return Ok(undetermined_with(
            "A vendor or drop-in avahi-daemon configuration is present. Upstream avahi-daemon reads only its one configuration file, but a distribution build that reads these layers could differ, so the effective publish settings are not established.",
        ));
    }
    let text = match &files.etc_main {
        LayerBody::Absent | LayerBody::File(ConfigurationFile::Absent) => {
            return Ok(undetermined_with(
                "avahi-daemon.conf is absent. The daemon does not start without it, so a running daemon was started from a different file.",
            ));
        }
        LayerBody::Unreadable(reason) | LayerBody::File(ConfigurationFile::Uncertain(reason)) => {
            return Err(*reason);
        }
        LayerBody::Directory { .. } => return Err(Uncertainty::Malformed),
        // A link to the null device reads as an empty file: every default.
        LayerBody::File(ConfigurationFile::Mask) => "",
        LayerBody::File(file) => validated_keyfile_text(file)?.unwrap_or(""),
    };
    let values = avahi_publish_settings(text)?;
    let flag = |key: &str, default: bool| -> (bool, ManagementSource) {
        match values.get(key) {
            Some(value) => (*value, ManagementSource::User),
            None => (default, ManagementSource::Default),
        }
    };
    let (disable_publishing, disable_source) = flag("disable-publishing", false);
    let (addresses, address_source) = flag("publish-addresses", true);
    let (hinfo, hinfo_source) = flag("publish-hinfo", false);
    let (workstation, workstation_source) = flag("publish-workstation", false);
    let activity = match files.active {
        Activity::Active => "active",
        Activity::Inactive => "inactive",
        Activity::Unknown(_) => "unknown",
    };
    let note = format!(
        "service {activity}; disable-publishing {}; publish-addresses {}; publish-hinfo {}; publish-workstation {}",
        yes_no(disable_publishing),
        yes_no(addresses),
        yes_no(hinfo),
        yes_no(workstation)
    );
    if disable_publishing {
        // The daemon reads this option only when it starts.
        if files.active == Activity::Active && config_newer != Some(false) {
            return Ok(undetermined_with(if config_newer.is_some() {
                format!(
                    "{note}. avahi-daemon.conf was modified after avahi-daemon started; restart avahi-daemon for publish changes to take effect."
                )
            } else {
                format!(
                    "{note}. The avahi-daemon start time could not be compared with avahi-daemon.conf, so the running daemon may still use older settings."
                )
            }));
        }
        return Ok(noted(
            Resolution::determined(disabled(), disable_source),
            note,
        ));
    }
    if files.active != Activity::Active {
        return Ok(undetermined_with(format!(
            "{note}. The service is not active, so this does not establish that publishing is off."
        )));
    }
    if !(addresses || hinfo || workstation) {
        return Ok(undetermined_with(format!(
            "{note}. Host records are off, but static service files and D-Bus clients can still announce this host. Only disable-publishing turns publishing off."
        )));
    }
    let explicit = [
        (addresses, address_source),
        (hinfo, hinfo_source),
        (workstation, workstation_source),
    ]
    .into_iter()
    .filter(|(active, _)| *active)
    .map(|(_, source)| source)
    .find(|source| *source != ManagementSource::Default)
    .unwrap_or(ManagementSource::Default);
    Ok(noted(Resolution::determined(enabled(), explicit), note))
}

fn undetermined_with(note: impl Into<String>) -> Resolution {
    let mut resolution =
        Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::Unknown);
    resolution.note = Some(note.into());
    resolution
}

/// A layer upstream avahi-daemon does not read, but that could matter.
fn avahi_layer_present(layer: &LayerBody) -> bool {
    match layer {
        LayerBody::Absent | LayerBody::File(ConfigurationFile::Absent) => false,
        LayerBody::Directory {
            listing: DirectoryListing::Absent,
            ..
        } => false,
        LayerBody::Directory {
            listing: DirectoryListing::Complete(names),
            ..
        } => !names.is_empty(),
        _ => true,
    }
}

/// Decode `[publish]` the way avahi-daemon itself does.
///
/// Follows avahi-daemon/ini-file-parser.c and main.c: leading spaces and
/// tabs are skipped, the line ends at the first carriage return, `#` and `%`
/// start comments, group and key names match without regard to ASCII case,
/// and nothing else is trimmed. A line the daemon would reject is malformed
/// here. The daemon applies duplicate keys in reverse file order; a
/// duplicate that disagrees is reported as undetermined instead.
fn avahi_publish_settings(text: &str) -> Result<BTreeMap<String, bool>, Uncertainty> {
    let mut group: Option<String> = None;
    let mut found: BTreeMap<String, bool> = BTreeMap::new();
    for raw in text.split('\n') {
        if raw.len() > AVAHI_MAX_LINE_BYTES {
            return Err(Uncertainty::Undetermined);
        }
        let line = raw.trim_start_matches([' ', '\t']);
        let line = line.split('\r').next().unwrap_or_default();
        if line.is_empty() || line.starts_with(['#', '%']) {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some((name, _)) = rest.split_once(']') else {
                return Err(Uncertainty::Malformed);
            };
            let name = name.to_ascii_lowercase();
            if !AVAHI_GROUPS.contains(&name.as_str()) {
                return Err(Uncertainty::Malformed);
            }
            group = Some(name);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(Uncertainty::Malformed);
        };
        let Some(current) = group.as_deref() else {
            return Err(Uncertainty::Malformed);
        };
        if current != "publish" {
            continue;
        }
        let key = key.to_ascii_lowercase();
        if !AVAHI_PUBLISH_KEYS.contains(&key.as_str()) {
            return Err(Uncertainty::Malformed);
        }
        let decoded = avahi_is_yes(value);
        if found
            .insert(key, decoded)
            .is_some_and(|previous| previous != decoded)
        {
            return Err(Uncertainty::Undetermined);
        }
    }
    Ok(found)
}

/// avahi-daemon `is_yes`: only the first character counts. `on`, `enable`,
/// and an empty value are all false; `true`, `yes`, and `1` are true.
fn avahi_is_yes(value: &str) -> bool {
    matches!(
        value.as_bytes().first(),
        Some(b'y' | b'Y' | b'1' | b't' | b'T')
    )
}

enum NmIntern {
    Absent,
    Hidden(Uncertainty),
    Present(ConfigurationFile),
}

struct NmLayers {
    files: Vec<(ConfigurationFile, ManagementSource)>,
    intern: NmIntern,
}

fn ordered_nm(files: &NmFiles) -> Result<NmLayers, Uncertainty> {
    let mut ordered = Vec::new();
    push_file(
        &mut ordered,
        &files.vendor_main,
        ManagementSource::LocalPolicy,
    )?;
    let run_names = directory_names(&files.run_dropin)?;
    let etc_names = directory_names(&files.etc_dropin)?;
    let mut hidden = run_names;
    hidden.extend(etc_names.iter().cloned());
    push_directory(
        &mut ordered,
        &files.vendor_dropin,
        &hidden,
        ManagementSource::LocalPolicy,
    )?;
    push_directory(
        &mut ordered,
        &files.run_dropin,
        &etc_names,
        ManagementSource::LocalPolicy,
    )?;
    push_file(&mut ordered, &files.etc_main, ManagementSource::User)?;
    push_directory(
        &mut ordered,
        &files.etc_dropin,
        &BTreeSet::new(),
        ManagementSource::User,
    )?;
    // intern.conf is root-only on common installs and is read last. It can
    // turn connectivity checking either on or off at runtime, so when it
    // cannot be read the effective state is unknown in both directions.
    let intern = match &files.intern {
        LayerBody::Absent | LayerBody::File(ConfigurationFile::Absent) => NmIntern::Absent,
        LayerBody::Unreadable(reason) | LayerBody::File(ConfigurationFile::Uncertain(reason)) => {
            NmIntern::Hidden(*reason)
        }
        LayerBody::Directory { .. } => return Err(Uncertainty::Malformed),
        LayerBody::File(file) => {
            admit(file)?;
            NmIntern::Present(file.clone())
        }
    };
    Ok(NmLayers {
        files: ordered,
        intern,
    })
}

fn directory_names(layer: &LayerBody) -> Result<BTreeSet<Vec<u8>>, Uncertainty> {
    match layer {
        LayerBody::Absent => Ok(BTreeSet::new()),
        LayerBody::Unreadable(reason) => Err(*reason),
        LayerBody::File(_) => Err(Uncertainty::Malformed),
        LayerBody::Directory { listing, .. } => match listing {
            DirectoryListing::Absent => Ok(BTreeSet::new()),
            DirectoryListing::Uncertain(reason) => Err(*reason),
            DirectoryListing::Complete(names) => Ok(names.iter().cloned().collect()),
        },
    }
}

fn push_file(
    ordered: &mut Vec<(ConfigurationFile, ManagementSource)>,
    layer: &LayerBody,
    source: ManagementSource,
) -> Result<(), Uncertainty> {
    match layer {
        LayerBody::Absent => Ok(()),
        LayerBody::Unreadable(reason) => Err(*reason),
        LayerBody::Directory { .. } => Err(Uncertainty::Malformed),
        LayerBody::File(file) => {
            admit(file)?;
            ordered.push((file.clone(), source));
            Ok(())
        }
    }
}

fn push_directory(
    ordered: &mut Vec<(ConfigurationFile, ManagementSource)>,
    layer: &LayerBody,
    hidden: &BTreeSet<Vec<u8>>,
    source: ManagementSource,
) -> Result<(), Uncertainty> {
    match layer {
        LayerBody::Absent => Ok(()),
        LayerBody::Unreadable(reason) => Err(*reason),
        LayerBody::File(_) => Err(Uncertainty::Malformed),
        LayerBody::Directory { listing, files } => {
            let DirectoryListing::Complete(names) = listing else {
                return match listing {
                    DirectoryListing::Absent => Ok(()),
                    DirectoryListing::Uncertain(reason) => Err(*reason),
                    DirectoryListing::Complete(_) => unreachable!(),
                };
            };
            for name in names {
                if hidden.contains(name) {
                    continue;
                }
                let Some(file) = files.get(name) else {
                    return Err(Uncertainty::Undetermined);
                };
                admit(file)?;
                ordered.push((file.clone(), source));
            }
            Ok(())
        }
    }
}

fn admit(file: &ConfigurationFile) -> Result<(), Uncertainty> {
    match file {
        ConfigurationFile::Absent | ConfigurationFile::Mask | ConfigurationFile::Regular(_) => {
            Ok(())
        }
        ConfigurationFile::Uncertain(reason) => Err(*reason),
    }
}

fn validated_keyfile_text(file: &ConfigurationFile) -> Result<Option<&str>, Uncertainty> {
    let ConfigurationFile::Regular(value) = file else {
        return Ok(None);
    };
    if value.kind != ValueKind::String {
        return Err(Uncertainty::Malformed);
    }
    let text = std::str::from_utf8(&value.bytes).map_err(|_| Uncertainty::Malformed)?;
    if text
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(Uncertainty::Malformed);
    }
    Ok(Some(text))
}

fn nm_user_connectivity_assignments(
    file: &ConfigurationFile,
) -> Result<Vec<(String, String)>, Uncertainty> {
    let Some(text) = validated_keyfile_text(file)? else {
        return Ok(Vec::new());
    };
    let mut relevant = false;
    let mut found = Vec::new();
    for line in text.split('\n') {
        if line.len() > 4096 {
            return Err(Uncertainty::Undetermined);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains('\r') {
            return Err(Uncertainty::Malformed);
        }
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.ends_with('\\') {
            return Err(Uncertainty::Malformed);
        }
        if line.starts_with('[') {
            let Some(name) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                return Err(Uncertainty::Malformed);
            };
            if name.contains(['[', ']']) {
                return Err(Uncertainty::Malformed);
            }
            // Dot-prefixed sections such as [.config] carry conditional/atomic
            // NetworkManager directives that this parser does not evaluate.
            if name.starts_with('.') {
                return Err(Uncertainty::Undetermined);
            }
            relevant = name == "connectivity";
            continue;
        }
        if !relevant {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim_matches([' ', '\t']);
        if key.is_empty() || key.chars().any(|ch| ch.is_whitespace()) {
            return Err(Uncertainty::Malformed);
        }
        if key.starts_with('.') || key.ends_with(['+', '-']) {
            return Err(Uncertainty::Undetermined);
        }
        found.push((key.to_owned(), raw.trim_matches([' ', '\t']).to_owned()));
    }
    Ok(found)
}

/// Applies NetworkManager-intern.conf overrides for `[connectivity]` to the
/// merged user-configuration values.
///
/// NetworkManager writes runtime overrides for non-intern groups using
/// `.set.<key>` paired with `.was.<key>` recording the user-configuration value
/// at write time (see NetworkManager `nm-config.c` `intern_config_read`). An
/// override applies only while `.was.<key>` still matches the merged user value
/// (absent `.was.<key>` matches an absent user key). Plain keys in `.intern.*`
/// groups are NetworkManager-internal metadata; any unexpected dot-prefixed
/// section, atomic marker, or unprefixed key in `[connectivity]` yields
/// `Uncertainty::Undetermined` rather than a false verdict.
fn apply_nm_intern_connectivity(
    file: &ConfigurationFile,
    values: &mut BTreeMap<String, (String, ManagementSource)>,
) -> Result<(), Uncertainty> {
    let Some(text) = validated_keyfile_text(file)? else {
        return Ok(());
    };
    let mut relevant = false;
    let mut set_values: BTreeMap<String, String> = BTreeMap::new();
    let mut was_values: BTreeMap<String, String> = BTreeMap::new();
    for line in text.split('\n') {
        if line.len() > 4096 {
            return Err(Uncertainty::Undetermined);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains('\r') {
            return Err(Uncertainty::Malformed);
        }
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.ends_with('\\') {
            return Err(Uncertainty::Malformed);
        }
        if line.starts_with('[') {
            let Some(name) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                return Err(Uncertainty::Malformed);
            };
            if name.contains(['[', ']']) {
                return Err(Uncertainty::Malformed);
            }
            if name.starts_with('.') && !name.starts_with(".intern.") {
                return Err(Uncertainty::Undetermined);
            }
            relevant = name == "connectivity";
            continue;
        }
        if !relevant {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim_matches([' ', '\t']);
        if key.is_empty() || key.chars().any(|ch| ch.is_whitespace()) {
            return Err(Uncertainty::Malformed);
        }
        let value = raw.trim_matches([' ', '\t']).to_owned();
        if let Some(base) = key.strip_prefix(".set.") {
            if base.is_empty() || base.starts_with('.') || base.ends_with(['+', '-']) {
                return Err(Uncertainty::Undetermined);
            }
            set_values.insert(base.to_owned(), value);
        } else if let Some(base) = key.strip_prefix(".was.") {
            if base.is_empty() || base.starts_with('.') || base.ends_with(['+', '-']) {
                return Err(Uncertainty::Undetermined);
            }
            was_values.insert(base.to_owned(), value);
        } else {
            return Err(Uncertainty::Undetermined);
        }
    }

    let mut keys: BTreeSet<String> = set_values.keys().cloned().collect();
    keys.extend(was_values.keys().cloned());
    for key in keys {
        if !matches!(key.as_str(), "enabled" | "uri" | "interval") {
            continue;
        }
        let user_value = values.get(&key).map(|(v, _)| v.as_str());
        let was_value = was_values.get(&key).map(String::as_str);
        if was_value == user_value {
            if let Some(override_value) = set_values.remove(&key) {
                values.insert(key, (override_value, ManagementSource::LocalPolicy));
            } else {
                values.remove(&key);
            }
        }
    }
    Ok(())
}

fn parse_bool(value: &str) -> Result<bool, Uncertainty> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Ok(true),
        "0" | "no" | "false" | "off" => Ok(false),
        _ => Err(Uncertainty::Malformed),
    }
}

fn popcon_participation(files: &PopconFiles) -> Result<Resolution, Uncertainty> {
    match &files.default_conf {
        LayerBody::Absent | LayerBody::File(ConfigurationFile::Absent) => {
            return Err(Uncertainty::Undetermined);
        }
        LayerBody::File(ConfigurationFile::Mask) => return Err(Uncertainty::Malformed),
        LayerBody::Unreadable(reason) | LayerBody::File(ConfigurationFile::Uncertain(reason)) => {
            return Err(*reason);
        }
        LayerBody::Directory { .. } => return Err(Uncertainty::Malformed),
        LayerBody::File(ConfigurationFile::Regular(_)) => {}
    }

    let mut ordered = Vec::new();
    push_file(&mut ordered, &files.default_conf, ManagementSource::Default)?;
    push_file(&mut ordered, &files.etc_main, ManagementSource::LocalPolicy)?;
    push_directory(
        &mut ordered,
        &files.etc_dropin,
        &BTreeSet::new(),
        ManagementSource::LocalPolicy,
    )?;

    let mut participate: Option<(String, ManagementSource)> = None;
    for (file, source) in ordered {
        if matches!(file, ConfigurationFile::Mask) {
            return Err(Uncertainty::Malformed);
        }
        for (key, value) in popcon_assignments(&file)? {
            if key == "PARTICIPATE" {
                participate = Some((value, source));
            }
        }
    }

    let Some((value, source)) = participate else {
        return Err(Uncertainty::Undetermined);
    };
    match value.as_str() {
        "no" => Ok(noted(
            Resolution::determined(disabled(), source),
            "merged PARTICIPATE is no",
        )),
        "" => Ok(noted(
            Resolution::determined(disabled(), source),
            "merged PARTICIPATE is empty",
        )),
        "yes" => Ok(noted(
            Resolution::determined(enabled(), source),
            "merged PARTICIPATE is yes",
        )),
        _ => Err(Uncertainty::Malformed),
    }
}

fn popcon_assignments(file: &ConfigurationFile) -> Result<Vec<(String, String)>, Uncertainty> {
    let ConfigurationFile::Regular(value) = file else {
        return Ok(Vec::new());
    };
    if value.kind != ValueKind::String {
        return Err(Uncertainty::Malformed);
    }
    let text = std::str::from_utf8(&value.bytes).map_err(|_| Uncertainty::Malformed)?;
    if text
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(Uncertainty::Malformed);
    }
    let mut found = Vec::new();
    for line in text.split('\n') {
        if line.len() > 4096 {
            return Err(Uncertainty::Undetermined);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains('\r') {
            return Err(Uncertainty::Malformed);
        }
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.ends_with('\\') {
            return Err(Uncertainty::Malformed);
        }
        let Some((key, raw)) = line.split_once('=') else {
            return Err(Uncertainty::Malformed);
        };
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || key.as_bytes()[0].is_ascii_digit()
        {
            return Err(Uncertainty::Malformed);
        }
        let parsed = parse_shell_literal(raw)?;
        found.push((key.to_owned(), parsed.to_owned()));
    }
    Ok(found)
}

fn parse_shell_literal(raw: &str) -> Result<&str, Uncertainty> {
    if raw.chars().any(|ch| {
        matches!(
            ch,
            ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '\\'
        )
    }) {
        return Err(Uncertainty::Malformed);
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(Uncertainty::Malformed);
        };
        if inner.contains('"') {
            return Err(Uncertainty::Malformed);
        }
        return Ok(inner);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err(Uncertainty::Malformed);
        };
        if inner.contains('\'') {
            return Err(Uncertainty::Malformed);
        }
        return Ok(inner);
    }
    if raw
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\''))
    {
        return Err(Uncertainty::Malformed);
    }
    Ok(raw)
}

fn parse_u32(value: &str) -> Result<u32, Uncertainty> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Uncertainty::Malformed);
    }
    value.parse().map_err(|_| Uncertainty::Malformed)
}

fn publishable_uri(uri: &str) -> Result<&str, Uncertainty> {
    if uri.len() > MAX_URI_BYTES
        || uri.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || !(uri.starts_with("http://") || uri.starts_with("https://"))
    {
        return Err(Uncertainty::Malformed);
    }
    let host = uri
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    if host.is_empty() || host.contains('@') {
        return Err(Uncertainty::Undetermined);
    }
    Ok(uri)
}

pub fn parse_dbus_string(text: &str) -> Option<String> {
    let rest = text.trim().strip_prefix("s ")?.trim();
    let rest = rest.strip_prefix('"')?;
    let rest = rest.strip_suffix('"')?;
    if rest.contains(['\\', '"']) || !matches!(rest, "yes" | "no" | "resolve") {
        return None;
    }
    Some(rest.to_owned())
}

fn parse_dbus_bool(text: &str) -> Option<bool> {
    match text.trim().strip_prefix("b ")?.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_dbus_u64(text: &str) -> Option<u64> {
    text.trim().strip_prefix("t ")?.trim().parse().ok()
}

fn parse_dbus_plain_string(text: &str) -> Option<String> {
    let rest = text.trim().strip_prefix("s ")?.trim();
    let rest = rest.strip_prefix('"')?;
    let rest = rest.strip_suffix('"')?;
    if rest.contains(['\\', '"']) || rest.len() > MAX_URI_BYTES {
        return None;
    }
    Some(rest.to_owned())
}

fn parse_gsettings_bool(stdout: &str) -> Option<bool> {
    match stdout.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

pub fn parse_link_object_paths(tree: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let marker = "/org/freedesktop/resolve1/link/_";
    let mut rest = tree;
    while let Some(index) = rest.find(marker) {
        let start = &rest[index..];
        let end = start
            .find(|ch: char| {
                !ch.is_ascii_digit() && ch != '/' && ch != '_' && !ch.is_ascii_alphabetic()
            })
            .unwrap_or(start.len());
        let path = &start[..end];
        if let Some(name) = path.rsplit('/').next()
            && name.starts_with('_')
            && name.len() > 1
            && name[1..].bytes().all(|byte| byte.is_ascii_digit())
        {
            paths.push(path.to_owned());
        }
        rest = &start[marker.len()..];
    }
    paths.sort();
    paths.dedup();
    paths
}

fn multicast_state(global: &str, links: &[String]) -> Result<(bool, String), Uncertainty> {
    let mut enabled_links = 0usize;
    let mut disabled_links = 0usize;
    if !matches!(global, "yes" | "no" | "resolve") {
        return Err(Uncertainty::Malformed);
    }
    for link in links {
        match link.as_str() {
            "no" => disabled_links += 1,
            "yes" | "resolve" => enabled_links += 1,
            _ => return Err(Uncertainty::Malformed),
        }
    }
    let off = global == "no" && enabled_links == 0;
    let note =
        format!("global {global}; {disabled_links} links no; {enabled_links} links yes or resolve");
    Ok((off, note))
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn enabled() -> SemanticState {
    SemanticState::new("enabled")
}

fn disabled() -> SemanticState {
    SemanticState::new("disabled")
}

fn uncertain(reason: Uncertainty) -> Resolution {
    Resolution::uncertain(reason, ManagementSource::LocalPolicy)
}

fn not_installed(note: &str) -> Resolution {
    noted(
        Resolution::inert(disabled(), ManagementSource::Default),
        note,
    )
}

fn noted(mut resolution: Resolution, note: impl Into<String>) -> Resolution {
    resolution.note = Some(note.into());
    resolution
}

pub fn read_live_network_manager() -> Option<NmFiles> {
    let installed = match installed(&[
        "/usr/bin/NetworkManager",
        "/usr/sbin/NetworkManager",
        "/usr/lib/systemd/system/NetworkManager.service",
        "/lib/systemd/system/NetworkManager.service",
    ]) {
        Ok(installed) => installed,
        Err(reason) => {
            return Some(NmFiles {
                installed: true,
                vendor_main: LayerBody::Unreadable(reason),
                vendor_dropin: LayerBody::Absent,
                run_dropin: LayerBody::Absent,
                etc_main: LayerBody::Absent,
                etc_dropin: LayerBody::Absent,
                intern: LayerBody::Absent,
            });
        }
    };
    Some(NmFiles {
        installed,
        vendor_main: live_file("/usr/lib/NetworkManager/NetworkManager.conf"),
        vendor_dropin: live_directory("/usr/lib/NetworkManager/conf.d"),
        run_dropin: live_directory("/run/NetworkManager/conf.d"),
        etc_main: live_file("/etc/NetworkManager/NetworkManager.conf"),
        etc_dropin: live_directory("/etc/NetworkManager/conf.d"),
        intern: live_file("/var/lib/NetworkManager/NetworkManager-intern.conf"),
    })
}

pub fn read_live_avahi() -> Option<AvahiFiles> {
    let installed = match installed(&[
        "/usr/sbin/avahi-daemon",
        "/usr/bin/avahi-daemon",
        "/usr/lib/systemd/system/avahi-daemon.service",
        "/lib/systemd/system/avahi-daemon.service",
    ]) {
        Ok(false) => {
            return Some(AvahiFiles {
                installed: false,
                active: Activity::Inactive,
                vendor_main: LayerBody::Absent,
                vendor_dropin: LayerBody::Absent,
                run_dropin: LayerBody::Absent,
                etc_main: LayerBody::Absent,
                etc_dropin: LayerBody::Absent,
            });
        }
        Ok(true) => true,
        Err(reason) => {
            return Some(AvahiFiles {
                installed: true,
                active: Activity::Unknown(reason),
                vendor_main: LayerBody::Absent,
                vendor_dropin: LayerBody::Absent,
                run_dropin: LayerBody::Absent,
                etc_main: LayerBody::Absent,
                etc_dropin: LayerBody::Absent,
            });
        }
    };
    Some(AvahiFiles {
        installed,
        active: systemctl_active("avahi-daemon.service"),
        vendor_main: live_file("/usr/lib/avahi/avahi-daemon.conf"),
        vendor_dropin: live_directory("/usr/lib/avahi/avahi-daemon.conf.d"),
        run_dropin: live_directory("/run/avahi/avahi-daemon.conf.d"),
        etc_main: live_file("/etc/avahi/avahi-daemon.conf"),
        etc_dropin: live_directory("/etc/avahi/avahi-daemon.conf.d"),
    })
}

pub fn read_live_resolved() -> Option<ResolvedRecord> {
    Some(match resolved_from_bus() {
        Ok(record) => record,
        Err(reason) => ResolvedRecord::Unreadable(reason),
    })
}

pub fn read_live_nm_runtime() -> Option<NmRuntimeRecord> {
    let Some(binary) = ["/usr/bin/busctl", "/bin/busctl"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        return Some(NmRuntimeRecord::Unreadable(Uncertainty::Undetermined));
    };
    let get = |prop: &str| {
        busctl(
            binary,
            &[
                "get-property",
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager",
                "org.freedesktop.NetworkManager",
                prop,
            ],
        )
    };
    let (enabled_reply, available_reply, uri_reply) = match (
        get("ConnectivityCheckEnabled"),
        get("ConnectivityCheckAvailable"),
        get("ConnectivityCheckUri"),
    ) {
        (Ok(e), Ok(a), Ok(u)) => (e, a, u),
        (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => {
            return Some(NmRuntimeRecord::Unreadable(r));
        }
    };
    let (BusReply::Text(e), BusReply::Text(a), BusReply::Text(u)) =
        (enabled_reply, available_reply, uri_reply)
    else {
        return Some(NmRuntimeRecord::NotRunning);
    };
    let (Some(enabled), Some(available), Some(uri)) = (
        parse_dbus_bool(&e),
        parse_dbus_bool(&a),
        parse_dbus_plain_string(&u),
    ) else {
        return Some(NmRuntimeRecord::Unreadable(Uncertainty::Malformed));
    };
    Some(NmRuntimeRecord::Loaded(NmRuntime {
        enabled,
        available,
        uri,
    }))
}

pub fn read_live_avahi_config_newer() -> Option<bool> {
    let binary = ["/usr/bin/busctl", "/bin/busctl"]
        .into_iter()
        .find(|path| Path::new(path).is_file())?;
    let BusReply::Text(text) = busctl(
        binary,
        &[
            "get-property",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/avahi_2ddaemon_2eservice",
            "org.freedesktop.systemd1.Service",
            "ExecMainStartTimestamp",
        ],
    )
    .ok()?
    else {
        return None;
    };
    let start_usec = parse_dbus_u64(&text)?;
    if start_usec == 0 {
        return None;
    }
    Some(last_change_usec(Path::new("/etc/avahi/avahi-daemon.conf"))? > start_usec)
}

/// When the file at `path` last changed, or was put there.
///
/// The modification time alone misses an older file moved or copied into place
/// with its time preserved. The change time cannot be set back that way.
fn last_change_usec(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    [std::fs::symlink_metadata(path), std::fs::metadata(path)]
        .into_iter()
        .map(|metadata| {
            let metadata = metadata.ok()?;
            let usec = |seconds: i64, nanos: i64| {
                u64::try_from(seconds.checked_mul(1_000_000)?.checked_add(nanos / 1000)?).ok()
            };
            Some(
                usec(metadata.mtime(), metadata.mtime_nsec())?
                    .max(usec(metadata.ctime(), metadata.ctime_nsec())?),
            )
        })
        .try_fold(0, |latest, changed| Some(latest.max(changed?)))
}

/// Whether the environment makes `gsettings` read something other than the
/// dconf database, in which case it prints schema defaults without a warning.
fn gsettings_hides_dconf(
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    has_dconf_module: impl Fn(&Path) -> bool,
) -> bool {
    let set = |name: &str| variable(name).filter(|value| !value.is_empty());
    set("GSETTINGS_BACKEND").is_some_and(|backend| backend != "dconf")
        || set("GIO_MODULE_DIR").is_some_and(|modules| !has_dconf_module(Path::new(&modules)))
}

/// Whether `gsettings` reported that it could not load or read dconf. It then
/// prints schema defaults and still exits 0.
///
/// A module that failed to load matters only when it is the dconf backend or
/// is not named: another GIO module, such as a virtual file system, has no
/// part in reading settings. Debug messages are not trouble.
fn gsettings_reports_trouble(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        ["WARNING **", "CRITICAL **", "ERROR **"]
            .iter()
            .any(|level| line.contains(level))
            || line
                .split_once("Failed to load module")
                .is_some_and(|(_, module)| {
                    !module.trim_end().ends_with(".so") || module.contains("dconf")
                })
    })
}

pub fn read_live_gsettings(
    key: GSettingsKey,
    host: &crate::model::host::HostFacts,
) -> Option<GSettingsRecord> {
    use crate::model::host::Fact;
    // Never run gsettings as root or outside a confirmed live user session:
    // running as root reads root's dconf database rather than the user's.
    if host.session.live_session != Fact::Known(true) || host.elevated != Fact::Known(false) {
        return None;
    }
    if gsettings_hides_dconf(
        |name| std::env::var_os(name),
        |modules| modules.join("libdconfsettings.so").is_file(),
    ) {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined));
    }
    let Some(binary) = ["/usr/bin/gsettings", "/bin/gsettings"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined));
    };
    let (schema, name) = key.schema_and_key();
    let get = match Command::new(binary).args(["get", schema, name]).output() {
        Ok(out) => out,
        Err(_) => return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined)),
    };
    if get.stdout.len() > MAX_COMMAND_BYTES || get.stderr.len() > MAX_COMMAND_BYTES {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined));
    }
    let stderr = String::from_utf8_lossy(&get.stderr);
    if gsettings_reports_trouble(&stderr) {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined));
    }
    if !get.status.success() {
        let stderr = stderr.to_ascii_lowercase();
        if stderr.contains("no such schema") || stderr.contains("no such key") {
            return Some(GSettingsRecord::SchemaMissing);
        }
        return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined));
    }
    let Some(enabled) = parse_gsettings_bool(&String::from_utf8_lossy(&get.stdout)) else {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Malformed));
    };
    let writable_out = match Command::new(binary)
        .args(["writable", schema, name])
        .output()
    {
        Ok(out)
            if out.status.success()
                && out.stdout.len() <= MAX_COMMAND_BYTES
                && !gsettings_reports_trouble(&String::from_utf8_lossy(&out.stderr)) =>
        {
            out
        }
        _ => return Some(GSettingsRecord::Unreadable(Uncertainty::Undetermined)),
    };
    let Some(writable) = parse_gsettings_bool(&String::from_utf8_lossy(&writable_out.stdout))
    else {
        return Some(GSettingsRecord::Unreadable(Uncertainty::Malformed));
    };
    Some(GSettingsRecord::Value { enabled, writable })
}

/// The user's own stored value for `key`, apart from any administrator default.
///
/// gsettings and a plain dconf read both return the value in effect, whoever
/// set it. This asks dconf with a profile that holds only the database the
/// active profile writes to. `None` means that could not be established.
pub fn read_live_gsettings_stored(key: GSettingsKey) -> Option<StoredBool> {
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::process::Stdio;
    if std::env::var_os("GSETTINGS_BACKEND").is_some_and(|backend| backend != "dconf") {
        return None;
    }
    let binary = ["/usr/bin/dconf", "/bin/dconf"]
        .into_iter()
        .find(|path| Path::new(path).is_file())?;
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    let database =
        dconf_user_database(
            uid,
            &|name| std::env::var_os(name),
            &|path| match std::fs::read(path) {
                Ok(bytes) => Ok(Some(String::from_utf8(bytes).map_err(|_| ())?)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(()),
            },
        )?;
    let (schema, name) = key.schema_and_key();
    let mut child = Command::new(binary)
        .args(["read", &format!("/{}/{name}", schema.replace('.', "/"))])
        .env("DCONF_PROFILE", "/dev/stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut stdin| writeln!(stdin, "user-db:{database}").is_ok());
    let out = child.wait_with_output().ok()?;
    // dconf reports a profile it could not use on stderr and still exits 0.
    if !sent || !out.status.success() || !out.stderr.is_empty() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    if text.trim().is_empty() {
        return Some(StoredBool::Unset);
    }
    parse_gsettings_bool(&text).map(StoredBool::Value)
}

/// The user database the active dconf profile writes to, following the search
/// order in dconf's `dconf-engine-profile.c`. `read` gives `Ok(None)` for a
/// missing file.
///
/// `None` when the first source is not a user database, when nothing is
/// writable, or when a file cannot be read.
fn dconf_user_database(
    uid: u32,
    variable: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    read: &dyn Fn(&Path) -> Result<Option<String>, ()>,
) -> Option<String> {
    // A mandatory profile outranks DCONF_PROFILE, so nothing can look past it.
    if read(Path::new(&format!("/run/dconf/user/{uid}"))) != Ok(None) {
        return None;
    }
    let named = |name: &std::ffi::OsStr| {
        let data = variable("XDG_DATA_DIRS")
            .filter(|dirs| !dirs.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        std::iter::once(PathBuf::from("/etc"))
            .chain(std::env::split_paths(&data).filter(|dir| dir.is_absolute()))
            .map(|root| read(&root.join("dconf/profile").join(name)))
            .find(|found| *found != Ok(None))
            .unwrap_or(Ok(None))
    };
    let profile = match variable("DCONF_PROFILE") {
        // A profile that was asked for and is missing leaves nothing writable.
        Some(name) if Path::new(&name).is_absolute() => read(Path::new(&name)).ok()??,
        Some(name) => named(&name).ok()??,
        None => {
            let runtime = PathBuf::from(variable("XDG_RUNTIME_DIR")?).join("dconf/profile");
            match read(&runtime).ok()? {
                Some(profile) => profile,
                None => match named("user".as_ref()).ok()? {
                    Some(profile) => profile,
                    None => return Some("user".to_owned()),
                },
            }
        }
    };
    let first = profile
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .find(|line| !line.is_empty())?;
    let name = first.strip_prefix("user-db:")?;
    (!name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\0']))
        .then(|| name.to_owned())
}

pub fn read_live_kde_feedback() -> Option<KdeFeedbackFiles> {
    let user_root = crate::platform::xdg::user_root("XDG_CONFIG_HOME", ".config");
    let config_dirs = std::env::var_os("XDG_CONFIG_DIRS");
    let user_file = |name: &str| match &user_root {
        Some(root) => live_file(root.join(name)),
        None => LayerBody::Unreadable(Uncertainty::Undetermined),
    };
    Some(KdeFeedbackFiles {
        user: user_file(KDE_LEVEL_FILE),
        system_kiosk: live_file(Path::new(KDE_SYSTEM_ROOT).join(KDE_LEVEL_FILE)),
        user_force_off: user_file(KDE_PROVIDER_FILE),
        admin_force_off: live_file(Path::new(KDE_SYSTEM_ROOT).join(KDE_PROVIDER_FILE)),
        other_config_dir: kde_other_config_dir(config_dirs.clone(), |path| {
            !matches!(
                std::fs::symlink_metadata(path),
                Err(error) if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                )
            )
        }),
        user_organization: match &user_root {
            Some(root) => live_linked_file(&root.join(KDE_ORGANIZATION_FILE)),
            None => LayerBody::Unreadable(Uncertainty::Undetermined),
        },
        admin_organization: live_linked_file(
            &Path::new(KDE_SYSTEM_ROOT).join(KDE_ORGANIZATION_FILE),
        ),
        globals: kde_globals_paths(user_root.as_deref(), config_dirs)
            .iter()
            .map(|path| live_linked_file(path))
            .filter(|layer| !matches!(layer, LayerBody::Absent))
            .collect(),
    })
}

/// Read a file the way KDE opens it, through links. These files often live in
/// a managed dotfile directory, and only whether they set one key is used.
fn live_linked_file(path: &Path) -> LayerBody {
    match std::fs::canonicalize(path) {
        Ok(target) => live_file(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => LayerBody::Absent,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            LayerBody::Unreadable(Uncertainty::Denied)
        }
        Err(_) => LayerBody::Unreadable(Uncertainty::Undetermined),
    }
}

/// Every file KConfig merges as global configuration, in no order.
fn kde_globals_paths(
    user_root: Option<&Path>,
    config_dirs: Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let mut roots: BTreeSet<PathBuf> = user_root.map(Path::to_path_buf).into_iter().collect();
    roots.insert(KDE_SYSTEM_ROOT.into());
    roots.extend(
        std::env::split_paths(&config_dirs.unwrap_or_default()).filter(|path| path.is_absolute()),
    );
    let mut paths = vec![PathBuf::from("/etc/kde5rc")];
    for root in roots {
        paths.push(root.join("kdeglobals"));
        paths.push(root.join("system.kdeglobals"));
    }
    paths
}

const KDE_SYSTEM_ROOT: &str = "/etc/xdg";
const KDE_LEVEL_FILE: &str = "PlasmaUserFeedback";
const KDE_PROVIDER_FILE: &str = "KDE/UserFeedback.conf";
const KDE_ORGANIZATION_FILE: &str = "KDE.conf";

/// Whether the system directories KDE searches differ from `/etc/xdg` in a
/// way that matters: another listed directory holds a feedback file, or
/// `/etc/xdg` holds one and is not listed.
fn kde_other_config_dir(
    config_dirs: Option<std::ffi::OsString>,
    exists: impl Fn(&Path) -> bool,
) -> bool {
    let Some(config_dirs) = config_dirs.filter(|value| !value.is_empty()) else {
        return false;
    };
    let holds = |root: &Path| {
        [KDE_LEVEL_FILE, KDE_PROVIDER_FILE, KDE_ORGANIZATION_FILE]
            .iter()
            .any(|name| exists(&root.join(name)))
    };
    let system = Path::new(KDE_SYSTEM_ROOT);
    let listed: Vec<PathBuf> = std::env::split_paths(&config_dirs)
        .filter(|path| path.is_absolute())
        .collect();
    listed.iter().any(|root| root != system && holds(root))
        || (!listed.iter().any(|root| root == system) && holds(system))
}

pub fn read_live_thumbnails() -> Option<ThumbnailRecord> {
    Some(match thumbnail_directory() {
        Ok(path) => match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                ThumbnailRecord::Unreadable(Uncertainty::Undetermined)
            }
            Ok(_) => match directory_size(&path) {
                Ok(record) => record,
                Err(reason) => ThumbnailRecord::Unreadable(reason),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => ThumbnailRecord::Absent,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                ThumbnailRecord::Unreadable(Uncertainty::Denied)
            }
            Err(_) => ThumbnailRecord::Unreadable(Uncertainty::Undetermined),
        },
        Err(reason) => ThumbnailRecord::Unreadable(reason),
    })
}

pub fn read_live_popcon() -> Option<PopconFiles> {
    let installed = match installed(&["/usr/sbin/popularity-contest"]) {
        Ok(false) => {
            return Some(PopconFiles {
                installed: false,
                default_conf: LayerBody::Absent,
                etc_main: LayerBody::Absent,
                etc_dropin: LayerBody::Absent,
            });
        }
        Ok(true) => true,
        Err(reason) => {
            return Some(PopconFiles {
                installed: true,
                default_conf: LayerBody::Unreadable(reason),
                etc_main: LayerBody::Absent,
                etc_dropin: LayerBody::Absent,
            });
        }
    };
    Some(PopconFiles {
        installed,
        default_conf: live_file("/usr/share/popularity-contest/default.conf"),
        etc_main: live_file("/etc/popularity-contest.conf"),
        etc_dropin: live_directory("/etc/popularity-contest.d"),
    })
}

fn live_file(path: impl AsRef<Path>) -> LayerBody {
    match systemd::read_regular(path.as_ref()) {
        ConfigurationFile::Absent => LayerBody::Absent,
        other => LayerBody::File(other),
    }
}

fn live_directory(path: &str) -> LayerBody {
    let (listing, files) = systemd::read_conf_directory(Path::new(path));
    match listing {
        DirectoryListing::Absent => LayerBody::Absent,
        DirectoryListing::Uncertain(reason) => LayerBody::Unreadable(reason),
        DirectoryListing::Complete(_) => LayerBody::Directory { listing, files },
    }
}

fn installed(paths: &[&str]) -> Result<bool, Uncertainty> {
    let mut denied = false;
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Uncertainty::Undetermined);
            }
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => return Err(Uncertainty::Undetermined),
        }
    }
    if denied {
        Err(Uncertainty::Denied)
    } else {
        Ok(false)
    }
}

pub(super) fn systemctl_active(unit: &str) -> Activity {
    let Some(binary) = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        return Activity::Unknown(Uncertainty::Undetermined);
    };
    let Ok(output) = Command::new(binary).args(["is-active", unit]).output() else {
        return Activity::Unknown(Uncertainty::Undetermined);
    };
    if output.stdout.len() > MAX_COMMAND_BYTES {
        return Activity::Unknown(Uncertainty::Undetermined);
    }
    activity_from_is_active(&String::from_utf8_lossy(&output.stdout))
}

/// Classify `systemctl is-active` stdout. The command prints the process
/// state, not whether the unit is enabled and not whether publishing is off.
fn activity_from_is_active(stdout: &str) -> Activity {
    match stdout.trim() {
        "active" | "activating" | "reloading" => Activity::Active,
        "inactive" | "failed" | "deactivating" => Activity::Inactive,
        _ => Activity::Unknown(Uncertainty::Undetermined),
    }
}

fn resolved_from_bus() -> Result<ResolvedRecord, Uncertainty> {
    let Some(binary) = ["/usr/bin/busctl", "/bin/busctl"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        // Without busctl we cannot tell whether systemd-resolved is running.
        return Err(Uncertainty::Undetermined);
    };
    resolved_from_bus_with(|args| busctl(binary, args))
}

fn resolved_from_bus_with(
    mut query: impl FnMut(&[&str]) -> Result<BusReply, Uncertainty>,
) -> Result<ResolvedRecord, Uncertainty> {
    let llmnr = query(&[
        "get-property",
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
        "LLMNR",
    ])?;
    let mdns = query(&[
        "get-property",
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
        "MulticastDNS",
    ])?;
    let tree = query(&["tree", "org.freedesktop.resolve1"])?;
    let (llmnr, mdns, tree) = match (llmnr, mdns, tree) {
        (BusReply::Text(llmnr), BusReply::Text(mdns), BusReply::Text(tree)) => (llmnr, mdns, tree),
        // Report NotPresent only when every manager query consistently reports
        // the service absent. A mixed reply indicates a mid-probe restart or
        // partial visibility and must stay undetermined, never inert pass.
        (BusReply::NotPresent, BusReply::NotPresent, BusReply::NotPresent) => {
            return Ok(ResolvedRecord::NotPresent);
        }
        _ => return Err(Uncertainty::Undetermined),
    };
    let llmnr = parse_dbus_string(&llmnr).ok_or(Uncertainty::Malformed)?;
    let mdns = parse_dbus_string(&mdns).ok_or(Uncertainty::Malformed)?;
    let mut links_llmnr = Vec::new();
    let mut links_mdns = Vec::new();
    for path in parse_link_object_paths(&tree) {
        if !path.starts_with("/org/freedesktop/resolve1/link/_") {
            return Err(Uncertainty::Malformed);
        }
        // The manager already responded above, so a vanished link or service
        // disappearance mid-loop is undetermined rather than absent service.
        let link_llmnr = match query(&[
            "get-property",
            "org.freedesktop.resolve1",
            &path,
            "org.freedesktop.resolve1.Link",
            "LLMNR",
        ])? {
            BusReply::Text(text) => parse_dbus_string(&text).ok_or(Uncertainty::Malformed)?,
            BusReply::NotPresent => return Err(Uncertainty::Undetermined),
        };
        let link_mdns = match query(&[
            "get-property",
            "org.freedesktop.resolve1",
            &path,
            "org.freedesktop.resolve1.Link",
            "MulticastDNS",
        ])? {
            BusReply::Text(text) => parse_dbus_string(&text).ok_or(Uncertainty::Malformed)?,
            BusReply::NotPresent => return Err(Uncertainty::Undetermined),
        };
        links_llmnr.push(link_llmnr);
        links_mdns.push(link_mdns);
    }
    Ok(ResolvedRecord::Values {
        llmnr,
        mdns,
        links_llmnr,
        links_mdns,
    })
}

enum BusReply {
    Text(String),
    NotPresent,
}

fn busctl(binary: &str, args: &[&str]) -> Result<BusReply, Uncertainty> {
    let output = Command::new(binary)
        .args(args)
        .output()
        .map_err(|_| Uncertainty::Undetermined)?;
    if output.stdout.len() > MAX_COMMAND_BYTES || output.stderr.len() > MAX_COMMAND_BYTES {
        return Err(Uncertainty::Undetermined);
    }
    if output.status.success() {
        let text = String::from_utf8(output.stdout).map_err(|_| Uncertainty::Malformed)?;
        return Ok(BusReply::Text(text));
    }
    classify_busctl_failure(&String::from_utf8_lossy(&output.stderr))
}

/// Classify a failed busctl call from its error text.
///
/// A bus that cannot be reached says nothing about whether the service runs.
/// "Failed to connect to bus: No such file or directory" names a missing bus
/// socket, so the connection failure is tested before any absence phrase.
fn classify_busctl_failure(stderr: &str) -> Result<BusReply, Uncertainty> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("failed to connect") {
        return Err(Uncertainty::Undetermined);
    }
    if lower.contains("not provided by any")
        || lower.contains("name has no owner")
        || lower.contains("service unknown")
        || lower.contains("no such file")
    {
        return Ok(BusReply::NotPresent);
    }
    Err(Uncertainty::Undetermined)
}

fn thumbnail_directory() -> Result<PathBuf, Uncertainty> {
    if let Some(cache) = std::env::var_os("XDG_CACHE_HOME")
        && !cache.is_empty()
    {
        let cache = PathBuf::from(cache);
        if !cache.is_absolute() {
            return Err(Uncertainty::Undetermined);
        }
        return Ok(cache.join("thumbnails"));
    }
    let Some(home) = std::env::var_os("HOME") else {
        return Err(Uncertainty::Undetermined);
    };
    if home.is_empty() {
        return Err(Uncertainty::Undetermined);
    }
    Ok(PathBuf::from(home).join(".cache").join("thumbnails"))
}

fn directory_size(root: &Path) -> Result<ThumbnailRecord, Uncertainty> {
    directory_size_with_cap(root, MAX_WALK_ENTRIES)
}

fn directory_size_with_cap(
    root: &Path,
    max_entries: usize,
) -> Result<ThumbnailRecord, Uncertainty> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = 0usize;
    let mut total = 0u64;
    while let Some(directory) = pending.pop() {
        let read = std::fs::read_dir(&directory).map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                Uncertainty::Denied
            } else {
                Uncertainty::Undetermined
            }
        })?;
        for entry in read {
            let entry = entry.map_err(|_| Uncertainty::Undetermined)?;
            entries += 1;
            if entries > max_entries {
                if total > 0 {
                    return Ok(ThumbnailRecord::PresentAtLeast {
                        bytes: total,
                        entries: max_entries,
                    });
                }
                return Err(Uncertainty::Undetermined);
            }
            let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    Uncertainty::Denied
                } else {
                    Uncertainty::Undetermined
                }
            })?;
            if metadata.file_type().is_symlink() {
                return Err(Uncertainty::Undetermined);
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
            } else {
                return Err(Uncertainty::Undetermined);
            }
        }
    }
    Ok(ThumbnailRecord::Present(total))
}

pub fn text_file(bytes: &[u8]) -> LayerBody {
    LayerBody::File(ConfigurationFile::Regular(RawValue::new(
        ValueKind::String,
        bytes.to_vec(),
    )))
}

pub fn absent_files() -> NmFiles {
    NmFiles {
        installed: true,
        vendor_main: LayerBody::Absent,
        vendor_dropin: LayerBody::Absent,
        run_dropin: LayerBody::Absent,
        etc_main: LayerBody::Absent,
        etc_dropin: LayerBody::Absent,
        intern: LayerBody::Absent,
    }
}

pub fn absent_avahi() -> AvahiFiles {
    AvahiFiles {
        installed: true,
        active: Activity::Active,
        vendor_main: LayerBody::Absent,
        vendor_dropin: LayerBody::Absent,
        run_dropin: LayerBody::Absent,
        etc_main: LayerBody::Absent,
        etc_dropin: LayerBody::Absent,
    }
}

pub fn dropin(name: &str, bytes: &[u8]) -> LayerBody {
    let mut files = BTreeMap::new();
    files.insert(
        name.as_bytes().to_vec(),
        ConfigurationFile::Regular(RawValue::new(ValueKind::String, bytes.to_vec())),
    );
    LayerBody::Directory {
        listing: DirectoryListing::Complete(vec![name.as_bytes().to_vec()]),
        files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::outcome::Outcome;
    use crate::report::Report;

    fn checked(id: &str, profile: &str, records: ExposureRecords) -> (Outcome, Option<String>) {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader_with_exposure([], records);
        let context = crate::test_context::context(&host, &reader);
        let report =
            Report::build_with_context(&context, Some(profile), None, &[id.to_owned()], &[]);
        assert_eq!(report.results.len(), 1, "{id}");
        let result = &report.results[0];
        (result.outcome, result.note.clone())
    }

    #[test]
    fn an_unreachable_bus_is_undetermined_never_a_missing_service() {
        for stderr in [
            "Failed to connect to bus: No such file or directory\n",
            "Failed to connect to system scope bus via local transport: No such file or directory\n",
            "Failed to connect to bus: Permission denied\n",
        ] {
            assert!(
                matches!(
                    classify_busctl_failure(stderr),
                    Err(Uncertainty::Undetermined)
                ),
                "{stderr}"
            );
        }
        assert!(matches!(
            classify_busctl_failure(
                "Failed to get property: The name org.freedesktop.resolve1 was not provided by any .service files\n"
            ),
            Ok(BusReply::NotPresent)
        ));
        assert!(matches!(
            classify_busctl_failure("unexpected failure\n"),
            Err(Uncertainty::Undetermined)
        ));
        // A busctl binary that cannot be started is never a missing service.
        assert!(matches!(
            busctl("/nonexistent/privr-synthetic-busctl", &["status"]),
            Err(Uncertainty::Undetermined)
        ));
    }

    #[test]
    fn parsers_accept_resolved_property_text_and_link_paths() {
        assert_eq!(parse_dbus_string("s \"no\"\n").as_deref(), Some("no"));
        assert_eq!(
            parse_dbus_string("s \"resolve\"").as_deref(),
            Some("resolve")
        );
        assert!(parse_dbus_string("s \"maybe\"").is_none());
        assert!(parse_dbus_string("b true").is_none());
        let tree = "\
└─ /org/freedesktop/resolve1
  └─ /org/freedesktop/resolve1/link
    ├─ /org/freedesktop/resolve1/link/_31
    └─ /org/freedesktop/resolve1/link/_2
";
        assert_eq!(
            parse_link_object_paths(tree),
            [
                "/org/freedesktop/resolve1/link/_2".to_owned(),
                "/org/freedesktop/resolve1/link/_31".to_owned()
            ]
        );
    }

    #[test]
    fn networkmanager_fixtures_cover_precedence_absence_and_failure() {
        let uri = b"[connectivity]\nuri=http://ping.archlinux.org/nm-check.txt\n";
        let mut vendor = absent_files();
        vendor.vendor_dropin = dropin("20-connectivity.conf", uri);
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(vendor),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Drift);
        assert!(
            note.unwrap()
                .contains("http://ping.archlinux.org/nm-check.txt")
        );

        let mut etc = absent_files();
        etc.vendor_dropin = dropin("20-connectivity.conf", uri);
        etc.etc_main = text_file(b"[connectivity]\nenabled=false\n");
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(etc),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("enabled false"));

        let mut shadowed = absent_files();
        shadowed.vendor_dropin = dropin("20-connectivity.conf", uri);
        shadowed.etc_dropin = dropin(
            "20-connectivity.conf",
            b"[connectivity]\nuri=https://example.invalid/nm\n",
        );
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(shadowed),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Drift);
        let note = note.unwrap();
        assert!(note.contains("https://example.invalid/nm"));
        assert!(!note.contains("ping.archlinux.org"));

        let mut missing = absent_files();
        missing.installed = false;
        let (outcome, _) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(missing),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::NotApplicable);

        let mut hidden_on = absent_files();
        hidden_on.vendor_dropin = dropin("20-connectivity.conf", uri);
        hidden_on.intern = LayerBody::File(ConfigurationFile::Uncertain(Uncertainty::Denied));
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(hidden_on),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
        let hidden_note = note.unwrap();
        assert!(hidden_note.contains("readable configuration enables checking"));
        assert!(hidden_note.contains("http://ping.archlinux.org/nm-check.txt"));
        assert!(hidden_note.contains("runtime override file could not be read"));

        let mut hidden_off = absent_files();
        hidden_off.etc_main = text_file(b"[connectivity]\nenabled=false\n");
        hidden_off.intern = LayerBody::Unreadable(Uncertainty::Denied);
        let (outcome, _) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(hidden_off),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);

        let mut runtime_off = absent_files();
        runtime_off.vendor_dropin = dropin("20-connectivity.conf", uri);
        runtime_off.intern = text_file(
            b"[.intern.config]\n# internal metadata\n[connectivity]\n.set.enabled=false\n",
        );
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(runtime_off),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("enabled false"));

        // Runtime override re-enables checking when .was.enabled matches etc_main.
        let mut runtime_re_enabled = absent_files();
        runtime_re_enabled.vendor_dropin = dropin("20-connectivity.conf", uri);
        runtime_re_enabled.etc_main = text_file(b"[connectivity]\nenabled=false\n");
        runtime_re_enabled.intern =
            text_file(b"[connectivity]\n.set.enabled=true\n.was.enabled=false\n");
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(runtime_re_enabled),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Drift);
        assert!(
            note.unwrap()
                .contains("http://ping.archlinux.org/nm-check.txt")
        );

        // Stale runtime override whose .was.enabled no longer matches etc_main is ignored.
        let mut runtime_stale = absent_files();
        runtime_stale.vendor_dropin = dropin("20-connectivity.conf", uri);
        runtime_stale.etc_main = text_file(b"[connectivity]\nenabled=false\n");
        runtime_stale.intern = text_file(b"[connectivity]\n.set.enabled=true\n.was.enabled=true\n");
        let (outcome, note) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(runtime_stale),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("enabled false"));

        // Unrecognized intern.conf formats (plain key, unknown prefix, atomic section)
        // must yield Unknown, never Pass.
        for bad_intern in [
            b"[connectivity]\nenabled=false\n".as_slice(),
            b"[connectivity]\n.overwrite=true\n.set.enabled=false\n".as_slice(),
            b"[.config]\nenable=nm-version:1.40\n[connectivity]\n.set.enabled=false\n".as_slice(),
        ] {
            let mut unknown_intern = absent_files();
            unknown_intern.vendor_dropin = dropin("20-connectivity.conf", uri);
            unknown_intern.etc_main = text_file(b"[connectivity]\nenabled=false\n");
            unknown_intern.intern = text_file(bad_intern);
            let (outcome, _) = checked(
                "networkmanager.connectivity.check",
                "baseline",
                ExposureRecords {
                    network_manager: Some(unknown_intern),
                    ..ExposureRecords::default()
                },
            );
            assert_eq!(outcome, Outcome::Unknown);
        }

        let mut denied = absent_files();
        denied.etc_dropin = LayerBody::Unreadable(Uncertainty::Denied);
        let (outcome, _) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords {
                network_manager: Some(denied),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);

        let (outcome, _) = checked(
            "networkmanager.connectivity.check",
            "baseline",
            ExposureRecords::default(),
        );
        assert_eq!(outcome, Outcome::Unknown);
    }

    #[test]
    fn avahi_fixtures_cover_defaults_overrides_and_absence() {
        let mut stock = absent_avahi();
        stock.etc_main = text_file(b"[server]\nuse-ipv4=yes\n");
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(stock),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Drift);
        assert!(note.unwrap().contains("publish-addresses yes"));

        // The daemon does not start without its one file. A running daemon
        // with no file was started from somewhere this probe did not read.
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(absent_avahi()),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);

        let mut disabled = absent_avahi();
        disabled.etc_main = text_file(b"[publish]\ndisable-publishing=yes\n");
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(disabled),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);

        // avahi-daemon reads no drop-in directory. A drop-in that says
        // disable-publishing is not in effect and must never pass.
        let mut drop_in = absent_avahi();
        drop_in.etc_main = text_file(b"[publish]\npublish-addresses=yes\n");
        drop_in.etc_dropin = dropin("10-quiet.conf", b"[publish]\ndisable-publishing=yes\n");
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(drop_in),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
        assert_ne!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("drop-in"));
        for layer in 0..4 {
            let mut layered = absent_avahi();
            layered.etc_main = text_file(b"[publish]\ndisable-publishing=yes\n");
            let body = dropin("10-loud.conf", b"[publish]\ndisable-publishing=no\n");
            match layer {
                0 => layered.vendor_main = text_file(b"[publish]\ndisable-publishing=no\n"),
                1 => layered.vendor_dropin = body,
                2 => layered.run_dropin = body,
                _ => layered.etc_dropin = LayerBody::Unreadable(Uncertainty::Denied),
            }
            let (outcome, _) = checked(
                "avahi.mdns.publishing",
                "strict",
                ExposureRecords {
                    avahi: Some(layered),
                    avahi_config_newer: Some(false),
                    ..ExposureRecords::default()
                },
            );
            assert_eq!(outcome, Outcome::Unknown, "layer {layer}");
        }
        let mut empty_layer = absent_avahi();
        empty_layer.etc_main = text_file(b"[publish]\ndisable-publishing=yes\n");
        empty_layer.etc_dropin = LayerBody::Directory {
            listing: DirectoryListing::Complete(Vec::new()),
            files: BTreeMap::new(),
        };
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(empty_layer),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);

        let mut gone = absent_avahi();
        gone.installed = false;
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(gone),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::NotApplicable);

        let mut denied = absent_avahi();
        denied.etc_main = LayerBody::Unreadable(Uncertainty::Denied);
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(denied),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
    }

    #[test]
    fn is_active_tokens_distinguish_running_from_stopped_failed_and_unknown() {
        for token in ["active", "activating", "reloading", " active\n"] {
            assert_eq!(
                activity_from_is_active(token),
                Activity::Active,
                "{token:?}"
            );
        }
        // These three tokens share one state. A stopped, failed, or stopping
        // daemon must not become a pass while the publish settings stay on.
        for token in ["inactive", "failed", "deactivating", " failed\n"] {
            assert_eq!(
                activity_from_is_active(token),
                Activity::Inactive,
                "{token:?}"
            );
        }
        for token in [
            "",
            "unknown",
            "not-found",
            "maintenance",
            "INACTIVE",
            "failed extra",
        ] {
            assert!(
                matches!(
                    activity_from_is_active(token),
                    Activity::Unknown(Uncertainty::Undetermined)
                ),
                "{token:?}"
            );
        }
    }

    #[test]
    fn stopped_avahi_does_not_pass_unless_publish_settings_are_off() {
        let host = crate::test_context::host("arch", "hyprland");
        let mut commented = absent_avahi();
        commented.active = Activity::Inactive;
        commented.etc_main =
            text_file(b"[publish]\n# disable-publishing=yes\n# /home/secret-user\n");
        let reader = crate::test_context::reader_with_exposure(
            [],
            ExposureRecords {
                avahi: Some(commented),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        let context = crate::test_context::context(&host, &reader);
        let report = Report::build_with_context(
            &context,
            Some("strict"),
            None,
            &["avahi.mdns.publishing".to_owned()],
            &[],
        );
        let result = &report.results[0];
        assert_eq!(result.outcome, Outcome::Unknown);
        assert_ne!(result.outcome, Outcome::Pass);
        assert!(!report.complete);
        assert!(!result.confident);
        assert_eq!(result.observed, None);
        assert_eq!(result.observation_reason, Some(Uncertainty::Undetermined));
        assert_eq!(result.management_source, ManagementSource::Unknown);
        let note = result.note.as_deref().expect("note");
        assert!(note.contains("service inactive"));
        assert!(note.contains("publish-addresses yes"));
        assert!(note.contains("does not establish that publishing is off"));
        assert!(!note.contains('/'));
        assert!(!note.contains("secret-user"));
        let json = serde_json::to_string(&report).expect("report json");
        assert!(!json.contains("secret-user"));

        let mut disabled = absent_avahi();
        disabled.active = Activity::Inactive;
        disabled.etc_main = text_file(b"[publish]\ndisable-publishing=yes\n# /home/secret-user\n");
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(disabled),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);
        let note = note.expect("note");
        assert!(note.contains("disable-publishing yes"));
        assert!(note.contains("service inactive"));
        assert!(!note.contains("does not establish"));
        assert!(!note.contains("secret-user"));
        assert!(!note.contains('/'));

        let mut quiet = absent_avahi();
        quiet.active = Activity::Inactive;
        quiet.etc_main = text_file(
            b"[publish]\npublish-addresses=no\npublish-hinfo=no\npublish-workstation=no\n",
        );
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(quiet),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
        assert_ne!(outcome, Outcome::Pass);
        let note = note.expect("note");
        assert!(note.contains("publish-addresses no"));
        assert!(note.contains("publish-hinfo no"));
        assert!(note.contains("publish-workstation no"));
        assert!(!note.contains('/'));

        // Host records off does not stop static or D-Bus services from
        // being announced, even while the daemon runs.
        let mut quiet_running = absent_avahi();
        quiet_running.etc_main = text_file(
            b"[publish]\npublish-addresses=no\npublish-hinfo=no\npublish-workstation=no\n",
        );
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(quiet_running),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
        assert_ne!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("static service files"));
    }

    #[test]
    fn avahi_decoder_matches_the_daemon_parser() {
        // is_yes reads only the first character.
        for (value, expected) in [
            ("yes", true),
            ("Yes", true),
            ("true", true),
            ("T", true),
            ("1", true),
            ("yesno", true),
            ("on", false),
            ("ON", false),
            ("enable", false),
            ("no", false),
            ("", false),
            (" yes", false),
        ] {
            assert_eq!(avahi_is_yes(value), expected, "{value:?}");
        }
        // Group and key names match without regard to ASCII case.
        let values =
            avahi_publish_settings("[PUBLISH]\nDisable-Publishing=yes\n").expect("decoded");
        assert_eq!(values.get("disable-publishing"), Some(&true));
        // Leading whitespace is skipped, `%` starts a comment, and a
        // carriage return ends the line.
        let values =
            avahi_publish_settings("% note\n  [publish]\n\tdisable-publishing=yes\r ignored\n")
                .expect("decoded");
        assert_eq!(values.get("disable-publishing"), Some(&true));
        // The daemon refuses these files, so nothing is established.
        for text in [
            "[publish]\ndisable-publishing = yes\n",
            "[publish]\nunknown-key=yes\n",
            "[ publish ]\ndisable-publishing=yes\n",
            "[unknown]\n",
            "disable-publishing=yes\n",
            "[publish]\ndisable-publishing\n",
            "[publish\n",
        ] {
            assert_eq!(
                avahi_publish_settings(text),
                Err(Uncertainty::Malformed),
                "{text:?}"
            );
        }
        // Disagreeing duplicates and over-long lines are not guessed.
        assert_eq!(
            avahi_publish_settings("[publish]\ndisable-publishing=yes\ndisable-publishing=no\n"),
            Err(Uncertainty::Undetermined)
        );
        let long = format!("[publish]\n#{}\ndisable-publishing=yes\n", "x".repeat(1100));
        assert_eq!(
            avahi_publish_settings(&long),
            Err(Uncertainty::Undetermined)
        );
        // Keys in other groups are not publish settings.
        let values = avahi_publish_settings("[server]\ndisable-publishing=yes\n").expect("decoded");
        assert!(values.is_empty());
    }

    #[test]
    fn avahi_values_the_daemon_reads_as_no_never_pass() {
        for text in [
            b"[publish]\ndisable-publishing=on\n".as_slice(),
            b"[publish]\ndisable-publishing=enable\n".as_slice(),
            b"[publish]\ndisable-publishing=\n".as_slice(),
            b"[publish]\ndisable-publishing = yes\n".as_slice(),
            b"[server]\ndisable-publishing=yes\n".as_slice(),
            b"# [publish]\n# disable-publishing=yes\n".as_slice(),
        ] {
            let mut files = absent_avahi();
            files.etc_main = text_file(text);
            let (outcome, _) = checked(
                "avahi.mdns.publishing",
                "strict",
                ExposureRecords {
                    avahi: Some(files),
                    avahi_config_newer: Some(false),
                    ..ExposureRecords::default()
                },
            );
            assert_ne!(outcome, Outcome::Pass, "{}", String::from_utf8_lossy(text));
        }
        let mut upper = absent_avahi();
        upper.etc_main = text_file(b"[Publish]\nDISABLE-PUBLISHING=True\n");
        let (outcome, _) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(upper),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Pass);
    }

    #[test]
    fn resolved_and_thumbnail_fixtures_do_not_pass_without_evidence() {
        let quiet = ResolvedRecord::Values {
            llmnr: "no".to_owned(),
            mdns: "no".to_owned(),
            links_llmnr: vec!["no".to_owned(), "no".to_owned()],
            links_mdns: vec!["no".to_owned()],
        };
        let (llmnr, _) = checked(
            "systemd.resolved.llmnr",
            "baseline",
            ExposureRecords {
                resolved: Some(quiet.clone()),
                ..ExposureRecords::default()
            },
        );
        let (mdns, note) = checked(
            "systemd.resolved.mdns",
            "baseline",
            ExposureRecords {
                resolved: Some(quiet),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(llmnr, Outcome::Pass);
        assert_eq!(mdns, Outcome::Pass);
        assert!(note.unwrap().contains("global no"));

        let noisy = ResolvedRecord::Values {
            llmnr: "no".to_owned(),
            mdns: "resolve".to_owned(),
            links_llmnr: vec!["yes".to_owned()],
            links_mdns: vec!["no".to_owned()],
        };
        let (llmnr, _) = checked(
            "systemd.resolved.llmnr",
            "baseline",
            ExposureRecords {
                resolved: Some(noisy.clone()),
                ..ExposureRecords::default()
            },
        );
        let (mdns, _) = checked(
            "systemd.resolved.mdns",
            "baseline",
            ExposureRecords {
                resolved: Some(noisy),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(llmnr, Outcome::Drift);
        assert_eq!(mdns, Outcome::Drift);

        for record in [
            ResolvedRecord::NotPresent,
            ResolvedRecord::Unreadable(Uncertainty::Denied),
        ] {
            let expect = match record {
                ResolvedRecord::NotPresent => Outcome::NotApplicable,
                _ => Outcome::Unknown,
            };
            let (outcome, _) = checked(
                "systemd.resolved.llmnr",
                "baseline",
                ExposureRecords {
                    resolved: Some(record),
                    ..ExposureRecords::default()
                },
            );
            assert_eq!(outcome, expect);
            assert_ne!(outcome, Outcome::Pass);
        }

        let (absent, note) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(ThumbnailRecord::Absent),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(absent, Outcome::Unknown);
        assert_ne!(absent, Outcome::Pass);
        let absent_note = note.unwrap();
        assert!(absent_note.contains("not evidence"));
        assert!(!absent_note.contains('/'));
        let (empty, note) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(ThumbnailRecord::Present(0)),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(empty, Outcome::Unknown);
        assert_ne!(empty, Outcome::Pass);
        let empty_note = note.unwrap();
        assert!(empty_note.contains("no preview files"));
        assert!(!empty_note.contains('/'));
        let (present, note) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(ThumbnailRecord::Present(42)),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(present, Outcome::Drift);
        assert_ne!(present, Outcome::Pass);
        assert!(note.unwrap().contains("42"));
        let (capped, note) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(ThumbnailRecord::PresentAtLeast {
                    bytes: 800,
                    entries: 8,
                }),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(capped, Outcome::Drift);
        let capped_note = note.unwrap();
        assert!(capped_note.contains("at least 800 bytes"));
        assert!(capped_note.contains("first 8 entries"));
        let (unknown, _) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(ThumbnailRecord::Unreadable(Uncertainty::Denied)),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(unknown, Outcome::Unknown);
    }

    #[test]
    fn thumbnail_walk_above_entry_cap_is_drift_when_witness_found_and_unknown_without() {
        let base =
            std::env::temp_dir().join(format!("privr-thumb-cap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let filled = base.join("filled");
        std::fs::create_dir_all(&filled).unwrap();
        for i in 0..12 {
            std::fs::write(filled.join(format!("{i}.png")), vec![0u8; 100]).unwrap();
        }
        let rec = directory_size_with_cap(&filled, 8).expect("witness above cap must succeed");
        match rec {
            ThumbnailRecord::PresentAtLeast { bytes, entries } => {
                assert_eq!(entries, 8);
                assert_eq!(bytes, 800);
            }
            other => panic!("expected PresentAtLeast, got {other:?}"),
        }
        let (outcome, note) = checked(
            "freedesktop.thumbnails.caching",
            "strict",
            ExposureRecords {
                thumbnails: Some(rec),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Drift);
        assert!(
            note.unwrap()
                .contains("at least 800 bytes in the first 8 entries")
        );

        // Cap exceeded with only zero-byte files (no witness) stays Unknown.
        let empty_only = base.join("empty_only");
        std::fs::create_dir_all(&empty_only).unwrap();
        for i in 0..12 {
            std::fs::write(empty_only.join(format!("{i}.png")), []).unwrap();
        }
        assert_eq!(
            directory_size_with_cap(&empty_only, 8),
            Err(Uncertainty::Undetermined)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn popcon_fixtures_cover_absent_command_merged_layers_and_false_pass_guards() {
        let host = crate::test_context::host("ubuntu", "hyprland");
        let check_popcon = |popcon: PopconFiles| -> (Outcome, Option<String>) {
            let reader = crate::test_context::reader_with_exposure(
                [],
                ExposureRecords {
                    popcon: Some(popcon),
                    ..ExposureRecords::default()
                },
            );
            let context = crate::test_context::context(&host, &reader);
            let report = Report::build_with_context(
                &context,
                Some("baseline"),
                None,
                &["debian.popularity-contest.participation".to_owned()],
                &[],
            );
            assert_eq!(report.results.len(), 1);
            let result = &report.results[0];
            (result.outcome, result.note.clone())
        };

        let (outcome, note) = check_popcon(PopconFiles {
            installed: false,
            default_conf: LayerBody::Absent,
            etc_main: LayerBody::Absent,
            etc_dropin: LayerBody::Absent,
        });
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("command is absent"));

        let default_no = || text_file(b"# Default config\nPARTICIPATE=\"no\"\nUSEHTTP=\"yes\"\n");
        let (outcome, note) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: LayerBody::Absent,
            etc_dropin: LayerBody::Absent,
        });
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("merged PARTICIPATE is no"));

        let (outcome, note) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: text_file(b"PARTICIPATE=\"yes\"\n"),
            etc_dropin: LayerBody::Absent,
        });
        assert_eq!(outcome, Outcome::Drift);
        assert!(note.unwrap().contains("merged PARTICIPATE is yes"));

        let (outcome, _) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: text_file(b"PARTICIPATE=\"no\"\n"),
            etc_dropin: dropin("10-enable.conf", b"PARTICIPATE=\"yes\"\n"),
        });
        assert_eq!(outcome, Outcome::Drift);

        let (outcome, _) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: text_file(b"PARTICIPATE=\"yes\"\n"),
            etc_dropin: dropin("20-disable.conf", b"PARTICIPATE='no'\n"),
        });
        assert_eq!(outcome, Outcome::Pass);

        let (outcome, note) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: text_file(b"PARTICIPATE=\"\"\n"),
            etc_dropin: LayerBody::Absent,
        });
        assert_eq!(outcome, Outcome::Pass);
        assert!(note.unwrap().contains("merged PARTICIPATE is empty"));

        // False-pass guards: missing default.conf, unreadable drop-in, or non-literal shell syntax stay Unknown.
        let (outcome, _) = check_popcon(PopconFiles {
            installed: true,
            default_conf: LayerBody::Absent,
            etc_main: text_file(b"PARTICIPATE=\"no\"\n"),
            etc_dropin: LayerBody::Absent,
        });
        assert_eq!(outcome, Outcome::Unknown);
        assert_ne!(outcome, Outcome::Pass);

        let (outcome, _) = check_popcon(PopconFiles {
            installed: true,
            default_conf: default_no(),
            etc_main: text_file(b"PARTICIPATE=\"no\"\n"),
            etc_dropin: LayerBody::Unreadable(Uncertainty::Denied),
        });
        assert_eq!(outcome, Outcome::Unknown);
        assert_ne!(outcome, Outcome::Pass);

        for bad_etc in [
            b"PARTICIPATE=\"NO\"\n".as_slice(),
            b"PARTICIPATE=\"maybe\"\n".as_slice(),
            b"PARTICIPATE = \"no\"\n".as_slice(),
            b"PARTICIPATE=$(echo no)\n".as_slice(),
            b"PARTICIPATE=no; echo hi\n".as_slice(),
        ] {
            let (outcome, _) = check_popcon(PopconFiles {
                installed: true,
                default_conf: default_no(),
                etc_main: text_file(bad_etc),
                etc_dropin: LayerBody::Absent,
            });
            assert_eq!(outcome, Outcome::Unknown);
            assert_ne!(outcome, Outcome::Pass);
        }
    }

    #[test]
    fn networkmanager_live_dbus_prevents_stale_file_false_pass_and_resolves_denied_intern() {
        let disabled_files = NmFiles {
            installed: true,
            vendor_main: LayerBody::Absent,
            vendor_dropin: LayerBody::Absent,
            run_dropin: LayerBody::Absent,
            etc_main: text_file(b"[connectivity]\nenabled=false\n"),
            etc_dropin: LayerBody::Absent,
            intern: LayerBody::Absent,
        };
        // False-pass guard: on-disk files say disabled, but loaded daemon still probes.
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                network_manager: Some(disabled_files.clone()),
                nm_runtime: Some(NmRuntimeRecord::Loaded(NmRuntime {
                    enabled: true,
                    available: true,
                    uri: "http://ping.example.test/nm-check.txt".to_owned(),
                })),
                ..ExposureRecords::default()
            },
        );
        let res = network_manager(&reader);
        assert_eq!(res.state, Some(enabled()));
        assert!(res.note.unwrap().contains("has not been reloaded"));

        // False-pass guard: unreadable D-Bus never lets files report disabled.
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                network_manager: Some(disabled_files),
                nm_runtime: Some(NmRuntimeRecord::Unreadable(Uncertainty::Undetermined)),
                ..ExposureRecords::default()
            },
        );
        let res = network_manager(&reader);
        assert_eq!(res.state, None);
        assert_eq!(res.uncertainty, Some(Uncertainty::Undetermined));

        // Denied intern.conf is resolved cleanly when D-Bus reports the loaded state.
        let denied_intern = NmFiles {
            installed: true,
            vendor_main: LayerBody::Absent,
            vendor_dropin: LayerBody::Absent,
            run_dropin: LayerBody::Absent,
            etc_main: LayerBody::Absent,
            etc_dropin: LayerBody::Absent,
            intern: LayerBody::Unreadable(Uncertainty::Denied),
        };
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                network_manager: Some(denied_intern),
                nm_runtime: Some(NmRuntimeRecord::Loaded(NmRuntime {
                    enabled: false,
                    available: true,
                    uri: "http://ping.example.test/nm-check.txt".to_owned(),
                })),
                ..ExposureRecords::default()
            },
        );
        let res = network_manager(&reader);
        assert_eq!(res.state, Some(disabled()));
    }

    #[test]
    fn avahi_modified_after_daemon_start_never_passes() {
        let files = AvahiFiles {
            installed: true,
            active: Activity::Active,
            vendor_main: LayerBody::Absent,
            vendor_dropin: LayerBody::Absent,
            run_dropin: LayerBody::Absent,
            etc_main: text_file(b"[publish]\ndisable-publishing=yes\n"),
            etc_dropin: LayerBody::Absent,
        };
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                avahi: Some(files.clone()),
                avahi_config_newer: Some(true),
                ..ExposureRecords::default()
            },
        );
        let res = avahi(&reader);
        assert_eq!(res.state, None);
        assert_eq!(res.uncertainty, Some(Uncertainty::Undetermined));
        assert!(
            res.note
                .unwrap()
                .contains("modified after avahi-daemon started")
        );

        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                avahi: Some(files.clone()),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(avahi(&reader).state, Some(disabled()));

        // Not knowing whether the running daemon loaded the file is not a pass.
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                avahi: Some(files),
                avahi_config_newer: None,
                ..ExposureRecords::default()
            },
        );
        let res = avahi(&reader);
        assert_eq!(res.state, None);
        assert_eq!(res.uncertainty, Some(Uncertainty::Undetermined));
    }

    #[test]
    fn avahi_disabled_optional_flags_do_not_attribute_default_address_publishing_to_user() {
        // Common Arch/Omarchy config: publish-hinfo=no and publish-workstation=no
        // are set explicitly while publish-addresses remains enabled only by default.
        let default_enabled = AvahiFiles {
            installed: true,
            active: Activity::Active,
            vendor_main: LayerBody::Absent,
            vendor_dropin: LayerBody::Absent,
            run_dropin: LayerBody::Absent,
            etc_main: text_file(b"[publish]\npublish-hinfo=no\npublish-workstation=no\n"),
            etc_dropin: LayerBody::Absent,
        };
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                avahi: Some(default_enabled),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        let res = avahi(&reader);
        assert_eq!(res.state, Some(enabled()));
        assert_eq!(res.source, ManagementSource::Default);

        let user_enabled = AvahiFiles {
            installed: true,
            active: Activity::Active,
            vendor_main: LayerBody::Absent,
            vendor_dropin: LayerBody::Absent,
            run_dropin: LayerBody::Absent,
            etc_main: text_file(
                b"[publish]\npublish-addresses=yes\npublish-hinfo=no\npublish-workstation=no\n",
            ),
            etc_dropin: LayerBody::Absent,
        };
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                avahi: Some(user_enabled),
                avahi_config_newer: Some(false),
                ..ExposureRecords::default()
            },
        );
        let res = avahi(&reader);
        assert_eq!(res.state, Some(enabled()));
        assert_eq!(res.source, ManagementSource::User);
    }

    #[test]
    fn resolved_mid_probe_disappearance_is_undetermined_never_not_present() {
        // Consistent NotPresent across all three manager queries reports NotPresent.
        assert!(matches!(
            resolved_from_bus_with(|_| Ok(BusReply::NotPresent)),
            Ok(ResolvedRecord::NotPresent)
        ));

        // Partial manager NotPresent (e.g. service restarted mid-probe) stays undetermined.
        let mut step = 0;
        let split = resolved_from_bus_with(|_| {
            step += 1;
            if step == 1 {
                Ok(BusReply::Text("s \"no\"\n".to_owned()))
            } else {
                Ok(BusReply::NotPresent)
            }
        });
        assert!(matches!(split, Err(Uncertainty::Undetermined)));

        // A link disappearing after the manager already answered stays undetermined,
        // never downgrading a running service to NotPresent (inert pass).
        let vanished_link = resolved_from_bus_with(|args| match args {
            ["tree", "org.freedesktop.resolve1"] => Ok(BusReply::Text(
                "└─ /org/freedesktop/resolve1/link/_2\n".to_owned(),
            )),
            ["get-property", _, "/org/freedesktop/resolve1", _, _] => {
                Ok(BusReply::Text("s \"no\"\n".to_owned()))
            }
            ["get-property", _, "/org/freedesktop/resolve1/link/_2", _, _] => {
                Ok(BusReply::NotPresent)
            }
            _ => Err(Uncertainty::Malformed),
        });
        assert!(matches!(vanished_link, Err(Uncertainty::Undetermined)));
    }

    #[test]
    fn kde_feedback_write_preserves_mode_and_other_sections_atomically() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let base = std::env::temp_dir().join(format!(
            "privr-kde-write-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("PlasmaUserFeedback");
        std::fs::write(&file, "[Other]\nKeep=1\n\n[Global]\nFeedbackLevel=64\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        write_kde_feedback_level_at(&file, 0).expect("write level 0");
        write_kde_feedback_level_at(&file, 64).expect("consecutive write in same process");

        let content = std::fs::read_to_string(&file).unwrap();
        assert!(content.contains("[Other]\nKeep=1"));
        assert!(content.contains("FeedbackLevel=64"));
        let mode = std::fs::symlink_metadata(&file).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn kde_feedback_undo_leaves_no_trace_where_the_user_had_no_level() {
        for original in [
            "",
            "[Other]\nKeep=1\n",
            "[Global]\n",
            "[Global]\n\n[Other]\nKeep=1\n",
            "[Global]\nSurveyInterval=7\n\n[Other]\nKeep=1\n",
        ] {
            let applied = set_kde_feedback_level(original, 0).unwrap();
            assert!(applied.contains("FeedbackLevel=0"));
            let created = kde_created(&text_file(original.as_bytes()));
            assert_eq!(
                remove_kde_feedback_level(&applied, created.is_some()).unwrap(),
                original
            );
        }
        // KConfig sorts groups when another program saves the file.
        assert_eq!(
            remove_kde_feedback_level("[Global]\nFeedbackLevel=0\n\n[Other]\nKeep=1\n", true)
                .unwrap(),
            "[Other]\nKeep=1\n"
        );

        let base =
            std::env::temp_dir().join(format!("privr-kde-remove-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("PlasmaUserFeedback");
        for original in [
            None,
            Some(""),
            Some("[Global]\n"),
            Some("[Other]\nKeep=1\n"),
        ] {
            let layer = original.map_or(LayerBody::Absent, |text| text_file(text.as_bytes()));
            if let Some(text) = original {
                std::fs::write(&file, text).unwrap();
            }
            write_kde_feedback_level_at(&file, 0).unwrap();
            remove_kde_feedback_level_at(&file, kde_created(&layer)).unwrap();
            assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), original);
            let _ = std::fs::remove_file(&file);
        }
        // A file that gained something else since is kept.
        std::fs::write(&file, "[Global]\nFeedbackLevel=0\n[Other]\nKeep=1\n").unwrap();
        remove_kde_feedback_level_at(&file, Some(crate::journal::Created::File)).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "[Other]\nKeep=1\n");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn undo_refuses_when_the_value_privr_stored_was_removed() {
        let mut host = crate::test_context::host("ubuntu", "gnome");
        host.elevated = crate::model::host::Fact::Known(false);
        let key = GSettingsKey::SendSoftwareUsageStats;
        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            ExposureRecords {
                // Off by default, so the effective value still matches.
                gsettings: BTreeMap::from([(
                    key,
                    GSettingsRecord::Value {
                        enabled: false,
                        writable: true,
                    },
                )]),
                gsettings_stored: BTreeMap::from([(key, StoredBool::Unset)]),
                kde_feedback: Some(KdeFeedbackFiles::default()),
                ..ExposureRecords::default()
            },
        );
        let op = |target: &str, preimage, postimage| crate::journal::OperationJournal {
            control_id: "test".to_owned(),
            target_key: target.to_owned(),
            preimage,
            postimage,
            verified: true,
            created: None,
        };
        let bool_value = |value| RawValue::new(ValueKind::Bool, vec![value]);
        for preimage in [Some(bool_value(1)), None] {
            let op = op(
                "gsettings:org.gnome.desktop.privacy:send-software-usage-stats",
                preimage,
                bool_value(0),
            );
            assert!(
                rollback_gsettings(&reader, &host, key, &op)
                    .unwrap_err()
                    .contains("Conflict")
            );
        }
        for preimage in [Some(RawValue::u32(16)), None] {
            let op = op(KDE_TARGET_KEY, preimage, RawValue::u32(0));
            assert!(
                rollback_kde_feedback(&reader, &host, &op)
                    .unwrap_err()
                    .contains("Conflict")
            );
        }
    }

    #[test]
    fn gnome_undo_compares_the_users_own_value_not_the_one_in_effect() {
        let mut host = crate::test_context::host("ubuntu", "gnome");
        host.elevated = crate::model::host::Fact::Known(false);
        let key = GSettingsKey::RememberRecentFiles;
        let try_undo = |enabled, stored: Option<StoredBool>, preimage: Option<u8>, verified| {
            let reader = Reader::recorded_with_exposure(
                BTreeMap::new(),
                BTreeMap::new(),
                ExposureRecords {
                    gsettings: BTreeMap::from([(
                        key,
                        GSettingsRecord::Value {
                            enabled,
                            writable: true,
                        },
                    )]),
                    gsettings_stored: stored.map(|stored| (key, stored)).into_iter().collect(),
                    ..ExposureRecords::default()
                },
            );
            let op = crate::journal::OperationJournal {
                control_id: "test".to_owned(),
                target_key: "gsettings:org.gnome.desktop.privacy:remember-recent-files".to_owned(),
                preimage: preimage.map(|value| RawValue::new(ValueKind::Bool, vec![value])),
                postimage: RawValue::new(ValueKind::Bool, vec![0]),
                verified,
                created: None,
            };
            rollback_gsettings(&reader, &host, key, &op)
        };
        let refused = |result: Result<bool, String>, reason: &str| {
            let error = result.unwrap_err();
            assert!(error.contains(reason), "{error}");
        };
        let (on, off) = (StoredBool::Value(true), StoredBool::Value(false));
        for preimage in [Some(1), None] {
            // Off because an administrator default says so, not because of privr.
            refused(
                try_undo(false, Some(StoredBool::Unset), preimage, true),
                "Conflict",
            );
            refused(try_undo(true, Some(on), preimage, true), "Conflict");
            refused(try_undo(false, None, preimage, true), "cannot tell");
            refused(try_undo(false, None, preimage, false), "cannot tell");
            // Only what privr stored gets as far as the write.
            refused(try_undo(false, Some(off), preimage, true), "recorded");
            refused(try_undo(false, Some(off), preimage, false), "recorded");
            // An unfinished change that never took effect.
            assert_eq!(try_undo(true, None, preimage, false), Ok(false));
        }
        assert_eq!(
            try_undo(false, Some(StoredBool::Unset), None, false),
            Ok(false)
        );
        refused(
            try_undo(false, Some(StoredBool::Unset), Some(1), false),
            "Conflict",
        );
    }

    #[test]
    fn a_gnome_change_that_could_not_be_undone_exactly_is_not_offered() {
        use crate::engine::evaluate::WriteGuard;
        let host = crate::test_context::host("ubuntu", "gnome");
        let key = GSettingsKey::RememberRecentFiles;
        for (enabled, stored, guard) in [
            (true, None, Some(WriteGuard::OriginalUnknown)),
            (true, Some(StoredBool::Unset), None),
            (true, Some(StoredBool::Value(true)), None),
            (false, None, None),
        ] {
            let reader = Reader::recorded_with_exposure(
                BTreeMap::new(),
                BTreeMap::new(),
                ExposureRecords {
                    gsettings: BTreeMap::from([(
                        key,
                        GSettingsRecord::Value {
                            enabled,
                            writable: true,
                        },
                    )]),
                    gsettings_stored: stored.map(|stored| (key, stored)).into_iter().collect(),
                    ..ExposureRecords::default()
                },
            );
            let found = gsettings(&reader, &host, key);
            assert_eq!(found.write_guard, guard);
            assert_eq!(found.note.is_some(), guard.is_some());
            assert_eq!(
                found.state,
                Some(if enabled { self::enabled() } else { disabled() })
            );
        }
    }

    #[test]
    fn the_dconf_user_database_follows_the_active_profile_or_is_unknown() {
        type Files<'a> = &'a [(&'a str, &'a str)];
        let find = |variables: Files, files: Files| {
            let lookup = |list: Files, name: &str| {
                list.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            };
            dconf_user_database(
                1000,
                &|name| match lookup(variables, name) {
                    None if name == "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
                    found => found.map(Into::into),
                },
                &|path| match lookup(files, path.to_str().unwrap()) {
                    Some(text) if text == "unreadable" => Err(()),
                    found => Ok(found),
                },
            )
        };
        let (etc, usr) = ("/etc/dconf/profile/user", "/usr/share/dconf/profile/user");
        let named = ("DCONF_PROFILE", "kiosk");
        let kiosk = "/etc/dconf/profile/kiosk";
        for (variables, files, expected) in [
            (&[][..], &[][..], Some("user")),
            (
                &[],
                &[(etc, "user-db:mine\nsystem-db:local\n")],
                Some("mine"),
            ),
            (
                &[],
                &[(etc, "# note\n\n  user-db:mine # x\n")],
                Some("mine"),
            ),
            (
                &[],
                &[(usr, "user-db:vendor\n"), (etc, "user-db:mine\n")],
                Some("mine"),
            ),
            (&[], &[(usr, "user-db:vendor\n")], Some("vendor")),
            (
                &[],
                &[
                    (etc, "user-db:mine\n"),
                    ("/run/user/1000/dconf/profile", "user-db:session"),
                ],
                Some("session"),
            ),
            (
                &[named],
                &[(kiosk, "user-db:kiosk\n"), (etc, "user-db:mine\n")],
                Some("kiosk"),
            ),
            (
                &[("DCONF_PROFILE", "/x/p")],
                &[("/x/p", "user-db:own\n")],
                Some("own"),
            ),
            // Nothing below can be told apart, so nothing is guessed.
            (&[named], &[(etc, "user-db:mine\n")], None),
            (&[("DCONF_PROFILE", "")], &[], None),
            (&[("DCONF_PROFILE", "/x/p")], &[], None),
            (&[], &[("/run/dconf/user/1000", "user-db:user\n")], None),
            (&[], &[(etc, "unreadable"), (usr, "user-db:vendor\n")], None),
            (
                &[],
                &[(etc, "service-db:keyfile/user\nuser-db:user\n")],
                None,
            ),
            (&[], &[(etc, "system-db:local\n")], None),
            (&[], &[(etc, "")], None),
            (&[], &[(etc, "user-db:\n")], None),
            (&[], &[(etc, "user-db:../other\n")], None),
        ] {
            assert_eq!(
                find(variables, files).as_deref(),
                expected,
                "{variables:?} {files:?}"
            );
        }
    }

    #[test]
    fn an_older_file_moved_into_place_counts_as_a_recent_change() {
        let file =
            std::env::temp_dir().join(format!("privr-change-time-test-{}", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        let changed = last_change_usec(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(changed > 1_700_000_000_000_000, "{changed}");
        assert_eq!(last_change_usec(&file), None);
    }

    #[test]
    fn gsettings_probe_distinguishes_user_values_dconf_locks_and_errors() {
        let host = crate::test_context::host("ubuntu", "gnome");
        let check = |record: GSettingsRecord| {
            let mut map = BTreeMap::new();
            map.insert(GSettingsKey::RememberRecentFiles, record);
            let reader = Reader::recorded_with_exposure(
                BTreeMap::new(),
                BTreeMap::new(),
                ExposureRecords {
                    gsettings: map,
                    ..ExposureRecords::default()
                },
            );
            gsettings(&reader, &host, GSettingsKey::RememberRecentFiles)
        };
        let locked_off = check(GSettingsRecord::Value {
            enabled: false,
            writable: false,
        });
        assert_eq!(locked_off.state, Some(disabled()));
        assert_eq!(locked_off.source, ManagementSource::LocalPolicy);

        let user_on = check(GSettingsRecord::Value {
            enabled: true,
            writable: true,
        });
        assert_eq!(user_on.state, Some(enabled()));
        assert_eq!(user_on.source, ManagementSource::User);

        let missing = check(GSettingsRecord::SchemaMissing);
        assert_eq!(missing.state, None);
        assert_eq!(missing.uncertainty, Some(Uncertainty::Undetermined));

        let malformed = check(GSettingsRecord::Unreadable(Uncertainty::Malformed));
        assert_eq!(malformed.state, None);
        assert_eq!(malformed.uncertainty, Some(Uncertainty::Malformed));
    }

    #[test]
    fn kde_feedback_reads_plasma_user_feedback_and_kiosk_locks() {
        let drift = kde_feedback(&KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=32\n"),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            ..KdeFeedbackFiles::default()
        });
        assert_eq!(drift.state, Some(enabled()));
        assert_eq!(drift.source, ManagementSource::User);

        let kiosk_off = kde_feedback(&KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=64\n"),
            system_kiosk: text_file(b"[Global][$i]\nFeedbackLevel=0\n"),
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            ..KdeFeedbackFiles::default()
        });
        assert_eq!(kiosk_off.state, Some(disabled()));
        assert_eq!(kiosk_off.source, ManagementSource::LocalPolicy);

        let malformed = kde_feedback(&KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=high\n"),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            ..KdeFeedbackFiles::default()
        });
        assert_eq!(malformed.state, None);
        assert_eq!(malformed.uncertainty, Some(Uncertainty::Malformed));

        let denied = kde_feedback(&KdeFeedbackFiles {
            user: LayerBody::Unreadable(Uncertainty::Denied),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            ..KdeFeedbackFiles::default()
        });
        assert_eq!(denied.state, None);
        assert_eq!(denied.uncertainty, Some(Uncertainty::Denied));
    }

    #[test]
    fn dbus_and_gsettings_parsers_reject_unexpected_values() {
        assert_eq!(parse_dbus_bool("b true\n"), Some(true));
        assert_eq!(parse_dbus_bool("b false\n"), Some(false));
        assert_eq!(parse_dbus_bool("b maybe\n"), None);
        assert_eq!(
            parse_dbus_u64("t 1797871004332627\n"),
            Some(1_797_871_004_332_627)
        );
        assert_eq!(parse_dbus_u64("t -1\n"), None);
        assert_eq!(
            parse_dbus_plain_string("s \"http://ping.example/check\"\n").as_deref(),
            Some("http://ping.example/check")
        );
        assert_eq!(parse_dbus_plain_string("s \"bad\\\"quote\""), None);
        assert_eq!(parse_gsettings_bool("true\n"), Some(true));
        assert_eq!(parse_gsettings_bool("false\n"), Some(false));
        assert_eq!(parse_gsettings_bool("1\n"), None);
        assert_eq!(
            decode_bool_value(&RawValue::new(ValueKind::Bool, vec![0])),
            Some(false)
        );
        assert_eq!(
            decode_bool_value(&RawValue::new(ValueKind::Bool, vec![1])),
            Some(true)
        );
        assert_eq!(
            decode_bool_value(&RawValue::new(ValueKind::Bool, vec![2])),
            None
        );
        assert_eq!(decode_bool_value(&RawValue::u32(1)), None);
    }

    #[test]
    fn gsettings_apply_and_rollback_enforce_session_root_lock_and_conflict_guards() {
        let mut root_host = crate::test_context::host("ubuntu", "gnome");
        root_host.elevated = crate::model::host::Fact::Known(true);
        let mut no_session = crate::test_context::host("ubuntu", "gnome");
        no_session.session.live_session = crate::model::host::Fact::Unknown;
        let mut user_host = crate::test_context::host("ubuntu", "gnome");
        user_host.elevated = crate::model::host::Fact::Known(false);

        let reader_with = |rec: GSettingsRecord| {
            let mut map = BTreeMap::new();
            map.insert(GSettingsKey::RememberRecentFiles, rec);
            Reader::recorded_with_exposure(
                BTreeMap::new(),
                BTreeMap::new(),
                ExposureRecords {
                    gsettings: map,
                    ..ExposureRecords::default()
                },
            )
        };
        let mut noop = |_: crate::catalog::AppliedOp| Ok(());

        // Root and unconfirmed sessions are always refused before reading/writing.
        let enabled_reader = reader_with(GSettingsRecord::Value {
            enabled: true,
            writable: true,
        });
        assert!(
            apply_gsettings(
                &enabled_reader,
                &root_host,
                GSettingsKey::RememberRecentFiles,
                &mut noop
            )
            .unwrap_err()
            .contains("unprivileged live desktop session")
        );
        assert!(
            apply_gsettings(
                &enabled_reader,
                &no_session,
                GSettingsKey::RememberRecentFiles,
                &mut noop
            )
            .unwrap_err()
            .contains("unprivileged live desktop session")
        );

        // dconf lock is refused both in apply and via ShadowedByMachinePolicy guard.
        let locked_reader = reader_with(GSettingsRecord::Value {
            enabled: true,
            writable: false,
        });
        assert_eq!(
            gsettings(
                &locked_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles
            )
            .write_guard,
            Some(crate::engine::evaluate::WriteGuard::ShadowedByMachinePolicy)
        );
        assert!(
            apply_gsettings(
                &locked_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &mut noop
            )
            .unwrap_err()
            .contains("locked by dconf")
        );

        // Already disabled is refused.
        let disabled_reader = reader_with(GSettingsRecord::Value {
            enabled: false,
            writable: true,
        });
        assert!(
            apply_gsettings(
                &disabled_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &mut noop
            )
            .unwrap_err()
            .contains("already disabled")
        );

        // Rollback conflict detection: modified externally, locked, or wrong target key.
        let op = crate::journal::OperationJournal {
            control_id: "gnome.history.recent-files".to_owned(),
            target_key: "gsettings:org.gnome.desktop.privacy:remember-recent-files".to_owned(),
            preimage: Some(RawValue::new(ValueKind::Bool, vec![1])),
            postimage: RawValue::new(ValueKind::Bool, vec![0]),
            verified: true,
            created: None,
        };
        assert!(
            rollback_gsettings(
                &enabled_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &op
            )
            .unwrap_err()
            .contains("Conflict")
        );
        assert!(
            rollback_gsettings(
                &locked_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &op
            )
            .unwrap_err()
            .contains("locked by dconf")
        );
        // An unverified operation still at its preimage is a no-op (Ok(false)),
        // so it never blocks rolling back earlier controls in the same transaction.
        let mut unverified_op = op.clone();
        unverified_op.verified = false;
        assert_eq!(
            rollback_gsettings(
                &enabled_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &unverified_op
            ),
            Ok(false)
        );
        let mut wrong_op = op.clone();
        wrong_op.target_key = "gsettings:org.gnome.desktop.privacy:other".to_owned();
        assert!(
            rollback_gsettings(
                &disabled_reader,
                &user_host,
                GSettingsKey::RememberRecentFiles,
                &wrong_op
            )
            .unwrap_err()
            .contains("does not match")
        );
    }

    #[test]
    fn kde_feedback_apply_rollback_and_admin_force_off_guards() {
        // Admin Enabled=false forces disabled with ShadowedByMachinePolicy.
        let admin_disabled = kde_feedback(&KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=64\n"),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: text_file(b"[UserFeedback]\nEnabled=false\n"),
            ..KdeFeedbackFiles::default()
        });
        assert_eq!(admin_disabled.state, Some(disabled()));
        assert_eq!(admin_disabled.source, ManagementSource::LocalPolicy);
        assert_eq!(
            admin_disabled.write_guard,
            Some(crate::engine::evaluate::WriteGuard::ShadowedByMachinePolicy)
        );

        // set_kde_feedback_level preserves unrelated sections, keys, and comments.
        let orig = "# comment\n[Other]\nKeep=1\n\n[Global]\nSurveyInterval=7\nFeedbackLevel=32\n";
        let updated = set_kde_feedback_level(orig, 0).expect("rendered");
        assert!(updated.contains("# comment"));
        assert!(updated.contains("[Other]\nKeep=1"));
        assert!(updated.contains("SurveyInterval=7"));
        assert!(updated.contains("FeedbackLevel=0"));
        assert!(!updated.contains("FeedbackLevel=32"));

        let appended = set_kde_feedback_level("[Other]\nKeep=1\n", 0).expect("rendered");
        assert!(appended.contains("[Global]\nFeedbackLevel=0\n"));

        let mut user_host = crate::test_context::host("ubuntu", "kde");
        user_host.elevated = crate::model::host::Fact::Known(false);
        let mut root_host = user_host.clone();
        root_host.elevated = crate::model::host::Fact::Known(true);
        let reader_with = |files: KdeFeedbackFiles| {
            Reader::recorded_with_exposure(
                BTreeMap::new(),
                BTreeMap::new(),
                ExposureRecords {
                    kde_feedback: Some(files),
                    ..ExposureRecords::default()
                },
            )
        };
        let mut noop = |_: crate::catalog::AppliedOp| Ok(());
        let drifted = reader_with(KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=32\n"),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: LayerBody::Absent,
            ..KdeFeedbackFiles::default()
        });
        assert!(
            apply_kde_feedback(&drifted, &root_host, &mut noop)
                .unwrap_err()
                .contains("unprivileged live desktop session")
        );
        let locked = reader_with(KdeFeedbackFiles {
            user: text_file(b"[Global]\nFeedbackLevel=32\n"),
            system_kiosk: LayerBody::Absent,
            user_force_off: LayerBody::Absent,
            admin_force_off: text_file(b"[UserFeedback]\nEnabled=false\n"),
            ..KdeFeedbackFiles::default()
        });
        assert!(
            apply_kde_feedback(&locked, &user_host, &mut noop)
                .unwrap_err()
                .contains("locked by administrator Kiosk")
        );

        // Rollback conflict and unverified no-op guards.
        let op = crate::journal::OperationJournal {
            control_id: "kde.user-feedback.global".to_owned(),
            target_key: KDE_TARGET_KEY.to_owned(),
            preimage: Some(RawValue::u32(32)),
            postimage: RawValue::u32(0),
            verified: true,
            created: None,
        };
        assert!(
            rollback_kde_feedback(&drifted, &user_host, &op)
                .unwrap_err()
                .contains("Conflict")
        );
        let mut unverified = op.clone();
        unverified.verified = false;
        assert_eq!(
            rollback_kde_feedback(&drifted, &user_host, &unverified),
            Ok(false)
        );
    }

    fn kde_layer(bytes: &[u8]) -> LayerBody {
        if bytes.is_empty() {
            LayerBody::Absent
        } else {
            text_file(bytes)
        }
    }

    fn kde_files(
        user: &[u8],
        system: &[u8],
        user_off: &[u8],
        admin_off: &[u8],
    ) -> KdeFeedbackFiles {
        KdeFeedbackFiles {
            user: kde_layer(user),
            system_kiosk: kde_layer(system),
            user_force_off: kde_layer(user_off),
            admin_force_off: kde_layer(admin_off),
            ..KdeFeedbackFiles::default()
        }
    }

    #[test]
    fn kde_force_off_follows_qsettings_group_scope_and_boolean_rules() {
        let on = b"[Global]\nFeedbackLevel=64\n";
        // KUserFeedback reads the UserFeedback group only.
        for ignored in [
            b"[Global]\nEnabled=false\n".as_slice(),
            b"Enabled=false\n",
            b"[Global][$i]\nFeedbackLevel=0\n",
            b"[UserFeedback]\nenabled=false\n",
            b"[UserFeedback]\n;Enabled=false\n",
            // Only empty, 0 and false are false for QVariant::toBool.
            b"[UserFeedback]\nEnabled=no\n",
            b"[UserFeedback]\nEnabled=off\n",
            // The last duplicate wins.
            b"[UserFeedback]\nEnabled=false\nEnabled=true\n",
        ] {
            let res = kde_feedback(&kde_files(on, b"", b"", ignored));
            assert_eq!(
                res.state,
                Some(enabled()),
                "{}",
                String::from_utf8_lossy(ignored)
            );
        }
        for off in [
            b"[UserFeedback]\nEnabled=false\n".as_slice(),
            b"[UserFeedback]\nEnabled = FALSE\n",
            b"[UserFeedback]\nEnabled=0\n",
            b"[UserFeedback]\nEnabled=\n",
            b"[UserFeedback]\nEnabled=\"false\"\n",
            b"[UserFeedback]\nEnabled=false ; policy\n",
        ] {
            let res = kde_feedback(&kde_files(on, b"", b"", off));
            assert_eq!(
                res.state,
                Some(disabled()),
                "{}",
                String::from_utf8_lossy(off)
            );
            assert_eq!(res.source, ManagementSource::LocalPolicy);
        }
        // QSettings returns the user value first, so it undoes the force-off.
        let off = b"[UserFeedback]\nEnabled=false\n";
        let undone = kde_files(on, b"", b"[UserFeedback]\nEnabled=true\n", off);
        assert_eq!(kde_feedback(&undone).state, Some(enabled()));
        let user_off = kde_feedback(&kde_files(on, b"", off, b""));
        assert_eq!(user_off.state, Some(disabled()));
        assert_eq!(user_off.source, ManagementSource::User);
        // Syntax this reader does not decode is never a pass.
        for odd in [
            b"[UserFeedback]\nEnabled=\\x66alse\n".as_slice(),
            b"[UserFeedback]\nEnabled=false, true\n",
            b"[UserFeedback]\nEnabled=@Invalid()\n",
        ] {
            let res = kde_feedback(&kde_files(on, b"", b"", odd));
            assert_eq!(res.uncertainty, Some(Uncertainty::Malformed));
        }
        // An unreadable user file could undo the force-off.
        let mut denied = kde_files(on, b"", b"", off);
        denied.user_force_off = LayerBody::Unreadable(Uncertainty::Denied);
        assert_eq!(kde_feedback(&denied).uncertainty, Some(Uncertainty::Denied));
    }

    #[test]
    fn kde_immutable_files_groups_and_keys_shadow_the_user_level() {
        let user_off = b"[Global]\nFeedbackLevel=0\n";
        let user_on = b"[Global]\nFeedbackLevel=64\n";
        for locked_on in [
            b"[$i]\n[Global]\nFeedbackLevel=64\n".as_slice(),
            b"[Global][$i]\nFeedbackLevel=64\n",
            b"[Global]\nFeedbackLevel[$i]=64\n",
            b"[Global]\nFeedbackLevel[$ie]=64\n",
            // A later duplicate cannot replace an immutable entry.
            b"[Global]\nFeedbackLevel[$i]=64\nFeedbackLevel=0\n",
        ] {
            let files = kde_files(user_off, locked_on, b"", b"");
            let res = kde_feedback(&files);
            assert_eq!(
                res.state,
                Some(enabled()),
                "{}",
                String::from_utf8_lossy(locked_on)
            );
            assert_eq!(res.source, ManagementSource::LocalPolicy);
            assert_eq!(kde_current_level(&files), Ok((64, true)));
        }
        // A locked group or file with no level leaves the default, which is
        // no telemetry, and the user level is ignored.
        for locked_default in [b"[Global][$i]\n".as_slice(), b"[$i]\n"] {
            let res = kde_feedback(&kde_files(user_on, locked_default, b"", b""));
            assert_eq!(res.state, Some(disabled()));
            assert_eq!(res.source, ManagementSource::LocalPolicy);
        }
        // A deleted or localized entry is not decoded.
        for odd in [
            b"[Global]\nFeedbackLevel[$d]\n".as_slice(),
            b"[Global]\nFeedbackLevel[de]=0\n",
        ] {
            let res = kde_feedback(&kde_files(odd, b"", b"", b""));
            assert_eq!(res.uncertainty, Some(Uncertainty::Malformed));
        }
        // Another system directory can lock a level this probe did not read.
        let mut other = kde_files(user_off, b"", b"", b"");
        other.other_config_dir = true;
        let res = kde_feedback(&other);
        assert_eq!(res.uncertainty, Some(Uncertainty::Undetermined));
        assert!(res.note.unwrap().contains("XDG_CONFIG_DIRS"));
        assert!(kde_current_level(&other).is_err());
    }

    #[test]
    fn kde_config_directories_other_than_etc_xdg_are_noticed() {
        let check = |dirs: Option<&str>, present: &str| {
            kde_other_config_dir(dirs.map(Into::into), |path| path == Path::new(present))
        };
        let distribution = "/usr/share/synthetic/xdg/PlasmaUserFeedback";
        assert!(!check(None, "/etc/xdg/PlasmaUserFeedback"));
        assert!(!check(Some("/etc/xdg/"), "/etc/xdg/PlasmaUserFeedback"));
        assert!(check(
            Some("/etc/xdg:/usr/share/synthetic/xdg"),
            distribution
        ));
        assert!(!check(Some("/etc/xdg:/usr/share/synthetic/xdg"), "/other"));
        assert!(check(
            Some("/etc/xdg:/usr/share/synthetic/xdg"),
            "/usr/share/synthetic/xdg/KDE.conf"
        ));
        let globals = kde_globals_paths(
            Some(Path::new("/synthetic/home/.config")),
            Some("/usr/share/synthetic/xdg:relative".into()),
        );
        for path in [
            "/synthetic/home/.config/kdeglobals",
            "/usr/share/synthetic/xdg/kdeglobals",
            "/usr/share/synthetic/xdg/system.kdeglobals",
            "/etc/xdg/kdeglobals",
            "/etc/kde5rc",
        ] {
            assert!(globals.contains(&PathBuf::from(path)), "{path}");
        }
        assert_eq!(globals.len(), 7);
        assert!(check(
            Some("/usr/share/synthetic/xdg"),
            "/etc/xdg/KDE/UserFeedback.conf"
        ));
    }

    #[test]
    fn avahi_with_an_unknown_start_time_never_passes() {
        let mut files = absent_avahi();
        files.etc_main = text_file(b"[publish]\ndisable-publishing=yes\n");
        let (outcome, note) = checked(
            "avahi.mdns.publishing",
            "strict",
            ExposureRecords {
                avahi: Some(files),
                ..ExposureRecords::default()
            },
        );
        assert_eq!(outcome, Outcome::Unknown);
        assert!(note.unwrap().contains("could not be compared"));
    }

    #[test]
    fn the_latest_change_of_a_link_or_its_target_counts() {
        let base = kde_write_directory("change-time-link-test");
        let (file, link) = (base.join("file"), base.join("link"));
        std::fs::write(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        // A later modification time wins over the change time, to the
        // microsecond, and through a link. ext4 stores dates only to 2446.
        let later = std::time::UNIX_EPOCH + std::time::Duration::from_micros(4_102_444_800_000_001);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert_eq!(last_change_usec(&file), Some(4_102_444_800_000_001));
        assert_eq!(last_change_usec(&link), Some(4_102_444_800_000_001));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(last_change_usec(&link), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn gsettings_environment_that_hides_dconf_is_detected() {
        let redirected = |backend: Option<&str>, modules: Option<&str>, present: bool| {
            gsettings_hides_dconf(
                |name| {
                    match name {
                        "GSETTINGS_BACKEND" => backend,
                        "GIO_MODULE_DIR" => modules,
                        _ => None,
                    }
                    .map(Into::into)
                },
                |_| present,
            )
        };
        assert!(!redirected(None, None, false));
        assert!(!redirected(Some("dconf"), None, false));
        assert!(!redirected(Some(""), Some(""), false));
        assert!(redirected(Some("memory"), None, true));
        assert!(redirected(Some("keyfile"), None, true));
        assert!(redirected(None, Some("/synthetic/modules"), false));
        assert!(!redirected(None, Some("/synthetic/modules"), true));
    }

    #[test]
    fn kde_force_off_reads_all_four_qsettings_files_in_order() {
        let on = b"[UserFeedback]\nEnabled=true\n".as_slice();
        let off = b"[UserFeedback]\nEnabled=false\n".as_slice();
        // User application, user organization, system application, system
        // organization. The first file that sets the value decides.
        for (files, state) in [
            ([b"".as_slice(), on, off, b""], enabled()),
            ([b"", b"", b"", off], disabled()),
            ([b"", b"", on, off], enabled()),
            ([b"", off, on, b""], disabled()),
            ([on, off, off, off], enabled()),
            ([b"", b"[Other]\nEnabled=true\n", off, b""], disabled()),
        ] {
            let mut recorded = kde_files(b"[Global]\nFeedbackLevel=64\n", b"", files[0], files[2]);
            recorded.user_organization = kde_layer(files[1]);
            recorded.admin_organization = kde_layer(files[3]);
            assert_eq!(kde_feedback(&recorded).state, Some(state), "{files:?}");
        }
        let mut denied = kde_files(b"", b"", b"", off);
        denied.user_organization = LayerBody::Unreadable(Uncertainty::Denied);
        assert_eq!(kde_feedback(&denied).uncertainty, Some(Uncertainty::Denied));
    }

    #[test]
    fn kde_globals_that_can_set_the_level_never_pass() {
        let level_on = b"[Global]\nFeedbackLevel=64\n".as_slice();
        let level_off = b"[Global]\nFeedbackLevel=0\n".as_slice();
        let with = |user: &[u8], globals: &[u8]| {
            let mut files = kde_files(user, b"", b"", b"");
            files.globals = vec![kde_layer(globals)];
            files
        };
        for (user, globals) in [
            (b"".as_slice(), level_on),
            // A lock in kdeglobals also shadows the user level.
            (level_off, b"[Global][$i]\nFeedbackLevel=64\n"),
            (level_off, b"[$i]\n[Global]\nFeedbackLevel=64\n"),
            (b"", b"[\\x47lobal]\nFeedbackLevel=64\n"),
        ] {
            let files = with(user, globals);
            let res = kde_feedback(&files);
            assert_eq!(res.state, None, "{}", String::from_utf8_lossy(globals));
            assert!(kde_current_level(&files).is_err());
        }
        // An ordinary kdeglobals, a file lock on other groups, and an
        // unlocked level the user file overrides change nothing.
        for (user, globals) in [
            (
                b"".as_slice(),
                b"[General]\nColorScheme=Breeze\n".as_slice(),
            ),
            (b"", b"[$i]\n[KDE]\nSingleClick=true\n"),
            (b"", b"[Dialog][x\\x5d]\nWidth=1\n"),
            (level_off, level_on),
        ] {
            assert_eq!(kde_feedback(&with(user, globals)).state, Some(disabled()));
        }
    }

    #[test]
    fn kde_globals_read_after_the_system_file_never_pass() {
        // KConfig reads the user kdeglobals after the system
        // PlasmaUserFeedback, so the system level does not override it.
        let system_off = b"[Global]\nFeedbackLevel=0\n".as_slice();
        // A file lock makes it ignore the user PlasmaUserFeedback.
        let locked = b"[$i]\n".as_slice();
        for (user, system) in [(b"".as_slice(), system_off), (system_off, locked)] {
            let mut files = kde_files(user, system, b"", b"");
            files.globals = vec![kde_layer(b"[Global]\nFeedbackLevel=64\n")];
            assert_eq!(kde_feedback(&files).state, None);
            assert!(kde_current_level(&files).is_err());
        }
    }

    #[test]
    fn kde_encoded_names_and_byte_order_marks_never_hide_a_setting() {
        let on = b"[Global]\nFeedbackLevel=64\n".as_slice();
        let off = b"[UserFeedback]\nEnabled=false\n".as_slice();
        let marked = kde_files(on, b"", b"\xef\xbb\xbf[UserFeedback]\nEnabled=true\n", off);
        assert_eq!(kde_feedback(&marked).state, Some(enabled()));
        for encoded in [
            b"[User%46eedback]\nEnabled=true\n".as_slice(),
            b"[User%U0046eedback]\nEnabled=true\n",
            b"[UserFeedback]\n%45nabled=true\n",
            b"UserFeedback\\Enabled=true\n",
            b"[General]\nUserFeedback\\Enabled=true\n",
        ] {
            let res = kde_feedback(&kde_files(on, b"", encoded, off));
            assert_eq!(
                res.uncertainty,
                Some(Uncertainty::Malformed),
                "{}",
                String::from_utf8_lossy(encoded)
            );
        }
        for encoded in [
            b"[\\x47lobal]\nFeedbackLevel=64\n".as_slice(),
            b"[Global]\nFeedback\\x4cevel=64\n",
            b"[Global]\nFeedback\\x4cevel[$e]=64\n",
        ] {
            let res = kde_feedback(&kde_files(encoded, b"", b"", b""));
            assert_eq!(
                res.uncertainty,
                Some(Uncertainty::Malformed),
                "{}",
                String::from_utf8_lossy(encoded)
            );
        }
        // A carriage return ends a QSettings line, and a quoted value can
        // span lines without starting a group.
        let returned = kde_files(on, b"", b";c\r[UserFeedback]\rEnabled=true\r", off);
        assert_eq!(kde_feedback(&returned).state, Some(enabled()));
        let quoted = b"[A]\nx=\"a\n[UserFeedback]\nEnabled=false\n\"\n";
        assert_eq!(
            kde_feedback(&kde_files(on, b"", b"", quoted)).state,
            Some(enabled())
        );
        let escaped_quote = b"[A]\nx=\"a\\\"b\"\n[UserFeedback]\nEnabled=false\n";
        assert_eq!(
            kde_feedback(&kde_files(on, b"", b"", escaped_quote)).state,
            Some(disabled())
        );
    }

    fn kde_write_directory(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("privr-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn kde_writer_replaces_every_form_the_probe_accepts() {
        let base = kde_write_directory("kde-forms-test");
        let file = base.join("PlasmaUserFeedback");
        for before in [
            "[Global]\nFeedbackLevel[$e]=64\n",
            "[Global]\nFeedbackLevel=0\nFeedbackLevel[$e]=64\n\n[Other]\nKeep=1\n",
            "[Global]\nFeedbackLevel=64\n[Global]\nFeedbackLevel[$e]=32\n",
        ] {
            std::fs::write(&file, before).unwrap();
            write_kde_feedback_level_at(&file, 0).expect("write");
            let after = std::fs::read_to_string(&file).unwrap();
            assert_eq!(after.matches("FeedbackLevel").count(), 1, "{after}");
            assert!(after.contains("FeedbackLevel=0"), "{after}");
        }
        // Undo finds the same forms, and refuses the same syntax.
        assert_eq!(
            remove_kde_feedback_level(
                "[Global]\nFeedbackLevel=0\nFeedbackLevel[$e]=0\n[A]\nb=1\n",
                true
            ),
            Ok("[A]\nb=1\n".to_owned())
        );
        assert!(remove_kde_feedback_level("[\\x47lobal]\nFeedbackLevel=0\n", true).is_err());
        // Syntax the probe refuses is refused before anything is written.
        let odd = "[Global]\nFeedbackLevel=64\nFeedback\\x4cevel=32\n";
        std::fs::write(&file, odd).unwrap();
        assert!(write_kde_feedback_level_at(&file, 0).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), odd);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_failed_kde_readback_leaves_the_file_as_it_was() {
        use std::os::unix::fs::PermissionsExt;
        let base = kde_write_directory("kde-restore-test");
        let file = base.join("PlasmaUserFeedback");
        let before = "# kept\r\n[Global]\nFeedbackLevel=64";
        std::fs::write(&file, before).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let wrong = |_: &Path| Ok("[Global]\nFeedbackLevel=64\n".to_owned());
        let failed = |_: &Path| Err(std::io::Error::other("synthetic"));
        assert!(edit_kde_feedback_at(&file, KdeEdit::Store(0), wrong).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        assert!(edit_kde_feedback_at(&file, KdeEdit::Store(0), failed).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        // Undo restores the file too, when removing the level or the file.
        for stored in [
            "[Global]\nFeedbackLevel=0\n",
            "[Global]\nFeedbackLevel=0\nOther=1\n",
        ] {
            std::fs::write(&file, stored).unwrap();
            let edit = KdeEdit::Remove(Some(crate::journal::Created::File));
            assert!(edit_kde_feedback_at(&file, edit, wrong).is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), stored);
        }

        std::fs::remove_file(&file).unwrap();
        assert!(edit_kde_feedback_at(&file, KdeEdit::Store(0), wrong).is_err());
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn gsettings_trouble_on_stderr_is_noticed_and_ordinary_noise_is_not() {
        for trouble in [
            "/synthetic/libdconfsettings.so: file too short\nFailed to load module: /synthetic/libdconfsettings.so\n",
            "Failed to load module\n",
            "(process:1): dconf-WARNING **: 10:00:00.000: unable to open named profile (x): using the null configuration.\n",
            "(process:1): dconf-CRITICAL **: 10:00:00.000: unable to create file '/synthetic': Permission denied.\n",
            "** (process:1): WARNING **: 10:00:00.000: synthetic\n",
        ] {
            assert!(gsettings_reports_trouble(trouble), "{trouble}");
        }
        for noise in [
            "",
            "(process:1): GLib-GIO-DEBUG: 10:00:00.000: _g_io_module_get_default: Found default implementation dconf\n",
            "/synthetic/libgvfsdbus.so: undefined symbol: x\nFailed to load module: /synthetic/libgvfsdbus.so\n",
        ] {
            assert!(!gsettings_reports_trouble(noise), "{noise}");
        }
    }
}
