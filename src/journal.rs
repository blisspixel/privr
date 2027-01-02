//! Transaction journal for verified mutation and rollback.
//!
//! Stores applied operations durably by transaction ID. Every operation records
//! its exact preimage (prior state, type, and raw bytes) and postimage, so that
//! rollback can verify no external changes occurred before restoring prior state.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::evidence::RawValue;

/// Schema version for transaction records.
pub const JOURNAL_SCHEMA: u8 = 1;

/// Build a fixed-width chronologically sortable transaction ID with a
/// zero-padded 20-digit nanosecond prefix before the operation kind.
pub fn new_transaction_id(kind: &str, since_epoch: std::time::Duration, pid: u32) -> String {
    format!("{:020}-{kind}-{pid}", since_epoch.as_nanos())
}

/// Extract an embedded nanosecond timestamp from either the fixed-width format
/// (`<20-digit-nanos>-<kind>-<pid>`) or legacy `tx-<nanos>-<pid>` /
/// `clean-<secs>-<subsec_nanos>-<pid>` IDs so same-second history records sort
/// chronologically across old and new formats.
fn parse_transaction_id_nanos(id: &str) -> Option<u128> {
    let parts: Vec<&str> = id.split('-').collect();
    match parts.as_slice() {
        [nanos, _kind, _pid] if nanos.len() >= 19 && nanos.bytes().all(|b| b.is_ascii_digit()) => {
            nanos.parse::<u128>().ok()
        }
        ["tx", nanos, _pid] if !nanos.is_empty() && nanos.bytes().all(|b| b.is_ascii_digit()) => {
            nanos.parse::<u128>().ok()
        }
        ["clean", secs, subsec_nanos, _pid]
            if !secs.is_empty()
                && secs.bytes().all(|b| b.is_ascii_digit())
                && !subsec_nanos.is_empty()
                && subsec_nanos.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let s = secs.parse::<u128>().ok()?;
            let ns = subsec_nanos.parse::<u128>().ok()?;
            s.checked_mul(1_000_000_000)?.checked_add(ns)
        }
        _ => None,
    }
}

/// One journaled operation within a transaction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OperationJournal {
    pub control_id: String,
    pub target_key: String,
    pub preimage: Option<RawValue>,
    pub postimage: RawValue,
    pub verified: bool,
    /// What privr had to create to hold the new value. Absent in journals from
    /// v0.19.0 and earlier, and then undo removes nothing but the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Created>,
}

/// A container undo takes away again once nothing else is left in it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Created {
    /// The settings file, and the group in it.
    File,
    /// A group in a file that was already there.
    Group,
}

impl OperationJournal {
    /// Whether `current` is still the value recorded before the change, so an
    /// unfinished operation never took effect and needs no undo.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub(crate) fn never_took_effect(&self, current: &crate::model::evidence::Evidence) -> bool {
        use crate::model::evidence::{Evidence, ValueKind};
        !self.verified
            && match (current, &self.preimage) {
                (Evidence::Present { value, .. }, Some(original)) => {
                    // v0.19.0 and earlier recorded REG_EXPAND_SZ as a string.
                    value == original
                        || original.kind == ValueKind::String
                            && value.kind == ValueKind::ExpandableString
                            && value.bytes == original.bytes
                }
                (Evidence::Absent { .. }, None) => true,
                _ => false,
            }
    }
}

/// A mutation transaction, including unfinished irreversible cleanup progress.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransactionJournal {
    pub schema: u8,
    pub transaction_id: String,
    pub timestamp: String,
    pub platform: String,
    pub profile: String,
    pub operations: Vec<OperationJournal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<crate::model::residue::CleanupJournal>,
}

impl TransactionJournal {
    pub(crate) fn apply_operation(
        &mut self,
        control_id: &str,
        mut persist: impl FnMut(&Self) -> std::io::Result<PathBuf>,
        apply: impl FnOnce(&mut crate::catalog::PrepareOperation) -> Result<(), String>,
    ) -> Result<(), String> {
        let index = self.operations.len();
        apply(&mut |op| {
            if self.operations.len() != index {
                return Err("operation was already prepared".into());
            }
            self.operations.push(OperationJournal {
                control_id: control_id.to_owned(),
                target_key: op.target_key,
                preimage: op.preimage,
                postimage: op.postimage,
                verified: false,
                created: op.created,
            });
            if let Err(err) = persist(self) {
                self.operations.pop();
                return Err(format!("Failed to persist operation before apply: {err}"));
            }
            Ok(())
        })?;
        let record = self
            .operations
            .get_mut(index)
            .ok_or("adapter did not prepare an operation")?;
        record.verified = true;
        if let Err(err) = persist(self) {
            self.operations[index].verified = false;
            return Err(format!("Failed to persist verified operation: {err}"));
        }
        Ok(())
    }
}

/// Validate that a transaction ID contains only allowed characters and no path navigation.
pub fn is_valid_transaction_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    id.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// This diagnostic is safe to include in a report or tool response.
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct StorageWarning {
    pub(crate) code: &'static str,
    condition: &'static str,
    remedy: &'static str,
}

#[derive(Debug)]
struct StorageFailure {
    path: PathBuf,
    warning: StorageWarning,
}

impl std::fmt::Display for StorageFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unsafe journal directory ({}). {}",
            self.warning.condition, self.warning.remedy
        )
    }
}

impl std::error::Error for StorageFailure {}

#[cfg(target_os = "linux")]
const PRIVATE_ROOT: &str = "Set XDG_STATE_HOME to an absolute, private directory you own.";

pub(crate) fn storage_warning(error: &std::io::Error) -> StorageWarning {
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<StorageFailure>())
        .map_or(
            StorageWarning {
                code: "storage_unavailable",
                condition: "journal storage is unavailable",
                remedy: "Select a private, accessible journal storage location.",
            },
            |failure| failure.warning,
        )
}

/// Local stderr may identify the component. Debug formatting escapes control characters.
pub(crate) fn local_storage_error(error: &std::io::Error) -> String {
    if let Some(failure) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<StorageFailure>())
    {
        format!(
            "unsafe journal directory {:?} ({}). {}",
            failure.path, failure.warning.condition, failure.warning.remedy
        )
    } else {
        error.to_string()
    }
}

fn storage_failure(
    path: &Path,
    code: &'static str,
    condition: &'static str,
    remedy: &'static str,
) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        StorageFailure {
            path: path.to_path_buf(),
            warning: StorageWarning {
                code,
                condition,
                remedy,
            },
        },
    )
}

#[cfg(test)]
pub(crate) fn symlink_storage_error_for_test(path: &Path) -> std::io::Error {
    storage_failure(
        path,
        "symlink",
        "directory component is a symbolic link",
        "Select a private directory without symbolic links.",
    )
}

fn ensure_dir_not_symlink(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            let is_link = meta.file_type().is_symlink();
            #[cfg(windows)]
            let is_link = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                is_link || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            };
            if is_link || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Journal directory must be a real directory, not a symbolic link",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// The base directory where transaction journals are stored.
pub fn transactions_dir() -> Result<PathBuf, std::io::Error> {
    let primary = resolve_transactions_dir()?;
    #[cfg(target_os = "linux")]
    {
        check_journal_root(&primary, 2)?;
        if let Some(legacy) = legacy_path() {
            // An absent legacy root is never created by the compatibility reader.
            match fs::symlink_metadata(&legacy) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(storage_failure(
                        &legacy,
                        "metadata_unavailable",
                        "directory metadata is inaccessible",
                        "Restore access to the legacy journal directory or select a private XDG_DATA_HOME.",
                    ));
                }
                Ok(_) => check_journal_root(&legacy, 3)?,
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Check `transactions`, `state`, `privr`, and the base root itself
        // without rejecting OS-level symlinks above it (such as `/var` ->
        // `/private/var` on macOS).
        let mut cursor = primary.as_path();
        for _ in 0..4 {
            ensure_dir_not_symlink(cursor).map_err(|_| {
                storage_failure(
                    &primary,
                    "symlink",
                    "directory component is a symbolic link",
                    "Set XDG_DATA_HOME to an absolute, private directory without symbolic links.",
                )
            })?;
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent;
        }
    }
    #[cfg(windows)]
    {
        check_windows_journal_root(&primary)?;
    }
    Ok(primary)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_absolute(path: &Path) -> bool {
    #[cfg(windows)]
    {
        path.is_absolute()
    }
    #[cfg(not(windows))]
    {
        let Some(s) = path.to_str() else {
            return false;
        };
        let bytes = s.as_bytes();
        let has_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/');
        let is_unc = bytes.len() >= 3 && bytes[0] == b'\\' && bytes[1] == b'\\';
        has_drive || is_unc
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_absolute(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_windows_absolute(p))
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn resolve_windows_transactions_dir(
    local_appdata: Option<std::ffi::OsString>,
    userprofile: Option<std::ffi::OsString>,
) -> std::io::Result<PathBuf> {
    if let Some(appdata) = windows_absolute(local_appdata) {
        Ok(appdata.join("privr").join("state").join("transactions"))
    } else if let Some(profile) = windows_absolute(userprofile) {
        Ok(profile
            .join("AppData")
            .join("Local")
            .join("privr")
            .join("state")
            .join("transactions"))
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Cannot resolve journal storage: set an absolute LOCALAPPDATA or USERPROFILE",
        ))
    }
}

#[cfg(windows)]
fn check_windows_journal_root(dir: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use std::path::Component;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const WINDOWS_REMEDY: &str =
        "Set LOCALAPPDATA or USERPROFILE to an absolute, private directory without symbolic links.";

    let mut path = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                path.push(component);
            }
            Component::Normal(_) => {
                path.push(component);
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => {
                        return Err(storage_failure(
                            &path,
                            "metadata_unavailable",
                            "directory metadata is inaccessible",
                            WINDOWS_REMEDY,
                        ));
                    }
                };
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                {
                    return Err(storage_failure(
                        &path,
                        "symlink",
                        "directory component is a symbolic link",
                        WINDOWS_REMEDY,
                    ));
                }
                if !meta.is_dir() {
                    return Err(storage_failure(
                        &path,
                        "not_directory",
                        "path component is not a directory",
                        WINDOWS_REMEDY,
                    ));
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(storage_failure(
                    dir,
                    "invalid_path",
                    "directory path is invalid",
                    WINDOWS_REMEDY,
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn resolve_transactions_dir() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        resolve_windows_transactions_dir(
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
        )
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::xdg::user_root("XDG_DATA_HOME", ".local/share")
            .map(|root| root.join("privr/state/transactions"))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Cannot resolve journal storage: set an absolute XDG_DATA_HOME or HOME",
                )
            })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let primary = crate::platform::xdg::user_root("XDG_STATE_HOME", ".local/state")
            .map(|root| root.join("privr/transactions"))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Cannot resolve journal storage: set an absolute XDG_STATE_HOME or HOME",
                )
            })?;
        Ok(primary)
    }
}

/// Validate from the filesystem root so an untrusted ancestor cannot replace
/// a checked child. A sticky system directory can hold an existing user root.
#[cfg(target_os = "linux")]
fn check_journal_root(dir: &Path, app_components: usize) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let uid = nix::unistd::geteuid().as_raw();
    let base = dir.ancestors().nth(app_components).ok_or_else(|| {
        storage_failure(
            dir,
            "invalid_path",
            "directory path is invalid",
            PRIVATE_ROOT,
        )
    })?;
    let remedy = if app_components == 3 {
        "Use a private, accessible XDG_DATA_HOME for legacy journal storage."
    } else {
        PRIVATE_ROOT
    };
    let mut path = PathBuf::new();
    let mut sticky_parent = false;
    for component in dir.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            return Err(storage_failure(
                dir,
                "invalid_path",
                "directory path is invalid",
                remedy,
            ));
        }
        path.push(component);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !sticky_parent => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(storage_failure(
                    &path,
                    "missing_under_shared_directory",
                    "a directory below a shared sticky ancestor does not exist",
                    remedy,
                ));
            }
            Err(_) => {
                return Err(storage_failure(
                    &path,
                    "metadata_unavailable",
                    "directory metadata is inaccessible",
                    remedy,
                ));
            }
        };
        let user_component = path.starts_with(base);
        let mode = meta.mode();
        let owner = meta.uid();
        let sticky_system = !user_component && owner == 0 && mode & 0o1000 != 0;
        let issue = if meta.file_type().is_symlink() {
            Some(("symlink", "directory component is a symbolic link", remedy))
        } else if !meta.is_dir() {
            Some(("not_directory", "path component is not a directory", remedy))
        } else if owner != uid && (user_component || owner != 0) {
            Some((
                "owner_mismatch",
                "directory is owned by another user",
                remedy,
            ))
        } else if mode & 0o022 != 0 && !sticky_system {
            let condition = if mode & 0o002 != 0 {
                "directory is world-writable"
            } else {
                "directory is group-writable"
            };
            Some((
                "unsafe_permissions",
                condition,
                "Remove group and other write permission from the directory if you own it, or select a private storage root.",
            ))
        } else {
            None
        };
        if let Some((code, condition, remedy)) = issue {
            return Err(storage_failure(&path, code, condition, remedy));
        }
        sticky_parent = sticky_system;
    }
    Ok(())
}

/// The legacy directory where Linux transaction journals were previously stored.
#[cfg(not(any(windows, target_os = "macos")))]
fn legacy_path() -> Option<PathBuf> {
    crate::platform::xdg::user_root("XDG_DATA_HOME", ".local/share")
        .map(|root| root.join("privr/state/transactions"))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn legacy_transactions_dir() -> Option<PathBuf> {
    let path = legacy_path()?;
    #[cfg(target_os = "linux")]
    check_journal_root(&path, 3).ok()?;
    Some(path)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn legacy_transactions_dir() -> Option<PathBuf> {
    None
}

/// Migrate legacy transaction journals from $XDG_DATA_HOME to $XDG_STATE_HOME on Linux.
pub fn migrate_legacy_transactions() -> Result<usize, std::io::Error> {
    let primary = transactions_dir()?;
    let Some(legacy) = legacy_transactions_dir() else {
        return Ok(0);
    };
    migrate_legacy_transactions_between(&legacy, &primary)
}

pub(crate) fn migrate_legacy_transactions_between(
    legacy: &Path,
    primary: &Path,
) -> std::io::Result<usize> {
    if legacy == primary {
        return Ok(0);
    }
    ensure_dir_not_symlink(primary)?;
    match fs::symlink_metadata(legacy) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
        Ok(_) => ensure_dir_not_symlink(legacy)?,
    }
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(legacy) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            {
                continue;
            }
            if !path.extension().is_some_and(|ext| ext == "json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(tx) = load_transaction_in(legacy, stem) else {
                continue;
            };
            let dest = primary.join(format!("{stem}.json"));
            match fs::symlink_metadata(&dest) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if initialize_transaction(primary, &tx).is_ok() {
                        let _ = fs::remove_file(&path);
                        count += 1;
                    }
                }
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Symlinks are not permitted for transaction journals",
                    ));
                }
                Ok(_) => {
                    if load_transaction_in(primary, stem).is_ok_and(|existing| existing == tx) {
                        let _ = fs::remove_file(&path);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
    if let Ok(mut entries) = fs::read_dir(legacy)
        && entries.next().is_none()
    {
        let _ = fs::remove_dir(legacy);
        if let Some(parent) = legacy.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(count)
}

fn create_journal_directory(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)
}

fn unique_tmp_path(dir: &Path, id: &str) -> PathBuf {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!("{id}.tmp.{}.{nanos}.{seq}", std::process::id()))
}

pub(crate) fn initialize_transaction(
    dir: &Path,
    tx: &TransactionJournal,
) -> std::io::Result<PathBuf> {
    if !is_valid_transaction_id(&tx.transaction_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid transaction identifier",
        ));
    }
    ensure_dir_not_symlink(dir)?;
    create_journal_directory(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dir)?.permissions();
        if perms.mode() & 0o077 != 0 {
            perms.set_mode(perms.mode() & !0o077);
            fs::set_permissions(dir, perms)?;
        }
    }
    let final_path = dir.join(format!("{}.json", tx.transaction_id));
    if final_path.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Symlinks are not permitted for transaction journals",
        ));
    }
    let content = serde_json::to_string_pretty(tx)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp_path = unique_tmp_path(dir, &tx.transaction_id);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_tmp = (|| {
        let mut file = options.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok::<_, std::io::Error>(())
    })();
    if let Err(error) = write_tmp {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    match fs::hard_link(&tmp_path, &final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
            Ok(final_path)
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            let _ = fs::remove_file(&tmp_path);
            let mut file = options.open(&final_path)?;
            let fallback = (|| {
                file.write_all(content.as_bytes())?;
                file.sync_all()
            })();
            drop(file);
            if let Err(error) = fallback {
                let _ = fs::remove_file(&final_path);
                return Err(error);
            }
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
            Ok(final_path)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Write a transaction to disk atomically.
pub fn save_transaction(tx: &TransactionJournal) -> Result<PathBuf, std::io::Error> {
    save_transaction_in(&transactions_dir()?, tx)
}

pub(crate) fn save_transaction_in(
    dir: &Path,
    tx: &TransactionJournal,
) -> Result<PathBuf, std::io::Error> {
    if !is_valid_transaction_id(&tx.transaction_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid transaction identifier",
        ));
    }
    ensure_dir_not_symlink(dir)?;
    create_journal_directory(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dir)?.permissions();
        if perms.mode() & 0o077 != 0 {
            perms.set_mode(perms.mode() & !0o077);
            fs::set_permissions(dir, perms)?;
        }
    }
    let final_path = dir.join(format!("{}.json", tx.transaction_id));
    if final_path.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Symlinks are not permitted for transaction journals",
        ));
    }
    let tmp_path = unique_tmp_path(dir, &tx.transaction_id);
    let content = serde_json::to_string_pretty(tx)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &final_path)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok::<_, std::io::Error>(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(final_path)
}

/// Read a transaction from disk by ID.
pub fn load_transaction(id: &str) -> Result<TransactionJournal, std::io::Error> {
    load_transaction_in(&transactions_dir()?, id)
}

pub(crate) fn load_transaction_in(
    dir: &Path,
    id: &str,
) -> Result<TransactionJournal, std::io::Error> {
    if !is_valid_transaction_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid transaction identifier",
        ));
    }
    ensure_dir_not_symlink(dir)?;
    let path = dir.join(format!("{id}.json"));
    if path.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Symlinks are not permitted for transaction journals",
        ));
    }
    if !path.exists() {
        if let Ok(primary) = transactions_dir()
            && dir == primary
            && let Some(legacy) = legacy_transactions_dir()
            && legacy != primary
            && legacy.join(format!("{id}.json")).exists()
        {
            return load_transaction_in(&legacy, id);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Transaction record '{id}' not found"),
        ));
    }
    let content = fs::read_to_string(&path)?;
    let journal: TransactionJournal = serde_json::from_str(&content)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if journal.schema != JOURNAL_SCHEMA {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unsupported transaction journal schema",
        ));
    }
    if journal.transaction_id != id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Transaction journal identifier does not match its filename",
        ));
    }
    Ok(journal)
}

/// Retire only the exact completed record created by this session.
pub(crate) fn forget_completed(dir: &Path, expected: &TransactionJournal) -> std::io::Result<()> {
    ensure_dir_not_symlink(dir)?;
    let id = &expected.transaction_id;
    if expected.operations.iter().any(|op| !op.verified)
        || expected
            .cleanup
            .as_ref()
            .is_some_and(|c| c.status != crate::model::residue::CleanupStatus::Completed)
        || load_transaction_in(dir, id)? != *expected
    {
        return Err(std::io::Error::other("Incomplete or changed journal"));
    }
    fs::remove_file(dir.join(format!("{id}.json")))
}

/// List all saved transactions in chronological order.
///
/// Records that cannot be read are left out. Use [`History`] to choose the
/// latest transaction or to show what is recorded.
pub fn list_transactions() -> Result<Vec<TransactionJournal>, std::io::Error> {
    Ok(list_transactions_in(&transactions_dir()?))
}

pub(crate) fn list_transactions_in(dir: &Path) -> Vec<TransactionJournal> {
    History::read_in(dir).transactions
}

/// Everything recorded, including what this version cannot read.
#[derive(Debug, Default)]
pub struct History {
    /// Readable transactions, oldest first.
    pub transactions: Vec<TransactionJournal>,
    /// IDs of records that are damaged or were written by a newer privr.
    pub unreadable: Vec<String>,
}

impl History {
    pub fn read() -> Result<Self, std::io::Error> {
        Ok(Self::read_in(&transactions_dir()?))
    }

    /// The newest transaction with settings to restore. `Err` names an
    /// unreadable record that may be newer, so undo must not pick for the user.
    pub fn latest_reversible(&self) -> Result<Option<&TransactionJournal>, &str> {
        let latest = self
            .transactions
            .iter()
            .rfind(|tx| !tx.operations.is_empty());
        let chosen = latest.and_then(|tx| parse_transaction_id_nanos(&tx.transaction_id));
        let newer = self.unreadable.iter().rfind(|id| {
            !matches!(
                (parse_transaction_id_nanos(id), chosen),
                (Some(unreadable), Some(chosen)) if unreadable < chosen
            )
        });
        match newer {
            Some(id) => Err(id),
            None => Ok(latest),
        }
    }

    /// A line for each unreadable record, or nothing.
    pub(crate) fn unreadable_notice(&self) -> Option<String> {
        (!self.unreadable.is_empty()).then(|| {
            format!(
                "Cannot read {} (damaged, or written by a newer privr): {}",
                crate::report::count_label(
                    self.unreadable.len(),
                    "this transaction record",
                    "these transaction records"
                ),
                self.unreadable.join(", ")
            )
        })
    }

    pub(crate) fn read_in(dir: &Path) -> Self {
        read_history_in(dir)
    }
}

fn read_history_in(dir: &Path) -> History {
    let mut txs = Vec::new();
    let mut unreadable = Vec::new();
    // Names privr never gives a record are some other file, not history.
    let mut record = |directory: &Path, id: &str| match load_transaction_in(directory, id) {
        Ok(tx) => txs.push(tx),
        Err(_) if is_valid_transaction_id(id) => unreadable.push(id.to_owned()),
        Err(_) => {}
    };
    let mut seen = std::collections::HashSet::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir()
                && path.extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                seen.insert(stem.to_owned());
                record(dir, stem);
            }
        }
    }
    if let Ok(primary) = transactions_dir()
        && dir == primary
        && let Some(legacy) = legacy_transactions_dir()
        && legacy != primary
        && legacy.exists()
        && let Ok(legacy_entries) = fs::read_dir(&legacy)
    {
        for entry in legacy_entries.flatten() {
            let path = entry.path();
            if !path.is_dir()
                && path.extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && !seen.contains(stem)
            {
                record(&legacy, stem);
            }
        }
    }
    txs.sort_by(|a, b| {
        crate::report::parse_timestamp_order(&a.timestamp)
            .cmp(&crate::report::parse_timestamp_order(&b.timestamp))
            .then_with(|| {
                parse_transaction_id_nanos(&a.transaction_id)
                    .cmp(&parse_transaction_id_nanos(&b.transaction_id))
            })
            .then_with(|| a.transaction_id.cmp(&b.transaction_id))
    });
    unreadable.sort_by(|a, b| {
        parse_transaction_id_nanos(a)
            .cmp(&parse_transaction_id_nanos(b))
            .then_with(|| a.cmp(b))
    });
    History {
        transactions: txs,
        unreadable,
    }
}

/// Purge all transaction journal files, returning the count of removed records.
pub fn purge_transactions() -> Result<usize, std::io::Error> {
    purge_transactions_in(&transactions_dir()?)
}

fn purge_directory(dir: &Path) -> std::io::Result<usize> {
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                && path.extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && load_transaction_in(dir, stem).is_ok()
            {
                fs::remove_file(&path)?;
                count += 1;
            }
        }
    }
    Ok(count)
}

pub(crate) fn purge_transactions_in(dir: &Path) -> Result<usize, std::io::Error> {
    ensure_dir_not_symlink(dir)?;
    let mut count = purge_directory(dir)?;
    if let Ok(primary) = transactions_dir()
        && dir == primary
        && let Some(legacy) = legacy_transactions_dir()
        && legacy != primary
        && legacy.exists()
    {
        ensure_dir_not_symlink(&legacy)?;
        count += purge_directory(&legacy)?;
    }
    Ok(count)
}

/// Delete the records in `approved` that are still exactly as given, and
/// return how many went. A record that changed, or that is not listed, stays.
pub(crate) fn purge_approved_in(
    dir: &Path,
    approved: &[TransactionJournal],
) -> std::io::Result<usize> {
    ensure_dir_not_symlink(dir)?;
    let mut directories = vec![dir.to_path_buf()];
    if let Ok(primary) = transactions_dir()
        && dir == primary
        && let Some(legacy) = legacy_transactions_dir()
        && legacy != primary
        && legacy.exists()
    {
        ensure_dir_not_symlink(&legacy)?;
        directories.push(legacy);
    }
    let mut count = 0;
    for record in approved {
        let id = &record.transaction_id;
        let mut removed = false;
        for directory in &directories {
            let path = directory.join(format!("{id}.json"));
            // Checked here because loading falls back to the legacy directory.
            let present = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
            if present
                && load_transaction_in(directory, id).is_ok_and(|current| current == *record)
                && fs::remove_file(&path).is_ok()
            {
                removed = true;
            }
        }
        count += usize::from(removed);
    }
    Ok(count)
}

/// A private, empty journal directory for each test, without environment changes.
#[cfg(test)]
pub(crate) struct TestDirectory(pub PathBuf);

#[cfg(test)]
impl TestDirectory {
    pub fn new() -> Self {
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "privr-journal-test-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("isolated test directory");
        Self(path)
    }
}

#[cfg(test)]
impl Drop for TestDirectory {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).expect("test directory").flatten() {
            fs::remove_file(entry.path()).expect("remove test journal");
        }
        fs::remove_dir(&self.0).expect("remove empty test directory");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::evidence::ValueKind;

    #[test]
    fn transactions_round_trip_through_json() {
        let tx = TransactionJournal {
            schema: JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-test-123".to_owned(),
            timestamp: "2026-09-21T10:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: vec![OperationJournal {
                control_id: "windows.advertising.id".to_owned(),
                target_key: "HKCU|Software\\Test|Val#native".to_owned(),
                preimage: Some(RawValue::new(ValueKind::U32, vec![1, 0, 0, 0])),
                postimage: RawValue::new(ValueKind::U32, vec![0, 0, 0, 0]),
                verified: true,
                created: None,
            }],
        };

        let json = serde_json::to_string(&tx).expect("serialize");
        let parsed: TransactionJournal = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, tx);
    }

    #[test]
    fn invalid_transaction_ids_are_refused() {
        assert!(!is_valid_transaction_id(""));
        assert!(!is_valid_transaction_id("../escape"));
        assert!(!is_valid_transaction_id("..\\escape"));
        assert!(!is_valid_transaction_id("tx/slash"));
        assert!(!is_valid_transaction_id("tx\\backslash"));
        assert!(!is_valid_transaction_id("tx:colon"));
        assert!(!is_valid_transaction_id("tx*star"));
        assert!(is_valid_transaction_id("tx-1234567890"));
        assert!(is_valid_transaction_id("tx_2026_09_21"));
        assert!(is_valid_transaction_id("a1B2-c3D4"));
    }

    #[test]
    fn save_and_load_transaction_round_trips() {
        let directory = TestDirectory::new();
        let tx = TransactionJournal {
            schema: JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-test-roundtrip-42".to_owned(),
            timestamp: "2026-10-02T12:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: vec![OperationJournal {
                control_id: "windows.advertising.id".to_owned(),
                target_key: "HKCU|Software\\Test|Val#native".to_owned(),
                preimage: Some(RawValue::new(ValueKind::U32, vec![1, 0, 0, 0])),
                postimage: RawValue::new(ValueKind::U32, vec![0, 0, 0, 0]),
                verified: true,
                created: None,
            }],
        };

        let path = save_transaction_in(&directory.0, &tx).expect("save transaction");
        assert!(path.exists());

        let loaded =
            load_transaction_in(&directory.0, &tx.transaction_id).expect("load transaction");
        assert_eq!(loaded, tx);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn load_nonexistent_transaction_returns_not_found() {
        let directory = TestDirectory::new();
        let err = load_transaction_in(&directory.0, "tx-nonexistent-id-999").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn load_invalid_transaction_id_returns_invalid_input() {
        let directory = TestDirectory::new();
        let err = load_transaction_in(&directory.0, "../escape").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn an_unfinished_change_to_an_expandable_string_is_recognized_in_an_older_journal() {
        use crate::model::evidence::{Evidence, ValueKind};
        // v0.19.0 and earlier recorded REG_EXPAND_SZ as a plain string.
        let bytes = RawValue::string_utf16("%ProgramFiles%").bytes;
        let mut op = OperationJournal {
            control_id: "test".to_owned(),
            target_key: "test".to_owned(),
            preimage: Some(RawValue::new(ValueKind::String, bytes.clone())),
            postimage: RawValue::string_utf16("Deny"),
            verified: false,
            created: None,
        };
        let stored = |kind, bytes: &[u8]| Evidence::Present {
            source: crate::model::host::ManagementSource::User,
            value: RawValue::new(kind, bytes.to_vec()),
        };
        assert!(op.never_took_effect(&stored(ValueKind::ExpandableString, &bytes)));
        assert!(op.never_took_effect(&stored(ValueKind::String, &bytes)));
        assert!(!op.never_took_effect(&stored(ValueKind::Binary, &bytes)));
        assert!(!op.never_took_effect(&stored(ValueKind::ExpandableString, b"x")));
        op.verified = true;
        assert!(!op.never_took_effect(&stored(ValueKind::ExpandableString, &bytes)));
        // A record that names the type exactly is compared exactly.
        op.verified = false;
        op.preimage = Some(RawValue::new(ValueKind::ExpandableString, bytes.clone()));
        assert!(!op.never_took_effect(&stored(ValueKind::String, &bytes)));
    }

    #[test]
    fn the_journal_names_an_expandable_string_apart_from_a_string() {
        use crate::model::evidence::ValueKind;
        let value = RawValue::new(ValueKind::ExpandableString, vec![37, 0]);
        let text = serde_json::to_string(&value).unwrap();
        assert_eq!(
            text,
            r#"{"kind":{"kind":"expandable_string"},"bytes":[37,0]}"#
        );
        assert_eq!(serde_json::from_str::<RawValue>(&text).unwrap(), value);
    }

    #[test]
    fn list_and_latest_transactions_return_saved_entries() {
        let directory = TestDirectory::new();
        let tx1 = TransactionJournal {
            schema: JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-test-list-1".to_owned(),
            timestamp: "2026-10-02T10:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: Vec::new(),
        };
        let tx2 = TransactionJournal {
            schema: JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: "tx-test-list-2".to_owned(),
            timestamp: "2026-10-02T11:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: Vec::new(),
        };
        let p1 = save_transaction_in(&directory.0, &tx1).expect("save tx1");
        let p2 = save_transaction_in(&directory.0, &tx2).expect("save tx2");

        let txs = list_transactions_in(&directory.0);
        assert_eq!(txs, vec![tx1, tx2.clone()]);

        let latest = list_transactions_in(&directory.0).pop();
        assert_eq!(latest, Some(tx2));

        let _ = fs::remove_file(p1);
        let _ = fs::remove_file(p2);
    }

    #[test]
    fn failed_preparation_prevents_mutation_and_failed_verification_retains_preimage() {
        let op = || crate::catalog::AppliedOp {
            target_key: "fixture".into(),
            preimage: Some(RawValue::u32(7)),
            postimage: RawValue::u32(3),
            created: None,
        };
        let mut tx = empty_transaction("test-preparation");
        let mut mutated = false;
        let denied = tx.apply_operation(
            "control",
            |_| Err(std::io::Error::other("unavailable")),
            |prepare| {
                prepare(op())?;
                mutated = true;
                Ok(())
            },
        );
        assert!(denied.is_err() && !mutated && tx.operations.is_empty());
        let dir = TestDirectory::new();
        let failed = tx.apply_operation(
            "control",
            |tx| save_transaction_in(&dir.0, tx),
            |prepare| {
                prepare(op())?;
                let persisted = load_transaction_in(&dir.0, "test-preparation").unwrap();
                assert_eq!(persisted.operations[0].preimage, op().preimage);
                assert!(!persisted.operations[0].verified);
                mutated = true;
                Err("verification unavailable".into())
            },
        );
        assert!(failed.is_err() && mutated);
        assert_eq!(load_transaction_in(&dir.0, "test-preparation").unwrap(), tx);
    }

    #[test]
    fn process_exit_after_a_prepared_write_preserves_recovery() {
        const CHILD_DIR: &str = "PRIVR_TEST_INTERRUPTED_APPLY_DIR";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let dir = PathBuf::from(dir);
            let mut tx = empty_transaction("fixture-interrupted");
            tx.apply_operation(
                "control",
                |tx| save_transaction_in(&dir, tx),
                |prepare| {
                    prepare(crate::catalog::AppliedOp {
                        target_key: "fixture".into(),
                        preimage: Some(RawValue::u32(7)),
                        postimage: RawValue::u32(3),
                        created: None,
                    })?;
                    fs::write(dir.join("fixture-value"), [3]).unwrap();
                    std::process::exit(17);
                },
            )
            .unwrap();
            unreachable!();
        }
        let dir = TestDirectory::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "journal::tests::process_exit_after_a_prepared_write_preserves_recovery",
            ])
            .env(CHILD_DIR, &dir.0)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(17));
        let tx = load_transaction_in(&dir.0, "fixture-interrupted").unwrap();
        assert_eq!(fs::read(dir.0.join("fixture-value")).unwrap(), [3]);
        assert_eq!(tx.operations[0].preimage, Some(RawValue::u32(7)));
        assert!(!tx.operations[0].verified);
    }

    #[test]
    fn journal_initialization_refuses_an_existing_transaction() {
        let dir = TestDirectory::new();
        let tx = empty_transaction("fixture-reserved");
        initialize_transaction(&dir.0, &tx).unwrap();
        let mut other = tx.clone();
        other.profile = "second invocation".into();
        let error = initialize_transaction(&dir.0, &other).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(load_transaction_in(&dir.0, &tx.transaction_id).unwrap(), tx);
    }

    #[test]
    fn retire_only_unchanged_successful_records() {
        let dir = TestDirectory::new();
        let first = empty_transaction("earlier");
        initialize_transaction(&dir.0, &first).unwrap();
        let mut tx = empty_transaction("this-run");
        tx.operations.push(OperationJournal {
            control_id: "example".into(),
            target_key: "example".into(),
            preimage: None,
            postimage: RawValue::u32(0),
            verified: false,
            created: None,
        });
        initialize_transaction(&dir.0, &tx).unwrap();
        assert!(forget_completed(&dir.0, &tx).is_err());
        tx.operations[0].verified = true;
        assert!(forget_completed(&dir.0, &tx).is_err());
        save_transaction_in(&dir.0, &tx).unwrap();
        forget_completed(&dir.0, &tx).unwrap();
        assert_eq!(list_transactions_in(&dir.0), vec![first]);
    }

    fn empty_transaction(id: &str) -> TransactionJournal {
        TransactionJournal {
            schema: JOURNAL_SCHEMA,
            cleanup: None,
            transaction_id: id.to_owned(),
            timestamp: "2026-10-06T12:00:00Z".to_owned(),
            platform: "windows".to_owned(),
            profile: "baseline".to_owned(),
            operations: Vec::new(),
        }
    }

    #[test]
    fn invalid_identifiers_never_create_journal_files() {
        let directory = TestDirectory::new();
        let transaction = empty_transaction("../escape");
        let error = save_transaction_in(&directory.0, &transaction).expect_err("invalid ID");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_dir(&directory.0).expect("directory").count(), 0);
    }

    #[test]
    fn unsupported_schema_and_mismatched_identity_are_refused_without_changing_bytes() {
        let directory = TestDirectory::new();
        let mut unsupported = empty_transaction("tx-schema");
        unsupported.schema = JOURNAL_SCHEMA + 1;
        for (filename_id, transaction) in [
            ("tx-schema", unsupported),
            ("tx-requested", empty_transaction("tx-different")),
        ] {
            let path = directory.0.join(format!("{filename_id}.json"));
            let bytes = serde_json::to_vec(&transaction).expect("synthetic journal");
            fs::write(&path, &bytes).expect("fixture file");
            let error = load_transaction_in(&directory.0, filename_id).expect_err("unsafe journal");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(fs::read(&path).expect("unchanged file"), bytes);
        }
        assert!(list_transactions_in(&directory.0).is_empty());
    }

    #[test]
    fn corrupt_journals_do_not_hide_valid_history_or_get_rewritten() {
        let directory = TestDirectory::new();
        let transaction = empty_transaction("tx-valid");
        save_transaction_in(&directory.0, &transaction).expect("valid journal");
        let corrupt = directory.0.join("tx-corrupt.json");
        fs::write(&corrupt, b"{broken-json").expect("corrupt fixture");
        fs::write(directory.0.join("ignored.txt"), b"synthetic").expect("non-journal");
        fs::write(directory.0.join("invalid.name.json"), b"{}").expect("invalid name");
        let error = load_transaction_in(&directory.0, "tx-corrupt").expect_err("corrupt journal");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(list_transactions_in(&directory.0), vec![transaction]);
        assert_eq!(
            fs::read(corrupt).expect("unchanged corrupt fixture"),
            b"{broken-json"
        );
    }

    #[test]
    fn updating_a_journal_replaces_the_record_and_leaves_no_temporary_files() {
        let directory = TestDirectory::new();
        let mut transaction = empty_transaction("tx-update");
        let path = save_transaction_in(&directory.0, &transaction).expect("initial journal");
        transaction.operations.push(OperationJournal {
            control_id: "windows.advertising.id".to_owned(),
            target_key: "synthetic-target".to_owned(),
            preimage: Some(RawValue::u32(1)),
            postimage: RawValue::u32(0),
            verified: true,
            created: None,
        });
        assert_eq!(
            save_transaction_in(&directory.0, &transaction).expect("updated journal"),
            path
        );
        assert_eq!(
            load_transaction_in(&directory.0, "tx-update").expect("latest bytes"),
            transaction
        );
        assert_eq!(
            fs::read_dir(&directory.0)
                .expect("journal directory")
                .count(),
            1
        );
    }

    #[test]
    fn purge_transactions_removes_records_and_preserves_empty_dir() {
        let directory = TestDirectory::new();
        let tx1 = empty_transaction("tx-purge-1");
        let tx2 = empty_transaction("tx-purge-2");
        save_transaction_in(&directory.0, &tx1).expect("saved tx1");
        save_transaction_in(&directory.0, &tx2).expect("saved tx2");
        assert_eq!(list_transactions_in(&directory.0).len(), 2);

        let purged = purge_transactions_in(&directory.0).expect("purged");
        assert_eq!(purged, 2);
        assert!(list_transactions_in(&directory.0).is_empty());

        // Repeated purge on empty directory returns Ok(0)
        let repeated = purge_transactions_in(&directory.0).expect("repeated purge");
        assert_eq!(repeated, 0);
    }

    #[test]
    fn list_transactions_orders_same_second_clean_and_apply_chronologically() {
        let directory = TestDirectory::new();
        let base_secs = 1_793_715_027u64;
        let ts_s = crate::report::format_rfc3339_utc(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(base_secs),
        );
        let ts_s1 = crate::report::format_rfc3339_utc(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(base_secs + 1),
        );

        // Legacy unpadded cleanup and apply IDs alongside new fixed-width IDs.
        let mut e1 = empty_transaction(&format!("clean-{base_secs}-99999999-100"));
        e1.timestamp = ts_s.clone();
        let mut e2 = empty_transaction(&format!("clean-{base_secs}-100000000-100"));
        e2.timestamp = ts_s;
        let mut e3 = empty_transaction(&format!(
            "tx-{}-100",
            (base_secs + 1) as u128 * 1_000_000_000 + 500_000_000
        ));
        e3.timestamp = ts_s1.clone();
        let mut e4 = empty_transaction(&new_transaction_id(
            "clean",
            std::time::Duration::new(base_secs + 1, 900_000_000),
            100,
        ));
        e4.timestamp = ts_s1;

        for tx in [&e4, &e2, &e3, &e1] {
            save_transaction_in(&directory.0, tx).expect("save tx");
        }

        let listed: Vec<String> = list_transactions_in(&directory.0)
            .into_iter()
            .map(|t| t.transaction_id)
            .collect();
        assert_eq!(
            listed,
            vec![
                e1.transaction_id,
                e2.transaction_id,
                e3.transaction_id,
                e4.transaction_id,
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_journal_dir_is_refused_without_changing_target_or_mode() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = TestDirectory::new();
        let target = root.0.join("real-target");
        fs::create_dir(&target).expect("create target dir");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("set 0o755");
        let link = root.0.join("linked-dir");
        symlink(&target, &link).expect("create dir symlink");

        let tx = empty_transaction("tx-symlink-guard");
        assert_eq!(
            save_transaction_in(&link, &tx).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            initialize_transaction(&link, &tx).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            load_transaction_in(&link, &tx.transaction_id)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            forget_completed(&link, &tx).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            purge_transactions_in(&link).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        assert_eq!(fs::read_dir(&target).expect("read target").count(), 0);
        let mode = fs::metadata(&target)
            .expect("target meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);

        fs::remove_file(&link).expect("remove symlink");
        fs::remove_dir(&target).expect("remove target");
    }

    #[test]
    fn migrate_legacy_transactions_preserves_conflicts_and_unrelated_files_and_rejects_symlinks() {
        let root = TestDirectory::new();
        let legacy = root.0.join("legacy");
        let primary = root.0.join("primary");
        fs::create_dir(&legacy).expect("create legacy");
        fs::create_dir(&primary).expect("create primary");

        // 1. Valid transaction that should migrate.
        let migrate_tx = empty_transaction("tx-migrate-ok");
        save_transaction_in(&legacy, &migrate_tx).expect("save migrate_tx");

        // 2. Identical transaction already in primary: legacy copy removed, not counted.
        let dup_tx = empty_transaction("tx-migrate-dup");
        save_transaction_in(&legacy, &dup_tx).expect("save legacy dup");
        save_transaction_in(&primary, &dup_tx).expect("save primary dup");

        // 3. Conflicting transaction in primary: legacy file must be preserved.
        let mut conflict_legacy = empty_transaction("tx-migrate-conflict");
        conflict_legacy.profile = "legacy-profile".to_owned();
        let mut conflict_primary = empty_transaction("tx-migrate-conflict");
        conflict_primary.profile = "primary-profile".to_owned();
        save_transaction_in(&legacy, &conflict_legacy).expect("save legacy conflict");
        save_transaction_in(&primary, &conflict_primary).expect("save primary conflict");

        // 4. Unrelated JSON file in legacy: must remain untouched.
        let unrelated = legacy.join("notes.json");
        fs::write(&unrelated, br#"{"unrelated":true}"#).expect("write unrelated");

        let migrated =
            migrate_legacy_transactions_between(&legacy, &primary).expect("migrate legacy");
        assert_eq!(migrated, 1);
        assert_eq!(
            load_transaction_in(&primary, "tx-migrate-ok").expect("migrated tx"),
            migrate_tx
        );
        assert!(!legacy.join("tx-migrate-ok.json").exists());
        assert!(!legacy.join("tx-migrate-dup.json").exists());
        assert_eq!(
            load_transaction_in(&legacy, "tx-migrate-conflict").expect("preserved legacy conflict"),
            conflict_legacy
        );
        assert_eq!(
            load_transaction_in(&primary, "tx-migrate-conflict").expect("unchanged primary"),
            conflict_primary
        );
        assert_eq!(
            fs::read(&unrelated).expect("unrelated untouched"),
            br#"{"unrelated":true}"#
        );

        // 5. Dangling symlink at dest must be rejected and target must not be created.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dangling_target = root.0.join("dangling-target.json");
            let dest_link = primary.join("tx-dangling.json");
            symlink(&dangling_target, &dest_link).expect("create dangling symlink");
            let dangling_tx = empty_transaction("tx-dangling");
            save_transaction_in(&legacy, &dangling_tx).expect("save dangling_tx");

            let err = migrate_legacy_transactions_between(&legacy, &primary).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!dangling_target.exists());
            assert!(legacy.join("tx-dangling.json").exists());
        }

        fs::remove_dir_all(&legacy).expect("cleanup legacy");
        fs::remove_dir_all(&primary).expect("cleanup primary");
    }

    #[test]
    fn purge_transactions_skips_unrelated_json_and_symlinks() {
        let dir = TestDirectory::new();
        let valid = empty_transaction("tx-purge-valid");
        save_transaction_in(&dir.0, &valid).expect("save valid tx");

        let notes = dir.0.join("notes.json");
        fs::write(&notes, br#"{"hello":"world"}"#).expect("write notes.json");
        let invalid_name = dir.0.join("invalid.name.json");
        fs::write(&invalid_name, b"{}").expect("write invalid.name.json");

        #[cfg(unix)]
        let link = {
            use std::os::unix::fs::symlink;
            let link_path = dir.0.join("link.json");
            symlink(&notes, &link_path).expect("create symlink");
            link_path
        };

        let count = purge_transactions_in(&dir.0).expect("purge");
        assert_eq!(count, 1);
        assert!(!dir.0.join("tx-purge-valid.json").exists());
        assert!(notes.exists());
        assert!(invalid_name.exists());
        #[cfg(unix)]
        assert!(fs::symlink_metadata(&link).is_ok());
    }

    #[test]
    fn initialize_transaction_is_atomic_and_leaves_no_zero_byte_file_on_failure() {
        let dir = TestDirectory::new();
        let tx = empty_transaction("tx-atomic-init");
        let path = initialize_transaction(&dir.0, &tx).expect("initial create");
        let original_bytes = fs::read(&path).expect("read original");
        assert!(!original_bytes.is_empty());

        let mut second = tx.clone();
        second.profile = "overwritten".to_owned();
        let err = initialize_transaction(&dir.0, &second).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).expect("unchanged bytes"), original_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let readonly = TestDirectory::new();
            fs::set_permissions(&readonly.0, fs::Permissions::from_mode(0o500))
                .expect("set read-only");
            let failed_tx = empty_transaction("tx-readonly-fail");
            let err = initialize_transaction(&readonly.0, &failed_tx).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!readonly.0.join("tx-readonly-fail.json").exists());
            assert_eq!(fs::read_dir(&readonly.0).expect("read_dir").count(), 0);
            fs::set_permissions(&readonly.0, fs::Permissions::from_mode(0o700))
                .expect("restore writable");
        }
    }

    #[test]
    fn resolve_windows_transactions_dir_requires_absolute_user_root() {
        for (local_appdata, userprofile) in [
            (Some(""), None),
            (Some("relative"), None),
            (Some(r"\root-relative"), Some(r"C:drive-relative")),
            (None, Some("")),
            (None, Some("relative")),
            (None, None),
        ] {
            let err = resolve_windows_transactions_dir(
                local_appdata.map(Into::into),
                userprofile.map(Into::into),
            )
            .unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::InvalidInput,
                "local_appdata={local_appdata:?}, userprofile={userprofile:?}"
            );
        }

        let from_local =
            resolve_windows_transactions_dir(Some(r"C:\Users\Alice\AppData\Local".into()), None)
                .expect("valid LOCALAPPDATA");
        assert_eq!(
            from_local,
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("privr")
                .join("state")
                .join("transactions")
        );

        let from_profile = resolve_windows_transactions_dir(
            Some("relative".into()),
            Some(r"C:\Users\Alice".into()),
        )
        .expect("fallback to valid USERPROFILE");
        assert_eq!(
            from_profile,
            PathBuf::from(r"C:\Users\Alice")
                .join("AppData")
                .join("Local")
                .join("privr")
                .join("state")
                .join("transactions")
        );
    }
}
