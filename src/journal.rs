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
    code: &'static str,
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

#[cfg(target_os = "linux")]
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
    Ok(primary)
}

pub(crate) fn resolve_transactions_dir() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        Ok(if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
            PathBuf::from(appdata)
                .join("privr")
                .join("state")
                .join("transactions")
        } else if let Ok(profile) = std::env::var("USERPROFILE") {
            PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("privr")
                .join("state")
                .join("transactions")
        } else {
            PathBuf::from(r"C:\ProgramData\privr\state\transactions")
        })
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
    if legacy == primary || !legacy.exists() {
        return Ok(0);
    }
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(&legacy) {
        create_journal_directory(&primary)?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && !path.is_symlink()
                && let Some(name) = path.file_name()
            {
                let dest = primary.join(name);
                if !dest.exists() {
                    if fs::copy(&path, &dest).is_ok() {
                        let _ = fs::remove_file(&path);
                        count += 1;
                    }
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    if let Ok(mut entries) = fs::read_dir(&legacy)
        && entries.next().is_none()
    {
        let _ = fs::remove_dir(&legacy);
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

pub(crate) fn initialize_transaction(
    dir: &Path,
    tx: &TransactionJournal,
) -> std::io::Result<PathBuf> {
    if !is_valid_transaction_id(&tx.transaction_id) {
        return Err(std::io::Error::other("invalid transaction identifier"));
    }
    create_journal_directory(dir)?;
    let path = dir.join(format!("{}.json", tx.transaction_id));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path)?;
    drop(file);
    save_transaction_in(dir, tx)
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
    create_journal_directory(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dir)?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(dir, perms)?;
    }
    let final_path = dir.join(format!("{}.json", tx.transaction_id));
    if final_path.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Symlinks are not permitted for transaction journals",
        ));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!(
        "{}.tmp.{}.{}",
        tx.transaction_id,
        std::process::id(),
        nanos
    ));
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
pub fn list_transactions() -> Result<Vec<TransactionJournal>, std::io::Error> {
    Ok(list_transactions_in(&transactions_dir()?))
}

pub(crate) fn list_transactions_in(dir: &Path) -> Vec<TransactionJournal> {
    let mut txs = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && let Ok(tx) = load_transaction_in(dir, stem)
            {
                txs.push(tx);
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
        let existing_ids: std::collections::HashSet<_> =
            txs.iter().map(|t| t.transaction_id.clone()).collect();
        for entry in legacy_entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && !existing_ids.contains(stem)
                && let Ok(tx) = load_transaction_in(&legacy, stem)
            {
                txs.push(tx);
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
    txs
}

/// Retrieve the most recent transaction recorded on disk.
pub fn latest_transaction() -> Result<Option<TransactionJournal>, std::io::Error> {
    Ok(list_transactions()?.pop())
}

/// Purge all transaction journal files, returning the count of removed records.
pub fn purge_transactions() -> Result<usize, std::io::Error> {
    purge_transactions_in(&transactions_dir()?)
}

pub(crate) fn purge_transactions_in(dir: &Path) -> Result<usize, std::io::Error> {
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "json") {
                fs::remove_file(&path)?;
                count += 1;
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
            if path.is_file() && path.extension().is_some_and(|ext| ext == "json") {
                fs::remove_file(&path)?;
                count += 1;
            }
        }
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
}
