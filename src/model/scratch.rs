//! Inventory of a harness-owned job scratch root.
//!
//! Ownership and closure come only from an explicit owner receipt. Names, age
//! and missing processes are never evidence, and an estimate is never
//! authorization to remove a file.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::inventory::State;

/// The receipt an opted-in harness writes directly inside each job directory.
pub(crate) const RECEIPT_NAME: &str = ".privr-job.json";
/// A receipt larger than this is malformed, whatever it contains.
pub(crate) const RECEIPT_MAX_BYTES: u64 = 4096;
const RECEIPT_SCHEMA: u64 = 1;
const RECEIPT_KIND: &str = "privr.job-scratch";

/// Why an entry under the root was kept out of the disposable total.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kept {
    Active,
    Resumable,
    NoReceipt,
    MalformedReceipt,
    UnsupportedReceipt,
    NestedJob,
    Repository,
    Linked,
    #[cfg_attr(not(unix), allow(dead_code))]
    ForeignOwner,
    #[cfg_attr(not(unix), allow(dead_code))]
    OtherFilesystem,
    Changed,
    TooDeep,
    Unreadable,
    UnsupportedEntry,
    NotAJob,
}

impl Kept {
    pub fn description(self) -> &'static str {
        match self {
            Self::Active => "owner reports the job is active",
            Self::Resumable => "owner reports the job can resume",
            Self::NoReceipt => "no owner receipt, closure unknown",
            Self::MalformedReceipt => "owner receipt is malformed",
            Self::UnsupportedReceipt => "owner receipt schema is not supported",
            Self::NestedJob => "contains another job's receipt",
            Self::Repository => "contains a repository or worktree",
            Self::Linked => "linked, or contains a link",
            Self::ForeignOwner => "contains files of another owner",
            Self::OtherFilesystem => "crosses into another filesystem",
            Self::Changed => "replaced during inspection",
            Self::TooDeep => "nested too deeply to measure",
            Self::Unreadable => "could not be read completely",
            Self::UnsupportedEntry => "contains a special file",
            Self::NotAJob => "not a job directory",
        }
    }
}

#[derive(Deserialize)]
struct Version {
    schema: u64,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum JobState {
    Active,
    Completed,
}

/// Unknown fields are refused, so a receipt has no place for a path, a name or
/// anything else that identifies a person.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    #[serde(rename = "schema")]
    _schema: u64,
    kind: String,
    state: JobState,
    resumable: bool,
}

/// Whether a receipt proves that its job is closed. Only `Ok` is disposable.
pub(crate) fn judge_receipt(bytes: &[u8]) -> Result<(), Kept> {
    let version: Version = serde_json::from_slice(bytes).map_err(|_| Kept::MalformedReceipt)?;
    if version.schema != RECEIPT_SCHEMA {
        return Err(Kept::UnsupportedReceipt);
    }
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|_| Kept::MalformedReceipt)?;
    if receipt.kind != RECEIPT_KIND {
        return Err(Kept::MalformedReceipt);
    }
    if receipt.state == JobState::Active {
        return Err(Kept::Active);
    }
    if receipt.resumable {
        return Err(Kept::Resumable);
    }
    Ok(())
}

/// Totals over jobs whose owner proved closure.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct Disposable {
    pub jobs: u64,
    pub files: u64,
    /// Each hard-linked file counts once where the platform identifies it.
    pub logical_bytes: u64,
    /// Allocated bytes, excluding files that also have a name outside the
    /// disposable jobs. Null where allocation is not read.
    pub reclaimable_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct KeptEntries {
    pub reason: Kept,
    pub entries: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct ScratchInventory {
    pub schema: u8,
    pub measurement: &'static str,
    pub state: State,
    /// Null unless the whole root was measured.
    pub disposable: Option<Disposable>,
    /// Entries counted but not measured, by reason. Null unless measured.
    pub kept: Option<Vec<KeptEntries>>,
    pub guidance: &'static str,
}

impl ScratchInventory {
    pub fn new(
        measurement: &'static str,
        result: Result<(Disposable, BTreeMap<Kept, u64>), State>,
    ) -> Self {
        let (state, disposable, kept) = match result {
            Ok((disposable, kept)) => (
                State::Measured,
                Some(disposable),
                Some(
                    kept.into_iter()
                        .map(|(reason, entries)| KeptEntries { reason, entries })
                        .collect(),
                ),
            ),
            Err(state) => (state, None, None),
        };
        Self {
            schema: 1,
            measurement,
            state,
            disposable,
            kept,
            guidance: "Only an owner receipt that says completed and not resumable counts. Age, names and missing processes prove nothing. Nothing was deleted, and the harness that owns a job should remove it.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_completed_receipt_that_cannot_resume_proves_closure() {
        let judge = |text: &str| judge_receipt(text.as_bytes());
        let closed =
            r#"{"schema":1,"kind":"privr.job-scratch","state":"completed","resumable":false}"#;
        assert_eq!(judge(closed), Ok(()));
        for (text, reason) in [
            (closed.replace("completed", "active"), Kept::Active),
            (
                closed
                    .replace("completed", "active")
                    .replace("false", "true"),
                Kept::Active,
            ),
            (closed.replace("false", "true"), Kept::Resumable),
            (
                closed.replace("\"schema\":1", "\"schema\":2"),
                Kept::UnsupportedReceipt,
            ),
            (
                r#"{"schema":2,"shape":"from a later version"}"#.to_owned(),
                Kept::UnsupportedReceipt,
            ),
            (
                closed.replace("completed", "killed"),
                Kept::MalformedReceipt,
            ),
            (
                closed.replace("job-scratch", "other"),
                Kept::MalformedReceipt,
            ),
            (
                closed.replace(",\"resumable\":false", ""),
                Kept::MalformedReceipt,
            ),
            (closed.replace("false", "\"false\""), Kept::MalformedReceipt),
            (
                closed.replace("\"schema\":1", "\"schema\":1,\"owner\":\"someone\""),
                Kept::MalformedReceipt,
            ),
            (
                closed.replace(
                    "\"state\":\"completed\"",
                    "\"state\":\"active\",\"state\":\"completed\"",
                ),
                Kept::MalformedReceipt,
            ),
            (format!("{closed}{closed}"), Kept::MalformedReceipt),
            (String::new(), Kept::MalformedReceipt),
        ] {
            assert_eq!(judge(&text), Err(reason), "{text}");
        }
    }

    #[test]
    fn an_unmeasured_root_has_no_totals() {
        let report = ScratchInventory::new("Example.", Err(State::Linked));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["state"], "linked");
        assert!(json["disposable"].is_null());
        assert!(json["kept"].is_null());
    }
}
