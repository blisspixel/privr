//! A size estimate is never authorization to remove a file.
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Measured,
    Missing,
    Denied,
    Linked,
    Unknown,
    Limit,
    Configured,
    Unsupported,
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    ForeignOwner,
    Job,
    Repository,
    Changed,
}

impl State {
    pub fn description(self) -> &'static str {
        match self {
            Self::Measured => "estimated",
            Self::Missing => "missing",
            Self::Denied => "access denied",
            Self::Linked => "linked location skipped",
            Self::Unknown => "ownership or layout unclear",
            Self::Limit => "inspection limit reached",
            Self::Configured => "custom or shared output skipped",
            Self::Unsupported => "unsupported platform",
            Self::ForeignOwner => "owned by another user, refused",
            Self::Job => "holds a job receipt itself, refused",
            Self::Repository => "is a repository or worktree, refused",
            Self::Changed => "changed during inspection",
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Location {
    pub title: &'static str,
    pub state: State,
    pub files: Option<u64>,
    pub bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Inventory {
    pub schema: u8,
    pub measurement: &'static str,
    pub locations: Vec<Location>,
    pub guidance: &'static str,
}
