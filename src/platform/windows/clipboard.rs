//! Read only Windows' two per-user clipboard status flags. The adapter has
//! no operation for accessing, enumerating or clearing clipboard contents.

use crate::model::outcome::Uncertainty;
use std::sync::OnceLock;
use windows::ApplicationModel::DataTransfer::Clipboard;

type Flag = Result<bool, Uncertainty>;

pub enum Reader {
    // One observation per check. Both the sync control and the dependent
    // upload-mode control must use the same reading, including failures.
    Live { roaming: OnceLock<Flag> },
    Recorded { history: Flag, roaming: Flag },
}

impl Reader {
    pub const UNOBSERVED: Self = Self::Recorded {
        history: Err(Uncertainty::Undetermined),
        roaming: Err(Uncertainty::Undetermined),
    };

    pub fn history(&self) -> Flag {
        match self {
            Self::Live { .. } => read_status(Clipboard::IsHistoryEnabled),
            Self::Recorded { history, .. } => *history,
        }
    }

    pub fn roaming(&self) -> Flag {
        match self {
            Self::Live { roaming } => {
                *roaming.get_or_init(|| read_status(Clipboard::IsRoamingEnabled))
            }
            Self::Recorded { roaming, .. } => *roaming,
        }
    }
}

fn read_status(read: fn() -> windows_result::Result<bool>) -> Flag {
    // Clipboard activation requires an STA. Keep the guard alive through
    // the call, and fail closed if this thread belongs to a different apartment.
    let _apartment = windows::core::init_sta().map_err(failure)?;
    read().map_err(failure)
}

fn failure(error: windows_result::Error) -> Uncertainty {
    match error.code().0 as u32 {
        0x8007_0005 => Uncertainty::Denied,
        0x8000_4002 | 0x8004_0154 => Uncertainty::Unsupported,
        _ => Uncertainty::Undetermined,
    }
}
