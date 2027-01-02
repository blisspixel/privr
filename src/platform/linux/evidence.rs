//! Bounded reads of the Linux catalogue's existing compiled file targets.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use super::exposure::{
    self, Activity, AvahiFiles, ExposureRecords, GSettingsKey, GSettingsRecord, KdeFeedbackFiles,
    NmFiles, NmRuntimeRecord, PopconFiles, ResolvedRecord, StoredBool, ThumbnailRecord,
};
use super::systemd::{self, ConfigurationEvidence, ConfigurationFamily};
use crate::engine::evaluate::Uncertainty;
use crate::model::evidence::{DenialReason, Evidence, RawValue, UndeterminedReason, ValueKind};
use crate::model::host::ManagementSource;

pub const MAX_FILE_BYTES: usize = 64 * 1024;

/// No caller-supplied path or command can become a probe target.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Target {
    DebianPopcon,
    FedoraAbrt,
    UbuntuInsights,
    UbuntuReport,
    KdeFeedback,
    FstrimAdmin,
    FstrimLib,
    FstrimVendor,
    /// `/etc/systemd/system/fstrim.timer`, the highest-precedence unit file.
    FstrimUnitEtc,
    /// `/run/systemd/system/fstrim.timer`, the runtime unit file.
    FstrimUnitRun,
    /// `/usr/local/lib/systemd/system/fstrim.timer`.
    FstrimUnitLocal,
    /// `/usr/lib/systemd/system/fstrim.timer`.
    FstrimUnitUsr,
    /// `/lib/systemd/system/fstrim.timer`.
    FstrimUnitLib,
    /// `/etc/systemd/system/fstrim.service`, the highest-precedence unit file.
    FstrimServiceEtc,
    /// `/run/systemd/system/fstrim.service`, the runtime unit file.
    FstrimServiceRun,
    /// `/usr/local/lib/systemd/system/fstrim.service`.
    FstrimServiceLocal,
    /// `/usr/lib/systemd/system/fstrim.service`.
    FstrimServiceUsr,
    /// `/lib/systemd/system/fstrim.service`.
    FstrimServiceLib,
    /// Whether the running systemd has `fstrim.timer` active. Absent when
    /// `/run/systemd/system` is missing, so systemd is not the running init
    /// system (sd_booted). Off when systemd runs without the timer.
    SystemdRuntime,
    /// `/etc/systemd/system/fstrim.timer.d`, or `fstrim.service.d` beside it.
    FstrimDropinEtc,
    /// `/run/systemd/system/fstrim.timer.d`, or `fstrim.service.d` beside it.
    FstrimDropinRun,
    /// `/usr/local/lib/systemd/system/fstrim.timer.d`, or `fstrim.service.d` beside it.
    FstrimDropinLocal,
    /// `/usr/lib/systemd/system/fstrim.timer.d`, or `fstrim.service.d` beside it.
    FstrimDropinUsr,
    /// `/lib/systemd/system/fstrim.timer.d`, or `fstrim.service.d` beside it.
    FstrimDropinLib,
    /// `/etc/systemd/system/timer.d`, a type drop-in directory for the timer.
    TimerDropinEtc,
    /// `/run/systemd/system/timer.d`, a type drop-in directory for the timer.
    TimerDropinRun,
    /// `/usr/local/lib/systemd/system/timer.d`, a type drop-in directory for the timer.
    TimerDropinLocal,
    /// `/usr/lib/systemd/system/timer.d`, a type drop-in directory for the timer.
    TimerDropinUsr,
    /// `/lib/systemd/system/timer.d`, a type drop-in directory for the timer.
    TimerDropinLib,
}

impl Target {
    /// The drop-in directories in the unit search path: the per-unit
    /// `fstrim.timer.d` and `fstrim.service.d`, and the type-wide `timer.d`.
    pub const TIMER_DROPINS: [Self; 10] = [
        Self::FstrimDropinEtc,
        Self::FstrimDropinRun,
        Self::FstrimDropinLocal,
        Self::FstrimDropinUsr,
        Self::FstrimDropinLib,
        Self::TimerDropinEtc,
        Self::TimerDropinRun,
        Self::TimerDropinLocal,
        Self::TimerDropinUsr,
        Self::TimerDropinLib,
    ];

    fn path(self) -> Option<PathBuf> {
        Some(match self {
            Self::DebianPopcon => "/etc/popularity-contest.conf".into(),
            Self::FedoraAbrt => "/etc/abrt/abrt.conf".into(),
            Self::UbuntuInsights => "/etc/ubuntu-insights/opt-in".into(),
            Self::UbuntuReport => {
                PathBuf::from(std::env::var_os("HOME")?).join(".cache/ubuntu-report/metrics.json")
            }
            Self::KdeFeedback => {
                PathBuf::from(std::env::var_os("HOME")?).join(".config/KDE/UserFeedback.conf")
            }
            Self::FstrimAdmin => "/etc/systemd/system/timers.target.wants/fstrim.timer".into(),
            Self::FstrimLib => "/lib/systemd/system/timers.target.wants/fstrim.timer".into(),
            Self::FstrimVendor => "/usr/lib/systemd/system/timers.target.wants/fstrim.timer".into(),
            Self::FstrimUnitEtc => "/etc/systemd/system/fstrim.timer".into(),
            Self::FstrimUnitRun => "/run/systemd/system/fstrim.timer".into(),
            Self::FstrimUnitLocal => "/usr/local/lib/systemd/system/fstrim.timer".into(),
            Self::FstrimUnitUsr => "/usr/lib/systemd/system/fstrim.timer".into(),
            Self::FstrimUnitLib => "/lib/systemd/system/fstrim.timer".into(),
            Self::FstrimServiceEtc => "/etc/systemd/system/fstrim.service".into(),
            Self::FstrimServiceRun => "/run/systemd/system/fstrim.service".into(),
            Self::FstrimServiceLocal => "/usr/local/lib/systemd/system/fstrim.service".into(),
            Self::FstrimServiceUsr => "/usr/lib/systemd/system/fstrim.service".into(),
            Self::FstrimServiceLib => "/lib/systemd/system/fstrim.service".into(),
            Self::SystemdRuntime => "/run/systemd/system".into(),
            Self::FstrimDropinEtc => "/etc/systemd/system/fstrim.timer.d".into(),
            Self::FstrimDropinRun => "/run/systemd/system/fstrim.timer.d".into(),
            Self::FstrimDropinLocal => "/usr/local/lib/systemd/system/fstrim.timer.d".into(),
            Self::FstrimDropinUsr => "/usr/lib/systemd/system/fstrim.timer.d".into(),
            Self::FstrimDropinLib => "/lib/systemd/system/fstrim.timer.d".into(),
            Self::TimerDropinEtc => "/etc/systemd/system/timer.d".into(),
            Self::TimerDropinRun => "/run/systemd/system/timer.d".into(),
            Self::TimerDropinLocal => "/usr/local/lib/systemd/system/timer.d".into(),
            Self::TimerDropinUsr => "/usr/lib/systemd/system/timer.d".into(),
            Self::TimerDropinLib => "/lib/systemd/system/timer.d".into(),
        })
    }

    fn presence_only(self) -> bool {
        matches!(
            self,
            Self::UbuntuInsights
                | Self::UbuntuReport
                | Self::FstrimDropinEtc
                | Self::FstrimDropinRun
                | Self::FstrimDropinLocal
                | Self::FstrimDropinUsr
                | Self::FstrimDropinLib
                | Self::TimerDropinEtc
                | Self::TimerDropinRun
                | Self::TimerDropinLocal
                | Self::TimerDropinUsr
                | Self::TimerDropinLib
        )
    }

    /// The `timers.target.wants` entries for the timer.
    fn wants_entry(self) -> bool {
        matches!(
            self,
            Self::FstrimAdmin | Self::FstrimLib | Self::FstrimVendor
        )
    }

    /// A second compiled path that counts as the same target. A service
    /// drop-in can clear `ExecStart` or add a condition, so an active timer
    /// would trim nothing.
    fn alternate_path(self) -> Option<PathBuf> {
        matches!(
            self,
            Self::FstrimDropinEtc
                | Self::FstrimDropinRun
                | Self::FstrimDropinLocal
                | Self::FstrimDropinUsr
                | Self::FstrimDropinLib
        )
        .then(|| {
            self.path()
                .map(|path| path.with_file_name("fstrim.service.d"))
        })
        .flatten()
    }
}

#[derive(Debug)]
pub struct Recording {
    entries: BTreeMap<Target, Evidence>,
    configurations: BTreeMap<ConfigurationFamily, ConfigurationEvidence>,
    exposure: Box<ExposureRecords>,
    #[cfg(test)]
    requested: std::sync::Mutex<Vec<Target>>,
    #[cfg(test)]
    requested_configurations: std::sync::Mutex<Vec<ConfigurationFamily>>,
}

#[derive(Debug, Default)]
pub enum Reader {
    #[default]
    Live,
    Recorded(Recording),
}

impl Reader {
    pub fn recorded(entries: BTreeMap<Target, Evidence>) -> Self {
        Self::recorded_with_configurations(entries, BTreeMap::new())
    }

    pub fn recorded_with_configurations(
        entries: BTreeMap<Target, Evidence>,
        configurations: BTreeMap<ConfigurationFamily, ConfigurationEvidence>,
    ) -> Self {
        Self::recorded_with_exposure(entries, configurations, ExposureRecords::default())
    }

    pub fn recorded_with_exposure(
        entries: BTreeMap<Target, Evidence>,
        configurations: BTreeMap<ConfigurationFamily, ConfigurationEvidence>,
        exposure: ExposureRecords,
    ) -> Self {
        Self::Recorded(Recording {
            entries,
            configurations,
            exposure: Box::new(exposure),
            #[cfg(test)]
            requested: std::sync::Mutex::default(),
            #[cfg(test)]
            requested_configurations: std::sync::Mutex::default(),
        })
    }

    pub fn network_manager(&self) -> Option<NmFiles> {
        match self {
            Self::Live => exposure::read_live_network_manager(),
            Self::Recorded(recording) => recording.exposure.network_manager.clone(),
        }
    }

    pub fn nm_runtime(&self) -> Option<NmRuntimeRecord> {
        match self {
            Self::Live => exposure::read_live_nm_runtime(),
            Self::Recorded(recording) => recording.exposure.nm_runtime.clone(),
        }
    }

    pub fn avahi(&self) -> Option<AvahiFiles> {
        match self {
            Self::Live => exposure::read_live_avahi(),
            Self::Recorded(recording) => recording.exposure.avahi.clone(),
        }
    }

    pub fn avahi_config_newer(&self) -> Option<bool> {
        match self {
            Self::Live => exposure::read_live_avahi_config_newer(),
            Self::Recorded(recording) => recording.exposure.avahi_config_newer,
        }
    }

    pub fn gsettings(
        &self,
        key: GSettingsKey,
        host: &crate::model::host::HostFacts,
    ) -> Option<GSettingsRecord> {
        match self {
            Self::Live => exposure::read_live_gsettings(key, host),
            Self::Recorded(recording) => recording.exposure.gsettings.get(&key).cloned(),
        }
    }

    /// The user's own stored value, apart from any administrator default.
    /// `None` when it cannot be told apart.
    pub fn gsettings_stored(&self, key: GSettingsKey) -> Option<StoredBool> {
        match self {
            Self::Live => exposure::read_live_gsettings_stored(key),
            Self::Recorded(recording) => recording.exposure.gsettings_stored.get(&key).copied(),
        }
    }

    pub fn kde_feedback(&self) -> Option<KdeFeedbackFiles> {
        match self {
            Self::Live => exposure::read_live_kde_feedback(),
            Self::Recorded(recording) => recording.exposure.kde_feedback.clone(),
        }
    }

    pub fn resolved(&self) -> Option<ResolvedRecord> {
        match self {
            Self::Live => exposure::read_live_resolved(),
            Self::Recorded(recording) => recording.exposure.resolved.clone(),
        }
    }

    pub fn thumbnails(&self) -> Option<ThumbnailRecord> {
        match self {
            Self::Live => exposure::read_live_thumbnails(),
            Self::Recorded(recording) => recording.exposure.thumbnails.clone(),
        }
    }

    pub fn popcon(&self) -> Option<PopconFiles> {
        match self {
            Self::Live => exposure::read_live_popcon(),
            Self::Recorded(recording) => recording.exposure.popcon.clone(),
        }
    }

    pub fn configuration(
        &self,
        family: ConfigurationFamily,
    ) -> crate::engine::evaluate::Resolution {
        match self {
            Self::Live => systemd::resolve(family, &systemd::read_live(family)),
            Self::Recorded(recording) => {
                #[cfg(test)]
                recording
                    .requested_configurations
                    .lock()
                    .expect("recorded trace lock")
                    .push(family);
                systemd::resolve(
                    family,
                    recording
                        .configurations
                        .get(&family)
                        .unwrap_or(&ConfigurationEvidence::default()),
                )
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn requested_configurations(&self) -> Vec<ConfigurationFamily> {
        match self {
            Self::Recorded(recording) => recording
                .requested_configurations
                .lock()
                .expect("recorded trace lock")
                .clone(),
            Self::Live => panic!("recorded read trace requires a recording"),
        }
    }

    /// Replace one recorded observation. Tests use this to prove a finished
    /// report does not read again.
    #[cfg(test)]
    pub(crate) fn rewrite(&mut self, target: Target, evidence: Evidence) {
        match self {
            Self::Recorded(recording) => {
                recording.entries.insert(target, evidence);
            }
            Self::Live => panic!("rewrite requires a recording"),
        }
    }

    #[cfg(test)]
    pub(crate) fn requested(&self) -> Vec<Target> {
        match self {
            Self::Recorded(recording) => recording
                .requested
                .lock()
                .expect("recorded trace lock")
                .clone(),
            Self::Live => panic!("recorded read trace requires a recording"),
        }
    }

    fn read(&self, target: Target) -> Evidence {
        match self {
            Self::Live => read_live(target),
            Self::Recorded(recording) => {
                #[cfg(test)]
                recording
                    .requested
                    .lock()
                    .expect("recorded trace lock")
                    .push(target);
                recording
                    .entries
                    .get(&target)
                    .cloned()
                    .unwrap_or(Evidence::Undetermined {
                        source: ManagementSource::Unknown,
                        reason: UndeterminedReason::NoResult,
                    })
            }
        }
    }

    pub fn text(&self, target: Target) -> Result<Option<String>, Uncertainty> {
        match self.read(target) {
            Evidence::Absent { .. } => Ok(None),
            Evidence::Present { value, .. } if value.kind == ValueKind::String => {
                if value.bytes.len() > MAX_FILE_BYTES {
                    return Err(Uncertainty::Undetermined);
                }
                String::from_utf8(value.bytes)
                    .map(Some)
                    .map_err(|_| Uncertainty::Malformed)
            }
            other => Err(uncertainty(&other)),
        }
    }

    /// A target that can be absent, on, or present and off.
    pub fn switch(&self, target: Target) -> Result<Option<bool>, Uncertainty> {
        match self.read(target) {
            Evidence::Absent { .. } => Ok(None),
            Evidence::Present { value, .. }
                if value.kind == ValueKind::Bool && matches!(value.bytes[..], [0 | 1]) =>
            {
                Ok(Some(value.bytes == [1]))
            }
            other => Err(uncertainty(&other)),
        }
    }

    pub fn exists(&self, target: Target) -> Result<bool, Uncertainty> {
        match self.read(target) {
            Evidence::Absent { .. } => Ok(false),
            Evidence::Present { value, .. }
                if value.kind == ValueKind::Bool && value.bytes == [1] =>
            {
                Ok(true)
            }
            other => Err(uncertainty(&other)),
        }
    }
}

fn uncertainty(evidence: &Evidence) -> Uncertainty {
    match evidence {
        Evidence::Denied { .. } => Uncertainty::Denied,
        Evidence::Malformed { .. } | Evidence::Present { .. } => Uncertainty::Malformed,
        Evidence::Unsupported { .. } => Uncertainty::Unsupported,
        Evidence::Undetermined { .. } | Evidence::Absent { .. } => Uncertainty::Undetermined,
    }
}

fn flag(on: bool) -> RawValue {
    RawValue::new(ValueKind::Bool, vec![u8::from(on)])
}

/// Whether a `.wants` entry pulls its unit in. systemd matches the entry by
/// name, so a link whose unit file moved still counts. An empty entry, or one
/// linked to the null device, masks the dependency. Anything that is not a
/// link is not a supported entry, so nothing is concluded from it.
fn read_wants_entry(path: &std::path::Path) -> std::io::Result<bool> {
    use std::os::unix::fs::FileTypeExt as _;
    let entry = std::fs::symlink_metadata(path)?;
    let masked = match std::fs::metadata(path) {
        Ok(target) => {
            target.file_type().is_char_device() || (target.is_file() && target.len() == 0)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    if masked {
        return Ok(false);
    }
    if !entry.file_type().is_symlink() {
        return Err(std::io::Error::other("wants entry is not a link"));
    }
    Ok(true)
}

fn read_live(target: Target) -> Evidence {
    let source = ManagementSource::Unknown;
    let Some(path) = target.path() else {
        return Evidence::Undetermined {
            source,
            reason: UndeterminedReason::HostFactUnknown,
        };
    };
    let read = if target == Target::SystemdRuntime {
        std::fs::metadata(path).and_then(|_| match exposure::systemctl_active("fstrim.timer") {
            Activity::Active => Ok(flag(true)),
            Activity::Inactive => Ok(flag(false)),
            Activity::Unknown(_) => Err(std::io::Error::other("unit state not established")),
        })
    } else if target.wants_entry() {
        read_wants_entry(&path).map(flag)
    } else if target.presence_only() {
        std::fs::metadata(path)
            .or_else(|error| match target.alternate_path() {
                Some(other) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::metadata(other)
                }
                _ => Err(error),
            })
            .map(|_| flag(true))
    } else {
        std::fs::File::open(path).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(MAX_FILE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            Ok(RawValue::new(ValueKind::String, bytes))
        })
    };
    match read {
        Ok(value) => Evidence::Present { source, value },
        Err(error) => match error.kind() {
            std::io::ErrorKind::NotFound => Evidence::Absent { source },
            std::io::ErrorKind::PermissionDenied => Evidence::Denied {
                source,
                reason: DenialReason::Permission,
            },
            _ => Evidence::Undetermined {
                source,
                reason: UndeterminedReason::ProbeFailed,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wants_entries_are_read_as_systemd_reads_them() {
        let root =
            std::env::temp_dir().join(format!("privr-wants-entry-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("directory");
        let unit = root.join("unit");
        std::fs::write(&unit, "[Timer]\nOnCalendar=weekly\n").expect("unit");
        let empty = root.join("empty");
        std::fs::write(&empty, "").expect("empty");
        let link = |name: &str, target: &std::path::Path| {
            let path = root.join(name);
            std::os::unix::fs::symlink(target, &path).expect("link");
            path
        };
        assert!(read_wants_entry(&link("good", &unit)).unwrap());
        assert!(read_wants_entry(&link("moved", &root.join("gone"))).unwrap());
        assert!(!read_wants_entry(&link("null", std::path::Path::new("/dev/null"))).unwrap());
        assert!(!read_wants_entry(&link("to-empty", &empty)).unwrap());
        assert!(read_wants_entry(&unit).is_err());
        assert_eq!(
            read_wants_entry(&root.join("none")).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::remove_dir_all(&root).expect("clean up");
    }

    #[test]
    fn service_drop_ins_share_the_timer_drop_in_targets() {
        assert_eq!(
            Target::FstrimDropinEtc.alternate_path(),
            Some("/etc/systemd/system/fstrim.service.d".into())
        );
        // Fedora ships a type-wide service.d that does not affect fstrim.
        assert_eq!(Target::TimerDropinUsr.alternate_path(), None);
    }
}
