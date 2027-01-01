//! Typed Windows registry probing, and experimental user-scope writes.
//!
//! Every target is a compiled constant. No path, key, or value name ever comes
//! from catalogue data, a policy file, or a caller, which is what keeps
//! catalogue content from being able to describe a new privileged operation.
//!
//! Reads preserve the exact stored type and bytes. Nothing is decoded here,
//! because decoding early discards the type confusion these checks exist to
//! catch and makes an exact-preimage rollback impossible.

use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Type};

use crate::model::evidence::{DenialReason, Evidence, RawValue, UndeterminedReason, ValueKind};
use crate::model::host::ManagementSource;

/// Win32 error codes, as returned in the low word of an `HRESULT`.
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;

/// Which root key to read from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hive {
    LocalMachine,
    CurrentUser,
}

/// Which registry view to read.
///
/// A 32-bit and a 64-bit view of the same path can hold different values. A
/// probe that does not say which view it read is not reproducible, and a
/// rollback that restores into the wrong view has not restored anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    /// The view natural to the running process.
    Native,
    /// The 32-bit view, explicitly.
    Wow6432,
    /// The 64-bit view, explicitly.
    Wow6464,
}

/// A compiled registry target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub hive: Hive,
    pub path: &'static str,
    pub value: &'static str,
    pub view: View,
}

impl Target {
    pub const fn new(hive: Hive, path: &'static str, value: &'static str, view: View) -> Self {
        Self {
            hive,
            path,
            value,
            view,
        }
    }
}

/// Extract the originating Win32 code from a registry error.
///
/// The low word of a Win32-derived `HRESULT` holds the original code. Anything
/// that is not a recognized code stays undetermined rather than being guessed
/// at, because an unrecognized failure is not evidence of absence.
fn win32_code(error: &windows_result::Error) -> u32 {
    (error.code().0 as u32) & 0xFFFF
}

/// Translate a registry type into the platform-neutral value kind.
///
/// An unrecognized type keeps its raw code rather than being flattened into
/// bytes, so a control expecting a number can report malformed evidence instead
/// of silently accepting something else.
fn kind_of(ty: Type) -> ValueKind {
    match ty {
        Type::U32 => ValueKind::U32,
        Type::U64 => ValueKind::U64,
        Type::String => ValueKind::String,
        Type::ExpandString => ValueKind::ExpandableString,
        Type::MultiString => ValueKind::StringList,
        Type::Bytes => ValueKind::Binary,
        Type::Other(code) => ValueKind::Other(code),
    }
}

/// The registry type that stores `kind`, for the kinds privr writes back.
fn type_of(kind: &ValueKind) -> Option<Type> {
    Some(match kind {
        ValueKind::U32 => Type::U32,
        ValueKind::U64 => Type::U64,
        ValueKind::String => Type::String,
        ValueKind::ExpandableString => Type::ExpandString,
        ValueKind::Binary => Type::Bytes,
        ValueKind::StringList => Type::MultiString,
        _ => return None,
    })
}

/// Map a Windows error into evidence.
///
/// The distinction between "no value is set" and "we were not allowed to look"
/// is the whole point. Collapsing them into a single failure is how a tool
/// reports the documented default for a key it never read.
fn evidence_for_code(code: u32, source: ManagementSource) -> Evidence {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Evidence::Absent { source },
        ERROR_ACCESS_DENIED => Evidence::Denied {
            source,
            reason: DenialReason::Permission,
        },
        _ => Evidence::Undetermined {
            source,
            reason: UndeterminedReason::ProbeFailed,
        },
    }
}

fn open(target: &Target) -> windows_registry::Result<Key> {
    let root = match target.hive {
        Hive::LocalMachine => LOCAL_MACHINE,
        Hive::CurrentUser => CURRENT_USER,
    };

    let mut options = root.options();
    options.read();
    match target.view {
        View::Native => {}
        View::Wow6432 => {
            options.wow64_32();
        }
        View::Wow6464 => {
            options.wow64_64();
        }
    }
    options.open(target.path)
}

/// A stable key naming one target, used to index recorded evidence.
///
/// Includes the view, because the same path in the 32-bit and 64-bit views can
/// hold different values and a fixture that conflated them would be testing a
/// state that cannot occur.
pub fn key(target: &Target) -> String {
    let hive = match target.hive {
        Hive::LocalMachine => "HKLM",
        Hive::CurrentUser => "HKCU",
    };
    let view = match target.view {
        View::Native => "native",
        View::Wow6432 => "wow6432",
        View::Wow6464 => "wow6464",
    };
    format!("{hive}|{}|{}#{view}", target.path, target.value)
}

/// Where registry evidence comes from.
///
/// Recorded evidence is the same [`Evidence`] type the live probe produces, so
/// there is no separate fake that can drift from reality. A recording is
/// captured from a real machine rather than written by hand.
#[derive(Debug, Default)]
pub enum Registry {
    /// The registry of the machine this process is running on.
    #[default]
    Live,
    /// Evidence recorded earlier, keyed by [`key`].
    Recorded(std::collections::BTreeMap<String, Evidence>),
    /// Reads through to another registry and remembers each answer. It never
    /// writes, so a capture cannot change the machine it describes.
    Traced {
        base: Box<Registry>,
        seen: std::sync::Mutex<std::collections::BTreeMap<String, Evidence>>,
    },
    /// Only explicitly seeded targets can be changed, and only in memory.
    #[cfg(test)]
    Sandbox(std::sync::Mutex<std::collections::BTreeMap<String, Evidence>>),
}

impl Registry {
    pub fn tracing(base: Self) -> Self {
        Self::Traced {
            base: Box::new(base),
            seen: std::sync::Mutex::default(),
        }
    }

    /// Everything a traced registry was asked for, and what it answered.
    pub fn traced(&self) -> std::collections::BTreeMap<String, Evidence> {
        match self {
            Self::Traced { seen, .. } => seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            _ => std::collections::BTreeMap::new(),
        }
    }

    /// Read one value, returning what was seen rather than a verdict.
    pub fn read(&self, target: &Target, source: ManagementSource) -> Evidence {
        match self {
            Self::Live => read_live(target, source),
            Self::Traced { base, seen } => {
                let evidence = base.read(target, source);
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(key(target), evidence.clone());
                evidence
            }
            #[cfg(test)]
            Self::Sandbox(entries) => entries.lock().unwrap().get(&key(target)).map_or(
                Evidence::Undetermined {
                    source,
                    reason: UndeterminedReason::NoResult,
                },
                |value| Self::retag(value, source),
            ),
            Self::Recorded(entries) => entries.get(&key(target)).map_or(
                // A target the recording does not mention was not observed.
                // That is not the same as observing that it is absent, and
                // treating it as absent would let a fixture silently assert a
                // documented default it never captured.
                Evidence::Undetermined {
                    source,
                    reason: UndeterminedReason::NoResult,
                },
                |evidence| Self::retag(evidence, source),
            ),
        }
    }

    pub(crate) fn store(&self, target: &Target, value: Option<&RawValue>) -> Result<(), u32> {
        match self {
            Self::Live => match value {
                Some(value) => write_raw(target, value),
                None => delete_value(target),
            },
            Self::Recorded(_) | Self::Traced { .. } => Err(5),
            #[cfg(test)]
            Self::Sandbox(entries) => {
                let mut entries = entries.lock().unwrap();
                let entry = entries.get_mut(&key(target)).ok_or(5u32)?;
                let source = ManagementSource::User;
                *entry = match value {
                    Some(value) => Evidence::Present {
                        source,
                        value: value.clone(),
                    },
                    None => Evidence::Absent { source },
                };
                Ok(())
            }
        }
    }

    /// Recorded evidence keeps its shape but takes the authority the caller is
    /// consulting it as, since precedence is a property of the control.
    fn retag(evidence: &Evidence, source: ManagementSource) -> Evidence {
        match evidence {
            Evidence::Present { value, .. } => Evidence::Present {
                source,
                value: value.clone(),
            },
            Evidence::Absent { .. } => Evidence::Absent { source },
            Evidence::Denied { reason, .. } => Evidence::Denied {
                source,
                reason: *reason,
            },
            Evidence::Malformed {
                expected, found, ..
            } => Evidence::Malformed {
                source,
                expected: expected.clone(),
                found: found.clone(),
            },
            Evidence::Unsupported { .. } => Evidence::Unsupported { source },
            Evidence::Undetermined { reason, .. } => Evidence::Undetermined {
                source,
                reason: *reason,
            },
        }
    }
}

/// Read one value from the live registry.
fn read_live(target: &Target, source: ManagementSource) -> Evidence {
    let key = match open(target) {
        Ok(key) => key,
        Err(error) => return evidence_for_code(win32_code(&error), source),
    };

    match key.get_value(target.value) {
        Ok(value) => {
            let kind = kind_of(value.ty());
            // `Value` dereferences to the exact stored bytes.
            Evidence::Present {
                source,
                value: RawValue::new(kind, value.to_vec()),
            }
        }
        Err(error) => evidence_for_code(win32_code(&error), source),
    }
}

/// The outcome of listing the subkeys of a compiled key.
///
/// Absent and unreadable stay apart for the same reason they do for values: an
/// absent key is evidence, a key we were not allowed to open is not.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Subkeys {
    Listed(Vec<String>),
    Absent,
    Unreadable,
}

fn open_machine_read(path: &str) -> windows_registry::Result<Key> {
    let mut options = LOCAL_MACHINE.options();
    options.read();
    options.open(path)
}

/// List the subkeys of a compiled machine-scope key, read-only.
///
/// Used only by host discovery, which reduces what it finds to a boolean and a
/// coarse kind before anything leaves the platform module.
pub fn machine_subkeys(path: &'static str) -> Subkeys {
    let key = match open_machine_read(path) {
        Ok(key) => key,
        Err(error) => {
            return match win32_code(&error) {
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Subkeys::Absent,
                _ => Subkeys::Unreadable,
            };
        }
    };
    match key.keys() {
        Ok(names) => Subkeys::Listed(names.collect()),
        Err(_) => Subkeys::Unreadable,
    }
}

/// Read one value from a child of a compiled machine-scope key, read-only.
///
/// The child name comes from [`machine_subkeys`] on the same parent, never from
/// a caller, a catalogue, or input.
pub fn machine_child_value(parent: &'static str, child: &str, value: &'static str) -> Evidence {
    let source = ManagementSource::Default;
    let key = match open_machine_read(&format!(r"{parent}\{child}")) {
        Ok(key) => key,
        Err(error) => return evidence_for_code(win32_code(&error), source),
    };
    match key.get_value(value) {
        Ok(found) => Evidence::Present {
            source,
            value: RawValue::new(kind_of(found.ty()), found.to_vec()),
        },
        Err(error) => evidence_for_code(win32_code(&error), source),
    }
}

/// Whether this process can open a machine-scope key for writing.
///
/// This answers the question applicability actually needs, which is whether a
/// machine-scope change is possible, rather than inspecting token identity.
/// Opening for write changes nothing and never raises an elevation prompt: it
/// simply fails when the process lacks the right.
pub fn can_write_machine_scope() -> Option<bool> {
    let mut options = LOCAL_MACHINE.options();
    options.read().write();
    match options.open("SOFTWARE") {
        Ok(_) => Some(true),
        Err(error) => match win32_code(&error) {
            ERROR_ACCESS_DENIED => Some(false),
            _ => None,
        },
    }
}

/// Write a raw value to the registry.
///
/// CurrentUser targets can be written without elevation; LocalMachine targets
/// succeed when the process has administrative rights or fail with access denied.
pub fn write_raw(target: &Target, value: &RawValue) -> Result<(), u32> {
    let root = match target.hive {
        Hive::CurrentUser => CURRENT_USER,
        Hive::LocalMachine => LOCAL_MACHINE,
    };
    let mut options = root.options();
    options.read().write().create();
    match target.view {
        View::Native => {}
        View::Wow6432 => {
            options.wow64_32();
        }
        View::Wow6464 => {
            options.wow64_64();
        }
    }
    let key = options.open(target.path).map_err(|e| win32_code(&e))?;
    let ty = type_of(&value.kind).ok_or(ERROR_ACCESS_DENIED)?;
    key.set_bytes(target.value, ty, &value.bytes)
        .map_err(|e| win32_code(&e))
}

/// Remove a value from the registry.
pub fn delete_value(target: &Target) -> Result<(), u32> {
    let root = match target.hive {
        Hive::CurrentUser => CURRENT_USER,
        Hive::LocalMachine => LOCAL_MACHINE,
    };
    let mut options = root.options();
    options.read().write();
    match target.view {
        View::Native => {}
        View::Wow6432 => {
            options.wow64_32();
        }
        View::Wow6464 => {
            options.wow64_64();
        }
    }
    let key = match options.open(target.path) {
        Ok(k) => k,
        Err(e) => {
            let code = win32_code(&e);
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(());
            }
            return Err(code);
        }
    };
    match key.remove_value(target.value) {
        Ok(()) => Ok(()),
        Err(e) => {
            let code = win32_code(&e);
            if code == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(code)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key that exists on every supported Windows installation.
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    #[test]
    fn reads_a_real_value_with_its_exact_type() {
        let target = Target::new(
            Hive::LocalMachine,
            CURRENT_VERSION,
            "CurrentBuildNumber",
            View::Native,
        );

        match Registry::Live.read(&target, ManagementSource::Default) {
            Evidence::Present { value, .. } => {
                assert_eq!(value.kind, ValueKind::String);
                assert!(!value.bytes.is_empty());
            }
            other => panic!("expected a present build number, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_value_is_absent_not_an_error() {
        let target = Target::new(
            Hive::LocalMachine,
            CURRENT_VERSION,
            "PrivrValueThatDoesNotExist",
            View::Native,
        );

        assert!(matches!(
            Registry::Live.read(&target, ManagementSource::Default),
            Evidence::Absent { .. }
        ));
    }

    #[test]
    fn a_missing_key_is_absent_not_undetermined() {
        let target = Target::new(
            Hive::LocalMachine,
            r"SOFTWARE\PrivrKeyThatDoesNotExist",
            "Anything",
            View::Native,
        );

        assert!(matches!(
            Registry::Live.read(&target, ManagementSource::Default),
            Evidence::Absent { .. }
        ));
    }

    #[test]
    fn absent_evidence_is_conclusive_and_denied_evidence_is_not() {
        // The property that matters downstream: an absent value lets a control
        // fall back to the documented default, a denied read never can.
        let absent = Evidence::Absent {
            source: ManagementSource::Default,
        };
        let denied = Evidence::Denied {
            source: ManagementSource::Default,
            reason: DenialReason::Permission,
        };

        assert!(absent.is_conclusive());
        assert!(!denied.is_conclusive());
    }

    #[test]
    fn both_registry_views_are_addressable() {
        for view in [View::Native, View::Wow6432, View::Wow6464] {
            let target = Target::new(
                Hive::LocalMachine,
                CURRENT_VERSION,
                "CurrentBuildNumber",
                view,
            );
            // The 32-bit view of this path is redirected on 64-bit Windows, so
            // the value may legitimately be absent there. What must not happen
            // is an undetermined result: the view is addressable either way.
            assert!(
                matches!(
                    Registry::Live.read(&target, ManagementSource::Default),
                    Evidence::Present { .. } | Evidence::Absent { .. }
                ),
                "view {view:?} produced an inconclusive read"
            );
        }
    }

    #[test]
    fn unknown_registry_types_survive_translation() {
        assert_eq!(kind_of(Type::U32), ValueKind::U32);
        assert_eq!(kind_of(Type::MultiString), ValueKind::StringList);
        // An expandable string still reads as text, but undo has to restore the
        // type that was there. A type the crate does not know keeps its raw code
        // so nothing is silently coerced.
        assert_eq!(kind_of(Type::ExpandString), ValueKind::ExpandableString);
        assert!(ValueKind::ExpandableString.is_text());
        assert_eq!(kind_of(Type::Other(11)), ValueKind::Other(11));
    }

    #[test]
    fn every_type_read_from_the_registry_is_written_back_as_itself() {
        for ty in [
            Type::U32,
            Type::U64,
            Type::String,
            Type::ExpandString,
            Type::MultiString,
            Type::Bytes,
        ] {
            assert_eq!(type_of(&kind_of(ty)), Some(ty));
        }
    }

    #[test]
    fn write_capability_probe_answers_without_prompting() {
        // Whatever the answer, it must be a definite one on a normal desktop,
        // and asking must not change anything or raise a prompt.
        let answer = can_write_machine_scope();
        assert!(answer.is_some());
    }

    #[test]
    fn write_and_delete_user_registry_value() {
        // Gated: live registry writes must only occur in isolated VM environments
        // when explicitly requested, never during regular test runs on developer machines.
        if std::env::var("PRIVR_LIVE_WRITE_TEST").unwrap_or_default() != "1" {
            return;
        }

        let test_path = r"Software\PrivrTestTarget";
        let target = Target::new(Hive::CurrentUser, test_path, "TestValue", View::Native);
        let val = RawValue::u32(123);
        assert!(write_raw(&target, &val).is_ok());
        let read = Registry::Live.read(&target, ManagementSource::User);
        assert_eq!(
            read,
            Evidence::Present {
                source: ManagementSource::User,
                value: val
            }
        );
        assert!(delete_value(&target).is_ok());
        let read_after = Registry::Live.read(&target, ManagementSource::User);
        assert_eq!(
            read_after,
            Evidence::Absent {
                source: ManagementSource::User
            }
        );
        let _ = CURRENT_USER.remove_tree(test_path);
    }

    #[test]
    fn recorded_registry_reads_and_retags_cleanly() {
        let target = Target::new(
            Hive::CurrentUser,
            r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "Enabled",
            View::Native,
        );
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            key(&target),
            Evidence::Present {
                source: ManagementSource::User,
                value: RawValue::u32(0),
            },
        );
        let recorded = Registry::Recorded(map);
        let read = recorded.read(&target, ManagementSource::User);
        assert_eq!(
            read,
            Evidence::Present {
                source: ManagementSource::User,
                value: RawValue::u32(0),
            }
        );
    }
}
