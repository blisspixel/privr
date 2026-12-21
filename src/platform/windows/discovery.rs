//! Windows host discovery.
//!
//! Establishes the facts controls are gated on. Every fact that cannot be
//! determined stays `Unknown`, which leaves dependent controls undetermined
//! rather than silently excluding them.
//!
//! Nothing here collects a stable identifier. Management detection reports only
//! whether an authority is present and its coarse kind (MDM or Group Policy):
//! enrollment identifiers, discovery URLs, distinguished names, and policy
//! object identifiers are reduced inside this module and never exist further up
//! the stack.

use crate::model::evidence::Evidence;
use crate::model::host::{
    Architecture, ContainerKind, Fact, HostFacts, Management, ManagementAuthority, OsVersion,
    Platform, SessionFacts, WriteModel,
};

use super::registry::{self, Hive, Target, View};

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn read_u32(value: &'static str) -> Option<u32> {
    let target = Target::new(Hive::LocalMachine, CURRENT_VERSION, value, View::Native);
    match registry::Registry::Live.read(&target, crate::model::host::ManagementSource::Default) {
        crate::model::evidence::Evidence::Present { value, .. } => value.as_u32(),
        _ => None,
    }
}

/// The three outcomes of trying to read a string value.
///
/// Absent and unreadable are kept apart, because an absent domain name means
/// the host is not domain joined while an unreadable one means we cannot say.
enum Readable {
    Value(String),
    Absent,
    Unreadable,
}

/// Decode a registry string, which is stored as null-terminated UTF-16.
fn read_value_at(path: &'static str, value: &'static str) -> Readable {
    use crate::model::evidence::{Evidence, ValueKind};

    let target = Target::new(Hive::LocalMachine, path, value, View::Native);
    match registry::Registry::Live.read(&target, crate::model::host::ManagementSource::Default) {
        Evidence::Present { value, .. } => {
            if value.kind != ValueKind::String {
                return Readable::Unreadable;
            }
            // Registry strings are UTF-16 code units, null terminated. A
            // trailing odd byte is not a code unit and is discarded.
            let (pairs, _odd) = value.bytes.as_chunks::<2>();
            let units: Vec<u16> = pairs
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|unit| *unit != 0)
                .collect();
            String::from_utf16(&units).map_or(Readable::Unreadable, Readable::Value)
        }
        Evidence::Absent { .. } => Readable::Absent,
        _ => Readable::Unreadable,
    }
}

fn read_string(value: &'static str) -> Option<String> {
    match read_value_at(CURRENT_VERSION, value) {
        Readable::Value(text) => Some(text),
        _ => None,
    }
}

/// Resolve the operating-system version.
///
/// Build number is read as a string because that is how Windows stores it, and
/// the update revision is appended so two hosts on the same build but different
/// patch levels are distinguishable.
fn version() -> Fact<OsVersion> {
    let major = read_u32("CurrentMajorVersionNumber");
    let minor = read_u32("CurrentMinorVersionNumber");
    let build = read_string("CurrentBuildNumber").and_then(|raw| raw.parse::<u32>().ok());

    match (major, minor, build) {
        (Some(major), Some(minor), Some(build)) => {
            // An unreadable update revision is left out rather than assumed 0,
            // so a revision-gated control is undetermined, never applicable.
            let (components, numeric) = match read_u32("UBR") {
                Some(revision) => (
                    vec![major, minor, build, revision],
                    format!("{major}.{minor}.{build}.{revision}"),
                ),
                None => (
                    vec![major, minor, build],
                    format!("{major}.{minor}.{build}"),
                ),
            };
            let display = read_string("DisplayVersion")
                .map_or_else(|| numeric.clone(), |name| format!("{name} ({numeric})"));
            Fact::Known(OsVersion::new(components, display))
        }
        // A version we cannot read is unknown, never assumed current. A control
        // gated on a version range must not evaluate against a guess.
        _ => Fact::Unknown,
    }
}

/// Resolve the Windows edition, such as `Professional` or `Enterprise`.
///
/// Edition is load-bearing on Windows: several documented policies apply only
/// to a subset of editions and are silently inert elsewhere.
fn edition() -> Fact<String> {
    read_string("EditionID").map_or(Fact::Unknown, Fact::Known)
}

/// Resolve the native processor architecture.
///
/// The compile-time architecture is not authoritative, because a 32-bit process
/// on 64-bit Windows sees a translated environment. Windows exposes the native
/// architecture separately when that translation is in effect.
fn architecture() -> Fact<Architecture> {
    let native = std::env::var("PROCESSOR_ARCHITEW6432")
        .ok()
        .or_else(|| std::env::var("PROCESSOR_ARCHITECTURE").ok());

    match native.as_deref() {
        Some("AMD64") => Fact::Known(Architecture::X86_64),
        Some("ARM64") => Fact::Known(Architecture::Aarch64),
        Some("x86") => Fact::Known(Architecture::X86),
        Some(_) => Fact::Known(Architecture::Other),
        None => Fact::Unknown,
    }
}

// Host-level management.
//
// Two authorities can govern the policy stores `privr` reads: directory Group
// Policy and an MDM enrollment. Each is detected from a narrow registry signal
// that an ordinary unmanaged machine does not carry:
//
// - Group Policy. The Group Policy client records the GPOs it last applied to
//   the machine under its state key. On a standalone machine the list holds
//   only the local GPO and the machine distinguished name is empty. A GPO
//   linked to a site, domain, or organizational unit (`GPOLink` 2, 3, or 4 in
//   the documented `GPO_LINK` order) or a non-empty distinguished name means a
//   directory delivers policy here.
// - MDM. Windows provisioning creates many enrollment entries on unmanaged
//   machines (local, deploy, and cloud authorities with no server). A real MDM
//   enrollment is an entry in the enrolled state that names a discovery
//   service or the Intune provider.
//
// The earlier attempt used existence tests (the history key, any enrollment in
// the enrolled state, the policy manager area) and every one of them fired on
// an unmanaged machine. These signals are content tests instead.
//
// Nothing read here leaves this module except a boolean and a coarse kind.
// Distinguished names, discovery URLs, and enrollment names are inspected for
// emptiness and dropped.

const GROUP_POLICY_STATE_PARENT: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State";
const GROUP_POLICY_GPO_LIST: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\GPO-List";
const ENROLLMENTS: &str = r"SOFTWARE\Microsoft\Enrollments";

/// The provider identifier the Intune service records for its enrollments.
const INTUNE_PROVIDER: &str = "MS DM Server";

/// What one management signal established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Signal {
    Present,
    Absent,
    Unreadable,
}

impl Signal {
    /// Fold another observation into this one. Present wins, then unreadable.
    const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Present, _) | (_, Self::Present) => Self::Present,
            (Self::Unreadable, _) | (_, Self::Unreadable) => Self::Unreadable,
            (Self::Absent, Self::Absent) => Self::Absent,
        }
    }
}

/// Where management evidence is read from.
///
/// The live reader is the machine's registry. Tests use recorded evidence of
/// the same types, so the classification code is the code that runs live.
trait ManagementReader {
    fn subkeys(&self, parent: &'static str) -> registry::Subkeys;
    fn child_value(&self, parent: &'static str, child: &str, value: &'static str) -> Evidence;
}

struct LiveManagement;

impl ManagementReader for LiveManagement {
    fn subkeys(&self, parent: &'static str) -> registry::Subkeys {
        registry::machine_subkeys(parent)
    }

    fn child_value(&self, parent: &'static str, child: &str, value: &'static str) -> Evidence {
        registry::machine_child_value(parent, child, value)
    }
}

/// Whether a value is a non-empty string, without keeping the string.
///
/// `Some(true)` for a non-empty string, `Some(false)` for an empty or absent
/// one, and `None` when the evidence cannot answer the question.
fn non_empty_string(evidence: &Evidence) -> Option<bool> {
    match evidence {
        Evidence::Present { value, .. } => {
            if value.kind != crate::model::evidence::ValueKind::String {
                return None;
            }
            Some(
                value
                    .as_str_lossy()
                    .is_some_and(|text| !text.trim().is_empty()),
            )
        }
        Evidence::Absent { .. } => Some(false),
        _ => None,
    }
}

fn group_policy_signal(reader: &impl ManagementReader) -> Signal {
    // The machine's distinguished name is empty unless a directory knows it.
    let name = reader.child_value(GROUP_POLICY_STATE_PARENT, "Machine", "Distinguished-Name");
    let mut signal = match non_empty_string(&name) {
        Some(true) => Signal::Present,
        Some(false) => Signal::Absent,
        None => Signal::Unreadable,
    };

    match reader.subkeys(GROUP_POLICY_GPO_LIST) {
        registry::Subkeys::Listed(entries) => {
            for entry in entries {
                let link = reader.child_value(GROUP_POLICY_GPO_LIST, &entry, "GPOLink");
                let observed = match link {
                    Evidence::Present { value, .. } => match value.as_u32() {
                        // Site, domain, or organizational unit.
                        Some(2..=4) => Signal::Present,
                        // Unknown link or the local machine GPO.
                        Some(_) => Signal::Absent,
                        None => Signal::Unreadable,
                    },
                    Evidence::Absent { .. } => Signal::Absent,
                    _ => Signal::Unreadable,
                };
                signal = signal.and(observed);
            }
        }
        registry::Subkeys::Absent => {}
        registry::Subkeys::Unreadable => signal = signal.and(Signal::Unreadable),
    }
    signal
}

fn mdm_signal(reader: &impl ManagementReader) -> Signal {
    let entries = match reader.subkeys(ENROLLMENTS) {
        registry::Subkeys::Listed(entries) => entries,
        registry::Subkeys::Absent => return Signal::Absent,
        registry::Subkeys::Unreadable => return Signal::Unreadable,
    };

    let mut signal = Signal::Absent;
    for entry in entries {
        let state = reader.child_value(ENROLLMENTS, &entry, "EnrollmentState");
        let enrolled = match state {
            Evidence::Present { value, .. } => match value.as_u32() {
                Some(state) => state == 1,
                None => {
                    signal = signal.and(Signal::Unreadable);
                    continue;
                }
            },
            // Container keys such as status and context carry no state.
            Evidence::Absent { .. } => false,
            _ => {
                signal = signal.and(Signal::Unreadable);
                continue;
            }
        };
        if !enrolled {
            continue;
        }

        let discovery = reader.child_value(ENROLLMENTS, &entry, "DiscoveryServiceFullURL");
        let provider = reader.child_value(ENROLLMENTS, &entry, "ProviderID");
        let intune = match &provider {
            Evidence::Present { value, .. } => value
                .as_str_lossy()
                .map(|text| text.trim().eq_ignore_ascii_case(INTUNE_PROVIDER)),
            Evidence::Absent { .. } => Some(false),
            _ => None,
        };
        let observed = match (non_empty_string(&discovery), intune) {
            (Some(true), _) | (_, Some(true)) => Signal::Present,
            (Some(false), Some(false)) => Signal::Absent,
            _ => Signal::Unreadable,
        };
        signal = signal.and(observed);
    }
    signal
}

/// Classify host management from the two signals.
///
/// Any present authority makes the host managed. Otherwise any unreadable
/// signal leaves it unknown, because an authority we could not see may be the
/// one governing a value. Only two clean negatives make it unmanaged.
fn classify(group_policy: Signal, mdm: Signal) -> Fact<Management> {
    let mut found = Vec::new();
    if mdm == Signal::Present {
        found.push(ManagementAuthority::Mdm);
    }
    if group_policy == Signal::Present {
        found.push(ManagementAuthority::GroupPolicy);
    }
    if !found.is_empty() {
        return Fact::Known(Management::Managed(found));
    }
    if group_policy == Signal::Unreadable || mdm == Signal::Unreadable {
        return Fact::Unknown;
    }
    Fact::Known(Management::Unmanaged)
}

fn management_from(reader: &impl ManagementReader) -> Fact<Management> {
    classify(group_policy_signal(reader), mdm_signal(reader))
}

/// Whether an external management authority governs this host, and which kind.
fn managed() -> Fact<Management> {
    management_from(&LiveManagement)
}

/// Whether this process can make machine-scope changes.
fn elevated() -> Fact<bool> {
    registry::can_write_machine_scope().map_or(Fact::Unknown, Fact::Known)
}

/// Discover the facts this host presents.
pub fn discover() -> HostFacts {
    HostFacts {
        platform: Platform::Windows,
        version: version(),
        architecture: architecture(),
        edition: edition(),
        // Windows has no distribution concept.
        distribution: Fact::NotPresent,
        distribution_like: Vec::new(),
        managed: managed(),
        // Windows system configuration is mutable in the sense this field
        // means: edits to machine state persist across reboots.
        write_model: Fact::Known(WriteModel::Mutable),
        container: Fact::Known(ContainerKind::None),
        // The desktop-session concept this field models is a Linux one.
        session: SessionFacts::not_present(),
        elevated: elevated(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::model::evidence::{DenialReason, RawValue, ValueKind};
    use crate::model::host::ManagementSource;
    use std::collections::BTreeMap;

    /// Recorded management evidence, keyed the way the live reader is asked.
    #[derive(Default)]
    struct Recorded {
        keys: BTreeMap<&'static str, registry::Subkeys>,
        values: BTreeMap<(String, String), Evidence>,
    }

    impl Recorded {
        fn keys(mut self, parent: &'static str, listing: registry::Subkeys) -> Self {
            self.keys.insert(parent, listing);
            self
        }

        fn value(mut self, parent: &str, child: &str, name: &str, evidence: Evidence) -> Self {
            self.values
                .insert((format!(r"{parent}\{child}"), name.to_owned()), evidence);
            self
        }
    }

    impl ManagementReader for Recorded {
        fn subkeys(&self, parent: &'static str) -> registry::Subkeys {
            // A key the recording never captured was not observed.
            self.keys
                .get(parent)
                .cloned()
                .unwrap_or(registry::Subkeys::Unreadable)
        }

        fn child_value(&self, parent: &'static str, child: &str, value: &'static str) -> Evidence {
            self.values
                .get(&(format!(r"{parent}\{child}"), value.to_owned()))
                .cloned()
                .unwrap_or(Evidence::Undetermined {
                    source: ManagementSource::Default,
                    reason: crate::model::evidence::UndeterminedReason::NoResult,
                })
        }
    }

    fn present(value: RawValue) -> Evidence {
        Evidence::Present {
            source: ManagementSource::Default,
            value,
        }
    }

    fn absent() -> Evidence {
        Evidence::Absent {
            source: ManagementSource::Default,
        }
    }

    fn denied() -> Evidence {
        Evidence::Denied {
            source: ManagementSource::Default,
            reason: DenialReason::Permission,
        }
    }

    fn text(value: &str) -> Evidence {
        present(RawValue::string_utf16(value))
    }

    fn number(value: u32) -> Evidence {
        present(RawValue::u32(value))
    }

    /// A standalone machine as Windows 11 Pro records it: an empty
    /// distinguished name, only the local GPO, and provisioning enrollments
    /// that name no server.
    fn standalone() -> Recorded {
        Recorded::default()
            .value(
                GROUP_POLICY_STATE_PARENT,
                "Machine",
                "Distinguished-Name",
                text(""),
            )
            .keys(
                GROUP_POLICY_GPO_LIST,
                registry::Subkeys::Listed(vec!["0".to_owned()]),
            )
            .value(GROUP_POLICY_GPO_LIST, "0", "GPOLink", number(1))
            .keys(
                ENROLLMENTS,
                registry::Subkeys::Listed(vec![
                    "provisioning-a".to_owned(),
                    "provisioning-b".to_owned(),
                    "Status".to_owned(),
                ]),
            )
            .value(ENROLLMENTS, "provisioning-a", "EnrollmentState", number(1))
            .value(
                ENROLLMENTS,
                "provisioning-a",
                "DiscoveryServiceFullURL",
                absent(),
            )
            .value(
                ENROLLMENTS,
                "provisioning-a",
                "ProviderID",
                text("Local Authority"),
            )
            .value(ENROLLMENTS, "provisioning-b", "EnrollmentState", number(1))
            .value(
                ENROLLMENTS,
                "provisioning-b",
                "DiscoveryServiceFullURL",
                absent(),
            )
            .value(ENROLLMENTS, "provisioning-b", "ProviderID", absent())
            .value(ENROLLMENTS, "Status", "EnrollmentState", absent())
    }

    #[test]
    fn a_standalone_machine_with_provisioning_enrollments_is_unmanaged() {
        // The three signals that misled the earlier attempt are all here: a
        // Group Policy state key, enrolled-state provisioning entries, and a
        // local GPO. None of them is management.
        assert_eq!(
            management_from(&standalone()),
            Fact::Known(Management::Unmanaged)
        );
    }

    #[test]
    fn a_domain_linked_gpo_is_group_policy_management() {
        let reader = standalone()
            .keys(
                GROUP_POLICY_GPO_LIST,
                registry::Subkeys::Listed(vec!["0".to_owned(), "1".to_owned()]),
            )
            .value(GROUP_POLICY_GPO_LIST, "1", "GPOLink", number(3));
        assert_eq!(
            management_from(&reader),
            Fact::Known(Management::Managed(vec![ManagementAuthority::GroupPolicy]))
        );
    }

    #[test]
    fn a_directory_distinguished_name_is_group_policy_management() {
        let reader = standalone().value(
            GROUP_POLICY_STATE_PARENT,
            "Machine",
            "Distinguished-Name",
            text("CN=HOST,OU=Example,DC=example,DC=test"),
        );
        assert_eq!(
            management_from(&reader),
            Fact::Known(Management::Managed(vec![ManagementAuthority::GroupPolicy]))
        );
    }

    #[test]
    fn an_enrollment_with_a_discovery_service_is_mdm() {
        let reader = standalone().value(
            ENROLLMENTS,
            "provisioning-a",
            "DiscoveryServiceFullURL",
            text("https://enrollment.example.test/discovery.svc"),
        );
        assert_eq!(
            management_from(&reader),
            Fact::Known(Management::Managed(vec![ManagementAuthority::Mdm]))
        );
    }

    #[test]
    fn an_intune_enrollment_is_mdm_and_both_kinds_are_reported() {
        let reader = standalone()
            .value(
                ENROLLMENTS,
                "provisioning-b",
                "ProviderID",
                text("MS DM Server"),
            )
            .value(GROUP_POLICY_GPO_LIST, "0", "GPOLink", number(4));
        assert_eq!(
            management_from(&reader),
            Fact::Known(Management::Managed(vec![
                ManagementAuthority::Mdm,
                ManagementAuthority::GroupPolicy
            ]))
        );
    }

    #[test]
    fn an_unenrolled_entry_with_a_server_is_not_mdm() {
        // A stale entry left after unenrolment is not in the enrolled state.
        let reader = standalone()
            .value(ENROLLMENTS, "provisioning-a", "EnrollmentState", number(0))
            .value(
                ENROLLMENTS,
                "provisioning-a",
                "DiscoveryServiceFullURL",
                text("https://enrollment.example.test/discovery.svc"),
            );
        assert_eq!(management_from(&reader), Fact::Known(Management::Unmanaged));
    }

    #[test]
    fn an_unreadable_signal_is_unknown_never_unmanaged() {
        let denied_enrollments = standalone().keys(ENROLLMENTS, registry::Subkeys::Unreadable);
        assert_eq!(management_from(&denied_enrollments), Fact::Unknown);

        let denied_name = standalone().value(
            GROUP_POLICY_STATE_PARENT,
            "Machine",
            "Distinguished-Name",
            denied(),
        );
        assert_eq!(management_from(&denied_name), Fact::Unknown);

        let denied_state =
            standalone().value(ENROLLMENTS, "provisioning-a", "EnrollmentState", denied());
        assert_eq!(management_from(&denied_state), Fact::Unknown);

        let malformed_link = standalone().value(
            GROUP_POLICY_GPO_LIST,
            "0",
            "GPOLink",
            present(RawValue::new(ValueKind::String, vec![1, 0])),
        );
        assert_eq!(management_from(&malformed_link), Fact::Unknown);
    }

    #[test]
    fn a_present_authority_wins_over_an_unreadable_one() {
        // Knowing one authority governs the host is enough to stop writes.
        let reader = standalone()
            .keys(ENROLLMENTS, registry::Subkeys::Unreadable)
            .value(GROUP_POLICY_GPO_LIST, "0", "GPOLink", number(2));
        assert_eq!(
            management_from(&reader),
            Fact::Known(Management::Managed(vec![ManagementAuthority::GroupPolicy]))
        );
    }

    #[test]
    fn a_fresh_machine_without_policy_state_is_unmanaged() {
        let reader = Recorded::default()
            .value(
                GROUP_POLICY_STATE_PARENT,
                "Machine",
                "Distinguished-Name",
                absent(),
            )
            .keys(GROUP_POLICY_GPO_LIST, registry::Subkeys::Absent)
            .keys(ENROLLMENTS, registry::Subkeys::Absent);
        assert_eq!(management_from(&reader), Fact::Known(Management::Unmanaged));
    }

    #[test]
    fn live_management_discovery_reports_only_kinds() {
        // Whatever this host is, the fact carries no identifier.
        let rendered = serde_json::to_string(&managed()).expect("management serializes");
        for forbidden in ["CN=", "DC=", "http", "MS DM Server"] {
            assert!(
                !rendered.contains(forbidden),
                "management leaked {forbidden}: {rendered}"
            );
        }
    }

    #[test]
    fn discovery_identifies_this_host() {
        let host = discover();

        assert_eq!(host.platform, Platform::Windows);
        assert_eq!(host.distribution, Fact::NotPresent);

        // These must be readable on any supported Windows installation. If one
        // is unknown here, discovery is broken rather than the host unusual.
        let version = host.version.known().expect("version is readable");
        assert!(version.components.len() >= 3);
        assert!(!version.display.is_empty());

        let edition = host.edition.known().expect("edition is readable");
        assert!(!edition.is_empty());

        assert!(host.architecture.known().is_some());
        assert!(host.elevated.known().is_some());
    }

    #[test]
    fn the_discovered_version_orders_correctly() {
        let host = discover();
        let version = host.version.known().expect("version is readable");

        // Every supported release is at least Windows 10.
        assert!(version.at_least(&OsVersion::new(vec![10, 0], "10.0")));
        // And none is beyond a clearly impossible future build.
        assert!(!version.at_least(&OsVersion::new(vec![99, 0], "99.0")));
    }

    #[test]
    fn discovery_exposes_no_identifiers() {
        // The rendered facts must not contain anything that identifies this
        // machine, account, or tenant. Only version, edition, architecture, and
        // booleans are permitted to escape this module.
        let host = discover();
        let rendered = serde_json::to_string(&host).expect("host facts serialize");

        for forbidden in ["S-1-5", "EnrollmentState", "-1-5-21"] {
            assert!(
                !rendered.contains(forbidden),
                "discovered facts leaked {forbidden}: {rendered}"
            );
        }
    }

    #[test]
    fn architecture_is_the_native_one_not_the_compiled_one() {
        // A translated 32-bit process must still report the native
        // architecture, so a control gated on ARM64 is not misled.
        let discovered = architecture();
        if std::env::var("PROCESSOR_ARCHITEW6432").is_ok() {
            assert_ne!(discovered, Fact::Known(Architecture::X86));
        }
        assert!(discovered.known().is_some());
    }
}
