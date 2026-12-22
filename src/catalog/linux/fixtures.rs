//! File-backed, synthetic Linux observations replayed through the compiled probes.
//!
//! No live host discovery, D-Bus, GSettings, or filesystem reads are permitted
//! in this suite.

use super::*;
use crate::engine::evaluate::{Mode, evaluate};
use crate::model::Uncertainty;
use crate::model::host::{HostFacts, ManagementSource, Platform};
use crate::model::outcome::{Exception, Outcome, Remediation, Support};
use crate::platform::linux::evidence::Reader;
use crate::platform::linux::exposure::{
    Activity, AvahiFiles, ExposureRecords, GSettingsKey, GSettingsRecord, KdeFeedbackFiles,
    LayerBody, NmFiles, NmRuntime, NmRuntimeRecord, PopconFiles, ResolvedRecord, text_file,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: u32,
    case: String,
    control: String,
    provenance: Provenance,
    host: HostFacts,
    exposure: FixtureExposure,
    expected: Expected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    origin: String,
    authored_on: String,
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    state: Option<SemanticState>,
    source: ManagementSource,
    uncertainty: Option<Uncertainty>,
    outcome: Outcome,
    support: Support,
    remediation: Remediation,
    note_contains: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum FixtureExposure {
    Gsettings {
        key: FixtureGSettingsKey,
        record: FixtureGSettingsRecord,
    },
    KdeFeedback {
        user: FixtureLayer,
        system_kiosk: FixtureLayer,
        admin_force_off: FixtureLayer,
    },
    NetworkManager {
        installed: bool,
        etc_main: FixtureLayer,
        runtime: Option<FixtureNmRuntime>,
    },
    Avahi {
        installed: bool,
        active: FixtureActivity,
        etc_main: FixtureLayer,
        config_newer: Option<bool>,
    },
    Resolved {
        llmnr: String,
        mdns: String,
        #[serde(default)]
        links_llmnr: Vec<String>,
        #[serde(default)]
        links_mdns: Vec<String>,
    },
    Popcon {
        installed: bool,
        etc_main: FixtureLayer,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureGSettingsKey {
    RememberRecentFiles,
    RememberAppUsage,
    ReportTechnicalProblems,
    SendSoftwareUsageStats,
}

impl From<FixtureGSettingsKey> for GSettingsKey {
    fn from(value: FixtureGSettingsKey) -> Self {
        match value {
            FixtureGSettingsKey::RememberRecentFiles => Self::RememberRecentFiles,
            FixtureGSettingsKey::RememberAppUsage => Self::RememberAppUsage,
            FixtureGSettingsKey::ReportTechnicalProblems => Self::ReportTechnicalProblems,
            FixtureGSettingsKey::SendSoftwareUsageStats => Self::SendSoftwareUsageStats,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum FixtureGSettingsRecord {
    Value { enabled: bool, writable: bool },
    SchemaMissing,
    Unreadable { uncertainty: Uncertainty },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum FixtureLayer {
    Absent,
    Present { content: String },
}

impl From<FixtureLayer> for LayerBody {
    fn from(value: FixtureLayer) -> Self {
        match value {
            FixtureLayer::Absent => Self::Absent,
            FixtureLayer::Present { content } => text_file(content.as_bytes()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureActivity {
    Active,
    Inactive,
}

impl From<FixtureActivity> for Activity {
    fn from(value: FixtureActivity) -> Self {
        match value {
            FixtureActivity::Active => Self::Active,
            FixtureActivity::Inactive => Self::Inactive,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum FixtureNmRuntime {
    NotRunning,
    Unreadable {
        uncertainty: Uncertainty,
    },
    Loaded {
        enabled: bool,
        available: bool,
        uri: String,
    },
}

fn into_exposure_records(exposure: FixtureExposure) -> ExposureRecords {
    match exposure {
        FixtureExposure::Gsettings { key, record } => {
            let mut gsettings = BTreeMap::new();
            let rec = match record {
                FixtureGSettingsRecord::Value { enabled, writable } => {
                    GSettingsRecord::Value { enabled, writable }
                }
                FixtureGSettingsRecord::SchemaMissing => GSettingsRecord::SchemaMissing,
                FixtureGSettingsRecord::Unreadable { uncertainty } => {
                    GSettingsRecord::Unreadable(uncertainty)
                }
            };
            gsettings.insert(key.into(), rec);
            ExposureRecords {
                gsettings,
                ..ExposureRecords::default()
            }
        }
        FixtureExposure::KdeFeedback {
            user,
            system_kiosk,
            admin_force_off,
        } => ExposureRecords {
            kde_feedback: Some(KdeFeedbackFiles {
                user: user.into(),
                system_kiosk: system_kiosk.into(),
                admin_force_off: admin_force_off.into(),
            }),
            ..ExposureRecords::default()
        },
        FixtureExposure::NetworkManager {
            installed,
            etc_main,
            runtime,
        } => ExposureRecords {
            network_manager: Some(NmFiles {
                installed,
                vendor_main: LayerBody::Absent,
                vendor_dropin: LayerBody::Absent,
                run_dropin: LayerBody::Absent,
                etc_main: etc_main.into(),
                etc_dropin: LayerBody::Absent,
                intern: LayerBody::Absent,
            }),
            nm_runtime: runtime.map(|r| match r {
                FixtureNmRuntime::NotRunning => NmRuntimeRecord::NotRunning,
                FixtureNmRuntime::Unreadable { uncertainty } => {
                    NmRuntimeRecord::Unreadable(uncertainty)
                }
                FixtureNmRuntime::Loaded {
                    enabled,
                    available,
                    uri,
                } => NmRuntimeRecord::Loaded(NmRuntime {
                    enabled,
                    available,
                    uri,
                }),
            }),
            ..ExposureRecords::default()
        },
        FixtureExposure::Avahi {
            installed,
            active,
            etc_main,
            config_newer,
        } => ExposureRecords {
            avahi: Some(AvahiFiles {
                installed,
                active: active.into(),
                vendor_main: LayerBody::Absent,
                vendor_dropin: LayerBody::Absent,
                run_dropin: LayerBody::Absent,
                etc_main: etc_main.into(),
                etc_dropin: LayerBody::Absent,
            }),
            avahi_config_newer: config_newer,
            ..ExposureRecords::default()
        },
        FixtureExposure::Resolved {
            llmnr,
            mdns,
            links_llmnr,
            links_mdns,
        } => ExposureRecords {
            resolved: Some(ResolvedRecord::Values {
                llmnr,
                mdns,
                links_llmnr,
                links_mdns,
            }),
            ..ExposureRecords::default()
        },
        FixtureExposure::Popcon {
            installed,
            etc_main,
        } => ExposureRecords {
            popcon: Some(PopconFiles {
                installed,
                default_conf: if installed {
                    text_file(b"PARTICIPATE=\"no\"\n")
                } else {
                    LayerBody::Absent
                },
                etc_main: etc_main.into(),
                etc_dropin: LayerBody::Absent,
            }),
            ..ExposureRecords::default()
        },
    }
}

const GNOME_SOFTWARE_USAGE: &[(&str, &str)] = &[
    (
        "enabled-drift",
        include_str!("../../../tests/fixtures/gnome.telemetry.software-usage/enabled-drift.json"),
    ),
    (
        "disabled-pass",
        include_str!("../../../tests/fixtures/gnome.telemetry.software-usage/disabled-pass.json"),
    ),
    (
        "dconf-locked",
        include_str!("../../../tests/fixtures/gnome.telemetry.software-usage/dconf-locked.json"),
    ),
    (
        "unconfirmed-session-unknown",
        include_str!(
            "../../../tests/fixtures/gnome.telemetry.software-usage/unconfirmed-session-unknown.json"
        ),
    ),
];

const KDE_USER_FEEDBACK: &[(&str, &str)] = &[
    (
        "enabled-drift",
        include_str!("../../../tests/fixtures/kde.user-feedback.global/enabled-drift.json"),
    ),
    (
        "disabled-pass",
        include_str!("../../../tests/fixtures/kde.user-feedback.global/disabled-pass.json"),
    ),
    (
        "kiosk-enabled-false-locked",
        include_str!(
            "../../../tests/fixtures/kde.user-feedback.global/kiosk-enabled-false-locked.json"
        ),
    ),
    (
        "kiosk-immutable-locked",
        include_str!(
            "../../../tests/fixtures/kde.user-feedback.global/kiosk-immutable-locked.json"
        ),
    ),
];

const NETWORKMANAGER_CONNECTIVITY: &[(&str, &str)] = &[
    (
        "dbus-enabled-drift",
        include_str!(
            "../../../tests/fixtures/networkmanager.connectivity.check/dbus-enabled-drift.json"
        ),
    ),
    (
        "dbus-disabled-pass",
        include_str!(
            "../../../tests/fixtures/networkmanager.connectivity.check/dbus-disabled-pass.json"
        ),
    ),
    (
        "config-unverified-unknown",
        include_str!(
            "../../../tests/fixtures/networkmanager.connectivity.check/config-unverified-unknown.json"
        ),
    ),
];

const AVAHI_MDNS: &[(&str, &str)] = &[
    (
        "active-enabled-drift",
        include_str!("../../../tests/fixtures/avahi.mdns.publishing/active-enabled-drift.json"),
    ),
    (
        "disabled-pass",
        include_str!("../../../tests/fixtures/avahi.mdns.publishing/disabled-pass.json"),
    ),
    (
        "stale-config-unknown",
        include_str!("../../../tests/fixtures/avahi.mdns.publishing/stale-config-unknown.json"),
    ),
];

fn replay(control_id: &str, files: &[(&str, &str)]) {
    let all = controls();
    let control = all
        .iter()
        .find(|c| c.spec.id == control_id)
        .unwrap_or_else(|| panic!("missing Linux control {control_id}"));

    for (name, json) in files {
        let fixture: Fixture = serde_json::from_str(json)
            .unwrap_or_else(|error| panic!("{control_id} {name}: {error}"));
        assert_eq!(fixture.schema, 1, "{name}: unsupported fixture schema");
        assert_eq!(fixture.case, *name);
        assert_eq!(fixture.control, control_id);
        assert_eq!(fixture.provenance.origin, "synthetic");
        assert!(!fixture.provenance.authored_on.is_empty());
        assert!(!fixture.provenance.description.is_empty());
        assert_eq!(fixture.host.platform, Platform::Linux);

        let reader = Reader::recorded_with_exposure(
            BTreeMap::new(),
            BTreeMap::new(),
            into_exposure_records(fixture.exposure),
        );
        let context = crate::test_context::context(&fixture.host, &reader);
        let resolution = control.observe(&context);
        let expected = fixture.expected;

        assert_eq!(resolution.state, expected.state, "{name}: effective state");
        assert_eq!(resolution.source, expected.source, "{name}: authority");
        assert_eq!(
            resolution.uncertainty, expected.uncertainty,
            "{name}: uncertainty"
        );
        if let Some(text) = expected.note_contains {
            assert!(
                resolution
                    .note
                    .as_ref()
                    .is_some_and(|note| note.contains(&text)),
                "{name}: expected note containing {:?}, got {:?}",
                text,
                resolution.note
            );
        }

        let result = evaluate(
            &control.spec,
            Mode::Enforce,
            &resolution,
            &fixture.host,
            Exception::None,
        );
        assert_eq!(result.id, fixture.control, "{name}: control identifier");
        assert_eq!(result.outcome, expected.outcome, "{name}: outcome");
        assert_eq!(result.support, expected.support, "{name}: support");
        assert_eq!(
            result.remediation, expected.remediation,
            "{name}: remediation"
        );
        assert!(result.is_coherent(), "{name}: incoherent result");
    }
}

const RESOLVED_LLMNR: &[(&str, &str)] = &[
    (
        "enabled-drift",
        include_str!("../../../tests/fixtures/systemd.resolved.llmnr/enabled-drift.json"),
    ),
    (
        "disabled-pass",
        include_str!("../../../tests/fixtures/systemd.resolved.llmnr/disabled-pass.json"),
    ),
    (
        "per-link-override-drift",
        include_str!("../../../tests/fixtures/systemd.resolved.llmnr/per-link-override-drift.json"),
    ),
];

const RESOLVED_MDNS: &[(&str, &str)] = &[
    (
        "enabled-drift",
        include_str!("../../../tests/fixtures/systemd.resolved.mdns/enabled-drift.json"),
    ),
    (
        "disabled-pass",
        include_str!("../../../tests/fixtures/systemd.resolved.mdns/disabled-pass.json"),
    ),
];

const DEBIAN_POPCON: &[(&str, &str)] = &[
    (
        "enabled-drift",
        include_str!(
            "../../../tests/fixtures/debian.popularity-contest.participation/enabled-drift.json"
        ),
    ),
    (
        "disabled-pass",
        include_str!(
            "../../../tests/fixtures/debian.popularity-contest.participation/disabled-pass.json"
        ),
    ),
    (
        "not-installed-pass",
        include_str!(
            "../../../tests/fixtures/debian.popularity-contest.participation/not-installed-pass.json"
        ),
    ),
];

#[test]
fn linux_fixtures_replay_real_probes_and_evaluator() {
    replay("gnome.telemetry.software-usage", GNOME_SOFTWARE_USAGE);
    replay("kde.user-feedback.global", KDE_USER_FEEDBACK);
    replay(
        "networkmanager.connectivity.check",
        NETWORKMANAGER_CONNECTIVITY,
    );
    replay("avahi.mdns.publishing", AVAHI_MDNS);
    replay("systemd.resolved.llmnr", RESOLVED_LLMNR);
    replay("systemd.resolved.mdns", RESOLVED_MDNS);
    replay("debian.popularity-contest.participation", DEBIAN_POPCON);
}
