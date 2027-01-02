//! What Microsoft publishes about each policy, held against what privr does.
//!
//! The vendor facts are `tests/vendor/windows-policies.json`, refreshed by the
//! script beside it and reviewed by a person. These tests are offline. They
//! fail when a control credits or writes a policy on an edition or build its
//! own vendor does not list, which is the silent case where a value reads back
//! exactly as written and the platform ignores it.

use super::*;
use crate::engine::evaluate::{Mode, evaluate};
use crate::model::outcome::{Exception, Outcome, RemediationReason};
use crate::platform::windows::clipboard::Reader;
use crate::platform::windows::registry::{Registry, key};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vendor {
    schema: u32,
    definition_files: String,
    definition_sha256: String,
    policies: Vec<Policy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    control: String,
    policy: String,
    page: String,
    registry_key: String,
    registry_value: String,
    definition_lists_home: bool,
    definition_lists_pro: bool,
    definition_builds: Vec<String>,
    reference_editions: Vec<String>,
}

fn vendor() -> Vendor {
    let vendor: Vendor =
        serde_json::from_str(include_str!("../../../tests/vendor/windows-policies.json"))
            .expect("vendor policy data");
    assert_eq!(vendor.schema, 1);
    assert!(vendor.definition_files.starts_with("https://"));
    assert_eq!(vendor.definition_sha256.len(), 64);
    vendor
}

/// The compiled target, its most private value, and whether that value alone
/// is enough for a pass where the policy is documented.
fn compiled(control: &str) -> (Target, u32, bool) {
    match control {
        "windows.advertising.id" => (ADVERTISING_POLICY, 1, true),
        // Applies only to builds before the Copilot app.
        "windows.ai.copilot-shell" => (COPILOT_SHELL.target, 1, false),
        "windows.ai.recall-snapshot" => (RECALL_POLICY, 1, true),
        "windows.capability.account-info" => {
            (app_privacy_value("LetAppsAccessAccountInfo"), 2, true)
        }
        "windows.capability.activity" => (app_privacy_value("LetAppsAccessMotion"), 2, true),
        // A pass also needs the live clipboard status, which is not a policy.
        "windows.clipboard.history" => (HISTORY_POLICY, 0, false),
        "windows.delivery-optimization.mode" => (DELIVERY_OPTIMIZATION_POLICY, 0, true),
        "windows.diagnostics.error-reporting" => (ERROR_REPORTING_POLICY, 1, true),
        "windows.diagnostics.inventory-collector" => (INVENTORY_COLLECTOR_POLICY, 1, true),
        "windows.diagnostics.level" => (DIAGNOSTICS_POLICY, 1, true),
        "windows.security.llmnr" => (LLMNR_MULTICAST, 0, true),
        "windows.security.ncsi-probing" => (NCSI_POLICY_OVERRIDE, 1, true),
        "windows.storage.thumbnail-cache" => (THUMBNAIL_CACHE.target, 1, true),
        // Never a pass without evidence from the firmware.
        "windows.storage.dma-protection" => (DMA_PROTECTION_POLICY, 0, false),
        other => panic!("{other}: state the compiled target this vendor row describes"),
    }
}

fn host(edition: Fact<String>, build: &[u32]) -> HostFacts {
    use crate::model::host::{Architecture, ContainerKind, Management, SessionFacts, WriteModel};
    HostFacts {
        platform: Platform::Windows,
        version: Fact::Known(OsVersion::new(build.to_vec(), "test")),
        architecture: Fact::Known(Architecture::X86_64),
        edition,
        distribution: Fact::NotPresent,
        distribution_like: Vec::new(),
        managed: Fact::Known(Management::Unmanaged),
        write_model: Fact::Known(WriteModel::Mutable),
        container: Fact::Known(ContainerKind::None),
        session: SessionFacts::not_present(),
        elevated: Fact::Known(true),
    }
}

const CURRENT: &[u32] = &[10, 0, 26200, 1];

fn home() -> HostFacts {
    host(Fact::Known("Core".to_owned()), CURRENT)
}

fn control(id: &str) -> Control {
    controls()
        .into_iter()
        .find(|control| control.spec.id == id)
        .unwrap_or_else(|| panic!("{id}: no such control"))
}

fn context<'a>(host: &'a HostFacts, registry: &'a Registry) -> Context<'a> {
    Context {
        host,
        registry,
        clipboard: Reader::UNOBSERVED,
    }
}

/// Observe with `set` present and every other value the probe asks for
/// absent, and return the result with the targets it read.
fn observe(
    control: &Control,
    host: &HostFacts,
    set: &[(Target, u32)],
) -> (crate::model::outcome::ControlResult, BTreeSet<String>) {
    let mut known: BTreeMap<String, Evidence> = set
        .iter()
        .map(|(target, value)| {
            (
                key(target),
                Evidence::Present {
                    source: ManagementSource::Unknown,
                    value: RawValue::u32(*value),
                },
            )
        })
        .collect();
    // A probe stops at the first value it cannot read, so each pass reveals
    // the next one until there is nothing new to answer.
    loop {
        let registry = Registry::tracing(Registry::Recorded(known.clone()));
        let resolution = control.observe(&context(host, &registry));
        let asked: BTreeSet<String> = registry.traced().into_keys().collect();
        let before = known.len();
        for target in &asked {
            known.entry(target.clone()).or_insert(Evidence::Absent {
                source: ManagementSource::Unknown,
            });
        }
        if known.len() == before {
            let result = evaluate(
                &control.spec,
                Mode::Enforce,
                &resolution,
                host,
                Exception::None,
            );
            assert!(result.is_coherent(), "{}: {result:?}", control.spec.id);
            return (result, asked);
        }
    }
}

/// What a probe asks for once Edge is installed.
fn observe_edge(control: &Control, host: &HostFacts) -> BTreeSet<String> {
    let absent = Evidence::Absent {
        source: ManagementSource::Unknown,
    };
    let mut known = BTreeMap::new();
    loop {
        let registry = Registry::tracing(Registry::Recorded(known.clone()));
        control.observe(&context(host, &registry));
        let asked: BTreeSet<String> = registry.traced().into_keys().collect();
        let before = known.len();
        for target in &asked {
            let evidence = if target.ends_with("|pv#wow6432") {
                Evidence::Present {
                    source: ManagementSource::Unknown,
                    value: RawValue::string_utf16("158.0.4370.61"),
                }
            } else {
                absent.clone()
            };
            known.entry(target.clone()).or_insert(evidence);
        }
        if known.len() == before {
            return asked;
        }
    }
}

#[test]
fn the_edge_policies_are_reached_by_this_test() {
    let asked = observe_edge(&control("windows.browser.edge.telemetry"), &home());
    for target in [EDGE_DIAGNOSTIC_MACHINE, EDGE_DIAGNOSTIC_USER] {
        assert!(asked.contains(&key(&target)), "{target:?}");
    }
}

#[test]
fn a_clipboard_policy_never_outweighs_live_history_on_home() {
    let host = home();
    let registry = Registry::Recorded(
        [(
            key(&HISTORY_POLICY),
            Evidence::Present {
                source: ManagementSource::Unknown,
                value: RawValue::u32(0),
            },
        )]
        .into(),
    );
    let control = control("windows.clipboard.history");
    let outcome = |history| {
        let context = Context {
            host: &host,
            registry: &registry,
            clipboard: Reader::Recorded {
                history,
                roaming: Ok(false),
            },
        };
        evaluate(
            &control.spec,
            Mode::Enforce,
            &control.observe(&context),
            &host,
            Exception::None,
        )
        .outcome
    };
    assert_ne!(outcome(Ok(true)), Outcome::Pass);
    assert_ne!(outcome(Err(Uncertainty::Denied)), Outcome::Pass);
}

#[test]
fn every_vendor_row_describes_the_value_privr_reads() {
    for row in vendor().policies {
        let (target, ..) = compiled(&row.control);
        let name = format!("{} ({})", row.control, row.policy);
        assert!(
            target.path.eq_ignore_ascii_case(&row.registry_key),
            "{name}"
        );
        assert!(
            target.value.eq_ignore_ascii_case(&row.registry_value),
            "{name}"
        );
        assert!(
            row.page.starts_with("https://learn.microsoft.com/"),
            "{name}"
        );
        assert!(row.definition_lists_pro, "{name}: not listed for Pro");
        assert!(
            row.reference_editions
                .iter()
                .any(|edition| edition == "Pro"),
            "{name}: the reference page no longer lists Pro"
        );
    }
}

#[test]
fn a_policy_is_credited_only_where_both_vendor_sources_list_the_edition() {
    for row in vendor().policies {
        let listed_for_home = row.definition_lists_home
            && row
                .reference_editions
                .iter()
                .any(|edition| edition == "Home");
        assert!(
            !listed_for_home,
            "{}: Microsoft now lists Home in both sources. Review whether to credit it.",
            row.control
        );
        let (target, private, passes_on_pro) = compiled(&row.control);
        let control = control(&row.control);
        for edition in [
            Fact::Known("Core".to_owned()),
            Fact::Known("CoreSingleLanguage".to_owned()),
            Fact::Known("SomeFutureEdition".to_owned()),
            Fact::Unknown,
        ] {
            let (result, _) = observe(
                &control,
                &host(edition.clone(), CURRENT),
                &[(target, private)],
            );
            assert_ne!(
                result.outcome,
                Outcome::Pass,
                "{}: a policy alone passed on {edition:?}",
                row.control
            );
        }
        if passes_on_pro {
            let pro = host(Fact::Known("Professional".to_owned()), CURRENT);
            let (result, asked) = observe(&control, &pro, &[(target, private)]);
            assert!(asked.contains(&key(&target)), "{}", row.control);
            assert_eq!(result.outcome, Outcome::Pass, "{}", row.control);
        }
    }
}

#[test]
fn every_policy_store_value_a_probe_reads_has_vendor_data_or_a_reason() {
    let rows: BTreeSet<String> = vendor()
        .policies
        .iter()
        .map(|row| key(&compiled(&row.control).0))
        .collect();
    // Policy-store values with no row, and why none is needed.
    let explained: BTreeSet<String> = [
        // Settings writes this one itself, on every edition.
        DIAGNOSTICS_SETTING,
        // Edge documents its own policies, with no Windows edition limit.
        EDGE_DIAGNOSTIC_MACHINE,
        EDGE_DIAGNOSTIC_USER,
        EDGE_METRICS_OBSOLETE,
        // Never a pass on the policy alone, and gated to Pro and higher.
        BITLOCKER_CIPHER_POLICY,
        // The per-app lists that belong to the rows for their parent policy.
        app_privacy_value("LetAppsAccessAccountInfo_ForceAllowTheseApps"),
        app_privacy_value("LetAppsAccessAccountInfo_UserInControlOfTheseApps"),
        app_privacy_value("LetAppsAccessMotion_ForceAllowTheseApps"),
        app_privacy_value("LetAppsAccessMotion_UserInControlOfTheseApps"),
    ]
    .iter()
    .map(key)
    .collect();
    for control in controls() {
        for host in [
            home(),
            host(Fact::Known("Professional".to_owned()), CURRENT),
        ] {
            // Some reads happen only once another value is set.
            let mut asked = observe(&control, &host, &[]).1;
            for name in ["LetAppsAccessAccountInfo", "LetAppsAccessMotion"] {
                asked.extend(observe(&control, &host, &[(app_privacy_value(name), 2)]).1);
            }
            asked.extend(observe_edge(&control, &host));
            for target in asked {
                let lower = target.to_ascii_lowercase();
                let store = lower.contains(r"|software\policies\")
                    || lower.contains(r"\currentversion\policies\");
                assert!(
                    !store || rows.contains(&target) || explained.contains(&target),
                    "{}: {target} has no vendor row and no stated reason",
                    control.spec.id
                );
            }
        }
    }
}

#[test]
fn a_control_never_applies_below_the_build_its_policy_starts_at() {
    // The oldest client release this catalogue considers.
    const OLDEST: [u32; 3] = [10, 0, 19044];
    for row in vendor().policies {
        let builds: Vec<Vec<u32>> = row
            .definition_builds
            .iter()
            .map(|build| {
                build
                    .split('.')
                    .map(|part| part.parse::<u32>().expect("numeric build"))
                    .collect()
            })
            .collect();
        let first = builds
            .iter()
            .min()
            .expect("a policy states where it starts");
        // Each serviced release got the policy at its own revision.
        for build in builds.iter().filter(|b| *b == first || b.len() == 4) {
            if build[..] < OLDEST[..] || build.last() == Some(&0) {
                continue;
            }
            let mut below = build.clone();
            *below.last_mut().expect("build") -= 1;
            let host = host(Fact::Known("Professional".to_owned()), &below);
            assert_eq!(
                control(&row.control)
                    .spec
                    .applicability
                    .resolve(&host)
                    .applies,
                crate::model::applicability::Applies::No,
                "{}: applies at {below:?}, before the policy exists",
                row.control
            );
        }
    }
}

#[test]
fn pro_only_policies_are_never_offered_or_written_on_home() {
    let host = home();
    for target in PRO_ONLY_POLICIES {
        assert!(policy_write_refusal(&host, target).is_some(), "{target:?}");
    }
    for id in [
        "windows.security.llmnr",
        "windows.security.ncsi-probing",
        "windows.delivery-optimization.mode",
        "windows.diagnostics.inventory-collector",
        "windows.storage.thumbnail-cache",
    ] {
        let control = control(id);
        let (result, asked) = observe(&control, &host, &[]);
        // The platform default is still reported. Only the change is withheld.
        assert_eq!(result.outcome, Outcome::Drift, "{id}");
        assert_eq!(result.remediation, Remediation::None, "{id}");
        assert_eq!(
            result.remediation_reason,
            Some(RemediationReason::NoSafeWrite),
            "{id}"
        );
        assert!(result.note.is_some(), "{id}: says nothing about why");
        let absent = Registry::Sandbox(std::sync::Mutex::new(
            asked
                .into_iter()
                .map(|target| {
                    (
                        target,
                        Evidence::Absent {
                            source: ManagementSource::User,
                        },
                    )
                })
                .collect(),
        ));
        let write = control.apply.expect("writer")(&context(&host, &absent), &mut |_| {
            panic!("{id}: a refused write must not be journaled")
        });
        assert!(write.unwrap_err().starts_with("Refused"), "{id}");
    }
}

#[test]
fn error_reporting_on_home_uses_the_documented_setting_and_undoes_it_exactly() {
    let host = home();
    let control = control("windows.diagnostics.error-reporting");
    let (result, asked) = observe(&control, &host, &[]);
    assert_eq!(result.outcome, Outcome::Drift);
    assert_eq!(result.remediation, Remediation::Automatic);

    let absent = Evidence::Absent {
        source: ManagementSource::User,
    };
    let registry = Registry::Sandbox(std::sync::Mutex::new(
        asked
            .into_iter()
            .chain([key(&ERROR_REPORTING_USER)])
            .map(|target| (target, absent.clone()))
            .collect(),
    ));
    let ctx = context(&host, &registry);
    let mut written = None;
    control
        .apply_verified(&ctx, &mut |op| {
            written = Some(op);
            Ok(())
        })
        .expect("the setting is writable on Home");
    let op = written.expect("journaled before writing");
    assert_eq!(op.target_key, key(&ERROR_REPORTING_SETTING.target));
    let journal = crate::journal::OperationJournal {
        control_id: control.spec.id.clone(),
        target_key: op.target_key,
        preimage: op.preimage,
        postimage: op.postimage,
        verified: true,
        created: None,
    };
    assert_eq!(control.rollback(&ctx, &journal), Some(Ok(true)));
    assert!(matches!(
        registry.read(&ERROR_REPORTING_SETTING.target, ManagementSource::User),
        Evidence::Absent { .. }
    ));
}

#[test]
fn an_unfinished_older_change_over_an_expandable_string_is_a_no_op() {
    use crate::model::evidence::ValueKind;
    let host = home();
    // v0.19.0 and earlier recorded REG_EXPAND_SZ as a plain string.
    let original = RawValue::string_utf16("%ProgramFiles%");
    let stored = RawValue::new(ValueKind::ExpandableString, original.bytes.clone());
    let undo = |target: &Target, rollback: &dyn Fn(&Context, &_) -> _| {
        let registry = Registry::Sandbox(std::sync::Mutex::new(BTreeMap::from([(
            key(target),
            Evidence::Present {
                source: ManagementSource::User,
                value: stored.clone(),
            },
        )])));
        let op = crate::journal::OperationJournal {
            control_id: "test".to_owned(),
            target_key: key(target),
            preimage: Some(original.clone()),
            postimage: RawValue::string_utf16("Deny"),
            verified: false,
            created: None,
        };
        let result = rollback(&context(&host, &registry), &op);
        assert!(matches!(
            registry.read(target, ManagementSource::User),
            Evidence::Present { value, .. } if value == stored
        ));
        result
    };
    assert_eq!(
        undo(&WIFI_DATA_ACCESS.target, &|ctx, op| WIFI_DATA_ACCESS
            .rollback(ctx, op)),
        Ok(false)
    );
    assert_eq!(
        undo(&WEB_SEARCH.target, &|ctx, op| WEB_SEARCH.rollback(ctx, op)),
        Ok(false)
    );
}

#[test]
fn error_reporting_on_home_offers_no_change_it_could_not_confirm() {
    let control = control("windows.diagnostics.error-reporting");
    for conflict in [ERROR_REPORTING_POLICY, ERROR_REPORTING_USER] {
        let (result, _) = observe(&control, &home(), &[(conflict, 0)]);
        assert_eq!(result.outcome, Outcome::Drift, "{conflict:?}");
        assert_eq!(result.remediation, Remediation::None, "{conflict:?}");
        assert!(result.note.is_some(), "{conflict:?}");
    }
    let (result, _) = observe(&control, &home(), &[(ERROR_REPORTING_USER, 1)]);
    assert_eq!(result.remediation, Remediation::Automatic);
}

#[test]
fn disagreeing_or_unreadable_evidence_on_home_is_unknown() {
    let host = home();
    let setting = ERROR_REPORTING_SETTING.target;
    for (id, set, outcome) in [
        (
            "windows.diagnostics.error-reporting",
            vec![(setting, 1)],
            Outcome::Pass,
        ),
        (
            "windows.diagnostics.error-reporting",
            vec![(setting, 1), (ERROR_REPORTING_POLICY, 1)],
            Outcome::Pass,
        ),
        (
            "windows.diagnostics.error-reporting",
            vec![(setting, 1), (ERROR_REPORTING_POLICY, 0)],
            Outcome::Unknown,
        ),
        (
            "windows.diagnostics.error-reporting",
            vec![(setting, 1), (ERROR_REPORTING_USER, 0)],
            Outcome::Unknown,
        ),
        (
            "windows.security.ncsi-probing",
            vec![(NCSI_ACTIVE_PROBE, 0)],
            Outcome::Pass,
        ),
        (
            "windows.security.ncsi-probing",
            vec![(NCSI_ACTIVE_PROBE, 0), (NCSI_POLICY_OVERRIDE, 0)],
            Outcome::Unknown,
        ),
        (
            "windows.diagnostics.level",
            vec![(DIAGNOSTICS_POLICY, 1), (DIAGNOSTICS_SETTING, 1)],
            Outcome::Pass,
        ),
        (
            "windows.diagnostics.level",
            vec![(DIAGNOSTICS_POLICY, 1), (DIAGNOSTICS_SETTING, 3)],
            Outcome::Unknown,
        ),
        (
            "windows.diagnostics.level",
            vec![(DIAGNOSTICS_POLICY, 3)],
            Outcome::Drift,
        ),
        (
            "windows.advertising.id",
            vec![(ADVERTISING_POLICY, 1), (ADVERTISING_USER, 0)],
            Outcome::Pass,
        ),
        (
            "windows.advertising.id",
            vec![(ADVERTISING_POLICY, 1)],
            Outcome::Drift,
        ),
    ] {
        let (result, _) = observe(&control(id), &host, &set);
        assert_eq!(result.outcome, outcome, "{id} with {set:?}");
    }
}
