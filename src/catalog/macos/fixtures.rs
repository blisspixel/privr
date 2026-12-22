//! File-backed, synthetic macOS observations replayed through the compiled probes.
//!
//! Ensures unverified macOS preferences never produce a false pass.

use super::*;
use crate::engine::evaluate::{Mode, evaluate};
use crate::model::Uncertainty;
use crate::model::host::{HostFacts, ManagementSource, Platform};
use crate::model::outcome::{Exception, Outcome, Remediation, Support};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: u32,
    case: String,
    control: String,
    provenance: Provenance,
    host: HostFacts,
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

const MACOS_FIXTURES: &[(&str, &str)] = &[
    (
        "macos.advertising.personalized/unverified-unknown",
        include_str!(
            "../../../tests/fixtures/macos.advertising.personalized/unverified-unknown.json"
        ),
    ),
    (
        "macos.analytics.share-mac/unverified-unsupported",
        include_str!(
            "../../../tests/fixtures/macos.analytics.share-mac/unverified-unsupported.json"
        ),
    ),
    (
        "macos.analytics.share-with-developers/unverified-unsupported",
        include_str!(
            "../../../tests/fixtures/macos.analytics.share-with-developers/unverified-unsupported.json"
        ),
    ),
    (
        "macos.siri.improvement/unverified-unknown",
        include_str!("../../../tests/fixtures/macos.siri.improvement/unverified-unknown.json"),
    ),
    (
        "macos.storage.quarantine-events/unverified-unknown",
        include_str!(
            "../../../tests/fixtures/macos.storage.quarantine-events/unverified-unknown.json"
        ),
    ),
    (
        "macos.storage.quicklook-cache/unverified-unknown",
        include_str!(
            "../../../tests/fixtures/macos.storage.quicklook-cache/unverified-unknown.json"
        ),
    ),
];

#[test]
fn macos_fixtures_replay_real_probes_and_never_false_pass() {
    let all = controls();
    let mut covered = std::collections::BTreeSet::new();
    for (label, json) in MACOS_FIXTURES {
        let fixture: Fixture =
            serde_json::from_str(json).unwrap_or_else(|e| panic!("{label}: {e}"));
        covered.insert(fixture.control.clone());
        assert_eq!(fixture.schema, 1, "{label}: schema");
        assert!(!fixture.case.is_empty(), "{label}: case");
        assert_eq!(fixture.provenance.origin, "synthetic");
        assert!(!fixture.provenance.authored_on.is_empty());
        assert!(!fixture.provenance.description.is_empty());
        assert_eq!(fixture.host.platform, Platform::Macos);

        let control = all
            .iter()
            .find(|c| c.spec.id == fixture.control)
            .unwrap_or_else(|| panic!("{label}: missing control {}", fixture.control));
        let context = Context::live(&fixture.host);
        let resolution = control.observe(&context);
        let expected = fixture.expected;

        assert_eq!(resolution.state, expected.state, "{label}: state");
        assert_eq!(resolution.source, expected.source, "{label}: source");
        assert_eq!(
            resolution.uncertainty, expected.uncertainty,
            "{label}: uncertainty"
        );
        if let Some(text) = expected.note_contains {
            assert!(
                resolution.note.as_ref().is_some_and(|n| n.contains(&text)),
                "{label}: expected note containing {:?}, got {:?}",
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
        assert_eq!(result.outcome, expected.outcome, "{label}: outcome");
        assert_ne!(result.outcome, Outcome::Pass, "{label}: false pass");
        assert_eq!(result.support, expected.support, "{label}: support");
        assert_eq!(
            result.remediation, expected.remediation,
            "{label}: remediation"
        );
        assert!(result.is_coherent(), "{label}: incoherent");
    }
    for control in &all {
        assert!(
            covered.contains(&control.spec.id),
            "macOS control {} lacks a file-backed synthetic fixture",
            control.spec.id
        );
    }
}
