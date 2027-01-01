//! What a newcomer reads in the short check.
use super::{Outcome, empty_report, flat, synthetic_result};
use crate::engine::evaluate::Uncertainty;
use crate::model::outcome::{Exception, ObservationBasis, Remediation};
use crate::ui::Ui;

/// A control the default plan offers on this platform, if the build has one.
fn plannable() -> Option<crate::catalog::Control> {
    crate::catalog::all().into_iter().find(|c| {
        c.apply.is_some()
            && crate::engine::recommend::is_control_recommended_for_workload(
                &c.spec,
                crate::model::posture::WorkloadPersona::General,
                None,
            )
    })
}

#[test]
fn the_short_check_orders_rows_and_explains_drift_and_unknown() {
    let mut report = empty_report();
    report.profile = "strict".into();
    report.results = vec![
        synthetic_result(
            "example.unknown",
            Outcome::Unknown,
            None,
            ObservationBasis::Inconclusive,
            None,
            Some(Uncertainty::Denied),
            false,
        ),
        synthetic_result(
            "example.drift",
            Outcome::Drift,
            None,
            ObservationBasis::Established,
            Some("enabled"),
            None,
            true,
        ),
    ];
    report.summary.drift = 1;
    report.summary.unknown = 1;
    let text = report.overview(&Ui::plain(), false);
    assert!(text.find("  drift ") < text.find("  unknown "), "{text}");
    let words = flat(&text);
    assert!(words.contains("(report only)"), "{words}");
    assert!(words.contains("Drift means the setting differs from the profile."));
    assert!(words.contains("It is never counted as passing."));
    // Nothing here can be changed, so no plan is promised.
    assert_eq!(report.planned_fixes(), 0);
    assert!(!words.contains("privr plan"), "{words}");
}

#[test]
fn the_short_check_counts_only_changes_the_default_plan_offers() {
    let Some(control) = plannable() else {
        return;
    };
    let mut report = empty_report();
    report.profile = "strict".into();
    let mut row = synthetic_result(
        &control.spec.id,
        Outcome::Drift,
        None,
        ObservationBasis::Established,
        Some("enabled"),
        None,
        true,
    );
    row.remediation = Remediation::Automatic;
    report.results = vec![row];
    report.summary.drift = 1;
    assert_eq!(report.planned_fixes(), 1);
    assert!(flat(&report.overview(&Ui::plain(), false)).contains("privr can change 1 of these"));

    report.results[0].exception = Exception::Active;
    assert_eq!(report.planned_fixes(), 0);
    report.results[0].exception = Exception::None;
    report.results[0].remediation = Remediation::AuditOnly;
    assert_eq!(report.planned_fixes(), 0);
    report.results[0].remediation = Remediation::Automatic;
    report.results[0].outcome = Outcome::Unknown;
    assert_eq!(report.planned_fixes(), 0);
}
