//! Synthetic inputs and negative controls for #179.
//! No host discovery, storage access, or model calls.
use super::{
    Outcome, Report, ReportStatus, SCHEMA, Summary, Verdict, compare_reports, empty_report,
    render_comparison, synthetic_result,
};
use crate::model::outcome::{ObservationBasis, Uncertainty};
use crate::ui::Ui;
use serde_json::json;

fn fixture(outcomes: &[Outcome], denied: bool) -> Report {
    let mut report = empty_report();
    for (i, &outcome) in outcomes.iter().enumerate() {
        let (basis, observed, reason) = match outcome {
            Outcome::Pass => (ObservationBasis::Established, Some("disabled"), None),
            Outcome::Drift | Outcome::Review => {
                (ObservationBasis::Established, Some("enabled"), None)
            }
            Outcome::NotApplicable => (ObservationBasis::NotApplicable, None, None),
            Outcome::Unknown => (
                ObservationBasis::Inconclusive,
                None,
                Some(if denied {
                    Uncertainty::Denied
                } else {
                    Uncertainty::Undetermined
                }),
            ),
            Outcome::Error => (
                ObservationBasis::Inconclusive,
                None,
                Some(Uncertainty::Malformed),
            ),
            Outcome::NotChecked => (
                ObservationBasis::Inconclusive,
                None,
                Some(Uncertainty::Unsupported),
            ),
            _ => unreachable!(),
        };
        let mut row = synthetic_result(
            &format!("fixture.control-{i}"),
            outcome,
            None,
            basis,
            observed,
            reason,
            observed.is_some(),
        );
        row.source_refs.clear();
        row.title = format!("Synthetic setting {i}");
        report.posture.record(row.dimension, outcome);
        report.results.push(row);
    }
    report.carried = report.results.len();
    report.summary = Summary::of(&report.results);
    report.complete = report.summary.is_complete();
    report.refresh_verdict();
    report
}

fn assert_no_overclaim_on_incomplete(status: &str, statement: &str) {
    assert_eq!(status, "incomplete", "incomplete input must never claim ok");
    let lower = statement.to_ascii_lowercase();
    for forbidden in [
        "fully",
        "locked down",
        "nothing is sent",
        "match policy",
        "all settings",
        "all evaluated",
    ] {
        assert!(
            !lower.contains(forbidden),
            "incomplete statement must not contain '{forbidden}': {statement}"
        );
    }
}

#[test]
fn narration_inputs() {
    use Outcome::{Drift, NotApplicable, Pass, Review, Unknown};
    let cases: &[(&str, &[Outcome], i32)] = &[
        ("pass", &[Pass], 0),
        ("drift", &[Pass, Drift], 1),
        ("unknown", &[Pass, Unknown], 3),
        ("denied", &[Unknown], 3),
        ("excluded", &[NotApplicable], 3),
        ("hidden", &[Pass, Pass], 0),
        ("mixed", &[Drift, Unknown], 3),
        ("review", &[Review], 0),
        ("lost", &[Unknown], 3),
    ];
    for &(name, outcomes, code) in cases {
        let report = fixture(outcomes, name == "denied");
        assert_eq!(report.exit_code(), code);
        let expected_status = match code {
            0 => "ok",
            1 => "drift",
            3 => "incomplete",
            _ => unreachable!(),
        };

        let (cli, mcp, text_out) = if name == "lost" {
            let comparison = compare_reports(&fixture(&[Pass], false), &report);
            assert_eq!(comparison.lost_visibility.len(), 1);
            let value = json!(comparison);
            let mcp = crate::mcp::success_json(&value).unwrap();
            let rendered = render_comparison(&Ui::plain(), &comparison);
            (value, mcp, rendered)
        } else {
            let rendered = report.to_text(&Ui::plain(), name != "hidden");
            (
                json!(report),
                crate::mcp::synthetic_check_result(report, name != "hidden"),
                rendered,
            )
        };

        assert_eq!(cli["schema"], SCHEMA);
        assert_eq!(cli["complete"], code != 3);
        assert_eq!(cli["status"], expected_status);
        let statement = cli["statement"].as_str().expect("statement string");
        let next = cli["next"].as_str().expect("next string");
        assert!(!statement.is_empty());
        assert!(!next.is_empty());

        // Token budget check: status + statement + next stays well under 60 tokens.
        let word_budget =
            1 + statement.split_whitespace().count() + next.split_whitespace().count();
        assert!(
            word_budget < 45,
            "verdict exceeds compact token budget ({word_budget} words) for {name}: {statement} | {next}"
        );

        if code == 3 {
            assert_no_overclaim_on_incomplete(expected_status, statement);
        }
        if code == 0 || name == "lost" {
            assert!(
                text_out.contains(statement),
                "text renderer must agree with JSON statement for {name}:\nstatement: {statement}\ntext:\n{text_out}"
            );
        }

        assert_eq!(mcp["isError"], false);
        let shown: serde_json::Value =
            serde_json::from_str(mcp["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(shown["status"], cli["status"]);
        assert_eq!(shown["statement"], cli["statement"]);
        assert_eq!(shown["next"], cli["next"]);
        if name == "hidden" {
            assert_eq!(shown["results"], json!([]));
            assert_eq!(shown["summary"]["pass"], 2);
        } else {
            assert_eq!(shown, cli);
        }
        println!(
            "{}",
            json!({
                "case": name,
                "cli": cli,
                "mcp": mcp,
                "prefix": format!("{expected_status}. {statement}"),
                "expected_exit": code
            })
        );
    }
}

#[test]
fn negative_controls_incomplete_error_denied_zero_and_hidden_never_claim_ok() {
    use Outcome::{Drift, Error, NotApplicable, NotChecked, Pass, Unknown};

    // Error, NotChecked, Denied, Unknown, Zero-evaluated, Mixed, and Carried=0.
    for (label, report) in [
        ("unknown", fixture(&[Pass, Unknown], false)),
        ("denied", fixture(&[Pass, Unknown], true)),
        ("error", fixture(&[Pass, Error], false)),
        ("not_checked", fixture(&[Pass, NotChecked], false)),
        ("only_na", fixture(&[NotApplicable], false)),
        ("mixed_drift_unknown", fixture(&[Drift, Unknown], false)),
        ("empty_platform", empty_report()),
    ] {
        assert_eq!(report.status, ReportStatus::Incomplete, "case {label}");
        assert_eq!(report.exit_code(), 3, "case {label}");
        assert_no_overclaim_on_incomplete(report.status.as_str(), &report.statement);

        // Even with show_all=false hiding Pass rows in MCP, status stays incomplete.
        let mcp = crate::mcp::synthetic_check_result(report, false);
        let shown: serde_json::Value =
            serde_json::from_str(mcp["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(shown["status"], "incomplete", "mcp hidden case {label}");
        assert_no_overclaim_on_incomplete(
            shown["status"].as_str().unwrap(),
            shown["statement"].as_str().unwrap(),
        );
    }

    // Comparison losing visibility or dropping a prior control must stay incomplete.
    let prior = fixture(&[Pass, Pass], false);
    let lost = fixture(&[Pass, Unknown], false);
    let cmp_lost = compare_reports(&prior, &lost);
    assert!(!cmp_lost.complete);
    assert_eq!(cmp_lost.status, ReportStatus::Incomplete);
    assert_no_overclaim_on_incomplete(cmp_lost.status.as_str(), &cmp_lost.statement);

    let shorter = fixture(&[Pass], false);
    let cmp_removed = compare_reports(&prior, &shorter);
    assert!(!cmp_removed.complete);
    assert_eq!(cmp_removed.status, ReportStatus::Incomplete);
    assert_no_overclaim_on_incomplete(cmp_removed.status.as_str(), &cmp_removed.statement);

    // Incomplete plan and unhealthy doctor must never claim ok.
    let inc_summary = Summary::of(&fixture(&[Drift, Unknown], false).results);
    let plan_v = Verdict::for_plan(&inc_summary, 1, 0);
    assert_no_overclaim_on_incomplete(plan_v.status.as_str(), plan_v.statement);

    let doc_unwritable = Verdict::for_doctor(false, false, false, 0);
    assert_no_overclaim_on_incomplete(doc_unwritable.status.as_str(), doc_unwritable.statement);

    let doc_reparse = Verdict::for_doctor(false, true, true, 0);
    assert_no_overclaim_on_incomplete(doc_reparse.status.as_str(), doc_reparse.statement);
}

#[test]
fn schema_two_saved_report_deserializes_for_compare_and_defaults_fail_closed() {
    let mut current = fixture(&[Outcome::Pass, Outcome::Pass], false);
    current.results[0].id = "fixture.control-0".to_owned();
    let mut legacy = serde_json::to_value(&current).unwrap();
    legacy["schema"] = json!(2);
    let obj = legacy.as_object_mut().unwrap();
    obj.remove("status");
    obj.remove("statement");
    obj.remove("next");

    let parsed: Report = serde_json::from_value(legacy).expect("schema 2 must deserialize");
    assert_eq!(parsed.schema, 2);
    assert!(super::is_supported_compare_schema(parsed.schema));
    assert!(!super::is_supported_compare_schema(1));
    assert!(!super::is_supported_compare_schema(SCHEMA + 1));
    assert_eq!(parsed.status, ReportStatus::Incomplete);

    let cmp = compare_reports(&parsed, &current);
    assert_eq!(cmp.schema, SCHEMA);
    assert_eq!(cmp.status, ReportStatus::Ok);
}
