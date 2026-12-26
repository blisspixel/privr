//! Synthetic inputs for #179. No host discovery, storage access or model calls.
use super::{Outcome, Report, Summary, compare_reports, empty_report, synthetic_result};
use crate::model::outcome::{ObservationBasis, Uncertainty};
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
    report
}

// Experimental prompt prefix only. Keep it outside the published report schema.
fn prefix(report: &Report) -> &'static str {
    match report.exit_code() {
        3 if report.summary.evaluated() == 0 => "incomplete. No controls were evaluated.",
        3 if report.summary.drift > 0 => {
            "incomplete. Some settings differ from policy and others could not be checked."
        }
        3 => "incomplete. Some selected settings could not be checked.",
        1 => "drift. Some evaluated settings differ from policy.",
        0 if report.summary.review > 0 => "ok. Evaluated settings still require review.",
        0 => "ok. Evaluated settings in the selected scope match policy.",
        _ => unreachable!(),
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
        let statement = prefix(&report);
        assert!(statement.starts_with(match code {
            0 => "ok.",
            1 => "drift.",
            3 => "incomplete.",
            _ => unreachable!(),
        }));
        let (cli, mcp) = if name == "lost" {
            let comparison = compare_reports(&fixture(&[Pass], false), &report);
            assert_eq!(comparison.lost_visibility.len(), 1);
            let value = json!(comparison);
            let mcp = crate::mcp::success_json(&value).unwrap();
            (value, mcp)
        } else {
            (
                json!(report),
                crate::mcp::synthetic_check_result(report, name != "hidden"),
            )
        };
        assert_eq!(cli["schema"], 2);
        assert_eq!(cli["complete"], code != 3);
        assert!(cli.get("prefix").is_none());
        assert_eq!(mcp["isError"], false);
        let shown: serde_json::Value =
            serde_json::from_str(mcp["content"][0]["text"].as_str().unwrap()).unwrap();
        if name == "hidden" {
            assert_eq!(shown["results"], json!([]));
            assert_eq!(shown["summary"]["pass"], 2);
        } else {
            assert_eq!(shown, cli);
        }
        println!(
            "{}",
            json!({"case":name, "cli":cli, "mcp":mcp, "prefix":statement, "expected_exit":code})
        );
    }
}
