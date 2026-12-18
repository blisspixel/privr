//! Short terminal summaries. The detailed view and JSON use the same observations.
use super::{Report, Ui, style, uncertainty_word};
use crate::catalog;
use crate::model::outcome::{Exception, Outcome, Remediation};
use crate::model::posture::FrictionTier;
use std::fmt::Write;

impl Report {
    pub(crate) fn overview(&self, ui: &Ui, focused: bool) -> String {
        let mut out = String::new();
        let s = &self.summary;
        let header = format!(
            "{}  /  Profile {}",
            crate::ui::platform_name(&self.platform),
            self.profile
        );
        let _ = writeln!(out, "{}", ui.paint(style::HEADING, &ui.wrap(&header, 0)));
        if let Some(warning) = self.management.render(ui) {
            out.push_str(&warning);
        }
        let mut counts = vec![format!("{} passing", s.pass)];
        for (n, name) in [
            (s.drift, "drift"),
            (s.review, "review"),
            (s.unknown, "unknown"),
            (s.error, "error"),
            (s.not_checked, "not checked"),
            (s.not_applicable, "not applicable"),
            (s.not_selected, "not selected"),
            (s.active_exceptions, "active exceptions"),
            (s.expired_exceptions, "expired exceptions"),
        ] {
            if n > 0 {
                counts.push(format!("{n} {name}"));
            }
        }
        let _ = writeln!(out, "{}", ui.wrap(&counts.join("  /  "), 0));
        if focused || self.results.len() < self.carried {
            let _ = writeln!(
                out,
                "{} of {} controls in scope.",
                self.results.len(),
                self.carried
            );
        }
        let controls = catalog::all();
        let mut offers = false;
        for result in &self.results {
            let show = focused
                || result.exception != Exception::None
                || result.outcome == Outcome::Drift
                || result.outcome.conceals_state();
            if !show {
                continue;
            }
            let mut tags = Vec::new();
            if result.outcome == Outcome::Drift {
                if result.remediation != Remediation::Automatic {
                    tags.push("read-only");
                } else if let Some(c) = controls.iter().find(|c| c.spec.id == result.id) {
                    if c.spec.requires_elevation {
                        tags.push("admin");
                    }
                    if !focused && self.profile == "strict" {
                        if crate::engine::recommend::is_control_recommended_for_workload(
                            &c.spec,
                            crate::model::posture::WorkloadPersona::General,
                            None,
                        ) && result.exception != Exception::Active
                        {
                            offers = true;
                        } else {
                            tags.push("optional");
                        }
                    }
                }
                match result.friction {
                    FrictionTier::Tier3IncompatibleOrTradeoff => tags.push("compatibility risk"),
                    FrictionTier::Tier2WorkflowAltering => tags.push("changes workflow"),
                    _ => {}
                }
            }
            if result.outcome.conceals_state()
                && let Some(reason) = result.observation_reason
            {
                tags.push(uncertainty_word(reason));
            }
            match result.exception {
                Exception::Active => tags.push("exception active"),
                Exception::Expired => tags.push("exception expired"),
                Exception::None => {}
            }
            let mut title = result.title.clone();
            if result.id == "windows.browser.edge.telemetry"
                && result.observed.as_deref() == Some("user-choice")
            {
                tags.push("user choice");
            }
            if !tags.is_empty() {
                let _ = write!(title, " ({})", tags.join(", "));
            }
            let badge = style::outcome_label(result.outcome).trim();
            let _ = writeln!(
                out,
                "  {}  {}",
                ui.paint(style::outcome_style(result.outcome), &format!("{badge:<9}")),
                ui.wrap_after(&title, 13)
            );
            if (focused || result.ineffective.is_some())
                && let Some(note) = &result.note
            {
                let _ = writeln!(out, "{}", ui.wrap(note, 4));
            }
        }
        if !focused && s.review > 0 {
            let review = self
                .results
                .iter()
                .filter(|r| r.outcome == Outcome::Review)
                .map(|r| r.section.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            let line = format!(
                "Manual checks grouped under {}.",
                review.into_iter().collect::<Vec<_>>().join(", ")
            );
            let _ = writeln!(out, "{}", ui.paint_lines(style::CAVEAT, &ui.wrap(&line, 0)));
        }
        if s.concealed() > 0 {
            let _ = writeln!(
                out,
                "{}",
                ui.wrap(
                    "Unknown means privr could not tell. It is never counted as passing.",
                    0
                )
            );
        }
        if s.evaluated() == 0 {
            let _ = writeln!(
                out,
                "{}",
                ui.wrap(
                    "No controls were evaluated. Run 'privr list' to see available checks.",
                    0
                )
            );
        }
        if !focused && (s.drift + s.review + s.concealed() > 0) {
            let hint = if offers {
                "Preview fixes with 'privr plan'. See evidence with 'privr check --details'."
            } else {
                "See evidence with 'privr check --details'."
            };
            let _ = writeln!(out, "{}", ui.paint_lines(style::MUTED, &ui.wrap(hint, 0)));
        }
        out
    }
}
