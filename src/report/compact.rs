//! Short terminal summaries. The detailed view and JSON use the same observations.
use super::{Report, Ui, style, uncertainty_word};
use crate::catalog;
use crate::model::outcome::{Exception, Outcome, Remediation};
use crate::model::posture::FrictionTier;
use std::fmt::Write;

impl Report {
    /// Group unresolved controls by pane, respecting filters and exceptions.
    /// Viewing a step never changes the report or records a completion flag.
    fn guided_steps(&self) -> Vec<String> {
        let needs = |id: &str| {
            self.results.iter().any(|r| {
                r.id == id
                    && r.exception != Exception::Active
                    && !r.management_source.is_external()
                    && (r.outcome.conceals_state()
                        || matches!(r.outcome, Outcome::Drift | Outcome::Review))
            })
        };
        let mut steps = Vec::new();
        match self.platform.as_str() {
            "macos" => {
                let settings = match self
                    .os_version
                    .as_deref()
                    .and_then(|s| s.split('.').next()?.parse::<u32>().ok())
                {
                    Some(0..=12) => "System Preferences > Security & Privacy > Privacy",
                    Some(_) => "System Settings > Privacy & Security",
                    None => "Search Mac settings",
                };
                let sharing: Vec<_> = [
                    ("macos.analytics.share-mac", "Share Mac Analytics"),
                    (
                        "macos.analytics.share-with-developers",
                        "Share with app developers",
                    ),
                    ("macos.siri.improvement", "Improve Siri & Dictation"),
                ]
                .into_iter()
                .filter_map(|(id, name)| needs(id).then_some(name))
                .collect();
                if !sharing.is_empty() {
                    steps.push(format!(
                        "{settings} > Analytics & Improvements. Turn off {} where available.",
                        sharing.join(", ")
                    ));
                }
                if needs("macos.advertising.personalized") {
                    steps.push(format!(
                        "{settings} > Apple Advertising. Turn off Personalized Ads where available."
                    ));
                }
                if needs("macos.storage.quicklook-cache") {
                    steps.push("Preview local thumbnails with 'privr clean --target macos.residue.quicklook --preview'. Previews can rebuild.".into());
                }
                if !steps.is_empty() {
                    steps.push("Reopen the panes to confirm. Leave managed options alone. These checks cannot verify your choices.".into());
                }
            }
            "linux" => {
                if needs("gnome.history.recent-files") {
                    steps.push("GNOME Settings > Privacy & Security > File History & Trash. Turn off File History.".into());
                }
                if needs("kde.user-feedback.global") {
                    steps.push("Plasma System Settings > User Feedback. Select no feedback. Review apps separately.".into());
                }
                if needs("ubuntu.insights.consent") {
                    steps.push("If Ubuntu Insights is present, decline optional reports for each source in Settings. A minimal opt-out report can still be sent.".into());
                }
            }
            _ => {}
        }
        steps
    }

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
            if result.id == catalog::EDGE_ID && result.observed.as_deref() == Some("user-choice") {
                tags.push("user choice");
            }
            if result.id == catalog::EDGE_ID && result.outcome == Outcome::Drift {
                tags.push("restart Edge after changes");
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
        if !focused {
            for step in self.guided_steps() {
                let _ = writeln!(out, "{}", ui.wrap_after(&format!("[ ] {step}"), 4));
            }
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
