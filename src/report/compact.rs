//! Short terminal summaries. The detailed view and JSON use the same observations.
use super::{Report, Ui, style, uncertainty_word};
use crate::catalog;
use crate::model::outcome::{ControlResult, Exception, Outcome, Remediation};
use crate::model::posture::FrictionTier;
use std::fmt::Write;

impl Report {
    /// Whether the default `privr plan` would offer to change this result.
    fn plan_offers(&self, result: &ControlResult, controls: &[catalog::Control]) -> bool {
        self.profile == "strict"
            && result.outcome == Outcome::Drift
            && result.remediation == Remediation::Automatic
            && result.exception != Exception::Active
            && controls.iter().any(|c| {
                c.spec.id == result.id
                    && crate::engine::recommend::is_control_recommended_for_workload(
                        &c.spec,
                        crate::model::posture::WorkloadPersona::General,
                        None,
                    )
            })
    }

    /// How many drifting settings the default `privr plan` would offer to change.
    pub(crate) fn planned_fixes(&self) -> usize {
        let controls = catalog::all();
        self.results
            .iter()
            .filter(|r| self.plan_offers(r, &controls))
            .count()
    }

    /// Group unresolved controls by pane, respecting filters and exceptions.
    /// Viewing a step never changes the report or records a completion flag.
    fn guided_steps(&self, controls: &[catalog::Control]) -> Vec<String> {
        let needs = |id: &str| {
            self.results.iter().any(|r| {
                r.id == id
                    && r.exception != Exception::Active
                    && !r.management_source.is_external()
                    // 'privr plan' already offers this one.
                    && !self.plan_offers(r, controls)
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
        // A managed device is warned about before any count. The unknown state
        // only limits what privr will change, so it follows the results.
        let management = self.management.render(ui);
        let unknown_management = self.management.state == super::ManagementState::Unknown;
        if let Some(warning) = management.as_ref().filter(|_| !unknown_management) {
            out.push_str(warning);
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
        let mut ordered: Vec<_> = self.results.iter().collect();
        ordered.sort_by_key(|r| super::action_rank(r.outcome));
        for result in ordered {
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
                    tags.push("report only");
                } else if let Some(c) = controls.iter().find(|c| c.spec.id == result.id) {
                    if c.spec.requires_elevation {
                        tags.push("admin");
                    }
                    if !focused && self.profile == "strict" && !self.plan_offers(result, &controls)
                    {
                        tags.push("optional");
                    }
                }
                // Impact matters only for a change privr could make.
                match result.friction {
                    _ if result.remediation != Remediation::Automatic => {}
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
            let first = review.iter().next().copied().unwrap_or_default();
            let line = format!(
                "Needs your own review: {}. Open one with 'privr check {first}'.",
                review.iter().copied().collect::<Vec<_>>().join(", ")
            );
            let _ = writeln!(out, "{}", ui.paint_lines(style::CAVEAT, &ui.wrap(&line, 0)));
        }
        if !focused {
            let steps = self.guided_steps(&controls);
            if !steps.is_empty() {
                let _ = writeln!(out, "Check these yourself:");
            }
            for step in steps {
                let _ = writeln!(out, "{}", ui.wrap_after(&format!("[ ] {step}"), 4));
            }
        }
        if s.drift > 0 {
            let _ = writeln!(
                out,
                "{}",
                ui.wrap("Drift means the setting differs from the profile.", 0)
            );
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
        if unknown_management && let Some(note) = management {
            out.push_str(&note);
        }
        if s.drift + s.review + s.concealed() > 0 {
            let mut hint = match self.planned_fixes() {
                0 => String::new(),
                1 => "privr can change 1 of these: 'privr plan' shows it first. ".to_owned(),
                n => format!("privr can change {n} of these: 'privr plan' shows them first. "),
            };
            hint.push_str(if focused {
                "See sources with 'privr explain <id>'; 'privr check --details' lists IDs."
            } else {
                "See evidence with 'privr check --details'."
            });
            let _ = writeln!(out, "{}", ui.paint_lines(style::MUTED, &ui.wrap(&hint, 0)));
        }
        out
    }
}
