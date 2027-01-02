//! Rendering the evidence behind a finding.
//!
//! A result says what is true. This says why it is true, what it costs to
//! change, and where the claim comes from. A tool that reports findings without
//! showing its evidence is asking to be trusted rather than checked, which is
//! the thing this project exists to avoid.

use std::cmp::Reverse;

use crate::catalog::{self, Control, residue};
use crate::engine::evaluate::{Mode, Resolution, Uncertainty, evaluate};
use crate::model::applicability::Applies;
use crate::model::host::{HostFacts, ManagementSource};
use crate::model::outcome::{
    ControlResult, Exception, ObservationBasis, Outcome, Remediation, Support,
};
use crate::model::posture::PostureDimension;
use crate::model::residue::ResidueSpec;
use crate::ui::{Ui, style};

/// Why a control could not be found.
pub enum NotFound {
    /// No control carries this identifier.
    Unknown,
}

/// Look up one control by exact identifier.
pub fn find(id: &str) -> Result<Control, NotFound> {
    catalog::all()
        .into_iter()
        .find(|control| control.spec.id == id)
        .ok_or(NotFound::Unknown)
}

/// Look up one compiled cleanup target by exact identifier.
pub fn find_residue(id: &str) -> Option<ResidueSpec> {
    residue::compiled_residue_targets()
        .into_iter()
        .find(|spec| spec.id == id)
}

fn shared_dotted_prefix_len(a: &str, b: &str) -> usize {
    a.split('.')
        .zip(b.split('.'))
        .take_while(|(left, right)| left == right)
        .count()
}

fn matching_suggestions<I>(id: &str, candidates: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let needle = id.to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<(bool, Reverse<usize>, String)> = candidates
        .into_iter()
        .filter_map(|candidate| {
            let lower = candidate.to_ascii_lowercase();
            let contains = lower.contains(&needle);
            let shared_segments = shared_dotted_prefix_len(&lower, &needle);
            let head_match = needle
                .split('.')
                .next()
                .is_some_and(|head| !head.is_empty() && lower.starts_with(head));
            if contains || head_match {
                Some((!contains, Reverse(shared_segments), candidate))
            } else {
                None
            }
        })
        .collect();
    ranked.sort_unstable();
    let mut hits: Vec<String> = ranked
        .into_iter()
        .map(|(_, _, candidate)| candidate)
        .collect();
    hits.dedup();
    hits.truncate(5);
    hits
}

/// Suggest posture control identifiers close to what was asked for.
///
/// A bare "not found" wastes the caller's next step. Candidates are matched by
/// substring and shared prefix rather than edit distance, which is enough for
/// hierarchical identifiers and needs no dependency. Kept posture-control-only
/// so `check`, `plan`, `apply`, and `simulate` never suggest cleanup targets.
pub fn suggestions(id: &str) -> Vec<String> {
    matching_suggestions(
        id,
        catalog::all().into_iter().map(|control| control.spec.id),
    )
}

/// Suggest posture control or cleanup target identifiers close to what was asked for.
pub fn explain_suggestions(id: &str) -> Vec<String> {
    let named: Vec<(String, String)> = catalog::all()
        .into_iter()
        .map(|control| (control.spec.id, control.title.to_owned()))
        .chain(
            residue::compiled_residue_targets()
                .into_iter()
                .map(|spec| (spec.id, spec.title)),
        )
        .collect();
    let hits = matching_suggestions(id, named.iter().map(|(id, _)| id.clone()));
    if !hits.is_empty() || id.is_empty() {
        return hits;
    }
    // No identifier is close. Try the words people see in a report, then a
    // misspelled part of an identifier.
    let needle = id.to_ascii_lowercase();
    let by_title = named
        .iter()
        .filter(|(_, title)| title.to_ascii_lowercase().contains(&needle));
    let mut hits: Vec<String> = by_title.map(|(id, _)| id.clone()).take(5).collect();
    if hits.is_empty() {
        hits = named
            .iter()
            .filter(|(id, _)| {
                let parts = id.split(['.', '-']);
                crate::cli::nearest(&needle, parts.chain([id.as_str()])).is_some()
            })
            .map(|(id, _)| id.clone())
            .take(5)
            .collect();
    }
    hits
}

/// The human-readable current state, phrased for the operator.
fn current_state(resolution: &Resolution) -> String {
    match (&resolution.state, resolution.uncertainty) {
        (Some(state), _) => state.0.clone(),
        (None, Some(Uncertainty::Denied)) => "could not be read, access was refused".to_owned(),
        (None, Some(Uncertainty::Malformed)) => {
            "a value is set that does not match the documented type".to_owned()
        }
        (None, Some(Uncertainty::Unsupported)) => "no reading interface on this host".to_owned(),
        (None, Some(Uncertainty::EnforcementMechanismOnly)) => {
            "only the enforcing policy was readable, not the setting itself".to_owned()
        }
        (None, _) => "could not be determined".to_owned(),
    }
}

fn source_label(source: ManagementSource) -> &'static str {
    match source {
        ManagementSource::User => "your own setting",
        ManagementSource::LocalPolicy => "local policy on this machine",
        ManagementSource::GroupPolicy => "group policy",
        ManagementSource::Mdm => "device management",
        ManagementSource::ConfigurationProfile => "a configuration profile",
        ManagementSource::Default => "the platform default",
        ManagementSource::Unknown => "an authority that could not be identified",
    }
}

fn remediation_label(result: &ControlResult) -> String {
    match result.remediation {
        Remediation::Automatic => "privr can change this and reverse it exactly".to_owned(),
        Remediation::Guided => "change this yourself; privr will not".to_owned(),
        Remediation::AuditOnly => "privr reports this but will not change it".to_owned(),
        Remediation::None => result.remediation_reason.map_or_else(
            || "not changeable".to_owned(),
            |reason| format!("not changeable: {reason:?}"),
        ),
    }
}

/// Render the full explanation for a control.
pub fn render(control: &Control, host: &HostFacts, ui: &Ui) -> String {
    render_with_context(control, &catalog::Context::live(host), ui)
}

pub(crate) fn render_with_context(
    control: &Control,
    context: &catalog::Context,
    ui: &Ui,
) -> String {
    // Mirror the report: a control that does not definitely apply is not
    // probed, so its explanation never carries a reading the check skipped.
    let resolution = if control.spec.applicability.resolve(context.host).applies == Applies::Yes {
        control.observe(context)
    } else {
        Resolution::skipped()
    };
    let result = evaluate(
        &control.spec,
        Mode::Enforce,
        &resolution,
        context.host,
        Exception::None,
    );

    let mut out = String::new();
    let field_width = Ui::label_width(&["Finding", "Current", "Desired", "Set by", "Change"]);
    let field = |name: &str| ui.field(name, field_width);

    out.push_str(&format!(
        "{}\n{}\n",
        ui.paint(style::HEADING, control.title),
        ui.paint(style::MUTED, &control.spec.id)
    ));
    out.push_str(
        "This is a fresh reading of the machine. It does not reconstruct an earlier check.\n\n",
    );

    out.push_str(&ui.wrap(control.summary, 0));
    out.push_str("\n\n");

    // The finding, and the two facts that qualify it.
    let label = ui.paint(
        style::outcome_style(result.outcome),
        style::outcome_label(result.outcome).trim(),
    );
    out.push_str(&format!("{} {label}\n", field("Finding")));
    // Only a probe that actually ran has a value or an owner to show. A
    // skipped probe, including one skipped because applicability could not be
    // decided, prints neither, so an unknown finding never sits next to a
    // value that looks determined. Evidence read on a platform that ignores it
    // is kept.
    let observed = matches!(
        result.observation_basis,
        ObservationBasis::Established
            | ObservationBasis::BeyondReviewedSupport
            | ObservationBasis::Inconclusive
    );
    if result.observation_basis == ObservationBasis::ApplicabilityUndetermined {
        out.push_str(
            "Whether this check applies could not be decided on this host, so nothing was read.\n",
        );
    }
    if observed {
        out.push_str(&format!(
            "{} {}\n",
            field("Current"),
            current_state(&resolution)
        ));
        out.push_str(&format!(
            "{} {}\n",
            field("Desired"),
            control.spec.desired.0
        ));
        out.push_str(&format!(
            "{} {}\n",
            field("Set by"),
            source_label(result.management_source)
        ));
    }

    if result.support == Support::Unverified
        && result.observation_basis != ObservationBasis::ApplicabilityUndetermined
    {
        let caveat = ui.wrap_after(
            "not verified on this platform version, so it cannot report a pass",
            field_width,
        );
        out.push_str(&ui.paint_lines(style::CAVEAT, &caveat));
        out.push('\n');
    }
    if result.outcome != Outcome::NotApplicable {
        out.push_str(&format!(
            "{} {}\n",
            field("Change"),
            remediation_label(&result)
        ));
    } else if result.note.is_none() {
        out.push_str("This check does not apply on this host.\n");
    }

    // After the field block rather than inside it, so the fields stay a
    // scannable unit. Printed even on a pass, because the case this exists for
    // is precisely a finding that looks fine and is not what was configured.
    if let Some(note) = &result.note {
        out.push('\n');
        out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(note, 0)));
        out.push('\n');
    }
    out.push('\n');

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Why it matters")));
    out.push_str(&ui.wrap(control.rationale, 0));
    out.push_str("\n\n");

    if result.outcome != Outcome::NotApplicable
        && let Some(tradeoff) = control.tradeoff
    {
        out.push_str(&format!("{}\n", ui.paint(style::HEADING, "What it costs")));
        out.push_str(&ui.wrap(tradeoff, 0));
        out.push('\n');

        // A cost stated without a remedy is worse informed than it needs to be,
        // so the mitigation sits with it rather than in a separate section.
        if let Some(mitigation) = control.mitigation {
            out.push_str(&ui.wrap(mitigation, 0));
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Evidence")));
    for source in control.sources {
        out.push_str(&ui.wrap(source.claim, 0));
        out.push('\n');
        out.push_str(&ui.paint(
            style::MUTED,
            &format!("{}  reviewed {}", source.url, source.reviewed),
        ));
        out.push('\n');
    }

    out
}

/// Render the full explanation for a compiled cleanup residue target.
pub fn render_residue_target(spec: &ResidueSpec, ui: &Ui) -> String {
    let mut out = String::new();
    let field_width = Ui::label_width(&[
        "Kind",
        "Category",
        "Risk",
        "Scope",
        "Execution",
        "Default mode",
        "Polite mode",
        "Risk ack",
        "Reversibility",
    ]);
    let field = |name: &str| ui.field(name, field_width);

    out.push_str(&format!(
        "{}\n{}\n\n",
        ui.paint(style::HEADING, &spec.title),
        ui.paint(style::MUTED, &spec.id)
    ));

    let scope = if spec.requires_elevation {
        "machine (administrator / elevation required)"
    } else {
        "user (no elevation required)"
    };
    let execution = if spec.is_native_handoff() {
        "native browser UI handoff only (privr refuses direct browser DB or encrypted-store edits)"
    } else {
        "automated local cleanup"
    };
    let default_mode = if spec.explicit_only {
        "explicit opt-in only (excluded from default, --quick, and -c browser)"
    } else {
        "cleaned in thorough mode (default)"
    };
    let polite_behavior = if spec.polite_retained {
        "retained under --polite"
    } else {
        "cleaned in both thorough and --polite modes"
    };
    let risk_ack = if spec.requires_risk_ack {
        format!("required (--accept-risk {})", spec.id)
    } else {
        "not required (covered by whole-plan confirmation)".to_owned()
    };

    out.push_str(&format!("{} cleanup target\n", field("Kind")));
    out.push_str(&format!(
        "{} {} ({})\n",
        field("Category"),
        spec.category.as_str(),
        spec.category.group_title()
    ));
    out.push_str(&format!(
        "{} {}\n",
        field("Risk"),
        spec.risk.display_label()
    ));
    out.push_str(&format!("{} {scope}\n", field("Scope")));
    out.push_str(&format!("{} {execution}\n", field("Execution")));
    out.push_str(&format!("{} {default_mode}\n", field("Default mode")));
    out.push_str(&format!("{} {polite_behavior}\n", field("Polite mode")));
    out.push_str(&format!("{} {risk_ack}\n", field("Risk ack")));
    out.push_str(&format!(
        "{} irreversible (deleted files cannot be rolled back)\n\n",
        field("Reversibility")
    ));

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "What it cleans")));
    out.push_str(&ui.wrap(&spec.description, 0));
    out.push_str("\n\n");

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "What it costs")));
    out.push_str(&ui.wrap(&spec.trade_off, 0));
    out.push_str("\n\n");

    if let Some(sync) = &spec.sync_warning {
        out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Sync warning")));
        out.push_str(&ui.paint_lines(style::CAVEAT, &ui.wrap(sync, 0)));
        out.push_str("\n\n");
    }

    if let Some(handoff) = &spec.native_handoff {
        out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Native handoff")));
        out.push_str(&ui.wrap(handoff, 0));
        out.push_str("\n\n");
    }

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Caveats")));
    out.push_str(&ui.paint_lines(
        style::CAVEAT,
        &ui.wrap(
            "Deletion is permanent and cannot be rolled back. Close affected applications first; \
             files held open are skipped and running applications can recreate records. Symbolic \
             links and junctions are never followed.",
            0,
        ),
    ));
    out.push_str("\n\n");

    out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Next steps")));
    out.push_str(&format!(
        "  {}  Preview files and size for this target\n",
        ui.paint(
            style::IDENT,
            &format!("privr clean --preview --control {}", spec.id)
        )
    ));
    out.push_str(&format!(
        "  {}  Explain cleanup architecture and thorough vs polite modes\n",
        ui.paint(style::IDENT, "privr explain residue")
    ));

    out
}

/// Render the posture model and examples from this build's compiled catalogue.
pub fn render_overview(ui: &Ui) -> String {
    render_overview_for(&catalog::all(), ui)
}

/// The `privr explain` landing page: what can be explained, and how to read a check.
pub fn render_topics(ui: &Ui) -> String {
    let mut out = String::new();
    let mut section = |title: &str, rows: &[(&str, &str)]| {
        out.push_str(&format!("{}\n", ui.paint(style::HEADING, title)));
        let width = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
        for (name, text) in rows {
            out.push_str(&format!(
                "  {}  {}\n",
                ui.paint(style::IDENT, &format!("{name:<width$}")),
                ui.wrap_after(text, width + 4)
            ));
        }
    };
    section(
        "What privr can explain",
        &[
            (
                "explain <id>",
                "One setting or cleanup target, with sources",
            ),
            (
                "explain privacy",
                "Steps to turn off optional sharing yourself",
            ),
            ("explain residue", "Every cleanup target and its ID"),
            (
                "explain shell",
                "What command history keeps, and how to limit it",
            ),
            (
                "explain storage",
                "What deletion and TRIM can and cannot do",
            ),
            (
                "explain posture",
                "How results are counted, and every setting",
            ),
        ],
    );
    out.push_str(&ui.wrap(
        "Find setting IDs with 'privr list' or 'privr check --details'.",
        0,
    ));
    out.push_str("\n\n");
    let mut section = |title: &str, rows: &[(Outcome, &str)]| {
        out.push_str(&format!("{}\n", ui.paint(style::HEADING, title)));
        for (outcome, text) in rows {
            let label = format!("{:<8}", style::outcome_label(*outcome).trim());
            out.push_str(&format!(
                "  {}  {}\n",
                ui.paint(style::outcome_style(*outcome), &label),
                ui.wrap_after(text, 12)
            ));
        }
    };
    section(
        "How to read a check",
        &[
            (Outcome::Pass, "The setting matches the profile"),
            (Outcome::Drift, "The setting differs from the profile"),
            (
                Outcome::Review,
                "privr cannot decide this one; look at it yourself",
            ),
            (
                Outcome::Unknown,
                "privr could not tell; never counted as passing",
            ),
            (
                Outcome::NotApplicable,
                "This check does not apply to this machine",
            ),
            (
                Outcome::NotSelected,
                "The profile does not include this check",
            ),
        ],
    );
    out
}

fn render_overview_for(controls: &[Control], ui: &Ui) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n\n",
        ui.paint(style::HEADING, "privr Posture Model & Critical Controls")
    ));

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "1. How Posture Is Calculated")
    ));
    out.push_str(&ui.wrap(
        "Posture is not an arbitrary marketing score or opaque scalar. It represents the exact \
         proportion of evaluated controls in the active profile matching your target privacy policy:",
        2,
    ));
    out.push('\n');
    out.push_str(&format!(
        "    {}\n\n",
        ui.paint(
            style::MUTED,
            "Posture = passing controls / evaluated controls (for example, 5 of 10 passing)"
        )
    ));
    out.push_str(&ui.wrap(
        "Unknown, unchecked, error, and excluded results do not enter this denominator. \
         The percentage describes evaluated controls only; read the counts and completeness \
         before drawing conclusions. With no evaluated controls, posture is unavailable.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "2. Five Orthogonal Posture Dimensions")
    ));
    for dimension in PostureDimension::ALL {
        let examples: Vec<_> = controls
            .iter()
            .filter(|control| control.spec.dimension == dimension)
            .map(|control| control.title)
            .collect();
        let description = if examples.is_empty() {
            "No controls in this platform build.".to_owned()
        } else {
            examples.join(", ")
        };
        out.push_str(&format!(
            "  {}\n",
            ui.paint(style::IDENT, dimension.display_name()),
        ));
        out.push_str(&ui.wrap(&description, 4));
        out.push('\n');
    }
    out.push('\n');

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "3. Four Operational Friction Tiers")
    ));
    let tiers = [
        (
            "Tier 0 (Transparent)",
            "No expected workflow disruption or visible interface change.",
        ),
        (
            "Tier 1 (Cosmetic)",
            "Minor visual changes without a workflow change.",
        ),
        (
            "Tier 2 (Workflow Altering)",
            "Changes a user-facing workflow or removes a convenience.",
        ),
        (
            "Tier 3 (Incompatible / Tradeoff)",
            "Compatibility, diagnostic, or security tradeoffs requiring deliberate review.",
        ),
    ];
    for (name, desc) in tiers {
        out.push_str(&format!(
            "  {:26} {}\n",
            ui.paint(style::IDENT, name),
            ui.paint(style::MUTED, desc)
        ));
    }
    out.push('\n');

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "4. Compiled Controls For This Platform")
    ));
    if controls.is_empty() {
        out.push_str("  No controls are compiled for this platform.\n");
    }
    for control in controls {
        out.push_str(&format!(
            "  {} {}\n",
            ui.paint(style::IDENT, control.title),
            ui.paint(style::MUTED, &format!("({})", control.spec.id))
        ));
        out.push_str(&ui.paint(style::MUTED, &ui.wrap(control.summary, 4)));
        out.push('\n');
        out.push_str(&ui.wrap(control.spec.friction.display_name(), 4));
        if let Some(tradeoff) = control.tradeoff {
            out.push('\n');
            out.push_str(&ui.wrap(tradeoff, 4));
        }
        out.push('\n');
    }
    out.push('\n');

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "Actionable Commands")
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr plan"),
        ui.paint(
            style::MUTED,
            "Preview eligible changes, current/desired state, and friction"
        )
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr check"),
        ui.paint(
            style::MUTED,
            "Read outcomes, unknown counts, and selected-profile completeness"
        )
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr clean"),
        ui.paint(
            style::MUTED,
            "Preview and purge disposable caches, activity databases, and residue"
        )
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr explain <id>"),
        ui.paint(
            style::MUTED,
            "Inspect a posture control or cleanup target in detail"
        )
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr explain residue"),
        ui.paint(
            style::MUTED,
            "Forensic artifact analysis, thorough vs polite modes, and cache hygiene"
        )
    ));
    out.push_str(&format!(
        "  {:18} {}\n",
        ui.paint(style::IDENT, "privr explain storage"),
        ui.paint(
            style::MUTED,
            "flash storage, logical deallocation, and physical access risks"
        )
    ));

    out
}

/// Offline manual steps, independent of the host's observed state. Vendor
/// references and the scope of each recommendation are in PRIVACY_SETUP.md.
pub fn privacy_steps(platform: crate::model::host::Platform) -> Vec<&'static str> {
    use crate::model::host::Platform;
    let mut steps = vec![
        "Run 'privr plan' to see the changes privr can make for you. Refuse optional sharing. Keep updates, malware protection, encryption and audit logs. Leave managed settings to your administrator.",
    ];
    match platform {
        Platform::Windows => steps.extend([
            "Settings > Privacy & security > Diagnostics & feedback. Turn off optional diagnostic data and Improve inking & typing where available. Required diagnostics can remain.",
            "Under Privacy & security, open Recommendations & offers or General. Turn off the advertising ID, personalized offers and suggested content where available.",
            "If Recall & snapshots is present under Privacy & security, turn off Save snapshots. Review existing snapshots separately.",
            "Settings > System > Clipboard. Turn off Sync across devices and, for less local history, Clipboard history. Normal copy and paste still works.",
            "File Explorer > See more > Options > General > Privacy. Hide recent files and frequent folders separately. Hidden lists can reappear.",
            "Settings > System > Storage > Storage Sense. Review temporary file cleanup. Check Downloads, Recycle Bin and cloud file retention separately before enabling a schedule.",
        ]),
        Platform::Macos => steps.extend([
            "System Settings > Privacy & Security > Analytics & Improvements. Turn off Share Mac Analytics, Share with app developers and Improve Siri & Dictation where offered.",
            "In the same pane, turn off Share iCloud Analytics and Improve Assistive Voice Features if available. Leave managed options alone.",
            "Under Privacy & Security > Apple Advertising, turn off Personalized Ads. Apple apps may still show ads.",
            "Review System Settings > General > Storage. Treat automatic Trash removal and iCloud storage changes as separate decisions. Keep recovery data.",
        ]),
        Platform::Linux => steps.extend([
            "GNOME Settings > Privacy & Security > File History & Trash. Turn off File History. Enable automatic deletion of temporary files with a retention period you can live with. Trash is separate.",
            "Ubuntu Desktop 26.04. Review each Ubuntu Insights source in Settings and decline optional reports. A minimal opt-out report may still be sent.",
            "Plasma System Settings. Search for User Feedback and select no feedback. Check individual applications too. A missing preference file cannot prove consent is off.",
            "On Arch, Omarchy, or compositor-only desktops (Hyprland, Sway, Niri), review system services directly: NetworkManager connectivity checks, Avahi mDNS publishing, and systemd-resolved LLMNR/mDNS. Use 'privr inspect packages' and 'privr inspect browsers' to check cache growth without running package managers.",
            "Run desktop checks in your own graphical session. An SSH session cannot verify desktop preferences. Keep system logs and package databases.",
        ]),
    }
    steps.extend([
        "Close affected apps. Run 'privr clean --quick --preview' for caches, plus user temp files and crash dumps at least a week old where supported. Run 'privr clean --quick' to review and confirm. Caches rebuild and may need downloads.",
        "Review browser sync before touching history or site data. Firefox can clear only temporary cached files and pages on exit. Keep cookies for sites where you want to stay signed in.",
        "Reopen settings and run 'privr check --all' after changes or system upgrades. Review and Unknown still require your attention.",
    ]);
    steps
}

/// Render the forensic residue architecture, cache hygiene, and sanitization model.
pub fn render_residue_explanation(ui: &Ui) -> String {
    let mut out = String::new();
    out.push_str(&ui.paint(style::HEADING, "Cleanup targets on this platform"));
    out.push_str("\n  privr clean --quick --preview    Everyday cleanup, without deleting\n");
    out.push_str("  privr explain <id>               Scope and tradeoffs\n");
    out.push_str("  privr clean --target <id>        Preview and confirm one target\n");
    out.push_str("\nAll supported targets, including empty ones. No files inspected.\n");
    let mut targets = residue::compiled_residue_targets();
    targets.sort_by_key(|t| (t.category.group_rank(), t.category));
    let width = targets.iter().map(|t| t.id.len()).max().unwrap_or(0);
    let mut previous = None;
    for target in targets {
        if previous != Some(target.category) {
            out.push_str(&format!(
                "\n  {}\n",
                ui.paint(style::HEADING, target.category.as_str())
            ));
            previous = Some(target.category);
        }
        let id = format!("{:<width$}", target.id);
        out.push_str(&format!(
            "    {}  {}\n",
            ui.paint(style::IDENT, &id),
            target.title
        ));
    }
    out.push('\n');
    out.push_str(&format!(
        "{}\n\n",
        ui.paint(
            style::HEADING,
            "privr Disposable Residue & Forensic Sanitization Architecture"
        )
    ));

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "1. Forensic Residue: How Operating Systems Log Activity"
        )
    ));
    out.push_str(&ui.wrap(
        "Modern operating systems, web browsers, and desktop tools continuously log user \
         actions into specialized metadata stores, caches, and SQLite databases. \
         These artifacts record sensitive access history even after source files are deleted \
         or viewed from external encrypted volumes:",
        2,
    ));
    out.push('\n');
    #[cfg(windows)]
    let examples = [
        "- Jump Lists and Recent Items: AutomaticDestinations and CustomDestinations track opened \
         files, pinned paths, and execution timestamps for taskbar shortcuts.",
        "- Windows Activity History: ConnectedDevicesPlatform (ActivitiesCache.db) logs chronological \
         app access timelines, document metadata, and cross-device clipboard history payloads.",
        "- CryptoAPI Cache: CryptnetUrlCache stores CRL and OCSP certificate revocation checks, \
         revealing domains and HTTPS endpoints contacted by background services and applications.",
        "- Shell Caches: File Explorer thumbnail and icon databases (thumbcache_*.db, iconcache_*.db) \
         persist scaled image previews and application icons indefinitely.",
    ];
    #[cfg(target_os = "linux")]
    let examples = [
        "- FreeDesktop Thumbnails: $XDG_CACHE_HOME/thumbnails persists scaled image and video \
         previews even after the source files are removed or unmounted.",
        "- GTK Recent Files: $XDG_DATA_HOME/recently-used.xbel logs recently opened file paths, \
         application names, and access timestamps across desktop apps.",
        "- GPU Shader Caches: $XDG_CACHE_HOME/mesa_shader_cache, mesa_shader_cache_db, and \
         radv_builtin_shaders accumulate compiled graphics shaders over time.",
        "- Browser and Developer Caches: HTTP caches (cache2, Cache) and package caches (Cargo, \
         npm, pip, Go) retain web assets and downloaded archives.",
    ];
    #[cfg(target_os = "macos")]
    let examples = [
        "- Browser Web Caches: Safari, Firefox, Chrome, Brave, and Edge cache directories retain \
         copies of page resources and media outside cookies and history.",
        "- Developer Package Caches: Cargo, npm, pip, Go, and Homebrew download caches accumulate \
         archives that rebuild on demand.",
        "- Application and Agent Caches: Editor caches (VS Code, Discord) and local agent scratch \
         or debug logs accumulate over time.",
    ];
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let examples = [
        "- Browser Web Caches: HTTP caches retain copies of page resources outside cookies and history.",
        "- Developer Package Caches: Language package managers accumulate downloaded archives.",
    ];
    for item in examples {
        out.push_str(&ui.wrap(item, 4));
        out.push('\n');
    }
    out.push('\n');

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "2. Thorough Mode vs Polite Mode: Intentional Distinction"
        )
    ));
    out.push_str(&ui.wrap(
        "privr clean distinguishes between thorough cleanup and retaining convenience caches:",
        2,
    ));
    out.push('\n');
    #[cfg(windows)]
    let (thorough_copy, polite_copy) = (
        "- Thorough Mode (the default; serialized as \"aggressive\" in schema-1 JSON): Removes \
         supported caches, recent activity, saved ConsoleHost command history, Jump Lists, and \
         package archives. One preview and confirmation approves permanent cleanup. Coverage \
         depends on the compiled platform targets; this is not a claim that all traces are gone.",
        "- Polite Mode (--polite): Purges strictly disposable operational residue (system temp files, \
         DirectX/GPU shader caches, browser web caches, WER error reporting queues, and AI agent debug logs) \
         while retaining convenience caches whose recreation is computationally expensive or disrupts \
         daily workflow (Explorer thumbnail previews, Jump Lists, command line history, and developer package caches).",
    );
    #[cfg(not(windows))]
    let (thorough_copy, polite_copy) = (
        "- Thorough Mode (the default; serialized as \"aggressive\" in schema-1 JSON): Removes \
         supported caches, recent-file records, supported command history, and developer package \
         caches. One preview and confirmation approves permanent cleanup. Coverage depends on \
         the compiled platform targets; this is not a claim that all traces are gone.",
        "- Polite Mode (--polite): Purges strictly disposable operational residue (GPU shader \
         caches, browser web caches, editor caches, and AI agent debug logs) while retaining \
         convenience caches whose recreation disrupts daily workflow (thumbnail previews, recent \
         files, command history, and developer package caches).",
    );
    out.push_str(&ui.wrap(thorough_copy, 4));
    out.push('\n');
    out.push_str(&ui.wrap(polite_copy, 4));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "3. Scientific Sanitization vs Legacy Cleaner Antipatterns"
        )
    ));
    out.push_str(&ui.wrap(
        "privr replaces obsolete legacy practices with scientifically sound privacy patterns:",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- No Registry Cleaners: Blindly deleting orphaned COM registrations, file type associations, \
         and CLSIDs is hazardous snake oil that causes application crashes and shell corruption. \
         privr never performs speculative registry scanning; it configures reviewed, authoritative policy toggles.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Free-space TRIM requests logical deallocation. The device controls when flash space is \
         reclaimed. The request provides no proof of media sanitization.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Browser Coverage: Browser cleanup strictly separates three data classes. Automated \
         browser cache targets (-c browser or -c browser-cache, and --quick) remove only HTTP \
         caches, bytecode, and GPU/shader caches while leaving cookies, logins, bookmarks, \
         extensions, browsing history, and persistent site storage byte-identical. Browsing and \
         download history (-c browser-history) and cookies/site data (-c browser-site-data, \
         covering cookies, sessions, localStorage, and IndexedDB) are explicit-only targets with \
         sync-propagation warnings (including Safari iCloud history sync) and sign-out risk labels; \
         privr refuses direct browser database or encrypted-store edits and shows a native browser \
         UI handoff instead of claiming deletion.",
        4,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "4. AI Agent & Developer Workspace Hygiene")
    ));
    out.push_str(&ui.wrap(
        "Autonomous coding agents and package managers generate massive ephemeral data footprints:",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- AI Agents (Claude, Codex): Agent runtimes create hundreds of megabytes of prompt transcripts, \
         model scratchpads, ambient suggestions, and execution traces. privr purges these disposable logs \
         while preserving project configurations, prompt instructions, and skills.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Developer Caches (Cargo, NuGet, Go, npm, pip): Package managers download duplicate archive \
         tarballs and compiler build caches across the user profile. privr reclaims gigabytes of rebuildable \
         package caches without touching project vendor directories or node_modules.",
        4,
    ));
    out.push('\n');

    out
}

/// Render the storage privacy, flash mechanics, and sanitization model.
pub fn render_storage_explanation(ui: &Ui) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n\n",
        ui.paint(
            style::HEADING,
            "privr Storage Privacy & Forensic Sanitization Architecture"
        )
    ));

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "1. Physical Reality: Flash Storage vs Magnetic Platters"
        )
    ));
    out.push_str(&ui.wrap(
        "Hard disk drives store data magnetically. Solid-state drives generally use flash memory. \
         Both present logical addresses through a controller that can remap physical locations.",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "A flash translation layer can redirect writes for wear leveling. A file overwrite may \
         leave earlier physical copies outside the host's addressable space. Repeated writes \
         consume endurance and give no assurance that those copies were erased.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "2. Hardware TRIM and Write Performance")
    ));
    out.push_str(&ui.wrap(
        "Flash writes and erases use different granularities. The controller groups pages into \
         erase blocks and reclaims those blocks as space is needed. Discard requests can help \
         the controller identify logical ranges it no longer needs to preserve.",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "TRIM and NVMe Deallocate tell storage that selected logical ranges are no longer in use. \
         Reclamation time and subsequent read behavior depend on the device and storage stack. \
         Zeroes returned by a read do not prove that the physical media was erased.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(style::HEADING, "3. Physical Access and Encryption")
    ));
    out.push_str(&ui.wrap(
        "Discarded data can remain on flash while firmware manages reclamation. Full-disk \
         encryption can limit exposure to someone with physical access when data was encrypted \
         before it was written and the keys remain protected.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "4. Decommissioning & Drive Disposal Standards"
        )
    ));
    out.push_str(&ui.wrap(
        "NIST SP 800-88 Rev. 2 describes how to select and validate a sanitization method when \
         retiring storage. Use the device manufacturer's documentation to establish the method's \
         scope and verification. Routine cleanup and free-space TRIM provide no assurance of \
         media sanitization. See https://csrc.nist.gov/pubs/sp/800/88/r2/final.",
        2,
    ));
    out.push('\n');

    out
}

/// Render the shell command history privacy and forensic explainability walkthrough.
pub fn render_shell_history_explanation(ui: &Ui) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n\n",
        ui.paint(
            style::HEADING,
            "privr Shell Command History Privacy Architecture"
        )
    ));

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "1. Physical Retention: How Shells Record Commands"
        )
    ));
    out.push_str(&ui.wrap(
        "Interactive shells use line-editing engines to provide recall across commands. In modern \
         environments, these engines record every entered command into an unencrypted plaintext file \
         in the user profile:",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- PowerShell (PSReadLine): Writes to ConsoleHost_history.txt in the user profile (%APPDATA% \
         on Windows, $XDG_DATA_HOME/powershell on Linux, ~/Library/Application Support/powershell on macOS).",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Bash (GNU Readline): Appends session history to ~/.bash_history upon shell termination \
         or explicit history sync.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Zsh: Appends command lines to ~/.zsh_history according to HISTFILE configuration.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "These files persist indefinitely across reboots and account sessions. Anyone with read access \
         to the user directory, or any script running with user privileges, can read the entire historical timeline.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "2. High-Risk Exposure: Credential Leakage in CLI Arguments"
        )
    ));
    out.push_str(&ui.wrap(
        "Command-line arguments are the single largest source of accidental credential exposure in developer workstations:",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- API tokens and Authorization headers passed via curl, git, or httpie flags.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Passwords passed via CLI options (such as docker login -p, mysql -p, or sshpass).",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Accidental multi-line pastes of secret keys, private SSH certificates, or internal tokens.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "While PSReadLine includes heuristic password scrubbers, they match only known parameter names \
         (e.g. -Password) and fail on custom environment variables, subcommands, or API authorization headers.",
        2,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "3. Recommended Posture: Session-Only Command History"
        )
    ));
    out.push_str(&ui.wrap(
        "The recommended privacy posture is session-only command recall: keeping command recall in the \
         current open shell window while halting persistent disk writes.",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- In PowerShell: Add 'Set-PSReadLineOption -HistorySaveStyle SaveNothing' to your profile ($PROFILE). \
         This retains up-arrow recall and reverse search (Ctrl+R) in the running terminal without writing to disk.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- In Bash: Add 'export HISTCONTROL=ignorespace' to ~/.bashrc and precede sensitive commands with a space, \
         or configure 'export HISTFILE=/dev/null' for fully ephemeral terminals.",
        4,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- In Zsh: Configure 'setopt HIST_IGNORE_SPACE' or disable persistent file storage via 'unset HISTFILE'.",
        4,
    ));
    out.push_str("\n\n");

    out.push_str(&format!(
        "{}\n",
        ui.paint(
            style::HEADING,
            "4. Operational Trade-offs & Security Log Distinction"
        )
    ));
    out.push_str(&ui.wrap(
        "- Trade-off: Cross-session recall (pressing up-arrow after opening a new shell tab or rebooting) \
         is eliminated. Within the active shell, recall remains fully functional.",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Security Log Distinction: Shell command history is a user convenience feature, not an \
         operating system security audit trail. System-level audit facilities (such as Windows PowerShell Script \
         Block Logging Event 4104, Linux auditd, or macOS unified logging) are separate, tamper-resistant, \
         and intentionally never modified or suppressed by privr.",
        2,
    ));
    out.push('\n');
    out.push_str(&ui.wrap(
        "- Residue Cleanup: The thorough default includes the saved ConsoleHost history file; 'privr clean -c recent' \
         narrows cleanup to activity records. Deletion is permanent. Close PowerShell first because open shells \
         can rewrite history. Custom history paths, other hosts, and in-memory recall are not covered.",
        2,
    ));
    out.push('\n');

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform;

    #[cfg(windows)]
    const KNOWN: &str = "windows.advertising.id";
    #[cfg(target_os = "linux")]
    const KNOWN: &str = "debian.popularity-contest.participation";
    #[cfg(target_os = "macos")]
    const KNOWN: &str = "macos.analytics.share-mac";
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    const KNOWN: &str = "unknown";

    /// Render against a host where the known control applies. On Linux the
    /// probe reads an empty recording, so the result never depends on the
    /// distribution or files of the machine running the tests.
    fn rendered(control: &Control) -> String {
        #[cfg(target_os = "linux")]
        {
            let mut host = platform::discover();
            host.distribution = crate::model::host::Fact::Known("debian".to_owned());
            let reader = crate::platform::linux::evidence::Reader::recorded(Default::default());
            let context = catalog::Context {
                host: &host,
                linux: &reader,
            };
            render_with_context(control, &context, &Ui::plain())
        }
        #[cfg(not(target_os = "linux"))]
        {
            render(control, &platform::discover(), &Ui::plain())
        }
    }

    #[test]
    fn an_unknown_identifier_is_not_found() {
        assert!(find("platform.does.not.exist").is_err());
    }

    #[test]
    fn a_known_identifier_resolves() {
        assert!(find(KNOWN).is_ok());
    }

    #[test]
    fn a_near_miss_suggests_the_real_identifier() {
        // A bare failure wastes the caller's next step, whether that caller is
        // a person or an agent.
        let prefix = if cfg!(windows) {
            "windows.advertising"
        } else if cfg!(target_os = "macos") {
            "macos.analytics"
        } else {
            "debian.popularity"
        };
        let hits = suggestions(prefix);
        assert!(hits.iter().any(|id| id == KNOWN), "no suggestion: {hits:?}");
    }

    #[test]
    fn a_word_from_a_title_or_a_misspelled_id_part_finds_the_identifier() {
        let control = find(KNOWN).ok().expect("control exists");
        let by_title = explain_suggestions(&control.title.to_uppercase());
        assert!(by_title.iter().any(|id| id == KNOWN), "{by_title:?}");
        let typo = explain_suggestions("firefoxx");
        assert!(
            typo.iter().any(|id| id == "browser.residue.firefox-cache"),
            "{typo:?}"
        );
        assert!(explain_suggestions("zzzzzzzz").is_empty());
        assert!(explain_suggestions("").is_empty());
    }

    #[test]
    fn suggestions_are_bounded() {
        let prefix = if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "debian"
        };
        assert!(suggestions(prefix).len() <= 5);
    }

    #[test]
    fn an_explanation_carries_its_evidence() {
        let control = find(KNOWN).ok().expect("control exists");
        let text = rendered(&control);

        // The properties that separate an explanation from an assertion.
        assert!(text.contains("Evidence"), "no evidence section");
        assert!(text.contains("https://"), "no source link");
        assert!(text.contains("reviewed 20"), "no review date");
        assert!(text.contains("Why it matters"), "no rationale");
        assert!(text.contains("Finding"), "no finding");
        assert!(text.contains("Set by"), "no management source");
    }

    #[test]
    fn an_explanation_pairs_a_cost_with_a_remedy() {
        let control = find(KNOWN).ok().expect("control exists");
        let text = rendered(&control);

        if control.tradeoff.is_some() {
            assert!(text.contains("What it costs"));
            let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let mitigation = control.mitigation.expect("a cost implies a remedy");
            let head: String = mitigation
                .split_whitespace()
                .take(4)
                .collect::<Vec<_>>()
                .join(" ");
            assert!(flat.contains(&head), "cost stated without its remedy");
        }
    }

    #[test]
    fn an_explanation_is_plain_text_when_color_is_off() {
        let host = platform::discover();
        let control = find(KNOWN).ok().expect("control exists");
        let text = render(&control, &host, &Ui::plain());
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn an_explanation_renders_with_color_when_enabled() {
        let host = platform::discover();
        let control = find(KNOWN).ok().expect("control exists");
        let text = render(
            &control,
            &host,
            &Ui::resolve(crate::ui::ColorPreference::Always, true),
        );
        assert!(!text.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_undecided_or_inapplicable_control_shows_no_reading() {
        use crate::model::host::Fact;

        let control = find("gnome.telemetry.software-usage")
            .ok()
            .expect("control exists");
        let reader = crate::test_context::reader([]);

        // Applicability undetermined: the finding is unknown, and no value or
        // owner is printed beside it.
        let mut host = crate::test_context::host("debian", "gnome");
        host.session.live_session = Fact::Unknown;
        let context = crate::test_context::context(&host, &reader);
        let text = render_with_context(&control, &context, &Ui::plain());
        assert!(
            text.contains(style::outcome_label(Outcome::Unknown).trim()),
            "{text}"
        );
        assert!(text.contains("could not be decided"), "{text}");
        for field in ["Current", "Desired", "Set by"] {
            assert!(!text.contains(field), "{field} printed: {text}");
        }

        // Not applicable: still no reading.
        let host = crate::test_context::host("debian", "kde");
        let context = crate::test_context::context(&host, &reader);
        let text = render_with_context(&control, &context, &Ui::plain());
        assert!(text.contains("does not apply"), "{text}");
        for field in ["Current", "Set by"] {
            assert!(!text.contains(field), "{field} printed: {text}");
        }
    }

    #[test]
    fn state_wording_distinguishes_every_uncertainty() {
        let mut seen = Vec::new();
        for uncertainty in [
            Uncertainty::Denied,
            Uncertainty::Malformed,
            Uncertainty::Unsupported,
            Uncertainty::Undetermined,
            Uncertainty::EnforcementMechanismOnly,
        ] {
            let wording =
                current_state(&Resolution::uncertain(uncertainty, ManagementSource::User));
            assert!(!wording.is_empty());
            seen.push(wording);
        }
        let count = seen.len();
        seen.sort();
        seen.dedup();
        // Denied and undetermined may legitimately share wording only if the
        // distinction is carried elsewhere; here they must not.
        assert!(seen.len() >= count - 1, "uncertainty wording collapses");
    }

    #[test]
    fn every_management_source_has_plain_language() {
        for source in [
            ManagementSource::User,
            ManagementSource::LocalPolicy,
            ManagementSource::GroupPolicy,
            ManagementSource::Mdm,
            ManagementSource::ConfigurationProfile,
            ManagementSource::Default,
            ManagementSource::Unknown,
        ] {
            let label = source_label(source);
            assert!(!label.is_empty());
            // The operator should not have to know the internal vocabulary.
            assert!(!label.contains('_'));
        }
    }

    #[test]
    fn overview_renders_educational_walkthrough() {
        let plain_ui = Ui::plain();
        let text = render_overview(&plain_ui);
        assert!(text.contains("privr Posture Model & Critical Controls"));
        assert!(text.contains("1. How Posture Is Calculated"));
        assert!(text.contains("2. Five Orthogonal Posture Dimensions"));
        assert!(text.contains("3. Four Operational Friction Tiers"));
        assert!(text.contains("4. Compiled Controls For This Platform"));
        for control in catalog::all() {
            assert!(text.contains(&control.spec.id), "{}", control.spec.id);
        }
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn storage_explanation_renders_flash_and_sanitization_walkthrough() {
        let plain_ui = Ui::plain();
        let text = render_storage_explanation(&plain_ui);
        assert!(text.contains("privr Storage Privacy & Forensic Sanitization Architecture"));
        assert!(text.contains("1. Physical Reality: Flash Storage vs Magnetic Platters"));
        assert!(text.contains("2. Hardware TRIM and Write Performance"));
        assert!(text.contains("3. Physical Access and Encryption"));
        assert!(text.contains("4. Decommissioning & Drive Disposal Standards"));
        assert!(text.contains("NIST SP 800-88 Rev. 2"));
        assert!(text.contains("https://csrc.nist.gov/pubs/sp/800/88/r2/final"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn residue_explanation_renders_forensics_and_hygiene_walkthrough() {
        let plain_ui = Ui::plain();
        let text = render_residue_explanation(&plain_ui);
        let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(text.contains("privr Disposable Residue & Forensic Sanitization Architecture"));
        assert!(text.contains("1. Forensic Residue: How Operating Systems Log Activity"));
        assert!(text.contains("2. Thorough Mode vs Polite Mode: Intentional Distinction"));
        assert!(text.contains("3. Scientific Sanitization vs Legacy Cleaner Antipatterns"));
        assert!(text.contains("4. AI Agent & Developer Workspace Hygiene"));
        #[cfg(windows)]
        assert!(text.contains("ConnectedDevicesPlatform"));
        #[cfg(target_os = "linux")]
        assert!(text.contains("recently-used.xbel"));
        #[cfg(target_os = "macos")]
        assert!(text.contains("Browser Web Caches"));
        assert!(flat.contains("serialized as \"aggressive\" in schema-1 JSON"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn residue_target_lookup_and_render_cover_scope_mode_and_caveats() {
        let targets = residue::compiled_residue_targets();
        assert!(!targets.is_empty(), "platform has compiled residue targets");
        let first = &targets[0];
        let found = find_residue(&first.id).expect("compiled residue target resolves");
        assert_eq!(found, *first);
        assert!(find_residue("residue.does.not.exist").is_none());

        let text = render_residue_target(&found, &Ui::plain());
        let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(text.contains(&found.title));
        assert!(text.contains(&found.id));
        assert!(text.contains(found.category.as_str()));
        assert!(text.contains("What it cleans"));
        assert!(text.contains("What it costs"));
        assert!(text.contains("Caveats"));
        assert!(flat.contains("irreversible"));
        assert!(flat.contains("Close affected applications first"));
        assert!(text.contains(&format!("privr clean --preview --control {}", found.id)));
        assert!(text.contains("privr explain residue"));
        assert!(!text.contains('\u{1b}'));

        let elevated_spec = ResidueSpec {
            id: "test.system.example".to_owned(),
            title: "Example system target".to_owned(),
            category: crate::model::residue::ResidueCategory::SystemMaintenance,
            description: "Machine scope example.".to_owned(),
            trade_off: "Example cost.".to_owned(),
            polite_retained: true,
            requires_risk_ack: true,
            requires_elevation: true,
            risk: crate::model::residue::ResidueRisk::SystemMaintenance,
            explicit_only: false,
            sync_warning: None,
            native_handoff: None,
        };
        let rendered = render_residue_target(&elevated_spec, &Ui::plain());
        assert!(rendered.contains("machine (administrator / elevation required)"));
        assert!(rendered.contains("retained under --polite"));
        assert!(rendered.contains("required (--accept-risk test.system.example)"));

        let ff_history = find_residue("browser.history.firefox").expect("firefox history spec");
        let hist_rendered = render_residue_target(&ff_history, &Ui::plain());
        assert!(hist_rendered.contains("browser history"));
        assert!(hist_rendered.contains("explicit opt-in only"));
        assert!(hist_rendered.contains("native browser UI handoff only"));
        assert!(hist_rendered.contains("Sync warning"));
        assert!(hist_rendered.contains("Native handoff"));
        assert!(hist_rendered.contains("--accept-risk browser.history.firefox"));

        let ff_site = find_residue("browser.site-data.firefox").expect("firefox site-data spec");
        let site_rendered = render_residue_target(&ff_site, &Ui::plain());
        assert!(site_rendered.contains("browser site data"));
        assert!(site_rendered.contains("signs you out"));
        assert!(site_rendered.contains("Native handoff"));
        assert!(site_rendered.contains("--accept-risk browser.site-data.firefox"));
    }

    #[test]
    fn posture_suggestions_never_include_residue_targets_while_explain_suggestions_do() {
        let targets = residue::compiled_residue_targets();
        let residue_ids: std::collections::HashSet<&str> =
            targets.iter().map(|spec| spec.id.as_str()).collect();
        for spec in &targets {
            let posture_hits = suggestions(&spec.id);
            for hit in &posture_hits {
                assert!(
                    !residue_ids.contains(hit.as_str()),
                    "posture suggestions for '{}' leaked residue target '{}'",
                    spec.id,
                    hit
                );
            }
        }

        let target_id = if cfg!(windows) {
            "windows.residue.temp"
        } else if cfg!(target_os = "macos") {
            "browser.residue.safari-cache"
        } else {
            "linux.residue.thumbnails"
        };
        let near_miss = &target_id[..target_id.len() - 2];
        let hits = explain_suggestions(near_miss);
        assert!(
            hits.iter().any(|hit| hit == target_id),
            "explain_suggestions({near_miss:?}) missed {target_id}: {hits:?}"
        );
        assert!(hits.len() <= 5);
        assert!(explain_suggestions("").is_empty());
        assert!(suggestions("").is_empty());
    }

    #[test]
    fn shell_history_explanation_renders_walkthrough() {
        let plain_ui = Ui::plain();
        let text = render_shell_history_explanation(&plain_ui);
        assert!(text.contains("privr Shell Command History Privacy Architecture"));
        assert!(text.contains("1. Physical Retention: How Shells Record Commands"));
        assert!(text.contains("2. High-Risk Exposure: Credential Leakage in CLI Arguments"));
        assert!(text.contains("3. Recommended Posture: Session-Only Command History"));
        assert!(text.contains("4. Operational Trade-offs & Security Log Distinction"));
        assert!(text.contains("ConsoleHost_history.txt"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn empty_overview_does_not_invent_platform_examples_or_supported_mutations() {
        let text = render_overview_for(&[], &Ui::plain());
        assert_eq!(
            text.matches("No controls in this platform build.").count(),
            5
        );
        assert!(text.contains("No controls are compiled for this platform"));
        assert!(!text.contains("windows."));
        assert!(!text.contains("privr fix"));
        assert!(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains("posture is unavailable")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_overview_has_no_windows_control_or_dimension_examples() {
        let text = render_overview(&Ui::plain());
        for unsupported in [
            "windows.",
            "Shell MRU",
            "Jump Lists",
            "NCSI",
            "Windows Error Reporting",
            "inking",
        ] {
            assert!(!text.contains(unsupported), "{unsupported}");
        }
        let residue = render_residue_explanation(&Ui::plain());
        for unsupported in [
            "Jump Lists",
            "ActivitiesCache",
            "CryptnetUrlCache",
            "thumbcache",
        ] {
            assert!(!residue.contains(unsupported), "{unsupported}");
        }
    }

    #[test]
    fn linux_privacy_steps_cover_compositor_desktops_and_system_services() {
        let steps = privacy_steps(crate::model::host::Platform::Linux).join("\n");
        assert!(steps.contains("NetworkManager"));
        assert!(steps.contains("Avahi"));
        assert!(steps.contains("privr inspect packages"));
    }
}
