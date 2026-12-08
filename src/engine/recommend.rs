//! Deterministic recommendation engine.
//!
//! Generates prioritized, explainable remediation recommendations based on
//! evaluated host drift, workload personas, and friction ceilings.

use crate::catalog::{Context, Control};
use crate::engine::evaluate::{Mode, evaluate};
use crate::model::host::HostFacts;
use crate::model::outcome::{Exception, Outcome};
use crate::model::posture::{FrictionTier, PostureDimension, Recommendation, WorkloadPersona};

/// Determine whether a control specification is applicable to a given workload persona and friction ceiling.
pub fn is_control_recommended_for_workload(
    spec: &crate::engine::evaluate::ControlSpec,
    workload: WorkloadPersona,
    max_friction: Option<FrictionTier>,
) -> bool {
    // Restrictive controls always require an explicit `--profile restrictive`
    // or custom policy rather than being enforced by a workload persona alone.
    if spec.min_profile == crate::model::profile::Profile::Restrictive {
        return false;
    }

    let effective_ceiling = max_friction.or_else(|| workload.default_max_friction());
    if let Some(ceiling) = effective_ceiling
        && spec.friction > ceiling
    {
        return false;
    }

    if workload == WorkloadPersona::Creative
        && (spec.id == "windows.storage.thumbnail-cache"
            || spec.id == "freedesktop.thumbnails.caching"
            || spec.id == "macos.storage.quicklook-cache")
    {
        return false;
    }

    if workload == WorkloadPersona::Mobile && spec.id == "windows.storage.pagefile-clear" {
        return false;
    }

    if workload == WorkloadPersona::General
        && (spec.id == "windows.security.ncsi-probing"
            || spec.id == "networkmanager.connectivity.check")
    {
        return false;
    }

    true
}

/// Generate deterministic recommendations for a host given a workload persona and budget.
pub fn generate_recommendations(
    controls: &[Control],
    context: &Context,
    host: &HostFacts,
    workload: WorkloadPersona,
    max_friction: Option<FrictionTier>,
    dimension_filter: Option<PostureDimension>,
) -> Vec<Recommendation> {
    let mut recs = Vec::new();

    for control in controls {
        let spec = &control.spec;

        // Apply dimension filter early if requested.
        if let Some(dim) = dimension_filter
            && spec.dimension != dim
        {
            continue;
        }

        if !is_control_recommended_for_workload(spec, workload, max_friction) {
            continue;
        }

        let resolution = control.observe(context);
        // Evaluate in Enforce mode to detect drift across the full catalogue.
        let eval = evaluate(spec, Mode::Enforce, &resolution, host, Exception::None);

        if eval.outcome != Outcome::Drift {
            continue;
        }

        // This Windows control governs reporting, not local dump retention.
        // Other platforms retain their own control-specific explanation.
        let custom_rationale = if workload == WorkloadPersona::Developer
            && spec.id == "windows.diagnostics.error-reporting"
        {
            Some(
                "Suppresses remote vendor crash telemetry while preserving local crash dumps for debugger symbol inspection.",
            )
        } else if workload == WorkloadPersona::Mobile
            && (spec.id == "windows.security.llmnr"
                || spec.id == "systemd.resolved.llmnr"
                || spec.id == "windows.security.wpad")
        {
            Some(
                "Essential on mobile laptops to prevent credential harvesting and proxy poisoning on public Wi-Fi.",
            )
        } else {
            None
        };

        let current_str = resolution
            .state
            .as_ref()
            .map(|s| s.0.clone())
            .unwrap_or_else(|| "drift".to_owned());

        recs.push(Recommendation {
            control_id: spec.id.clone(),
            title: control.title.to_owned(),
            section: spec.section.clone(),
            dimension: spec.dimension,
            friction_tier: spec.friction,
            remediation: eval.remediation,
            reversibility: spec.reversibility,
            support: eval.support,
            current_state: current_str,
            desired_state: spec.desired.0.clone(),
            rationale: custom_rationale
                .map(str::to_owned)
                .unwrap_or_else(|| control.rationale.to_owned()),
            tradeoff: control.tradeoff.map(str::to_owned),
        });
    }

    // Deterministic total ordering: lowest friction first, then dimension, then control ID.
    recs.sort();
    recs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::applicability::Applicability;
    use crate::model::host::Platform;
    use crate::model::outcome::{Maturity, Reversibility};
    use crate::model::profile::Profile;

    fn make_test_control(
        id: &str,
        dimension: PostureDimension,
        friction: FrictionTier,
        probe: fn(&Context) -> crate::engine::evaluate::Resolution,
    ) -> Control {
        Control {
            spec: crate::engine::evaluate::ControlSpec {
                id: id.to_owned(),
                title: format!("Test {id}"),
                section: "test".to_owned(),
                dimension,
                friction,
                applicability: Applicability::default(),
                desired: crate::engine::evaluate::SemanticState::new("disabled"),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: crate::model::outcome::Remediation::Automatic,
                remediation_reason: None,
                min_profile: Profile::Baseline,
                requires_elevation: false,
            },
            title: "Test Control",
            summary: "Test Summary",
            rationale: "Test Rationale",
            tradeoff: None,
            mitigation: None,
            sources: &[],
            probe,
            apply: None,
            rollback: None,
        }
    }

    #[test]
    fn recommendations_sort_by_friction_tier_first() {
        let host = HostFacts::unknown(Platform::Windows);
        let ctx = Context::live(&host);

        let c1 = make_test_control(
            "test.high_friction",
            PostureDimension::ForensicResidue,
            FrictionTier::Tier2WorkflowAltering,
            |_| {
                crate::engine::evaluate::Resolution::determined(
                    crate::engine::evaluate::SemanticState::new("enabled"),
                    crate::model::host::ManagementSource::User,
                )
            },
        );
        let c2 = make_test_control(
            "test.zero_friction",
            PostureDimension::BehavioralCommercial,
            FrictionTier::Tier0Transparent,
            |_| {
                crate::engine::evaluate::Resolution::determined(
                    crate::engine::evaluate::SemanticState::new("enabled"),
                    crate::model::host::ManagementSource::User,
                )
            },
        );

        let recs = generate_recommendations(
            &[c1, c2],
            &ctx,
            &host,
            WorkloadPersona::Developer,
            None,
            None,
        );

        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].control_id, "test.zero_friction");
        assert_eq!(recs[1].control_id, "test.high_friction");
    }

    #[test]
    fn general_persona_carries_tier1_ceiling_and_personas_never_enforce_restrictive() {
        let all = crate::catalog::all();
        for control in &all {
            // Naming `--workload general` must match the default general + tier1-cosmetic ceiling.
            assert_eq!(
                is_control_recommended_for_workload(&control.spec, WorkloadPersona::General, None),
                is_control_recommended_for_workload(
                    &control.spec,
                    WorkloadPersona::General,
                    Some(FrictionTier::Tier1Cosmetic),
                ),
                "default and explicit general persona must agree on {}",
                control.spec.id
            );

            // No persona enforces restrictive-profile controls without an explicit profile/policy.
            if control.spec.min_profile == crate::model::profile::Profile::Restrictive {
                for persona in [
                    WorkloadPersona::General,
                    WorkloadPersona::Developer,
                    WorkloadPersona::Creative,
                    WorkloadPersona::Mobile,
                    WorkloadPersona::HighAssurance,
                ] {
                    assert!(
                        !is_control_recommended_for_workload(
                            &control.spec,
                            persona,
                            Some(FrictionTier::Tier3IncompatibleOrTradeoff),
                        ),
                        "persona {} must not enforce restrictive control {}",
                        persona,
                        control.spec.id
                    );
                }
            }
        }

        // An explicit `--max-friction` override still raises the ceiling for `general`.
        let tier2 = make_test_control(
            "test.tier2",
            PostureDimension::ForensicResidue,
            FrictionTier::Tier2WorkflowAltering,
            |_| crate::engine::evaluate::Resolution::skipped(),
        );
        assert!(!is_control_recommended_for_workload(
            &tier2.spec,
            WorkloadPersona::General,
            None,
        ));
        assert!(is_control_recommended_for_workload(
            &tier2.spec,
            WorkloadPersona::General,
            Some(FrictionTier::Tier2WorkflowAltering),
        ));
    }

    #[test]
    fn creative_persona_filters_out_thumbnail_caching() {
        let host = HostFacts::unknown(Platform::Windows);
        let ctx = Context::live(&host);

        let c = make_test_control(
            "windows.storage.thumbnail-cache",
            PostureDimension::ForensicResidue,
            FrictionTier::Tier2WorkflowAltering,
            |_| {
                crate::engine::evaluate::Resolution::determined(
                    crate::engine::evaluate::SemanticState::new("enabled"),
                    crate::model::host::ManagementSource::User,
                )
            },
        );

        let recs =
            generate_recommendations(&[c], &ctx, &host, WorkloadPersona::Creative, None, None);

        assert!(
            recs.is_empty(),
            "thumbnail cache should be excluded for creative persona"
        );
    }

    #[test]
    fn developer_rationale_never_reuses_windows_reporting_claims_for_other_platforms() {
        let host = HostFacts::unknown(Platform::Linux);
        let context = Context::live(&host);
        for id in [
            "windows.diagnostics.error-reporting",
            "systemd.coredump.storage",
            "macos.analytics.share-with-developers",
        ] {
            let mut control = make_test_control(
                id,
                PostureDimension::DiagnosticCrash,
                FrictionTier::Tier3IncompatibleOrTradeoff,
                |_| {
                    crate::engine::evaluate::Resolution::determined(
                        crate::engine::evaluate::SemanticState::new("enabled"),
                        crate::model::host::ManagementSource::User,
                    )
                },
            );
            control.rationale = "Control-specific cited rationale.";
            let recommendations = generate_recommendations(
                &[control],
                &context,
                &host,
                WorkloadPersona::Developer,
                None,
                None,
            );
            assert_eq!(recommendations.len(), 1, "{id}");
            if id == "windows.diagnostics.error-reporting" {
                assert!(
                    recommendations[0]
                        .rationale
                        .contains("preserving local crash dumps")
                );
            } else {
                assert_eq!(
                    recommendations[0].rationale,
                    "Control-specific cited rationale."
                );
                assert!(!recommendations[0].rationale.contains("remote vendor"));
            }
        }
    }
}
