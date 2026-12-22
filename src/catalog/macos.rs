//! macOS control definitions.
//!
//! Evaluates privacy and security controls for macOS (analytics,
//! advertising, and Siri data retention).

use super::{Context, Control, Source};
use crate::engine::evaluate::{ControlSpec, Resolution, SemanticState, Uncertainty};
use crate::model::applicability::{Applicability, Predicate, Variant};
use crate::model::host::{ManagementSource, Platform};
use crate::model::outcome::{Maturity, Remediation, Reversibility};
use crate::model::posture::{FrictionTier, PostureDimension};
use crate::model::profile::Profile;

fn disabled() -> SemanticState {
    SemanticState::new("disabled")
}

const MAC_ANALYTICS_URL: &str = "https://support.apple.com/guide/mac-help/mh27990/mac";
const SIRI_PRIVACY_URL: &str = "https://support.apple.com/en-us/127070";
const QUICKLOOK_DOCS_URL: &str = "https://developer.apple.com/documentation/quicklook";
const GATEKEEPER_DOCS_URL: &str =
    "https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b520d/web";

fn probe_macos_analytics(_ctx: &Context) -> Resolution {
    // Diagnostic history is not authoritative evidence of the effective
    // preference or its management source. A supported preferences reader
    // needs versioned fixtures and native validation before determining either.
    let mut resolution = Resolution::uncertain(Uncertainty::Unsupported, ManagementSource::Unknown);
    resolution.note = Some(
        "Mac analytics sharing and its management source are unverified. Diagnostic history cannot establish the effective setting. In System Settings > Privacy & Security > Analytics & Improvements, turn off Share Mac Analytics and Share with app developers."
            .to_owned(),
    );
    resolution
}

fn probe_macos_unmanaged_guided(_ctx: &Context) -> Resolution {
    Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::Unknown)
}

/// Return all macOS controls, sorted by identifier.
pub fn controls() -> Vec<Control> {
    let mut controls = vec![
        Control {
            spec: ControlSpec {
                id: "macos.advertising.personalized".to_owned(),
                title: "Personalized advertising".to_owned(),
                section: "advertising".to_owned(),
                dimension: PostureDimension::BehavioralCommercial,
                friction: FrictionTier::Tier0Transparent,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Baseline,
                requires_elevation: false,
            },

            title: "Personalized advertising",
            summary: "Apple personalizes ads in the App Store, Apple News, and Stocks.",
            rationale: "Personalized advertising targets ads using device activity, downloads, and interest segments.",
            tradeoff: Some(
                "Ads displayed in Apple apps become contextual rather than personalized.",
            ),
            mitigation: Some(
                "The volume of ads is unchanged; ads are simply not targeted to your device history.",
            ),
            sources: &[Source {
                url: "https://support.apple.com/en-us/105131",
                claim: "Documents the Personalized Ads option in Apple Advertising.",
                reviewed: "2026-12-17",
            }],
            probe: |ctx| {
                probe_macos_unmanaged_guided(ctx).with_note("In System Settings > Privacy & Security > Apple Advertising, turn off Personalized Ads.")
            },
            apply: None,
            rollback: None,
        },
        Control {
            spec: ControlSpec {
                id: "macos.analytics.share-mac".to_owned(),
                title: "Mac analytics and diagnostics".to_owned(),
                section: "analytics".to_owned(),
                dimension: PostureDimension::DiagnosticCrash,
                friction: FrictionTier::Tier0Transparent,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Baseline,
                requires_elevation: true,
            },
            title: "Mac analytics and diagnostics",
            summary: "When enabled, macOS sends diagnostic, performance and usage data to Apple.",
            rationale: "Diagnostic submission transmits daily usage telemetry, system events, and crash traces to Apple.",
            tradeoff: Some(
                "Apple receives fewer automatic diagnostic reports for proactive fault triage.",
            ),
            mitigation: Some(
                "Local crash reports remain accessible in Console.app and /Library/Logs/DiagnosticReports/.",
            ),
            sources: &[Source {
                url: MAC_ANALYTICS_URL,
                claim: "Documents Mac analytics and usage data sharing.",
                reviewed: "2026-09-21",
            }],
            probe: probe_macos_analytics,
            apply: None,
            rollback: None,
        },
        Control {
            spec: ControlSpec {
                id: "macos.analytics.share-with-developers".to_owned(),
                title: "Third-party developer analytics".to_owned(),
                section: "analytics".to_owned(),
                dimension: PostureDimension::DiagnosticCrash,
                friction: FrictionTier::Tier0Transparent,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Baseline,
                requires_elevation: true,
            },
            title: "Third-party developer analytics",
            summary: "When enabled, macOS shares application usage and crash metrics with developers.",
            rationale: "Sharing developer analytics transmits crash dumps and usage statistics through App Store Connect.",
            tradeoff: Some("Application developers do not receive automated crash metrics."),
            mitigation: Some(
                "You can share crash logs directly with developers when troubleshooting issues.",
            ),
            sources: &[Source {
                url: MAC_ANALYTICS_URL,
                claim: "Documents developer analytics sharing.",
                reviewed: "2026-09-21",
            }],
            probe: |ctx| {
                probe_macos_unmanaged_guided(ctx).with_note("In System Settings > Privacy & Security > Analytics & Improvements, turn off Share with app developers.")
            },
            apply: None,
            rollback: None,
        },
        Control {
            spec: ControlSpec {
                id: "macos.siri.improvement".to_owned(),
                title: "Improve Siri and Dictation".to_owned(),
                section: "siri".to_owned(),
                dimension: PostureDimension::AmbientSensor,
                friction: FrictionTier::Tier0Transparent,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Strict,
                requires_elevation: false,
            },
            title: "Improve Siri and Dictation",
            summary: "When enabled, Apple may use audio samples to improve Siri and Dictation.",
            rationale: "Siri improvement stores voice recordings and query transcripts for human grading.",
            tradeoff: Some("Voice samples are excluded from Apple's model improvement pipelines."),
            mitigation: Some(
                "Siri and speech dictation continue to operate normally on-device and in cloud processing.",
            ),
            sources: &[Source {
                url: SIRI_PRIVACY_URL,
                claim: "Documents Siri and Dictation data sharing opt-out.",
                reviewed: "2026-09-21",
            }],
            probe: |ctx| {
                probe_macos_unmanaged_guided(ctx).with_note("In System Settings > Privacy & Security > Analytics & Improvements, turn off Improve Siri & Dictation.")
            },
            apply: None,
            rollback: None,
        },
        Control {
            spec: ControlSpec {
                id: "macos.storage.quarantine-events".to_owned(),
                title: "Download quarantine history".to_owned(),
                section: "storage".to_owned(),
                dimension: PostureDimension::ForensicResidue,
                friction: FrictionTier::Tier1Cosmetic,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Restrictive,
                requires_elevation: false,
            },
            title: "Download quarantine history",
            summary: "macOS Gatekeeper logs file download URLs, bundle IDs, and timestamps in QuarantineEvents.",
            rationale: "Quarantine history permanently retains the originating URL, timestamp, and referring application for all downloaded files, persisting across private browsing sessions.",
            tradeoff: Some(
                "Disabling quarantine event logging limits retroactive provenance verification.",
            ),
            mitigation: Some(
                "Real-time Gatekeeper malware scanning and application notarization checks remain active.",
            ),
            sources: &[Source {
                url: GATEKEEPER_DOCS_URL,
                claim: "Documents Gatekeeper download provenance and quarantine security.",
                reviewed: "2026-10-01",
            }],
            probe: probe_macos_unmanaged_guided,
            apply: None,
            rollback: None,
        },
        Control {
            spec: ControlSpec {
                id: "macos.storage.quicklook-cache".to_owned(),
                title: "Quick Look thumbnail cache".to_owned(),
                section: "storage".to_owned(),
                dimension: PostureDimension::ForensicResidue,
                friction: FrictionTier::Tier2WorkflowAltering,
                applicability: Applicability::new(vec![Variant::new(
                    "macos",
                    vec![Predicate::Platform(Platform::Macos)],
                )]),
                desired: disabled(),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::AuditOnly,
                remediation_reason: None,
                min_profile: Profile::Strict,
                requires_elevation: false,
            },

            title: "Quick Look thumbnail cache",
            summary: "macOS generates and retains unencrypted file thumbnails when files are previewed in Finder or Quick Look.",
            rationale: "Quick Look caches rendered previews of images, documents, and media in cleartext on the boot volume even when original files reside on encrypted volumes or external drives.",
            tradeoff: Some(
                "First-time file preview rendering in Finder takes slightly longer without a persistent cache.",
            ),
            mitigation: Some(
                "Quick Look previews continue to render on demand; cache generation can be cleared periodically.",
            ),
            sources: &[Source {
                url: QUICKLOOK_DOCS_URL,
                claim: "Documents Quick Look thumbnail generation and caching framework.",
                reviewed: "2026-10-01",
            }],
            probe: probe_macos_unmanaged_guided,
            apply: None,
            rollback: None,
        },
    ];

    controls.sort_by(|a, b| {
        (a.spec.section.clone(), a.spec.id.clone())
            .cmp(&(b.spec.section.clone(), b.spec.id.clone()))
    });
    controls
}

#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::evaluate::{Mode, evaluate};
    use crate::model::host::{Fact, HostFacts};
    use crate::model::outcome::{Exception, Outcome};

    #[test]
    fn analytics_has_no_authoritative_read_or_management_evidence() {
        let control = controls()
            .into_iter()
            .find(|control| control.spec.id == "macos.analytics.share-mac")
            .unwrap();
        for managed in [
            Fact::Unknown,
            Fact::Known(crate::model::host::Management::Unmanaged),
            Fact::Known(crate::model::host::Management::Managed(vec![
                crate::model::host::ManagementAuthority::Mdm,
            ])),
        ] {
            let mut host = HostFacts::unknown(Platform::Macos);
            host.managed = managed;
            let context = Context::live(&host);
            let resolution = control.observe(&context);
            assert_eq!(resolution.state, None);
            assert_eq!(resolution.source, ManagementSource::Unknown);
            assert_eq!(resolution.uncertainty, Some(Uncertainty::Unsupported));
            let result = evaluate(
                &control.spec,
                Mode::Enforce,
                &resolution,
                &host,
                Exception::None,
            );
            assert_eq!(result.outcome, Outcome::Unknown);
            assert_eq!(result.remediation, Remediation::AuditOnly);
            let report_result = serde_json::to_value(&result).unwrap();
            assert_eq!(report_result["management_source"], "unknown");
            assert!(control.apply.is_none());
            assert!(control.rollback.is_none());
            let explanation = crate::explain::render(&control, &host, &crate::ui::Ui::plain());
            assert!(explanation.contains("unknown"));
            assert!(explanation.contains("authority that could not be identified"));
            assert!(!explanation.contains("your own setting"));
        }
    }

    #[test]
    fn macos_catalogue_is_sorted_by_section_then_identifier() {
        let controls = controls();
        let keys: Vec<(String, String)> = controls
            .iter()
            .map(|c| (c.spec.section.clone(), c.spec.id.clone()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }
}
