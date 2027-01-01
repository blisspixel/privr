//! Shared types for host facts, evidence, and results.
//!
//! These are deliberately designed against the hardest case on all three
//! supported platforms before any adapter exists. A model shaped around one
//! platform makes the others permanently second-class, and the evidence types
//! in particular have to express Windows policy precedence, macOS
//! forced-by-profile state, and Linux absent-schema and no-session states
//! without favouring any of them.
//!
//! Nothing here touches the operating system. The evaluation engine is a pure
//! function over these values, so fixtures are the same types a real probe
//! produces and there is no separate fake that can drift from reality.

pub mod applicability;
pub mod evidence;
pub mod host;
pub(crate) mod inventory;
pub mod outcome;
pub mod posture;
pub mod profile;
pub mod residue;
pub(crate) mod scratch;

pub use outcome::Reversibility;
pub use posture::{
    DimensionMetrics, FrictionTier, PostureDimension, PostureVector, Recommendation,
    WorkloadPersona,
};
pub use profile::Profile;
pub use residue::{
    PurgeMode, PurgeReport, ResidueCategory, ResiduePreviewItem, ResiduePurgeItem, ResidueSpec,
};

pub use applicability::{Applicability, Applies, Predicate, Variant};
pub use evidence::{DenialReason, Evidence, Observation, RawValue, UndeterminedReason, ValueKind};
pub use host::{
    Architecture, ContainerKind, Fact, HostFacts, ManagementSource, OsVersion, Platform,
    SessionFacts, WriteModel,
};
pub use outcome::{
    ControlResult, Effect, Exception, Maturity, Mode, ObservationBasis, Outcome, Remediation,
    RemediationReason, Summary, Support, Uncertainty,
};

/// Whether a `--control` selector selects an identifier.
///
/// A selector matches an identifier exactly, or names one or more whole
/// leading dotted segments of it: `windows.browser` selects
/// `windows.browser.edge`, while `w` and `windows.brow` select nothing. A raw
/// string prefix would let a one-letter selector widen scope to every
/// control or cleanup target on the platform.
pub fn id_selector_matches(id: &str, selector: &str) -> bool {
    let selector = selector.strip_suffix('.').unwrap_or(selector);
    if selector.is_empty() {
        return false;
    }
    id == selector
        || id
            .strip_prefix(selector)
            .is_some_and(|rest| rest.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::id_selector_matches;

    #[test]
    fn selector_matches_exact_ids_and_whole_dotted_segments() {
        assert!(id_selector_matches(
            "windows.browser.edge",
            "windows.browser.edge"
        ));
        assert!(id_selector_matches(
            "windows.browser.edge",
            "windows.browser"
        ));
        assert!(id_selector_matches(
            "windows.browser.edge",
            "windows.browser."
        ));
        assert!(id_selector_matches("windows.browser.edge", "windows"));
    }

    #[test]
    fn selector_never_matches_a_partial_segment() {
        for selector in ["w", "windows.brow", "windows.browser.ed", "", ".", "indows"] {
            assert!(
                !id_selector_matches("windows.browser.edge", selector),
                "{selector:?} must not select windows.browser.edge"
            );
        }
        assert!(!id_selector_matches(
            "windows.browser",
            "windows.browser.edge"
        ));
    }
}
