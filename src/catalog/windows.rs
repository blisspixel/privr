//! Windows control definitions.
//!
//! Each probe owns its own registry targets. Nothing outside this module can
//! name a path, a value, or a view.
//!
//! Binding rule: the ordinary setting value is the primary source and the
//! policy form is a secondary source consulted for precedence. Doing it the
//! other way round produces a control that is inert on the editions people
//! actually run, because many documented policies apply only to Enterprise,
//! Education, and Server.

use super::{Context, Control, Source};
use crate::engine::evaluate::{ControlSpec, Resolution, SemanticState, Uncertainty, WriteGuard};
use crate::model::applicability::{Applicability, Predicate, Variant};
use crate::model::evidence::{Evidence, Observation, RawValue};
use crate::model::host::{Fact, HostFacts, ManagementSource, OsVersion, Platform, PolicyStore};
use crate::model::outcome::{Ineffective, Maturity, Remediation, Reversibility};
use crate::model::posture::{FrictionTier, PostureDimension};
use crate::model::profile::Profile;
use crate::platform::windows::registry::{Hive, Target, View};

#[cfg(test)]
#[path = "windows/fixtures.rs"]
mod fixtures;

#[cfg(test)]
#[path = "windows/policy_contract.rs"]
mod policy_contract;

fn enabled() -> SemanticState {
    SemanticState::new("enabled")
}

fn disabled() -> SemanticState {
    SemanticState::new("disabled")
}

/// The per-user advertising identifier setting.
///
/// Zero means the identifier is off. Absent means on, because Windows enables
/// it by default.
const ADVERTISING_USER: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
    "Enabled",
    View::Native,
);

/// The policy form of the same setting.
///
/// One restricts the identifier. Zero delegates the decision to the user.
const ADVERTISING_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
    "DisabledByGroupPolicy",
    View::Native,
);

fn decode_user_setting(value: &RawValue) -> Option<SemanticState> {
    match value.as_u32()? {
        0 => Some(disabled()),
        1 => Some(enabled()),
        // A value outside the documented set is not evidence of either state.
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdvertisingPolicy {
    Disabled,
    UserChoice,
}

fn decode_policy(value: &RawValue) -> Option<AdvertisingPolicy> {
    match value.as_u32()? {
        1 => Some(AdvertisingPolicy::Disabled),
        0 => Some(AdvertisingPolicy::UserChoice),
        _ => None,
    }
}

/// Resolve the advertising identifier state.
///
/// Only the enforcing policy value overrides the user setting.
fn probe_advertising_id(ctx: &Context) -> Resolution {
    let policy = ctx
        .registry
        .read(&ADVERTISING_POLICY, ManagementSource::GroupPolicy);

    // A policy we were not allowed to read might be governing this value, so we
    // cannot fall through to the user setting and claim to know the answer.
    let mut uncredited = false;
    match policy {
        Evidence::Present { source, value } => match decode_policy(&value) {
            Some(AdvertisingPolicy::Disabled) if is_pro_or_higher(ctx.host) == Some(true) => {
                return Resolution::determined(disabled(), source);
            }
            // Microsoft's own sources disagree about other editions: the
            // policy definition file lists Home and the reference page does
            // not. The per-user setting works everywhere, so it decides.
            Some(AdvertisingPolicy::Disabled) => uncredited = true,
            Some(AdvertisingPolicy::UserChoice) => {}
            None => return Resolution::uncertain(Uncertainty::Malformed, source),
        },
        Evidence::Absent { .. } => {}
        Evidence::Denied { source, .. } => {
            return Resolution::uncertain(Uncertainty::Denied, source);
        }
        Evidence::Malformed { source, .. } => {
            return Resolution::uncertain(Uncertainty::Malformed, source);
        }
        Evidence::Unsupported { source } => {
            return Resolution::uncertain(Uncertainty::Unsupported, source);
        }
        Evidence::Undetermined { source, .. } => {
            return Resolution::uncertain(Uncertainty::Undetermined, source);
        }
    }

    let user = ctx.registry.read(&ADVERTISING_USER, ManagementSource::User);
    let resolution = match user {
        Evidence::Absent { .. } => Resolution::determined(enabled(), ManagementSource::Default),
        evidence => Resolution::from_observation(
            &Observation::new(vec![evidence]),
            &[ManagementSource::User],
            decode_user_setting,
            &enabled(),
        ),
    };
    if uncredited {
        resolution.with_note(
            "A machine policy turns the advertising ID off, but Microsoft's documentation \
             disagrees on whether this edition supports it, so the per-user setting is reported.",
        )
    } else {
        resolution
    }
}

// Diagnostic data.
//
// The value zero is documented as applying only to Enterprise, Education, and
// Server. Microsoft states that using it elsewhere is "equivalent to setting
// the value of 1". On every other edition the write succeeds, the value reads
// back as zero, and the machine sends required diagnostic data regardless.
//
// This is the single most common false pass in this category, and this control
// exists as much to demonstrate it as to check it.

/// Editions that honor the lowest diagnostic level.
///
/// Enumerated rather than negated, so a future edition is treated as not
/// honoring it until someone checks, which is the safe direction.
const EDITIONS_HONORING_SECURITY_LEVEL: &[&str] = &[
    "Enterprise",
    "EnterpriseS",
    "EnterpriseG",
    "IoTEnterprise",
    "Education",
    "EnterpriseSN",
    "ServerStandard",
    "ServerDatacenter",
];

/// The policy form, which an administrator or management sets.
const DIAGNOSTICS_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
    "AllowTelemetry",
    View::Native,
);

/// The form the settings interface and most tools write.
const DIAGNOSTICS_SETTING: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
    "AllowTelemetry",
    View::Native,
);

fn diagnostics_state(level: u32) -> Option<SemanticState> {
    match level {
        0 => Some(SemanticState::new("security")),
        1 => Some(SemanticState::new("required")),
        2 => Some(SemanticState::new("enhanced")),
        3 => Some(SemanticState::new("optional")),
        _ => None,
    }
}

fn honors_security_level(host: &HostFacts) -> Option<bool> {
    host.edition.known().map(|edition| {
        EDITIONS_HONORING_SECURITY_LEVEL
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(edition))
    })
}

const DIAGNOSTICS_POLICY_UNCREDITED: &str = "A diagnostic data policy is set, but Microsoft documents it for Pro and higher editions only, and the setting Windows stores for this device does not agree with it. Check Settings > Privacy & security > Diagnostics & feedback.";

/// Whether Microsoft documents the diagnostic data policy for this edition.
/// Server editions are documented for it separately from the client list.
fn credits_diagnostics_policy(host: &HostFacts) -> bool {
    is_pro_or_higher(host) == Some(true) || honors_security_level(host) == Some(true)
}

/// Resolve the effective diagnostic level, accounting for edition gating.
fn probe_diagnostics_level(ctx: &Context) -> Resolution {
    let mut configured: Option<(u32, ManagementSource)> = None;
    let credited = credits_diagnostics_policy(ctx.host);
    let mut uncredited: Option<u32> = None;

    for (target, source) in [
        (&DIAGNOSTICS_POLICY, ManagementSource::GroupPolicy),
        (&DIAGNOSTICS_SETTING, ManagementSource::LocalPolicy),
    ] {
        match ctx.registry.read(target, source) {
            Evidence::Present { value, .. } => match value.as_u32() {
                // On an edition the policy is not documented for, keep reading:
                // the stored setting decides, and a disagreement is unknown.
                Some(level) if !credited && target.path == DIAGNOSTICS_POLICY.path => {
                    uncredited = Some(level);
                }
                Some(level) => {
                    configured = Some((level, source));
                    break;
                }
                None => return Resolution::uncertain(Uncertainty::Malformed, source),
            },
            Evidence::Absent { .. } => {}
            // A source we could not read might be the one governing this value.
            Evidence::Denied { .. } => {
                return Resolution::uncertain(Uncertainty::Denied, source);
            }
            Evidence::Malformed { .. } => {
                return Resolution::uncertain(Uncertainty::Malformed, source);
            }
            Evidence::Unsupported { .. } => {
                return Resolution::uncertain(Uncertainty::Unsupported, source);
            }
            Evidence::Undetermined { .. } => {
                return Resolution::uncertain(Uncertainty::Undetermined, source);
            }
        }
    }

    // Level 0 is equivalent to 1 outside the editions that honour it, and an
    // absent setting is the optional default.
    if let Some(level) = uncredited {
        let setting = configured.map_or(3, |(level, _)| level);
        if level.max(1) != setting.max(1) {
            return Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::GroupPolicy)
                .with_note(DIAGNOSTICS_POLICY_UNCREDITED);
        }
    }

    // Absent everywhere means the platform default governs, which is the full
    // optional level on consumer editions.
    let Some((level, source)) = configured else {
        return Resolution::determined(SemanticState::new("optional"), ManagementSource::Default);
    };

    let Some(state) = diagnostics_state(level) else {
        return Resolution::uncertain(Uncertainty::Malformed, source);
    };

    if level != 0 {
        return Resolution::determined(state, source);
    }

    // The gated case. What is configured and what the platform acts on differ.
    match honors_security_level(ctx.host) {
        Some(true) => Resolution::determined(state, source),
        Some(false) => Resolution::determined(SemanticState::new("required"), source)
            .configured_but_ineffective(
            Ineffective::EditionGated,
            "A level of 0 is configured, but this Windows edition does not honor it. Microsoft documents value 0 as applying only to Enterprise, Education, and Server, and as equivalent to 1 elsewhere. This machine sends required diagnostic data.",
        ),
        // Without knowing the edition we cannot say which of two different
        // states is in effect, and guessing either way would be a false claim.
        None => Resolution::uncertain(Uncertainty::Undetermined, source),
    }
}

fn diagnostics_level() -> Control {
    Control {
        spec: ControlSpec {
            id: "windows.diagnostics.level".to_owned(),
            title: "Diagnostic data level".to_owned(),
            section: "diagnostics".to_owned(),
            dimension: PostureDimension::DiagnosticCrash,
            friction: FrictionTier::Tier0Transparent,
            applicability: Applicability::new(vec![Variant::new(
                "windows",
                vec![Predicate::Platform(Platform::Windows)],
            )]),
            // This is the maximum acceptable level. An honored Security
            // setting must never prompt an increase in diagnostic sharing.
            desired: SemanticState::new("required"),
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            verified_through: Some(windows_review_ceiling()),
            remediation: Remediation::AuditOnly,
            remediation_reason: None,
            min_profile: Profile::Baseline,
            requires_elevation: true,
        },

        title: "Diagnostic data level",
        summary: "Windows sends diagnostic data about how the machine and its apps behave. The optional level adds browsing and typing activity, inventory, and memory captured when something crashes.",
        rationale: "Microsoft's own field lists for the optional level include text typed in the address bar and search box, available network names, the device serial number, files identified as a possible cause of a crash, and memory dumps that can contain everything in use at the time. Required is the floor on ordinary editions. Where Windows honors Security (diagnostic data off), keep that stricter choice.",
        tradeoff: Some(
            "Microsoft receives less information about faults you encounter, which can mean a problem specific to your setup takes longer to be noticed.",
        ),
        mitigation: Some(
            "Local crash diagnosis is unaffected. Reliability history and the event log continue to work, and you can still report a problem deliberately.",
        ),
        sources: &[
            Source {
                url: "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-system",
                claim: "States that value 0 applies only to Enterprise, Education, and Server, and is equivalent to 1 on other editions.",
                reviewed: "2026-09-07",
            },
            Source {
                url: "https://learn.microsoft.com/en-us/windows/privacy/configure-windows-diagnostic-data-in-your-organization",
                claim: "Security means diagnostic data off on Enterprise, Education and Server, below Required.",
                reviewed: "2026-12-17",
            },
            Source {
                url: "https://learn.microsoft.com/windows/privacy/windows-diagnostic-data",
                claim: "Enumerates the data types collected at the optional level.",
                reviewed: "2026-09-07",
            },
        ],
        probe: probe_diagnostics_level,
        apply: None,
        rollback: None,
    }
}

const ADVERTISING_TOGGLE: Toggle = Toggle {
    target: ADVERTISING_USER,
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn advertising_id() -> Control {
    Control {
        spec: ControlSpec {
            id: "windows.advertising.id".to_owned(),
            title: "Advertising identifier".to_owned(),
            section: "advertising".to_owned(),
            dimension: PostureDimension::BehavioralCommercial,
            friction: FrictionTier::Tier0Transparent,
            applicability: Applicability::new(vec![Variant::new(
                "windows",
                vec![Predicate::Platform(Platform::Windows)],
            )]),
            desired: disabled(),
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            verified_through: Some(windows_review_ceiling()),
            remediation: Remediation::Automatic,
            remediation_reason: None,
            min_profile: Profile::Baseline,
            requires_elevation: false,
        },

        title: "Advertising identifier",
        summary: "Windows gives apps a per-user identifier so advertising you see \
                  can be linked across different apps.",
        rationale: "The identifier lets separate applications correlate what you do \
                    into one profile. Turning it off does not reduce the number of \
                    ads, it removes the shared key that links them together.",
        tradeoff: Some("Advertising becomes less relevant to you."),
        mitigation: Some(
            "Nothing else depends on this identifier. Apps continue to work \
             normally and you can turn it back on at any time.",
        ),
        sources: &[Source {
            url: "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-privacy",
            claim: "Policy enforcement and user choice for the advertising identifier.",
            reviewed: "2026-10-07",
        }],
        probe: probe_advertising_id,
        apply: Some(|ctx, prepare| ADVERTISING_TOGGLE.apply(ctx, prepare)),
        rollback: Some(|ctx, op| ADVERTISING_TOGGLE.rollback(ctx, op)),
    }
}

// Policy stores and management.
//
// Group Policy and MDM deliver registry-backed settings into policy stores:
// `SOFTWARE\Policies` and the older `CurrentVersion\Policies` keys, in either
// hive. A value there on a managed host may belong to the managing authority,
// and `privr` never overrides Group Policy or MDM. On a host whose management
// could not be established, a machine-scope policy store is treated as
// possibly managed.

/// Whether a target lives in a policy store, and in which scope.
fn policy_store(target: &Target) -> Option<PolicyStore> {
    let path = target.path.to_ascii_lowercase();
    let in_store =
        path.starts_with(r"software\policies\") || path.contains(r"\currentversion\policies\");
    in_store.then_some(match target.hive {
        Hive::LocalMachine => PolicyStore::Machine,
        Hive::CurrentUser => PolicyStore::User,
    })
}

/// The authority to record for a value read from this target.
///
/// A value in a policy store on a managed host, or on a host whose management
/// is unknown, has an authority `privr` cannot name: it may be the
/// organization's or a local administrator's.
fn read_source(host: &HostFacts, target: &Target) -> ManagementSource {
    let local = match target.hive {
        Hive::LocalMachine => ManagementSource::LocalPolicy,
        Hive::CurrentUser => ManagementSource::User,
    };
    match policy_store(target) {
        None => local,
        Some(_) => match host.is_managed() {
            Fact::Known(false) => local,
            _ => ManagementSource::Unknown,
        },
    }
}

/// Attach the policy-store write guard for a control that writes `target`,
/// and withhold credit for a policy this edition is not documented to act on.
fn guard_for(host: &HostFacts, resolution: Resolution, target: &Target) -> Resolution {
    if !edition_credits(host, target) {
        return uncredited(resolution);
    }
    match policy_store(target) {
        Some(store) => resolution.guarded(WriteGuard::PolicyStore(store)),
        None => resolution,
    }
}

/// Policies Microsoft documents for Pro and higher editions only.
///
/// `tests/vendor/windows-policies.json` holds the vendor data behind this
/// list, and `policy_contract` fails when the two disagree.
const PRO_ONLY_POLICIES: &[&Target] = &[
    &ERROR_REPORTING_POLICY,
    &INVENTORY_COLLECTOR_POLICY,
    &RECALL_POLICY,
    &DELIVERY_OPTIMIZATION_POLICY,
    &LLMNR_MULTICAST,
    &NCSI_POLICY_OVERRIDE,
    &THUMBNAIL_CACHE.target,
];

/// Whether a value at `target` can be credited, or written, on this edition.
///
/// An unknown edition is not credited. The value would still write and read
/// back exactly, which is why reading it back proves nothing here.
fn edition_credits(host: &HostFacts, target: &Target) -> bool {
    !PRO_ONLY_POLICIES.contains(&target) || is_pro_or_higher(host) == Some(true)
}

const UNCREDITED_POLICY_NOTE: &str = "A policy value is set, but Microsoft documents this policy for Pro and higher editions only. Whether this edition acts on it is not established.";

const UNAVAILABLE_POLICY_NOTE: &str = "Microsoft documents the policy that turns this off for Pro and higher editions only, so privr offers no change on this edition.";

/// The reading of a pro-only policy on an edition it is not documented for.
///
/// With no value set, the platform default is in effect and is reported. A
/// value that is set establishes nothing in either direction.
fn uncredited(resolution: Resolution) -> Resolution {
    let guard = WriteGuard::UndocumentedForEdition;
    if resolution.uncertainty.is_some() {
        resolution.guarded(guard)
    } else if resolution.source == ManagementSource::Default {
        resolution.with_note(UNAVAILABLE_POLICY_NOTE).guarded(guard)
    } else {
        Resolution::uncertain(Uncertainty::Undetermined, resolution.source)
            .with_note(UNCREDITED_POLICY_NOTE)
            .guarded(guard)
    }
}

/// Why a write to `target` must be refused on this host, if it must.
///
/// The evaluator already withholds remediation in these cases. This is the
/// second, independent check at the point of writing.
fn policy_write_refusal(host: &HostFacts, target: &Target) -> Option<String> {
    let store = policy_store(target)?;
    if !edition_credits(host, target) {
        return Some(
            "Refused: Microsoft documents this policy for Pro and higher editions only, so a \
             value written here could read back as set and change nothing."
                .to_owned(),
        );
    }
    match (host.is_managed(), store) {
        (Fact::Known(true), _) => Some(
            "Refused: this device is managed by an organization and the setting lives in a \
             policy store. privr does not override Group Policy or MDM."
                .to_owned(),
        ),
        (Fact::Known(false), _) | (_, PolicyStore::User) => None,
        (_, PolicyStore::Machine) => Some(
            "Refused: whether this device is managed could not be established, and the setting \
             lives in a machine policy store. privr does not write it in case an organization \
             governs it."
                .to_owned(),
        ),
    }
}

/// Every probe outcome other than present or absent, as uncertainty.
///
/// A source we could not read might be the one governing a value, so nothing
/// but a clean present or absent read may fall through to a lower-precedence
/// source or to a documented default.
fn unreadable(evidence: &Evidence, source: ManagementSource) -> Option<Resolution> {
    match evidence {
        Evidence::Present { .. } | Evidence::Absent { .. } => None,
        Evidence::Denied { .. } => Some(Resolution::uncertain(Uncertainty::Denied, source)),
        Evidence::Malformed { .. } => Some(Resolution::uncertain(Uncertainty::Malformed, source)),
        Evidence::Unsupported { .. } => {
            Some(Resolution::uncertain(Uncertainty::Unsupported, source))
        }
        Evidence::Undetermined { .. } => {
            Some(Resolution::uncertain(Uncertainty::Undetermined, source))
        }
    }
}

/// Windows editions at Pro or above, which act on the Pro-and-above policies.
///
/// Enumerated rather than negated, so an edition nobody has checked is treated
/// as not honouring the policy, which is the safe direction.
const PRO_OR_HIGHER_EDITIONS: &[&str] = &[
    "Professional",
    "ProfessionalN",
    "ProfessionalWorkstation",
    "ProfessionalWorkstationN",
    "ProfessionalEducation",
    "ProfessionalEducationN",
    "Enterprise",
    "EnterpriseN",
    "EnterpriseS",
    "EnterpriseSN",
    "EnterpriseG",
    "EnterpriseGN",
    "Education",
    "EducationN",
    "IoTEnterprise",
    "IoTEnterpriseS",
];

fn pro_or_higher() -> Predicate {
    Predicate::EditionIn(
        PRO_OR_HIGHER_EDITIONS
            .iter()
            .map(|edition| (*edition).to_owned())
            .collect(),
    )
}

// User-scope toggles.
//
// These are preferred over machine-scope equivalents wherever both exist. A
// user-scope setting needs no elevation, so an unelevated check on a personal
// machine is already worth running rather than demanding a prompt before it
// says anything useful.

/// A setting that is a single value meaning on or off.
struct Toggle {
    target: Target,
    /// The stored value that means the collection matches desired policy.
    private_value: u32,
    /// The state that applies when no value is stored.
    absent_means: &'static str,
    /// Desired semantic state ("disabled" or "enabled").
    desired_state: &'static str,
}

impl Toggle {
    fn source(&self, host: &HostFacts) -> ManagementSource {
        read_source(host, &self.target)
    }

    fn probe(&self, ctx: &Context) -> Resolution {
        guard_for(ctx.host, self.probe_value(ctx), &self.target)
    }

    fn probe_value(&self, ctx: &Context) -> Resolution {
        let source = self.source(ctx.host);
        let other_state = if self.desired_state == "disabled" {
            "enabled"
        } else {
            "disabled"
        };
        match ctx.registry.read(&self.target, source) {
            Evidence::Present { value, .. } => match value.as_u32() {
                Some(stored) => Resolution::determined(
                    if stored == self.private_value {
                        SemanticState::new(self.desired_state)
                    } else {
                        SemanticState::new(other_state)
                    },
                    source,
                ),
                // A value we cannot interpret is malformed evidence, never a
                // silent fallback to the documented default.
                None => Resolution::uncertain(Uncertainty::Malformed, source),
            },
            Evidence::Absent { .. } => Resolution::determined(
                SemanticState::new(self.absent_means),
                ManagementSource::Default,
            ),
            Evidence::Denied { .. } => Resolution::uncertain(Uncertainty::Denied, source),
            Evidence::Malformed { .. } => Resolution::uncertain(Uncertainty::Malformed, source),
            Evidence::Unsupported { .. } => Resolution::uncertain(Uncertainty::Unsupported, source),
            _ => Resolution::uncertain(Uncertainty::Undetermined, source),
        }
    }

    fn apply(&self, ctx: &Context, prepare: &mut super::PrepareOperation) -> Result<(), String> {
        if let Some(refusal) = policy_write_refusal(ctx.host, &self.target) {
            return Err(refusal);
        }
        let current = ctx.registry.read(&self.target, self.source(ctx.host));
        let preimage = match current {
            Evidence::Present { value, .. } => {
                if value.as_u32() == Some(self.private_value) {
                    return Err("Target is already in desired state".to_owned());
                }
                Some(value)
            }
            Evidence::Absent { .. } => {
                if self.absent_means == self.desired_state {
                    return Err("Target is already in desired state (absent default)".to_owned());
                }
                None
            }
            Evidence::Denied { .. } => return Err("Permission denied reading target".to_owned()),
            _ => return Err("Target state undetermined".to_owned()),
        };
        let postimage = RawValue::u32(self.private_value);
        prepare(super::AppliedOp {
            target_key: crate::platform::windows::registry::key(&self.target),
            preimage,
            postimage: postimage.clone(),
        })?;
        if let Err(code) = ctx.registry.store(&self.target, Some(&postimage)) {
            if code == 5 {
                return Err(
                    "Permission denied: applying this control requires administrative privileges"
                        .to_owned(),
                );
            }
            return Err(format!("Registry write failed with error code {code}"));
        }
        if !matches!(ctx.registry.read(&self.target, self.source(ctx.host)),
            Evidence::Present { value, .. } if value == postimage)
        {
            return Err("Verification failed after writing setting".to_owned());
        }
        Ok(())
    }

    fn rollback(
        &self,
        ctx: &Context,
        op: &crate::journal::OperationJournal,
    ) -> Result<bool, String> {
        let preimage = &op.preimage;
        let postimage = &op.postimage;
        let current = ctx.registry.read(&self.target, self.source(ctx.host));
        if !op.verified
            && match (&current, preimage) {
                (Evidence::Present { value, .. }, Some(expected)) => value == expected,
                (Evidence::Absent { .. }, None) => true,
                _ => false,
            }
        {
            return Ok(false);
        }
        let current_matches = match current {
            Evidence::Present { value, .. } => value == *postimage,
            _ => false,
        };
        if !current_matches {
            return Err("Conflict detected: current value has changed externally".to_owned());
        }
        match preimage {
            Some(raw) => {
                if let Err(code) = ctx.registry.store(&self.target, Some(raw)) {
                    if code == 5 {
                        return Err("Permission denied: rolling back this control requires administrative privileges".to_owned());
                    }
                    return Err(format!("Rollback write failed with code {code}"));
                }
            }
            None => {
                if let Err(code) = ctx.registry.store(&self.target, None) {
                    if code == 5 {
                        return Err("Permission denied: rolling back this control requires administrative privileges".to_owned());
                    }
                    return Err(format!("Rollback deletion failed with code {code}"));
                }
            }
        }
        let restored = ctx.registry.read(&self.target, self.source(ctx.host));
        let verified = match (preimage, &restored) {
            (Some(expected), Evidence::Present { value, .. }) => value == expected,
            (None, Evidence::Absent { .. }) => true,
            _ => false,
        };
        if !verified {
            return Err("Verification failed after restoring setting during rollback".to_owned());
        }
        Ok(true)
    }
}

/// Whether this edition is one Microsoft documents the Pro-and-above
/// policies for. `None` when the edition is unknown.
fn is_pro_or_higher(host: &HostFacts) -> Option<bool> {
    host.edition.known().map(|edition| {
        PRO_OR_HIGHER_EDITIONS
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(edition))
    })
}

/// The machine policy that can override a per-user capability toggle.
///
/// The Policy CSP documents each `LetAppsAccess<X>` value as 0 for user in
/// control, 1 for force allow, and 2 for force deny, with per-app lists of
/// package family names that override the default for the listed apps.
/// Force allow wins over the per-user `Deny`, so a per-user read alone can
/// report a capability as off while every app can use it.
struct AppPrivacyPolicy {
    /// The default for all apps.
    default: Target,
    /// Apps that may use the capability whatever the default says.
    force_allow_apps: Target,
    /// Apps left to the per-user setting whatever the default says.
    user_in_control_apps: Target,
}

/// What the machine policy settles about a capability.
enum PolicyVerdict {
    /// The policy governs the state, or leaves it uncertain.
    Governs(Resolution),
    /// The per-user value decides, with a note on why the policy does not.
    UserDecides(Option<&'static str>),
}

impl AppPrivacyPolicy {
    fn verdict(&self, ctx: &Context) -> PolicyVerdict {
        let source = read_source(ctx.host, &self.default);
        let default = ctx.registry.read(&self.default, source);
        // A policy we could not read might be forcing access on, so nothing
        // but a clean read may fall through to the per-user value.
        if let Some(resolution) = unreadable(&default, source) {
            return PolicyVerdict::Governs(resolution);
        }
        let force_deny = match default {
            Evidence::Present { value, .. } => match value.as_u32() {
                Some(0) => false,
                Some(1) => {
                    return PolicyVerdict::Governs(
                        Resolution::determined(enabled(), source)
                            .guarded(WriteGuard::ShadowedByMachinePolicy)
                            .with_note(
                                "A machine policy forces access on for all apps, so the \
                                 per-user setting has no effect.",
                            ),
                    );
                }
                Some(2) => true,
                _ => {
                    return PolicyVerdict::Governs(Resolution::uncertain(
                        Uncertainty::Malformed,
                        source,
                    ));
                }
            },
            _ => false,
        };

        let allow_source = read_source(ctx.host, &self.force_allow_apps);
        let allow = ctx.registry.read(&self.force_allow_apps, allow_source);
        if let Some(resolution) = unreadable(&allow, allow_source) {
            return PolicyVerdict::Governs(resolution);
        }
        if matches!(allow, Evidence::Present { .. }) {
            return PolicyVerdict::Governs(
                Resolution::uncertain(Uncertainty::Undetermined, allow_source).with_note(
                    "A machine policy lists apps that are always allowed this access, so it \
                     is not off for every app.",
                ),
            );
        }
        if !force_deny {
            return PolicyVerdict::UserDecides(None);
        }
        // Microsoft documents the policy for Pro and above. Elsewhere, or when
        // the edition is unknown, it is not credited, and the per-user value,
        // which applies if the policy does not, decides.
        if is_pro_or_higher(ctx.host) != Some(true) {
            return PolicyVerdict::UserDecides(Some(
                "A machine policy denies this access, but Microsoft documents it for Pro and \
                 higher editions only, so the per-user setting is reported.",
            ));
        }
        let listed_source = read_source(ctx.host, &self.user_in_control_apps);
        let listed = ctx.registry.read(&self.user_in_control_apps, listed_source);
        if let Some(resolution) = unreadable(&listed, listed_source) {
            return PolicyVerdict::Governs(resolution);
        }
        if matches!(listed, Evidence::Present { .. }) {
            return PolicyVerdict::UserDecides(Some(
                "A machine policy denies this access but leaves some apps to the per-user \
                 setting, so the per-user setting is reported.",
            ));
        }
        PolicyVerdict::Governs(
            Resolution::determined(disabled(), source).guarded(WriteGuard::ShadowedByMachinePolicy),
        )
    }
}

/// A setting that is a string value meaning on or off (e.g. Deny vs Allow).
struct StringToggle {
    target: Target,
    /// The stored string that means the collection or capability is off.
    private_value: &'static str,
    /// The state that applies when no value is stored.
    absent_means: &'static str,
    /// The documented machine policy that overrides the per-user value, if any.
    policy: Option<AppPrivacyPolicy>,
}

impl StringToggle {
    fn probe(&self, ctx: &Context) -> Resolution {
        let note = match self.policy.as_ref().map(|policy| policy.verdict(ctx)) {
            Some(PolicyVerdict::Governs(resolution)) => return resolution,
            Some(PolicyVerdict::UserDecides(note)) => note,
            None => None,
        };
        let resolution = self.probe_user(ctx);
        match note {
            Some(note) => resolution.with_note(note),
            None => resolution,
        }
    }

    fn probe_user(&self, ctx: &Context) -> Resolution {
        match ctx.registry.read(&self.target, ManagementSource::User) {
            Evidence::Present { value, .. } => match value.as_str_lossy() {
                Some(stored) => Resolution::determined(
                    if stored.eq_ignore_ascii_case(self.private_value) {
                        disabled()
                    } else {
                        enabled()
                    },
                    ManagementSource::User,
                ),
                None => Resolution::uncertain(Uncertainty::Malformed, ManagementSource::User),
            },
            Evidence::Absent { .. } => Resolution::determined(
                SemanticState::new(self.absent_means),
                ManagementSource::Default,
            ),
            evidence => unreadable(&evidence, ManagementSource::User).unwrap_or_else(|| {
                Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::User)
            }),
        }
    }

    fn apply(&self, ctx: &Context, prepare: &mut super::PrepareOperation) -> Result<(), String> {
        // The evaluator already withholds remediation here. This is the second,
        // independent check at the point of writing.
        if let Some(PolicyVerdict::Governs(_)) =
            self.policy.as_ref().map(|policy| policy.verdict(ctx))
        {
            return Err(
                "Refused: a machine-wide app privacy policy governs this access, so the \
                 per-user value privr writes would not change what is in effect."
                    .to_owned(),
            );
        }
        let current = ctx.registry.read(&self.target, ManagementSource::User);
        let preimage = match current {
            Evidence::Present { value, .. } => {
                if value
                    .as_str_lossy()
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(self.private_value))
                    == Some(true)
                {
                    return Err("Target is already in desired state".to_owned());
                }
                Some(value)
            }
            Evidence::Absent { .. } => {
                if self.absent_means == "disabled" {
                    return Err("Target is already in desired state (absent default)".to_owned());
                }
                None
            }
            Evidence::Denied { .. } => return Err("Permission denied reading target".to_owned()),
            _ => return Err("Target state undetermined".to_owned()),
        };
        let postimage = RawValue::string_utf16(self.private_value);
        prepare(super::AppliedOp {
            target_key: crate::platform::windows::registry::key(&self.target),
            preimage,
            postimage: postimage.clone(),
        })?;
        if let Err(code) = ctx.registry.store(&self.target, Some(&postimage)) {
            return Err(format!("Registry write failed with error code {code}"));
        }
        if !matches!(ctx.registry.read(&self.target, ManagementSource::User),
            Evidence::Present { value, .. } if value == postimage)
        {
            return Err("Verification failed after writing setting".to_owned());
        }
        Ok(())
    }

    fn rollback(
        &self,
        ctx: &Context,
        op: &crate::journal::OperationJournal,
    ) -> Result<bool, String> {
        let preimage = &op.preimage;
        let postimage = &op.postimage;
        let current = ctx.registry.read(&self.target, ManagementSource::User);
        if !op.verified
            && match (&current, preimage) {
                (Evidence::Present { value, .. }, Some(expected)) => value == expected,
                (Evidence::Absent { .. }, None) => true,
                _ => false,
            }
        {
            return Ok(false);
        }
        let current_matches = match current {
            Evidence::Present { value, .. } => value == *postimage,
            _ => false,
        };
        if !current_matches {
            return Err("Conflict detected: current value has changed externally".to_owned());
        }
        match preimage {
            Some(raw) => {
                if let Err(code) = ctx.registry.store(&self.target, Some(raw)) {
                    return Err(format!("Rollback write failed with code {code}"));
                }
            }
            None => {
                if let Err(code) = ctx.registry.store(&self.target, None) {
                    return Err(format!("Rollback deletion failed with code {code}"));
                }
            }
        }
        let restored = ctx.registry.read(&self.target, ManagementSource::User);
        let verified = match (preimage, &restored) {
            (Some(expected), Evidence::Present { value, .. }) => value == expected,
            (None, Evidence::Absent { .. }) => true,
            _ => false,
        };
        if !verified {
            return Err("Verification failed after restoring setting during rollback".to_owned());
        }
        Ok(true)
    }
}

const FEEDBACK_FREQUENCY: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Siuf\Rules",
        "NumberOfSIUFInPeriod",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const WIFI_DATA_ACCESS: StringToggle = StringToggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\wifiData",
        "Value",
        View::Native,
    ),
    private_value: "Deny",
    absent_means: "enabled",
    // The Privacy Policy CSP documents no LetAppsAccess value for this
    // capability.
    policy: None,
};

const APP_PRIVACY_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";

const fn app_privacy_value(name: &'static str) -> Target {
    Target::new(Hive::LocalMachine, APP_PRIVACY_POLICY, name, View::Native)
}

const ACCOUNT_INFO_ACCESS: StringToggle = StringToggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\userAccountInformation",
        "Value",
        View::Native,
    ),
    private_value: "Deny",
    absent_means: "enabled",
    policy: Some(AppPrivacyPolicy {
        default: app_privacy_value("LetAppsAccessAccountInfo"),
        force_allow_apps: app_privacy_value("LetAppsAccessAccountInfo_ForceAllowTheseApps"),
        user_in_control_apps: app_privacy_value(
            "LetAppsAccessAccountInfo_UserInControlOfTheseApps",
        ),
    }),
};

const APP_ACTIVITY_ACCESS: StringToggle = StringToggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\activity",
        "Value",
        View::Native,
    ),
    private_value: "Deny",
    absent_means: "enabled",
    // Microsoft documents the activity capability as motion activity, which
    // the LetAppsAccessMotion policy governs.
    policy: Some(AppPrivacyPolicy {
        default: app_privacy_value("LetAppsAccessMotion"),
        force_allow_apps: app_privacy_value("LetAppsAccessMotion_ForceAllowTheseApps"),
        user_in_control_apps: app_privacy_value("LetAppsAccessMotion_UserInControlOfTheseApps"),
    }),
};

const LLMNR_MULTICAST: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
    "EnableMulticast",
    View::Native,
);

const LLMNR: Toggle = Toggle {
    target: LLMNR_MULTICAST,
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn probe_llmnr(ctx: &Context) -> Resolution {
    LLMNR.probe(ctx)
}

fn security_llmnr() -> Control {
    Control {
        spec: ControlSpec {
            id: "windows.security.llmnr".to_owned(),
            title: "Link-Local Multicast Name Resolution".to_owned(),
            section: "security".to_owned(),
            dimension: PostureDimension::NetworkExposure,
            friction: FrictionTier::Tier0Transparent,
            applicability: Applicability::new(vec![Variant::new(
                "windows",
                vec![Predicate::Platform(Platform::Windows)],
            )]),
            desired: disabled(),
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            verified_through: Some(windows_review_ceiling()),
            remediation: Remediation::Automatic,
            remediation_reason: None,
            min_profile: Profile::Baseline,
            requires_elevation: true,
        },

        title: "Link-Local Multicast Name Resolution",
        summary: "Windows broadcasts name queries in plaintext across local networks when DNS fails.",
        rationale: "LLMNR multicasts queries over UDP port 5355 without encryption or authentication. Attackers on the local network can spoof answers and harvest NetNTLM credentials.",
        tradeoff: Some("Fallback local name resolution without a DNS server is unavailable."),
        mitigation: Some(
            "Standard unicast DNS resolution through routers or DNS servers continues to function normally.",
        ),
        sources: &[Source {
            url: DNS_CLIENT_CSP,
            claim: "Documents multicast DNS resolution policy.",
            reviewed: "2026-12-28",
        }],
        probe: probe_llmnr,
        apply: Some(|ctx, prepare| LLMNR.apply(ctx, prepare)),
        rollback: Some(|ctx, op| LLMNR.rollback(ctx, op)),
    }
}

const TAILORED_EXPERIENCES: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "TailoredExperiencesWithDiagnosticDataEnabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const HISTORY_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\System",
    "AllowClipboardHistory",
    View::Native,
);

const CLIPBOARD_SETTINGS: &str = "Open Settings > System > Clipboard. Check Clipboard history and Sync across devices separately. Leave managed settings to your administrator.";
const CLIPBOARD_ROAMING: Source = Source {
    url: "https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.datatransfer.clipboard.isroamingenabled",
    claim: "IsRoamingEnabled reports whether clipboard data syncs across devices for the current user.",
    reviewed: "2026-12-18",
};

const CLIPBOARD_GUIDE: Source = Source {
    url: "https://support.microsoft.com/en-us/windows/apps/using-the-clipboard",
    claim: "Automatic and manual upload are choices when clipboard sync across devices is on.",
    reviewed: "2026-12-18",
};

fn probe_clipboard_history(ctx: &Context) -> Resolution {
    let source = read_source(ctx.host, &HISTORY_POLICY);
    let policy = ctx.registry.read(&HISTORY_POLICY, source);
    let unknown = |reason| Resolution::uncertain(reason, source).with_note(CLIPBOARD_SETTINGS);
    if let Some(read) = unreadable(&policy, source) {
        return read.with_note(CLIPBOARD_SETTINGS);
    }
    let blocked = match policy {
        Evidence::Present { value, .. } => match value.as_u32() {
            Some(0) => true,
            Some(1) => false,
            _ => return unknown(Uncertainty::Malformed),
        },
        Evidence::Absent { .. } => false,
        _ => return unknown(Uncertainty::Undetermined),
    };
    let policy_supported = ctx.host.edition.known().is_some_and(|edition| {
        PRO_OR_HIGHER_EDITIONS
            .iter()
            .any(|e| e.eq_ignore_ascii_case(edition))
    });
    let observed = ctx.clipboard.history();
    if blocked && !policy_supported {
        return unknown(Uncertainty::Undetermined)
            .with_note(format!("A history restriction is configured, but its enforcement on this edition is unverified. {CLIPBOARD_SETTINGS}"));
    }
    match (blocked, observed) {
        (true, Ok(true)) => unknown(Uncertainty::Undetermined)
            .with_note(format!("Policy blocks history but Windows reports it enabled. {CLIPBOARD_SETTINGS}")),
        (true, Ok(false)) => Resolution::determined(disabled(), source)
            .with_note("Device policy blocks history and Windows reports it off. This does not verify that old items were cleared."),
        (false, Ok(on)) => Resolution::determined(if on { enabled() } else { disabled() }, ManagementSource::User)
            .with_note(if on {
                "Local history is on. Turn off Clipboard history in Settings > System > Clipboard."
            } else {
                "Local history is off. Ordinary copy and paste still works."
            }),
        (_, Err(reason)) => Resolution::uncertain(reason, ManagementSource::Unknown)
            .with_note(format!("{} The current user's history status could not be read. {CLIPBOARD_SETTINGS}",
                if blocked { "Device policy blocks history." } else { "Permission to keep history does not establish use." })),
    }
}

fn probe_clipboard_sync(ctx: &Context) -> Resolution {
    match ctx.clipboard.roaming() {
        Ok(true) => Resolution::determined(enabled(), ManagementSource::User).with_note(
            "Sync is on. Turn off Sync across devices in Settings > System > Clipboard.",
        ),
        Ok(false) => Resolution::determined(disabled(), ManagementSource::User)
            .with_note("Sync across devices is off."),
        Err(reason) => {
            Resolution::uncertain(reason, ManagementSource::Unknown).with_note(CLIPBOARD_SETTINGS)
        }
    }
}

fn probe_clipboard_upload(ctx: &Context) -> Resolution {
    // A dormant mode is neither a pass nor a reading of the saved preference.
    // Do not dismiss the review on a build outside the verified range.
    match ctx.clipboard.roaming() {
        Ok(false) if ctx.host.version.known().is_some_and(|v| !v.exceeds_ceiling(&windows_review_ceiling())) => {
            let mut inactive = Resolution::skipped();
            inactive.honored = false;
            inactive.source = ManagementSource::User;
            inactive.with_note("Sync is off, so automatic upload is inactive. No action needed.")
        }
        Ok(true) => Resolution::uncertain(Uncertainty::Unsupported, ManagementSource::User)
            .with_note("Sync is on. In Settings > System > Clipboard, choose manual sharing if you keep sync enabled. Leave managed settings unchanged."),
        Ok(false) => Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::Unknown)
            .with_note("Sync appears off on an unverified Windows build. Check Settings > System > Clipboard."),
        Err(reason) => Resolution::uncertain(reason, ManagementSource::Unknown)
            .with_note("Windows could not confirm sync status. In Settings > System > Clipboard, check for manual sharing only if sync is on."),
    }
}

// Keep the old value bindings solely for conflict-checked rollback of old journals.
// Neither value is an authoritative status API or a documented way to change it.
const CLOUD_CLIPBOARD: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Clipboard",
        "CloudClipboardAutomaticUpload",
        View::Native,
    ),
    private_value: 0,
    absent_means: "disabled",
    desired_state: "disabled",
};

const CLOUD_CLIPBOARD_SYNC: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Clipboard",
        "AllowCrossDeviceClipboard",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const WEB_SEARCH: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Search",
        "BingSearchEnabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const SUGGESTED_APPS: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SilentInstalledAppsEnabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const START_SUGGESTIONS: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SubscribedContent-338389Enabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const SYSTEM_SUGGESTIONS: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SystemPaneSuggestionsEnabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const DEVICE_SEARCH_HISTORY: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\SearchSettings",
        "IsDeviceSearchHistoryEnabled",
        View::Native,
    ),
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

const THUMBNAIL_CACHE: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoThumbnailCache",
        View::Native,
    ),
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

// Microsoft Edge diagnostic data.
//
// `MetricsReportingEnabled`, which this control used to read and write, is
// documented as obsolete and ignored after Edge 88. Edge 122 and later honour
// `DiagnosticData` on Windows 10 and 11: 0 off, 1 required only, 2 optional.
// Machine policy takes precedence over user policy, and without either Edge
// follows its own optional diagnostic data setting, which `privr` cannot read.

/// The policy as an administrator sets it for every user.
const EDGE_DIAGNOSTIC_MACHINE: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Edge",
    "DiagnosticData",
    View::Native,
);

/// The policy for this user, which `privr` writes.
const EDGE_DIAGNOSTIC_USER: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Policies\Microsoft\Edge",
    "DiagnosticData",
    View::Native,
);

/// The obsolete policy, read only to say that it does nothing.
const EDGE_METRICS_OBSOLETE: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Policies\Microsoft\Edge",
    "MetricsReportingEnabled",
    View::Native,
);

/// The installed Microsoft Edge (Stable) version, recorded by Edge Update.
const EDGE_STABLE_VERSION: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}",
    "pv",
    View::Wow6432,
);

/// The first Edge version that honours `DiagnosticData` on Windows 10 and 11.
const EDGE_DIAGNOSTIC_DATA_MINIMUM: u32 = 122;

/// Writes the required-only value for this user. Verification and rollback go
/// through the same target the probe reads.
const EDGE_DIAGNOSTIC: Toggle = Toggle {
    target: EDGE_DIAGNOSTIC_USER,
    private_value: 1,
    absent_means: "user-choice",
    desired_state: "disabled",
};

fn decode_edge_diagnostic(value: &RawValue) -> Option<(SemanticState, Option<&'static str>)> {
    match value.as_u32()? {
        0 => Some((
            disabled(),
            Some(
                "DiagnosticData is 0, which also turns off required diagnostic data. Microsoft \
                 does not recommend it, and privr's own fix sets 1 (required only).",
            ),
        )),
        1 => Some((disabled(), None)),
        2 => Some((enabled(), None)),
        _ => None,
    }
}

/// Whether the installed Edge honours `DiagnosticData`.
///
/// `Ok(true)` for 122 or later, `Ok(false)` for an older Edge, and an error
/// resolution when the version cannot be read. An absent version means Edge
/// (Stable) is not installed, so there is nothing to govern.
fn edge_honours_diagnostic_data(ctx: &Context) -> Result<bool, Resolution> {
    let evidence = ctx
        .registry
        .read(&EDGE_STABLE_VERSION, ManagementSource::Default);
    if let Some(resolution) = unreadable(&evidence, ManagementSource::Default) {
        return Err(resolution);
    }
    match evidence {
        Evidence::Present { value, .. } => {
            let major = value
                .as_str_lossy()
                .and_then(|text| text.split('.').next().map(str::to_owned))
                .and_then(|major| major.trim().parse::<u32>().ok());
            match major {
                Some(major) => Ok(major >= EDGE_DIAGNOSTIC_DATA_MINIMUM),
                None => Err(Resolution::uncertain(
                    Uncertainty::Malformed,
                    ManagementSource::Default,
                )),
            }
        }
        _ => {
            let mut resolution =
                Resolution::uncertain(Uncertainty::Unsupported, ManagementSource::Default)
                    .with_note("Microsoft Edge (Stable) is not installed for all users here.");
            resolution.honored = false;
            Err(resolution)
        }
    }
}

/// Write the required-only value for this user, refusing when machine policy
/// is set, because machine policy takes precedence and the write would change
/// nothing in effect.
fn apply_edge_diagnostic_data(
    ctx: &Context,
    prepare: &mut super::PrepareOperation,
) -> Result<(), String> {
    let machine_source = read_source(ctx.host, &EDGE_DIAGNOSTIC_MACHINE);
    match ctx.registry.read(&EDGE_DIAGNOSTIC_MACHINE, machine_source) {
        Evidence::Absent { .. } => EDGE_DIAGNOSTIC.apply(ctx, prepare),
        Evidence::Present { .. } => Err(
            "Refused: a machine-wide DiagnosticData policy takes precedence over the per-user \
             value privr writes."
                .to_owned(),
        ),
        _ => Err("Refused: the machine-wide DiagnosticData policy could not be read.".to_owned()),
    }
}

fn probe_edge_diagnostic_data(ctx: &Context) -> Resolution {
    let honoured = match edge_honours_diagnostic_data(ctx) {
        Ok(honoured) => honoured,
        Err(resolution) => return resolution,
    };

    let obsolete_note = match ctx
        .registry
        .read(&EDGE_METRICS_OBSOLETE, ManagementSource::User)
    {
        Evidence::Present { .. } => Some(
            "MetricsReportingEnabled is also set for this user. Microsoft documents it as \
             obsolete after Edge 88, so it has no effect.",
        ),
        _ => None,
    };

    let machine_source = read_source(ctx.host, &EDGE_DIAGNOSTIC_MACHINE);
    let machine = ctx.registry.read(&EDGE_DIAGNOSTIC_MACHINE, machine_source);
    if let Some(resolution) = unreadable(&machine, machine_source) {
        return resolution;
    }
    let (resolution, value_note) = if let Evidence::Present { value, .. } = machine {
        // Machine policy wins, so a per-user write would change nothing.
        match decode_edge_diagnostic(&value) {
            Some((state, note)) => (
                Resolution::determined(state, machine_source)
                    .guarded(WriteGuard::ShadowedByMachinePolicy),
                note,
            ),
            None => return Resolution::uncertain(Uncertainty::Malformed, machine_source),
        }
    } else {
        let user_source = read_source(ctx.host, &EDGE_DIAGNOSTIC_USER);
        let user = ctx.registry.read(&EDGE_DIAGNOSTIC_USER, user_source);
        if let Some(resolution) = unreadable(&user, user_source) {
            return guard_for(ctx.host, resolution, &EDGE_DIAGNOSTIC_USER);
        }
        let (resolution, note) = match user {
            Evidence::Present { value, .. } => match decode_edge_diagnostic(&value) {
                Some((state, note)) => (Resolution::determined(state, user_source), note),
                None => return Resolution::uncertain(Uncertainty::Malformed, user_source),
            },
            _ => (
                Resolution::determined(
                    SemanticState::new("user-choice"),
                    ManagementSource::Default,
                ),
                Some(
                    "No DiagnosticData policy is set, so Edge follows its own optional \
                     diagnostic data setting, which privr cannot read. It is not reported as \
                     off.",
                ),
            ),
        };
        (guard_for(ctx.host, resolution, &EDGE_DIAGNOSTIC_USER), note)
    };

    let note = [value_note, obsolete_note]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let resolution = if note.is_empty() {
        resolution
    } else {
        resolution.with_note(note)
    };

    if honoured {
        let mut resolution = resolution;
        resolution.effect = crate::model::outcome::Effect::PendingRestart;
        let previous = resolution.note.take().unwrap_or_default();
        resolution.with_note(
            format!("{previous} {}", super::EDGE_RESTART)
                .trim()
                .to_owned(),
        )
    } else {
        let mut inert = resolution.configured_but_ineffective(
            Ineffective::SupersededBySetting,
            "The installed Microsoft Edge is older than version 122, which ignores the \
             DiagnosticData policy on Windows 10 and 11. Windows diagnostic data settings \
             govern it instead.",
        );
        inert.honored = false;
        inert
    }
}

/// Typing and inking personalisation, which is two values rather than one.
///
/// Both restrictions must be in place. Reporting the setting as off because one
/// of them is would be a false pass, and the two are set independently.
const IMPLICIT_TEXT: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Microsoft\InputPersonalization",
    "RestrictImplicitTextCollection",
    View::Native,
);
const IMPLICIT_INK: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Microsoft\InputPersonalization",
    "RestrictImplicitInkCollection",
    View::Native,
);

fn probe_input_personalization(ctx: &Context) -> Resolution {
    let mut all_restricted = true;

    for target in [&IMPLICIT_TEXT, &IMPLICIT_INK] {
        match ctx.registry.read(target, ManagementSource::User) {
            Evidence::Present { value, .. } => match value.as_u32() {
                // One means collection is restricted. Note the polarity is the
                // opposite of most toggles in this catalogue.
                Some(1) => {}
                Some(_) => all_restricted = false,
                None => {
                    return Resolution::uncertain(Uncertainty::Malformed, ManagementSource::User);
                }
            },
            // Absent means unrestricted, which is the collecting state.
            Evidence::Absent { .. } => all_restricted = false,
            Evidence::Denied { .. } => {
                return Resolution::uncertain(Uncertainty::Denied, ManagementSource::User);
            }
            _ => {
                return Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::User);
            }
        }
    }

    Resolution::determined(
        if all_restricted {
            disabled()
        } else {
            enabled()
        },
        ManagementSource::User,
    )
}

/// Build a control around a single user-scope toggle.
#[allow(clippy::too_many_arguments)]
fn toggle_control(
    id: &str,
    section: &str,
    title: &'static str,
    summary: &'static str,
    rationale: &'static str,
    tradeoff: Option<&'static str>,
    mitigation: Option<&'static str>,
    sources: &'static [Source],
    probe: fn(&Context) -> Resolution,
    apply: Option<super::ApplyFn>,
    rollback: Option<super::RollbackFn>,
) -> Control {
    toggle_control_with_desired(
        id,
        section,
        title,
        disabled(),
        summary,
        rationale,
        tradeoff,
        mitigation,
        sources,
        probe,
        apply,
        rollback,
    )
}

fn profile_for_control(id: &str, section: &str) -> Profile {
    match section {
        "telemetry" | "diagnostics" | "advertising" | "browser" | "shell" => Profile::Baseline,
        "delivery-optimization" => Profile::Baseline,
        "ai" | "clipboard" | "explorer" | "experience" | "input" | "search" => Profile::Strict,
        "capability" => match id {
            "windows.capability.activity" => Profile::Strict,
            _ => Profile::Restrictive,
        },
        "storage" => match id {
            "windows.storage.pagefile-clear" => Profile::Restrictive,
            _ => Profile::Strict,
        },
        "security" => match id {
            "windows.security.llmnr" | "windows.security.wpad" => Profile::Baseline,
            "windows.security.ncsi-probing" => Profile::Strict,
            _ => Profile::Restrictive,
        },
        _ => Profile::Baseline,
    }
}

fn dimension_and_friction_for_control(id: &str, section: &str) -> (PostureDimension, FrictionTier) {
    match section {
        "advertising" => (
            PostureDimension::BehavioralCommercial,
            FrictionTier::Tier0Transparent,
        ),
        "experience" => match id {
            "windows.experience.start-suggestions" => (
                PostureDimension::BehavioralCommercial,
                FrictionTier::Tier1Cosmetic,
            ),
            _ => (
                PostureDimension::BehavioralCommercial,
                FrictionTier::Tier0Transparent,
            ),
        },
        "search" => match id {
            "windows.search.web" => (
                PostureDimension::BehavioralCommercial,
                FrictionTier::Tier1Cosmetic,
            ),
            _ => (
                PostureDimension::ForensicResidue,
                FrictionTier::Tier0Transparent,
            ),
        },
        "storage" => match id {
            "windows.storage.thumbnail-cache" => (
                PostureDimension::ForensicResidue,
                FrictionTier::Tier2WorkflowAltering,
            ),
            "windows.storage.pagefile-clear" => (
                PostureDimension::ForensicResidue,
                FrictionTier::Tier2WorkflowAltering,
            ),
            _ => (
                PostureDimension::ForensicResidue,
                FrictionTier::Tier0Transparent,
            ),
        },
        "security" => match id {
            "windows.security.ncsi-probing" => (
                PostureDimension::NetworkExposure,
                FrictionTier::Tier1Cosmetic,
            ),
            _ => (
                PostureDimension::NetworkExposure,
                FrictionTier::Tier0Transparent,
            ),
        },
        "diagnostics" => (
            PostureDimension::DiagnosticCrash,
            FrictionTier::Tier0Transparent,
        ),
        "delivery-optimization" => (
            PostureDimension::NetworkExposure,
            FrictionTier::Tier0Transparent,
        ),
        "input" => (
            PostureDimension::AmbientSensor,
            FrictionTier::Tier0Transparent,
        ),
        "explorer" => (
            PostureDimension::ForensicResidue,
            FrictionTier::Tier1Cosmetic,
        ),
        "clipboard" => (
            PostureDimension::ForensicResidue,
            FrictionTier::Tier2WorkflowAltering,
        ),
        "ai" => (
            PostureDimension::BehavioralCommercial,
            FrictionTier::Tier0Transparent,
        ),
        "browser" => (
            PostureDimension::BehavioralCommercial,
            FrictionTier::Tier0Transparent,
        ),
        "shell" => (
            PostureDimension::ForensicResidue,
            FrictionTier::Tier2WorkflowAltering,
        ),
        "capability" => (PostureDimension::AmbientSensor, FrictionTier::Tier1Cosmetic),
        _ => (
            PostureDimension::BehavioralCommercial,
            FrictionTier::Tier0Transparent,
        ),
    }
}

fn requires_elevation_for_control(id: &str, section: &str) -> bool {
    if id == "windows.ai.recall-snapshot" {
        return true;
    }
    match section {
        "delivery-optimization" => true,
        "security" => true,
        "diagnostics" => !matches!(id, "windows.diagnostics.feedback"),
        "storage" => true,
        _ => false,
    }
}

fn windows_review_ceiling() -> OsVersion {
    OsVersion::new(vec![10, 0, 26300], "10.0.26300")
}

fn version(components: &[u32], display: &str) -> OsVersion {
    OsVersion::new(components.to_vec(), display)
}

/// Where a control applies.
///
/// Most controls apply to every Windows host. The exceptions carry the edition
/// and build range their vendor documentation states, so a host outside it
/// reports not applicable instead of a pass on a value the platform ignores.
fn applicability_for_control(id: &str) -> Applicability {
    let windows = Predicate::Platform(Platform::Windows);
    match id {
        "windows.clipboard.history"
        | "windows.clipboard.cloud-sync"
        | "windows.clipboard.cross-device" => Applicability::new(vec![Variant::new(
            "windows-10-1809-or-later",
            vec![
                windows,
                Predicate::VersionAtLeast(version(&[10, 0, 17763], "10.0.17763")),
            ],
        )]),
        "windows.explorer.recent-files" | "windows.explorer.frequent-folders" => {
            Applicability::new(vec![Variant::new(
                "windows-11",
                vec![
                    windows,
                    Predicate::VersionAtLeast(version(&[10, 0, 22000], "10.0.22000")),
                ],
            )])
        }
        "windows.ai.recall-snapshot" => Applicability::new(vec![Variant::new(
            "windows",
            vec![
                windows,
                Predicate::VersionAtLeast(version(&[10, 0, 26100, 3915], "10.0.26100.3915")),
            ],
        )]),
        // TurnOffWindowsCopilot is deprecated, Pro and above only, and does not
        // govern the Copilot app. It is listed for 21H2 and 22H2 of Windows 10
        // from the November 2023 update, and for Windows 11 22H2 and 23H2. The
        // Copilot app replaced the legacy Copilot in Windows experience on
        // Windows 11 from the September 2024 optional update (22621.4249 and
        // 22631.4249, and every 24H2 build) and on Windows 10 from the
        // November 2024 update (19044.5131 and 19045.5131). From those builds
        // a set policy says nothing about the app, so the control applies
        // only before them.
        "windows.ai.copilot-shell" => Applicability::new(vec![
            Variant::new(
                "windows-10-21h2",
                vec![
                    windows.clone(),
                    pro_or_higher(),
                    Predicate::VersionAtLeast(version(&[10, 0, 19044, 3758], "10.0.19044.3758")),
                    Predicate::VersionBelow(version(&[10, 0, 19044, 5131], "10.0.19044.5131")),
                ],
            ),
            Variant::new(
                "windows-10-22h2",
                vec![
                    windows.clone(),
                    pro_or_higher(),
                    Predicate::VersionAtLeast(version(&[10, 0, 19045, 3758], "10.0.19045.3758")),
                    Predicate::VersionBelow(version(&[10, 0, 19045, 5131], "10.0.19045.5131")),
                ],
            ),
            Variant::new(
                "windows-11-22h2",
                vec![
                    windows.clone(),
                    pro_or_higher(),
                    Predicate::VersionAtLeast(version(&[10, 0, 22621, 2361], "10.0.22621.2361")),
                    Predicate::VersionBelow(version(&[10, 0, 22621, 4249], "10.0.22621.4249")),
                ],
            ),
            Variant::new(
                "windows-11-23h2",
                vec![
                    windows,
                    pro_or_higher(),
                    Predicate::VersionAtLeast(version(&[10, 0, 22631], "10.0.22631")),
                    Predicate::VersionBelow(version(&[10, 0, 22631, 4249], "10.0.22631.4249")),
                ],
            ),
        ]),
        // BitLocker policy and Kernel DMA Protection policy are Pro and above.
        "windows.storage.bitlocker-cipher" | "windows.storage.dma-protection" => {
            Applicability::new(vec![Variant::new(
                "windows-pro-or-higher",
                vec![windows, pro_or_higher()],
            )])
        }
        _ => Applicability::new(vec![Variant::new("windows", vec![windows])]),
    }
}

/// A control whose observation cannot establish the behaviour on its own.
///
/// The evaluator reports a manual control for review whatever it reads, and a
/// manual control never offers automatic remediation.
fn manual(mut control: Control) -> Control {
    control.spec.maturity = Maturity::Manual;
    control.spec.remediation = Remediation::Guided;
    control
}

/// An audit-only control whose enforcement would cause irreversible data loss.
///
/// Clearing `apply` and `rollback` ensures neither `apply` nor `rollback`
/// treats the underlying setting as safely reversible.
fn irreversible_audit_only(mut control: Control) -> Control {
    control.spec.reversibility = Reversibility::Irreversible;
    control.spec.remediation = Remediation::AuditOnly;
    control.apply = None;
    control.rollback = None;
    control
}

/// Build a control with a specified desired state.
#[allow(clippy::too_many_arguments)]
fn toggle_control_with_desired(
    id: &str,
    section: &str,
    title: &'static str,
    desired: SemanticState,
    summary: &'static str,
    rationale: &'static str,
    tradeoff: Option<&'static str>,
    mitigation: Option<&'static str>,
    sources: &'static [Source],
    probe: fn(&Context) -> Resolution,
    apply: Option<super::ApplyFn>,
    rollback: Option<super::RollbackFn>,
) -> Control {
    let (dimension, friction) = dimension_and_friction_for_control(id, section);
    Control {
        spec: ControlSpec {
            id: id.to_owned(),
            title: title.to_owned(),
            section: section.to_owned(),
            dimension,
            friction,
            applicability: applicability_for_control(id),

            desired,
            reversibility: Reversibility::Exact,
            maturity: Maturity::Automated,
            verified_through: Some(windows_review_ceiling()),
            remediation: if apply.is_some() {
                Remediation::Automatic
            } else {
                Remediation::AuditOnly
            },
            remediation_reason: None,
            min_profile: profile_for_control(id, section),
            requires_elevation: requires_elevation_for_control(id, section),
        },
        title,
        summary,
        rationale,
        tradeoff,
        mitigation,
        sources,
        probe,
        apply,
        rollback,
    }
}

const COPILOT_APP_DOCS: &str =
    "https://learn.microsoft.com/windows/client-management/manage-windows-copilot";
const WINDOWS_11_RELEASES: &str =
    "https://learn.microsoft.com/windows/release-health/windows11-release-information";
const WINDOWS_10_RELEASES: &str =
    "https://learn.microsoft.com/windows/release-health/release-information";
const WINDOWS_AI_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-windowsai";
const DELIVERY_OPTIMIZATION_DOCS: &str =
    "https://learn.microsoft.com/windows/deployment/do/waas-delivery-optimization-reference";
const WINHTTP_DOCS: &str = "https://learn.microsoft.com/troubleshoot/windows-server/networking/disable-http-proxy-auth-features";

const COPILOT_SHELL: Toggle = Toggle {
    target: Target::new(
        Hive::CurrentUser,
        r"Software\Policies\Microsoft\Windows\WindowsCopilot",
        "TurnOffWindowsCopilot",
        View::Native,
    ),
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

const RECALL_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
    "DisableAIDataAnalysis",
    View::Native,
);

const RECALL_SNAPSHOTS: Toggle = Toggle {
    target: RECALL_POLICY,
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn probe_recall_snapshots(ctx: &Context) -> Resolution {
    if let Fact::Known(ref ver) = ctx.host.version
        && !ver.at_least(&OsVersion::new(vec![10, 0, 26100, 3915], "10.0.26100.3915"))
    {
        return Resolution::inert(disabled(), ManagementSource::Default).with_note(format!(
            "Windows Recall is not present on Windows build {} (requires build 10.0.26100.3915 or newer).",
            ver.display
        ));
    }
    RECALL_SNAPSHOTS.probe(ctx)
}

const DELIVERY_OPTIMIZATION_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
    "DODownloadMode",
    View::Native,
);

const DELIVERY_OPTIMIZATION: Toggle = Toggle {
    target: DELIVERY_OPTIMIZATION_POLICY,
    private_value: 0,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn probe_delivery_optimization(ctx: &Context) -> Resolution {
    let source = read_source(ctx.host, &DELIVERY_OPTIMIZATION_POLICY);
    let evidence = ctx.registry.read(&DELIVERY_OPTIMIZATION_POLICY, source);
    let resolution = match evidence {
        Evidence::Present { value, .. } => match value.as_u32() {
            Some(0) | Some(99) => Resolution::determined(disabled(), source),
            Some(_) => Resolution::determined(enabled(), source),
            None => Resolution::uncertain(Uncertainty::Malformed, source),
        },
        Evidence::Absent { .. } => Resolution::determined(enabled(), ManagementSource::Default),
        evidence => unreadable(&evidence, source)
            .unwrap_or_else(|| Resolution::uncertain(Uncertainty::Undetermined, source)),
    };
    guard_for(ctx.host, resolution, &DELIVERY_OPTIMIZATION_POLICY)
}

const WPAD_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
    "DisableWpad",
    View::Native,
);

const WPAD: Toggle = Toggle {
    target: WPAD_POLICY,
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

const WPAD_SCOPE: &str = "This covers apps that use WinHTTP. Browsers and other apps can still follow Automatically detect settings, under Network, Proxy in Settings. privr does not read that switch.";

/// `DisableWpad` works from Windows 10 1809 and Server 2019 on, and only for
/// WinHTTP. An older build ignores it, so the value says nothing there, or on
/// a build that could not be read.
///
/// Microsoft documents the per-user switch only through a WinHTTP function
/// that needs unsafe code, so the result names what it leaves out.
fn probe_wpad(ctx: &Context) -> Resolution {
    let resolution = WPAD.probe(ctx);
    if resolution.state.is_none() {
        return resolution;
    }
    let (reason, note) = match &ctx.host.version {
        Fact::Known(ver) if ver.at_least(&OsVersion::new(vec![10, 0, 17763], "10.0.17763")) => {
            return resolution.with_note(WPAD_SCOPE);
        }
        Fact::Known(_) => (
            Uncertainty::Unsupported,
            "DisableWpad works only from Windows build 17763 on, so its value does not show what this build does.",
        ),
        _ => (
            Uncertainty::Undetermined,
            "DisableWpad works only from Windows build 17763 on, and this build could not be read.",
        ),
    };
    Resolution::uncertain(reason, ManagementSource::LocalPolicy).with_note(note)
}

const CRASH_DUMP_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SYSTEM\CurrentControlSet\Control\CrashControl",
    "CrashDumpEnabled",
    View::Native,
);

const CRASH_DUMP_RESTART: &str = "Windows applies a changed crash dump setting after a restart. This check cannot tell whether one has happened since the value was set.";

fn probe_crash_dump_scope(ctx: &Context) -> Resolution {
    let mut resolution = match ctx
        .registry
        .read(&CRASH_DUMP_POLICY, ManagementSource::LocalPolicy)
    {
        Evidence::Present { value, .. } => match value.as_u32() {
            Some(0) | Some(3) => Resolution::determined(disabled(), ManagementSource::LocalPolicy),
            Some(_) => Resolution::determined(enabled(), ManagementSource::LocalPolicy),
            None => Resolution::uncertain(Uncertainty::Malformed, ManagementSource::LocalPolicy),
        },
        Evidence::Absent { .. } => Resolution::determined(enabled(), ManagementSource::Default),
        Evidence::Denied { .. } => {
            Resolution::uncertain(Uncertainty::Denied, ManagementSource::LocalPolicy)
        }
        Evidence::Malformed { .. } => {
            Resolution::uncertain(Uncertainty::Malformed, ManagementSource::LocalPolicy)
        }
        _ => Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::LocalPolicy),
    };
    // Windows reads this value at startup, and no safe interface here shows
    // whether it changed since. Only a good reading needs the warning.
    if resolution.source == ManagementSource::LocalPolicy && resolution.state == Some(disabled()) {
        resolution.effect = crate::model::outcome::Effect::PendingReboot;
        return resolution.with_note(CRASH_DUMP_RESTART);
    }
    resolution
}

const INVENTORY_COLLECTOR_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\AppCompat",
    "DisableInventory",
    View::Native,
);

const INVENTORY_COLLECTOR: Toggle = Toggle {
    target: INVENTORY_COLLECTOR_POLICY,
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn probe_inventory_collector(ctx: &Context) -> Resolution {
    INVENTORY_COLLECTOR.probe(ctx)
}

const NCSI_ACTIVE_PROBE: Target = Target::new(
    Hive::LocalMachine,
    r"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet",
    "EnableActiveProbing",
    View::Native,
);

const NCSI_POLICY_OVERRIDE: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator",
    "NoActiveProbe",
    View::Native,
);

const NCSI_PROBING: Toggle = Toggle {
    target: NCSI_POLICY_OVERRIDE,
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

fn probe_ncsi_probing(ctx: &Context) -> Resolution {
    if edition_credits(ctx.host, &NCSI_POLICY_OVERRIDE) {
        return guard_for(ctx.host, probe_ncsi_value(ctx), &NCSI_POLICY_OVERRIDE);
    }
    // The service setting is not a policy, so it stands on any edition. A set
    // policy that agrees adds nothing, and one that disagrees leaves it open.
    let source = read_source(ctx.host, &NCSI_POLICY_OVERRIDE);
    let policy = ctx.registry.read(&NCSI_POLICY_OVERRIDE, source);
    let service = probe_ncsi_service(ctx);
    let resolution = match &policy {
        Evidence::Absent { .. } => service,
        Evidence::Present { value, .. } => match value.as_u32() {
            None => Resolution::uncertain(Uncertainty::Malformed, source),
            Some(stored) => {
                let state = if stored == 1 { disabled() } else { enabled() };
                if service.uncertainty.is_some() || service.state.as_ref() == Some(&state) {
                    service
                } else {
                    Resolution::uncertain(Uncertainty::Undetermined, source)
                        .with_note(UNCREDITED_POLICY_NOTE)
                }
            }
        },
        evidence => unreadable(evidence, source)
            .unwrap_or_else(|| Resolution::uncertain(Uncertainty::Undetermined, source)),
    };
    let resolution = if resolution.state == Some(enabled()) {
        resolution.with_note(UNAVAILABLE_POLICY_NOTE)
    } else {
        resolution
    };
    resolution.guarded(WriteGuard::UndocumentedForEdition)
}

fn probe_ncsi_value(ctx: &Context) -> Resolution {
    let policy_source = read_source(ctx.host, &NCSI_POLICY_OVERRIDE);
    let policy = ctx.registry.read(&NCSI_POLICY_OVERRIDE, policy_source);
    // Only a clean absent policy may fall through to the service setting. A
    // denied or undetermined policy read might be the value in force.
    if let Some(resolution) = unreadable(&policy, policy_source) {
        return resolution;
    }
    if let Evidence::Present { value, .. } = policy {
        return match value.as_u32() {
            Some(1) => Resolution::determined(disabled(), policy_source),
            Some(_) => Resolution::determined(enabled(), policy_source),
            None => Resolution::uncertain(Uncertainty::Malformed, policy_source),
        };
    }
    probe_ncsi_service(ctx)
}

fn probe_ncsi_service(ctx: &Context) -> Resolution {
    match ctx
        .registry
        .read(&NCSI_ACTIVE_PROBE, ManagementSource::LocalPolicy)
    {
        Evidence::Present { value, .. } => match value.as_u32() {
            Some(0) => Resolution::determined(disabled(), ManagementSource::LocalPolicy),
            Some(_) => Resolution::determined(enabled(), ManagementSource::LocalPolicy),
            None => Resolution::uncertain(Uncertainty::Malformed, ManagementSource::LocalPolicy),
        },
        Evidence::Absent { .. } => Resolution::determined(enabled(), ManagementSource::Default),
        Evidence::Denied { .. } => {
            Resolution::uncertain(Uncertainty::Denied, ManagementSource::LocalPolicy)
        }
        Evidence::Malformed { .. } => {
            Resolution::uncertain(Uncertainty::Malformed, ManagementSource::LocalPolicy)
        }
        _ => Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::LocalPolicy),
    }
}

const CRASH_RESTART_DOCS: &str =
    "https://learn.microsoft.com/troubleshoot/windows-server/performance/memory-dump-file-options";
const CRASH_CONTROL_DOCS: &str = "https://learn.microsoft.com/windows-hardware/drivers/debugger/varieties-of-kernel-mode-dump-files";
const APPCOMPAT_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-appcompat";
const NCSI_DOCS: &str =
    "https://learn.microsoft.com/windows-server/networking/ncsi/ncsi-frequently-asked-questions";
const PRIVACY_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-privacy";
const APP_CAPABILITY_DOCS: &str =
    "https://learn.microsoft.com/windows/apps/package-and-deploy/app-capability-declarations";
const TEXTINPUT_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-textinput";
const SEARCH_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-search";
const EXPERIENCE_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-experience";
const SYSTEM_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-system";
const DNS_CLIENT_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-dnsclient";
const FILE_EXPLORER_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-windowsexplorer";
const EDGE_POLICY_DOCS: &str =
    "https://learn.microsoft.com/deployedge/microsoft-edge-browser-policies/diagnosticdata";
const EDGE_OBSOLETE_POLICY_DOCS: &str =
    "https://learn.microsoft.com/deployedge/microsoft-edge-policies/metricsreportingenabled";
const EDGE_UPDATE_POLICY_DOCS: &str =
    "https://learn.microsoft.com/deployedge/microsoft-edge-update-policies";
const DMAGUARD_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-dmaguard";
const BITLOCKER_CONFIGURE_DOCS: &str = "https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/configure";
const BITLOCKER_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-bitlocker";
const ERROR_REPORTING_CSP: &str =
    "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-errorreporting";
const WER_SETTINGS_DOCS: &str = "https://learn.microsoft.com/windows/win32/wer/wer-settings";
const PAGEFILE_CLEAR_DOCS: &str = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/shutdown-clear-virtual-memory-pagefile";
const FSUTIL_BEHAVIOR_DOCS: &str =
    "https://learn.microsoft.com/windows-server/administration/windows-commands/fsutil-behavior";

const ERROR_REPORTING_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting",
    "Disabled",
    View::Native,
);

const ERROR_REPORTING: Toggle = Toggle {
    target: ERROR_REPORTING_POLICY,
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

/// The documented Windows Error Reporting setting, which is not a policy and
/// carries no edition limit in Microsoft's reference. privr uses it where the
/// policy is not documented, so those editions still get a working change.
const ERROR_REPORTING_SETTING: Toggle = Toggle {
    target: Target::new(
        Hive::LocalMachine,
        ERROR_REPORTING_SETTINGS_KEY,
        "Disabled",
        View::Native,
    ),
    private_value: 1,
    absent_means: "enabled",
    desired_state: "disabled",
};

/// The per-user copy of the same setting.
const ERROR_REPORTING_USER: Target = Target::new(
    Hive::CurrentUser,
    ERROR_REPORTING_SETTINGS_KEY,
    "Disabled",
    View::Native,
);

const ERROR_REPORTING_SETTINGS_KEY: &str = r"SOFTWARE\Microsoft\Windows\Windows Error Reporting";

fn probe_error_reporting(ctx: &Context) -> Resolution {
    if edition_credits(ctx.host, &ERROR_REPORTING_POLICY) {
        return ERROR_REPORTING.probe(ctx);
    }
    let machine = ERROR_REPORTING_SETTING.probe(ctx);
    let source = read_source(ctx.host, &ERROR_REPORTING_POLICY);
    let policy = ctx.registry.read(&ERROR_REPORTING_POLICY, source);
    if let Some(resolution) = unreadable(&policy, source) {
        return resolution.guarded(WriteGuard::UndocumentedForEdition);
    }
    if let Evidence::Present { value, .. } = &policy {
        let state = match value.as_u32() {
            Some(1) => disabled(),
            Some(_) => enabled(),
            None => {
                return Resolution::uncertain(Uncertainty::Malformed, source)
                    .guarded(WriteGuard::UndocumentedForEdition);
            }
        };
        if machine.uncertainty.is_none() && machine.state.as_ref() != Some(&state) {
            return Resolution::uncertain(Uncertainty::Undetermined, source)
                .with_note(UNCREDITED_POLICY_NOTE)
                .guarded(WriteGuard::UndocumentedForEdition);
        }
    }
    // Microsoft lists the same value under both hives without saying which
    // wins, so a per-user value that turns reporting back on leaves it open.
    let user = ctx
        .registry
        .read(&ERROR_REPORTING_USER, ManagementSource::User);
    if machine.state != Some(disabled()) {
        // A write whose result could not be confirmed must not be offered.
        let confirmable = [&policy, &user].into_iter().all(|evidence| match evidence {
            Evidence::Absent { .. } => true,
            Evidence::Present { value, .. } => value.as_u32() == Some(1),
            _ => false,
        });
        return if confirmable || machine.uncertainty.is_some() {
            machine
        } else {
            machine
                .with_note(
                    "Another error reporting value on this machine conflicts with the setting \
                     privr would change, so privr offers no change.",
                )
                .guarded(WriteGuard::UndocumentedForEdition)
        };
    }
    match user {
        Evidence::Absent { .. } => machine,
        Evidence::Present { value, .. } if value.as_u32() == Some(1) => machine,
        Evidence::Present { .. } => {
            Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::User).with_note(
                "The machine setting turns error reporting off and the per-user setting does \
                 not. Microsoft does not document which one wins.",
            )
        }
        evidence => unreadable(&evidence, ManagementSource::User).unwrap_or_else(|| {
            Resolution::uncertain(Uncertainty::Undetermined, ManagementSource::User)
        }),
    }
}

fn apply_error_reporting(
    ctx: &Context,
    prepare: &mut super::PrepareOperation,
) -> Result<(), String> {
    if edition_credits(ctx.host, &ERROR_REPORTING_POLICY) {
        ERROR_REPORTING.apply(ctx, prepare)
    } else {
        ERROR_REPORTING_SETTING.apply(ctx, prepare)
    }
}

/// Undo whichever target the journal recorded, whatever this edition would
/// choose today: an earlier release, or an edition upgrade, may differ.
fn rollback_error_reporting(
    ctx: &Context,
    op: &crate::journal::OperationJournal,
) -> Result<bool, String> {
    let key = crate::platform::windows::registry::key;
    if op.target_key == key(&ERROR_REPORTING_SETTING.target) {
        ERROR_REPORTING_SETTING.rollback(ctx, op)
    } else {
        ERROR_REPORTING.rollback(ctx, op)
    }
}

const PAGEFILE_CLEAR_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
    "ClearPageFileAtShutdown",
    View::Native,
);

const PAGEFILE_CLEAR: Toggle = Toggle {
    target: PAGEFILE_CLEAR_POLICY,
    private_value: 1,
    absent_means: "disabled",
    desired_state: "enabled",
};

fn probe_pagefile_clear(ctx: &Context) -> Resolution {
    PAGEFILE_CLEAR.probe(ctx)
}

const BITLOCKER_POLICY_DOCS: &str = "https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/bitlocker-group-policy-settings";
const KERNEL_DMA_DOCS: &str = "https://learn.microsoft.com/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt";

const BITLOCKER_CIPHER_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\FVE",
    "EncryptionMethodWithXtsOs",
    View::Native,
);

/// Kept so a change journaled by an earlier release can still be rolled back.
/// This control no longer applies anything: the policy alone proves nothing
/// about the cipher the operating system volume actually uses.
const BITLOCKER_CIPHER: Toggle = Toggle {
    target: BITLOCKER_CIPHER_POLICY,
    private_value: 7,
    absent_means: "disabled",
    desired_state: "enabled",
};

fn decode_bitlocker_cipher(method: u32) -> Option<SemanticState> {
    match method {
        3 => Some(SemanticState::new("aes-cbc-128")),
        4 => Some(SemanticState::new("aes-cbc-256")),
        6 => Some(SemanticState::new("xts-aes-128")),
        7 => Some(SemanticState::new("xts-aes-256")),
        _ => None,
    }
}

const BITLOCKER_POLICY_ONLY_NOTE: &str = "This is the cipher policy for drives encrypted from now \
     on, not the cipher of the operating system drive. It has no effect on a drive that is \
     already encrypted, and none when BitLocker is off. privr cannot read the drive's actual \
     encryption method without administrator WMI access. To check it, run \
     'manage-bde -status C:' in an elevated terminal and read Encryption Method.";

/// Read the configured BitLocker cipher policy for operating system drives.
///
/// The control is manual: the evaluator reports it for review whatever this
/// returns, because a policy value is never evidence of the cipher in use.
fn probe_bitlocker_cipher(ctx: &Context) -> Resolution {
    let source = read_source(ctx.host, &BITLOCKER_CIPHER_POLICY);
    let evidence = ctx.registry.read(&BITLOCKER_CIPHER_POLICY, source);
    if let Some(resolution) = unreadable(&evidence, source) {
        return resolution;
    }
    let resolution = match evidence {
        Evidence::Present { value, .. } => match value.as_u32().and_then(decode_bitlocker_cipher) {
            Some(state) => Resolution::determined(state, source),
            None => return Resolution::uncertain(Uncertainty::Malformed, source),
        },
        // Microsoft documents XTS-AES 128 as the method when unconfigured.
        _ => Resolution::determined(SemanticState::new("xts-aes-128"), ManagementSource::Default),
    };
    guard_for(ctx.host, resolution, &BITLOCKER_CIPHER_POLICY).with_note(BITLOCKER_POLICY_ONLY_NOTE)
}

const DMA_PROTECTION_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection",
    "DeviceEnumerationPolicy",
    View::Native,
);

/// Kept so a change journaled by an earlier release can still be rolled back.
/// This control no longer applies anything: value 1 is the documented default,
/// and the policy is inert unless firmware Kernel DMA Protection is on, which
/// `privr` cannot read safely.
const DMA_PROTECTION: Toggle = Toggle {
    target: DMA_PROTECTION_POLICY,
    private_value: 1,
    absent_means: "disabled",
    desired_state: "enabled",
};

const DMA_FIRMWARE_NOTE: &str = "This policy only takes effect when the firmware supports and \
     enables Kernel DMA Protection, which privr cannot read safely. Open System Information \
     (msinfo32) and check that Kernel DMA Protection is On. Value 0 blocks every incompatible \
     external device, 1 (the default) allows them after sign-in or unlock, and 2 allows them \
     always.";

/// Read the external device enumeration policy for Kernel DMA Protection.
///
/// 0 (block all) and 1 (after sign-in, the documented default when absent) are
/// both restricted. 2 allows every incompatible device. The control is manual
/// because the policy is inert without firmware support privr cannot confirm.
fn probe_dma_protection(ctx: &Context) -> Resolution {
    let source = read_source(ctx.host, &DMA_PROTECTION_POLICY);
    let evidence = ctx.registry.read(&DMA_PROTECTION_POLICY, source);
    if let Some(resolution) = unreadable(&evidence, source) {
        return resolution;
    }
    let resolution = match evidence {
        Evidence::Present { value, .. } => match value.as_u32() {
            Some(0 | 1) => Resolution::determined(SemanticState::new("restricted"), source),
            Some(2) => Resolution::determined(SemanticState::new("allow-all"), source),
            _ => return Resolution::uncertain(Uncertainty::Malformed, source),
        },
        _ => Resolution::determined(SemanticState::new("restricted"), ManagementSource::Default),
    };
    guard_for(ctx.host, resolution, &DMA_PROTECTION_POLICY).with_note(DMA_FIRMWARE_NOTE)
}

const TRIM_NOTIFY_POLICY: Target = Target::new(
    Hive::LocalMachine,
    r"SYSTEM\CurrentControlSet\Control\FileSystem",
    "DisableDeleteNotification",
    View::Native,
);

const TRIM_NOTIFY: Toggle = Toggle {
    target: TRIM_NOTIFY_POLICY,
    private_value: 0,
    absent_means: "enabled",
    desired_state: "enabled",
};

fn probe_trim_notify(ctx: &Context) -> Resolution {
    TRIM_NOTIFY.probe(ctx)
}

const EXPLORER_OPTIONS: Source = Source {
    url: "https://support.microsoft.com/en-us/windows/experience/fileexplorer/file-explorer-in-windows",
    claim: "Explorer Options lets users hide recent files and frequent folders independently. Pinned folders remain visible.",
    reviewed: "2026-12-17",
};

const RECENT_ITEMS_DOCS: Source = Source {
    url: "https://learn.microsoft.com/en-us/windows/apps/develop/settings/settings-common",
    claim: "Start_TrackDocs under the current user's Explorer Advanced key specifies whether recommended files in Start, recent files in File Explorer, and items in Jump Lists are shown.",
    reviewed: "2027-01-01",
};

const RECENT_ITEMS: Target = Target::new(
    Hive::CurrentUser,
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
    "Start_TrackDocs",
    View::Native,
);

/// One documented setting hides recent files everywhere. Only its off value
/// settles the question: with it on or unset, Explorer's own option decides,
/// and Microsoft documents no way to read that one. The control is manual, so
/// even the off value is shown for review and never becomes a pass.
fn probe_recent_files(ctx: &Context) -> Resolution {
    match ctx.registry.read(&RECENT_ITEMS, ManagementSource::User) {
        Evidence::Present { value, .. } if value.as_u32() == Some(0) => {
            Resolution::determined(disabled(), ManagementSource::User).with_note(
                "Recently opened items are off in Settings > Personalization > Start, which also hides recent files in Explorer. Nothing to change here. This does not clear old entries.",
            )
        }
        _ => explorer_review("Show recently used files"),
    }
}

fn explorer_review(option: &str) -> Resolution {
    Resolution::uncertain(Uncertainty::Unsupported, ManagementSource::Unknown)
        .with_note(format!("File Explorer > See more > Options > General > Privacy. Review '{option}' and clear it if enabled. Reopen Explorer to verify. Leave managed options unchanged. This only changes visibility."))
}

const PSREADLINE_ABOUT_DOCS: &str =
    "https://learn.microsoft.com/powershell/module/psreadline/about/about_psreadline";
const PSREADLINE_SET_DOCS: &str =
    "https://learn.microsoft.com/powershell/module/psreadline/set-psreadlineoption";

fn probe_shell_history_persistence(_ctx: &Context) -> Resolution {
    Resolution::uncertain(Uncertainty::Unsupported, ManagementSource::Unknown)
        .with_note(
            "Interactive PSReadLine session state requires guided verification: in your PowerShell console, run '(Get-PSReadLineOption).HistorySaveStyle'. To configure session-only recall, add 'Set-PSReadLineOption -HistorySaveStyle SaveNothing' to your $PROFILE."
        )
}

fn shell_history_persistence() -> Control {
    let (dimension, friction) =
        dimension_and_friction_for_control("windows.shell.history-persistence", "shell");
    Control {
        spec: ControlSpec {
            id: "windows.shell.history-persistence".to_owned(),
            title: "PowerShell command history persistence".to_owned(),
            section: "shell".to_owned(),
            dimension,
            friction,
            applicability: Applicability::new(vec![Variant::new(
                "windows",
                vec![Predicate::Platform(Platform::Windows)],
            )]),
            desired: SemanticState::new("session-only"),
            reversibility: Reversibility::Exact,
            maturity: Maturity::Manual,
            verified_through: Some(windows_review_ceiling()),
            remediation: Remediation::Guided,
            remediation_reason: None,
            min_profile: Profile::Baseline,
            requires_elevation: false,
        },
        title: "PowerShell command history persistence",
        summary: "Controls whether interactive PowerShell sessions persist command recall history to disk.",
        rationale: "PSReadLine normally saves commands to a persistent history file ($($Host.Name)_history.txt). Command arguments can expose passwords, tokens, and sensitive file paths. Session-only history retains command recall (up-arrow, Ctrl+R) in the running terminal while stopping persistent writes to disk.",
        tradeoff: Some(
            "Cross-session command recall (pressing up-arrow in a new shell or after rebooting) is eliminated.",
        ),
        mitigation: Some(
            "Within the active shell session, up-arrow recall and reverse search (Ctrl+R) remain fully functional.",
        ),
        sources: &[
            Source {
                url: PSREADLINE_ABOUT_DOCS,
                claim: "Documents PSReadLine command history persistence and options.",
                reviewed: "2026-10-20",
            },
            Source {
                url: PSREADLINE_SET_DOCS,
                claim: "Documents Set-PSReadLineOption -HistorySaveStyle SaveNothing.",
                reviewed: "2026-10-20",
            },
        ],
        probe: probe_shell_history_persistence,
        apply: None,
        rollback: None,
    }
}

/// Every Windows control, in stable sorted order by identifier.
pub fn controls() -> Vec<Control> {
    let mut controls = vec![
        advertising_id(),
        shell_history_persistence(),
        toggle_control(
            "windows.ai.copilot-shell",
            "ai",
            "Windows Copilot shell integration",
            "Windows integrates Copilot into the taskbar and shortcuts, sending queries and context to cloud services.",
            "Desktop Copilot integration sends user context, prompts, and active application references to Microsoft cloud services.",
            Some("The Copilot taskbar button and Win+C shortcut are deactivated."),
            Some("Copilot remains accessible through a web browser when deliberately visited."),
            &[
                Source {
                    url: WINDOWS_AI_CSP,
                    claim: "States that TurnOffWindowsCopilot is deprecated, applies to Pro, \
                            Enterprise, Education, and IoT Enterprise, lists Windows 10 21H2 \
                            and 22H2 and Windows 11 22H2 and 23H2, and is not for the new \
                            Copilot experience.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: COPILOT_APP_DOCS,
                    claim: "States that the Copilot app replaced the legacy Copilot in Windows \
                            experience from the September 2024 optional update and the \
                            October 2024 security update on Windows 11, and in November 2024 \
                            on Windows 10, and that AppLocker, not TurnOffWindowsCopilot, \
                            controls the app.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: WINDOWS_11_RELEASES,
                    claim: "Lists builds 22621.4249 and 22631.4249 for the September 2024 \
                            optional update.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: WINDOWS_10_RELEASES,
                    claim: "Lists builds 19044.5131 and 19045.5131 for the November 2024 \
                            security update.",
                    reviewed: "2026-12-11",
                },
            ],
            |ctx| COPILOT_SHELL.probe(ctx),
            Some(|ctx, prepare| COPILOT_SHELL.apply(ctx, prepare)),
            Some(|ctx, op| COPILOT_SHELL.rollback(ctx, op)),
        ),
        irreversible_audit_only(toggle_control(
            "windows.ai.recall-snapshot",
            "ai",
            "Recall screen snapshots",
            "Windows Recall captures periodic screenshots of activity and stores semantic representations.",
            "Automatic desktop snapshots record sensitive on-screen documents, credentials, and personal communications.",
            Some(
                "Windows stops capturing periodic desktop snapshots for Recall timeline search, and enabling DisableAIDataAnalysis permanently deletes any Recall snapshots previously saved on the device; rollback cannot restore deleted snapshots.",
            ),
            Some("Standard screenshot tools and manual captures continue to function normally."),
            &[Source {
                url: WINDOWS_AI_CSP,
                claim: "Documents DisableAIDataAnalysis and states that enabling it deletes snapshots previously saved on the device.",
                reviewed: "2026-12-23",
            }],
            probe_recall_snapshots,
            None,
            None,
        )),
        toggle_control(
            "windows.capability.account-info",
            "capability",
            "User account information access",
            "Windows apps can read your account name, email address, and profile picture.",
            "Permitting universal account info access exposes your user identity, \
             email, and display picture to all installed store apps without specific consent.",
            Some("Apps cannot automatically populate your name or profile picture."),
            Some("You can enter account credentials or sign in manually within apps as needed."),
            &[
                Source {
                    url: PRIVACY_CSP,
                    claim: "Documents user account information capability access.",
                    reviewed: "2026-09-21",
                },
                Source {
                    url: PRIVACY_CSP,
                    claim: "Documents LetAppsAccessAccountInfo under \
                            Software\\Policies\\Microsoft\\Windows\\AppPrivacy as 0 user in \
                            control, 1 force allow, and 2 force deny, with per-app lists \
                            that override the default, for Pro and higher editions.",
                    reviewed: "2026-12-21",
                },
            ],
            |ctx| ACCOUNT_INFO_ACCESS.probe(ctx),
            Some(|ctx, prepare| ACCOUNT_INFO_ACCESS.apply(ctx, prepare)),
            Some(|ctx, op| ACCOUNT_INFO_ACCESS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.capability.activity",
            "capability",
            "Motion activity access",
            "Windows apps can read motion activity from device sensors, such as walking or driving.",
            "Motion activity reveals movement patterns and daily routines. \
             Denying it keeps this sensor data from apps.",
            Some("Apps that count steps or detect movement lose motion data."),
            Some("Other app permissions and normal app use are unaffected."),
            &[
                Source {
                    url: PRIVACY_CSP,
                    claim: "Documents motion capability access for apps.",
                    reviewed: "2026-09-21",
                },
                Source {
                    url: PRIVACY_CSP,
                    claim: "Documents LetAppsAccessMotion under \
                            Software\\Policies\\Microsoft\\Windows\\AppPrivacy as 0 user in \
                            control, 1 force allow, and 2 force deny, with per-app lists \
                            that override the default, for Pro and higher editions.",
                    reviewed: "2026-12-21",
                },
                Source {
                    url: APP_CAPABILITY_DOCS,
                    claim: "Documents the activity device capability as motion activity.",
                    reviewed: "2026-12-21",
                },
            ],
            |ctx| APP_ACTIVITY_ACCESS.probe(ctx),
            Some(|ctx, prepare| APP_ACTIVITY_ACCESS.apply(ctx, prepare)),
            Some(|ctx, op| APP_ACTIVITY_ACCESS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.capability.wifi-data",
            "capability",
            "Wi-Fi adapter and scan access",
            "Windows apps can scan nearby Wi-Fi networks and adapters, allowing location estimation.",
            "Access to Wi-Fi scan data allows applications to determine geographic \
             location through Wi-Fi BSSID triangulation even when GPS and location services are denied.",
            Some(
                "Applications that explicitly diagnose or configure Wi-Fi networks cannot scan adapters.",
            ),
            Some(
                "Wi-Fi network connection and internet access through Windows Settings and web browsers are unaffected.",
            ),
            &[Source {
                url: PRIVACY_CSP,
                claim: "Documents Wi-Fi data capability access.",
                reviewed: "2026-09-21",
            }],
            |ctx| WIFI_DATA_ACCESS.probe(ctx),
            Some(|ctx, prepare| WIFI_DATA_ACCESS.apply(ctx, prepare)),
            Some(|ctx, op| WIFI_DATA_ACCESS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.diagnostics.crash-dump-scope",
            "diagnostics",
            "Crash dump memory scope",
            "Windows captures raw physical RAM contents during kernel bugchecks and system crashes.",
            "Complete and automatic memory dumps capture physical RAM including passwords, cryptographic keys, and session tokens. Restricting crash dumps to minidumps prevents sensitive memory persistence.",
            Some(
                "Deep kernel memory and full heap crash inspection for driver developers is unavailable.",
            ),
            Some(
                "Kernel minidumps containing stop codes, call stacks, and loaded drivers are still captured for crash analysis.",
            ),
            &[
                Source {
                    url: CRASH_CONTROL_DOCS,
                    claim: "Documents kernel-mode crash dump file options and scope.",
                    reviewed: "2026-09-22",
                },
                Source {
                    url: CRASH_RESTART_DOCS,
                    claim: "States that Windows must restart before a changed dump setting takes effect.",
                    reviewed: "2027-01-01",
                },
            ],
            probe_crash_dump_scope,
            None,
            None,
        ),
        toggle_control(
            "windows.diagnostics.error-reporting",
            "diagnostics",
            "Windows Error Reporting",
            "Windows Error Reporting captures process memory crash dumps and transmits diagnostic reports to Microsoft.",
            "When applications or system components crash, Windows Error Reporting writes memory minidumps and crash signatures to disk and transmits them over the network. Memory dumps can expose decrypted credentials, tokens, and active document contents.",
            Some(
                "Applications that crash will not automatically upload diagnostic telemetry to Microsoft for crash analysis.",
            ),
            Some(
                "Application event logs and crash codes remain logged locally in the Windows Event Log.",
            ),
            &[
                Source {
                    url: ERROR_REPORTING_CSP,
                    claim: "Documents the Windows Error Reporting disable policy for Pro and higher editions.",
                    reviewed: "2027-01-01",
                },
                Source {
                    url: WER_SETTINGS_DOCS,
                    claim: "Documents the Disabled setting outside the policy store, with no edition limit.",
                    reviewed: "2027-01-01",
                },
            ],
            probe_error_reporting,
            Some(apply_error_reporting),
            Some(rollback_error_reporting),
        ),
        toggle_control(
            "windows.diagnostics.feedback",
            "diagnostics",
            "Feedback frequency",
            "Windows prompts for feedback surveys and collects diagnostic impressions.",
            "System Initiated User Feedback prompts periodically interrupt the operator \
             and transmit diagnostic impressions to vendor services. Setting this to 0 prevents prompts.",
            Some("Windows will not prompt for feedback on features or experiences."),
            Some("Feedback Hub remains available to submit feedback manually whenever you choose."),
            &[Source {
                url: SYSTEM_CSP,
                claim: "Documents feedback notification and survey frequency policy.",
                reviewed: "2026-09-21",
            }],
            |ctx| FEEDBACK_FREQUENCY.probe(ctx),
            Some(|ctx, prepare| FEEDBACK_FREQUENCY.apply(ctx, prepare)),
            Some(|ctx, op| FEEDBACK_FREQUENCY.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.diagnostics.inventory-collector",
            "diagnostics",
            "Application and device inventory collection",
            "Windows inventory collector catalogues installed software binaries, checksums, and attached peripherals.",
            "The compatibility inventory collector runs periodically to enumerate software files and peripheral devices for transmission to vendor analytics services.",
            Some(
                "Microsoft does not automatically pre-screen third-party application compatibility shims before major operating system upgrades.",
            ),
            Some(
                "Software installations, driver updates, and application execution continue normally.",
            ),
            &[Source {
                url: APPCOMPAT_CSP,
                claim: "Documents Inventory Collector policy configuration.",
                reviewed: "2026-12-28",
            }],
            probe_inventory_collector,
            Some(|ctx, prepare| INVENTORY_COLLECTOR.apply(ctx, prepare)),
            Some(|ctx, op| INVENTORY_COLLECTOR.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.clipboard.history",
            "clipboard",
            "Local clipboard history",
            "Windows can retain several copied items for later use with Win+V.",
            "Copied passwords and private text can remain available on this computer even with sync off. This check reads status only.",
            Some("Turning history off removes multi-item recall."),
            Some(
                "Ordinary copy and paste still works. Check Settings > System > Clipboard > Clipboard history.",
            ),
            &[
                CLIPBOARD_GUIDE,
                Source {
                    url: "https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.datatransfer.clipboard.ishistoryenabled",
                    claim: "IsHistoryEnabled reports the current user's history setting from build 17763.",
                    reviewed: "2026-12-17",
                },
                Source {
                    url: "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-experience#allowclipboardhistory",
                    claim: "Device policy can block history on supported editions. Allowing history leaves the user a choice.",
                    reviewed: "2026-12-17",
                },
            ],
            probe_clipboard_history,
            None,
            None,
        ),
        toggle_control(
            "windows.clipboard.cloud-sync",
            "clipboard",
            "Cross-device clipboard sync",
            "Windows can synchronise copied items across devices.",
            "Sync can transmit passwords and private text. The status check never reads clipboard items.",
            Some("You lose the ability to paste on another device."),
            Some(
                "Local clipboard history is separate. Review Sync across devices in Settings > System > Clipboard.",
            ),
            &[CLIPBOARD_GUIDE, CLIPBOARD_ROAMING],
            probe_clipboard_sync,
            None,
            Some(|ctx, op| CLOUD_CLIPBOARD_SYNC.rollback(ctx, op)),
        ),
        manual(toggle_control(
            "windows.clipboard.cross-device",
            "clipboard",
            "Automatic clipboard upload",
            "When cross-device sync is on, Windows can upload copied text automatically.",
            "The sync status alone cannot identify which upload mode is selected.",
            Some("With automatic upload off you must choose each item to share."),
            Some(
                "For local-only use, turn off Sync across devices. If you need sync, choose manual sharing.",
            ),
            &[CLIPBOARD_GUIDE, CLIPBOARD_ROAMING],
            probe_clipboard_upload,
            None,
            Some(|ctx, op| CLOUD_CLIPBOARD.rollback(ctx, op)),
        )),
        manual(toggle_control(
            "windows.explorer.recent-files",
            "explorer",
            "Show recent files in Explorer Home",
            "File Explorer can display recently opened documents on Home.",
            "Hiding this list does not prove recording stopped or clear old entries or taskbar Jump Lists.",
            Some("Recent documents are less convenient to reopen."),
            Some("Pin a folder you use often instead."),
            &[EXPLORER_OPTIONS, RECENT_ITEMS_DOCS],
            probe_recent_files,
            None,
            None,
        )),
        manual(toggle_control(
            "windows.explorer.frequent-folders",
            "explorer",
            "Show frequent folders in Explorer Home",
            "File Explorer can show frequently used folders alongside pinned folders.",
            "Hiding frequent folders can reduce exposure on screen. Old entries may reappear if you enable the option again.",
            Some("Frequently visited locations are no longer suggested."),
            Some("Pin specific folders to Quick access for shortcuts you want to keep."),
            &[EXPLORER_OPTIONS],
            |_| explorer_review("Show frequently used folders"),
            None,
            None,
        )),
        diagnostics_level(),
        toggle_control(
            "windows.experience.start-suggestions",
            "experience",
            "Start menu recommendations",
            "Windows shows app recommendations and suggested content in the Start menu.",
            "Recommendations in the Start menu are targeted based on application \
             usage profiling to promote store software and web content.",
            Some("Windows stops suggesting apps and content in the Start menu."),
            Some("All installed applications and search remain available as normal."),
            &[Source {
                url: EXPERIENCE_CSP,
                claim: "Documents Start menu recommendation content.",
                reviewed: "2026-09-21",
            }],
            |ctx| START_SUGGESTIONS.probe(ctx),
            Some(|ctx, prepare| START_SUGGESTIONS.apply(ctx, prepare)),
            Some(|ctx, op| START_SUGGESTIONS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.experience.suggested-apps",
            "experience",
            "Suggested app installs",
            "Windows can install and pin apps it suggests, without being asked each time.",
            "Choosing what to install is a decision worth keeping. Suggestions are \
             driven by profiling and the installs happen quietly, so software \
             appears that you did not choose.",
            Some("Windows stops suggesting and installing apps on your behalf."),
            Some("The Store still works normally and you can install anything yourself."),
            &[Source {
                url: EXPERIENCE_CSP,
                claim: "Documents suggested and silently installed application content.",
                reviewed: "2026-09-07",
            }],
            |ctx| SUGGESTED_APPS.probe(ctx),
            Some(|ctx, prepare| SUGGESTED_APPS.apply(ctx, prepare)),
            Some(|ctx, op| SUGGESTED_APPS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.experience.system-suggestions",
            "experience",
            "Settings suggestions",
            "Windows displays suggestions and tips within system settings and notifications.",
            "Showing recommendations in configuration screens turns system management \
             interfaces into promotional channels.",
            Some("Settings panes stop displaying suggestions and tips."),
            Some("Settings functionality remains fully available without tips."),
            &[Source {
                url: EXPERIENCE_CSP,
                claim: "Documents system pane suggestions.",
                reviewed: "2026-09-21",
            }],
            |ctx| SYSTEM_SUGGESTIONS.probe(ctx),
            Some(|ctx, prepare| SYSTEM_SUGGESTIONS.apply(ctx, prepare)),
            Some(|ctx, op| SYSTEM_SUGGESTIONS.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.experience.tailored",
            "experience",
            "Tailored experiences",
            "Windows uses your diagnostic data to personalise tips, advertisements, \
             and recommendations it shows you.",
            "This is the setting that turns diagnostic data into a profile used to \
             target you. Diagnostic collection and its use for personalisation are \
             two separate decisions, and this is the second one.",
            Some("Tips and recommendations become generic rather than targeted."),
            Some(
                "Nothing stops working. Windows still shows tips, they are simply \
                 not selected from your activity.",
            ),
            &[Source {
                url: PRIVACY_CSP,
                claim: "Documents tailored experiences with diagnostic data.",
                reviewed: "2026-09-07",
            }],
            |ctx| TAILORED_EXPERIENCES.probe(ctx),
            Some(|ctx, prepare| TAILORED_EXPERIENCES.apply(ctx, prepare)),
            Some(|ctx, op| TAILORED_EXPERIENCES.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.input.personalization",
            "input",
            "Typing and inking personalisation",
            "Windows can collect what you type and write to improve its own \
             suggestions, and can read your contacts to do it.",
            "This covers text you enter across the system rather than in one \
             application. Both the typing and the inking restrictions must be in \
             place, and they are set independently, so one alone leaves the other \
             collecting.",
            Some("Typing suggestions and autocorrect become less tailored to you."),
            Some(
                "The keyboard, handwriting, and spell check all continue to work. \
                 Only the personalisation that learns from your input stops.",
            ),
            &[Source {
                url: TEXTINPUT_CSP,
                claim: "Documents the implicit text and ink collection restrictions.",
                reviewed: "2026-09-07",
            }],
            probe_input_personalization,
            None,
            None,
        ),
        toggle_control(
            "windows.search.device-history",
            "search",
            "Device search history",
            "Windows records search queries on this device to suggest previous terms.",
            "Keeping a local search history maintains a persistent record of \
             searched terms, accessed documents, and applications.",
            Some("Windows does not suggest recently searched terms in the search flyout."),
            Some(
                "Searching files, settings, and installed applications continues to work normally.",
            ),
            &[Source {
                url: SEARCH_CSP,
                claim: "Documents device search history recording.",
                reviewed: "2026-09-21",
            }],
            |ctx| DEVICE_SEARCH_HISTORY.probe(ctx),
            Some(|ctx, prepare| DEVICE_SEARCH_HISTORY.apply(ctx, prepare)),
            Some(|ctx, op| DEVICE_SEARCH_HISTORY.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.search.web",
            "search",
            "Web results in Start",
            "What you type into the Start menu is sent for web results alongside \
             the search of your own machine.",
            "The Start menu is where people look for their own files and \
             applications. Sending those terms out treats a local search as a web \
             search, and the two are rarely intended to be the same thing.",
            Some("Start stops showing web results, and searches only this machine."),
            Some("Searching the web in a browser is unaffected and unchanged."),
            &[Source {
                url: SEARCH_CSP,
                claim: "Documents web results in Windows search.",
                reviewed: "2026-09-07",
            }],
            |ctx| WEB_SEARCH.probe(ctx),
            Some(|ctx, prepare| WEB_SEARCH.apply(ctx, prepare)),
            Some(|ctx, op| WEB_SEARCH.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.delivery-optimization.mode",
            "delivery-optimization",
            "Delivery Optimization peer distribution",
            "Windows can share update payloads with other PCs across the local network and the internet.",
            "Peer-to-peer update distribution exposes machine presence and shares network bandwidth with unknown peers.",
            Some("Windows downloads updates directly from Microsoft CDN without peer sharing."),
            Some(
                "Updates download normally from Microsoft servers; only peer uploading and downloading is disabled.",
            ),
            &[Source {
                url: DELIVERY_OPTIMIZATION_DOCS,
                claim: "Documents Delivery Optimization download mode settings.",
                reviewed: "2026-09-22",
            }],
            probe_delivery_optimization,
            Some(|ctx, prepare| DELIVERY_OPTIMIZATION.apply(ctx, prepare)),
            Some(|ctx, op| DELIVERY_OPTIMIZATION.rollback(ctx, op)),
        ),
        security_llmnr(),
        toggle_control(
            "windows.security.ncsi-probing",
            "security",
            "Network Connectivity Status Indicator active probing",
            "Windows performs active HTTP requests and DNS queries to test internet connectivity whenever network links change.",
            "Active probing transmits cleartext HTTP requests to msftconnecttest.com, beaconing network association timestamps, IP address changes, and device presence to external observers.",
            Some(
                "The network icon in the taskbar may indicate no internet connection or action needed even when internet access works normally. Captive portal auto-detection is disabled.",
            ),
            Some(
                "Web browsers and all internet applications function normally. On public captive networks, navigate directly to a gateway IP address or non-HTTPS URL to log in.",
            ),
            &[Source {
                url: NCSI_DOCS,
                claim: "Documents Network Connectivity Status Indicator active probing configuration.",
                reviewed: "2026-09-22",
            }],
            probe_ncsi_probing,
            Some(|ctx, prepare| NCSI_PROBING.apply(ctx, prepare)),
            Some(|ctx, op| NCSI_PROBING.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.security.wpad",
            "security",
            "WinHTTP proxy auto-discovery",
            "Apps and services that use WinHTTP can look for a proxy server on the local network (WPAD). Browsers can follow a separate switch in Settings.",
            "Unauthenticated WPAD queries can be answered by rogue devices on local networks to redirect web traffic.",
            Some(
                "WinHTTP no longer finds a proxy by itself. Networks that need one must have it configured by hand.",
            ),
            Some(
                "Proxies you configure by hand still work. To cover browsers too, turn off Automatically detect settings under Network, Proxy in Settings.",
            ),
            &[Source {
                url: WINHTTP_DOCS,
                claim: "Documents DisableWpad from build 17763 for WinHTTP. Apps and browsers can also follow the automatic detection switch in Settings.",
                reviewed: "2027-01-01",
            }],
            probe_wpad,
            Some(|ctx, prepare| WPAD.apply(ctx, prepare)),
            Some(|ctx, op| WPAD.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.browser.edge.telemetry",
            "browser",
            "Microsoft Edge optional diagnostic data policy",
            "Microsoft Edge can send optional diagnostic data about browser usage, the websites \
             you visit, and crash reports to Microsoft.",
            "Optional diagnostic data includes the websites visited and crash reports, which can \
             carry page contents. Setting the DiagnosticData policy to required only keeps the \
             data Edge needs to stay secure and up to date and stops the rest.",
            Some("Restart Edge to use the policy. Required diagnostics stay on."),
            Some(
                "Web browsing, extensions, and developer tools continue to function normally, \
                 and Edge still sends the required data that keeps it updated.",
            ),
            &[
                Source {
                    url: EDGE_POLICY_DOCS,
                    claim: "Documents DiagnosticData (0 off, 1 required, 2 optional), supported \
                            on Windows 10 and later from Edge 122, with the user's preference \
                            governing when unset. Changes require a browser restart.",
                    reviewed: "2026-12-18",
                },
                Source {
                    url: EDGE_OBSOLETE_POLICY_DOCS,
                    claim: "States that MetricsReportingEnabled is obsolete and does not work \
                            after Edge 88.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: EDGE_UPDATE_POLICY_DOCS,
                    claim: "Identifies Microsoft Edge (Stable) by the application identifier \
                            whose installed version Edge Update records.",
                    reviewed: "2026-12-11",
                },
            ],
            probe_edge_diagnostic_data,
            Some(apply_edge_diagnostic_data),
            Some(|ctx, op| EDGE_DIAGNOSTIC.rollback(ctx, op)),
        ),
        toggle_control_with_desired(
            "windows.storage.pagefile-clear",
            "storage",
            "Paging file clear at shutdown",
            enabled(),
            "Windows clears virtual memory paging file sectors during system shutdown.",
            "The virtual memory pagefile stores inactive RAM pages containing unencrypted credentials, cryptographic keys, and sensitive documents. When clearing is disabled, residual plaintext memory persists on disk sectors across shutdowns.",
            Some("System shutdown takes longer while Windows writes zeros across the paging file."),
            Some(
                "System stability and runtime performance are unaffected; only the final shutdown sequence takes additional seconds.",
            ),
            &[Source {
                url: PAGEFILE_CLEAR_DOCS,
                claim: "Documents shutdown virtual memory pagefile clear security setting.",
                reviewed: "2026-10-01",
            }],
            probe_pagefile_clear,
            Some(|ctx, prepare| PAGEFILE_CLEAR.apply(ctx, prepare)),
            Some(|ctx, op| PAGEFILE_CLEAR.rollback(ctx, op)),
        ),
        toggle_control(
            "windows.storage.thumbnail-cache",
            "storage",
            "File Explorer thumbnail caching",
            "Windows Explorer renders and caches visual thumbnails of opened images, videos, and documents.",
            "Explorer generates scaled visual thumbnails in global databases (thumbcache_*.db). These thumbnails persist unencrypted on disk even after files are deleted or viewed from encrypted volumes.",
            Some(
                "Explorer displays generic file icons instead of visual picture and video previews.",
            ),
            Some(
                "Pictures, videos, and documents can still be opened and previewed directly inside applications.",
            ),
            &[Source {
                url: FILE_EXPLORER_CSP,
                claim: "Documents File Explorer thumbnail cache policy.",
                reviewed: "2026-10-01",
            }],
            |ctx| THUMBNAIL_CACHE.probe(ctx),
            Some(|ctx, prepare| THUMBNAIL_CACHE.apply(ctx, prepare)),
            Some(|ctx, op| THUMBNAIL_CACHE.rollback(ctx, op)),
        ),
        manual(toggle_control_with_desired(
            "windows.storage.bitlocker-cipher",
            "storage",
            "BitLocker cipher policy for new OS drive encryption (policy only)",
            SemanticState::new("xts-aes-256"),
            "The BitLocker policy that chooses the cipher for operating system drives encrypted \
             from now on. It says nothing about a drive that is already encrypted.",
            "BitLocker uses XTS-AES 128-bit when the policy is unset. XTS-AES 256-bit uses a \
             longer key. The policy is applied only when encryption starts, so the cipher in \
             use must be confirmed on the drive itself.",
            Some("Encrypting with a 256-bit key can be slower on older or less capable hardware."),
            Some(
                "A drive already encrypted keeps its cipher. Decrypting and re-encrypting it is \
                 the only way to change it.",
            ),
            &[
                Source {
                    url: BITLOCKER_CONFIGURE_DOCS,
                    claim: "States that XTS-AES 128-bit is used when the policy is unset and \
                            that the policy does not apply to encrypted drives.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: BITLOCKER_CSP,
                    claim: "Lists the method values (3, 4, 6, 7) and that the policy applies to \
                            Pro, Enterprise, Education, and IoT Enterprise.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: BITLOCKER_POLICY_DOCS,
                    claim: "Documents BitLocker drive encryption method and cipher strength policy.",
                    reviewed: "2026-10-01",
                },
            ],
            probe_bitlocker_cipher,
            None,
            Some(|ctx, op| BITLOCKER_CIPHER.rollback(ctx, op)),
        )),
        manual(toggle_control_with_desired(
            "windows.storage.dma-protection",
            "storage",
            "Kernel DMA Protection for external devices",
            SemanticState::new("restricted"),
            "Windows can keep external Thunderbolt and USB4 devices whose drivers do not support \
             DMA remapping from starting until you sign in or unlock.",
            "Direct memory access over external PCIe ports lets a malicious peripheral read \
             system memory, including encryption keys. The enumeration policy only acts when \
             the firmware supports and enables Kernel DMA Protection.",
            Some(
                "Incompatible external Thunderbolt docks and high-speed peripherals connect only \
                 after sign-in, or never if every incompatible device is blocked.",
            ),
            Some(
                "Devices whose drivers support DMA remapping, and ordinary USB keyboards, mice, \
                 and displays, are unaffected.",
            ),
            &[
                Source {
                    url: DMAGUARD_CSP,
                    claim: "Documents DeviceEnumerationPolicy (0 block all, 1 default after \
                            sign-in, 2 allow all), Pro and above, effective only when firmware \
                            Kernel DMA Protection is supported and enabled.",
                    reviewed: "2026-12-11",
                },
                Source {
                    url: KERNEL_DMA_DOCS,
                    claim: "Documents Kernel DMA Protection and how to check it in System \
                            Information.",
                    reviewed: "2026-10-01",
                },
            ],
            probe_dma_protection,
            None,
            Some(|ctx, op| DMA_PROTECTION.rollback(ctx, op)),
        )),
        toggle_control_with_desired(
            "windows.storage.trim-notify",
            "storage",
            "Storage delete notification (TRIM)",
            enabled(),
            "Windows issues file delete notifications to solid-state drives when files are removed.",
            "TRIM and UNMAP notifications inform solid-state drive controllers that deleted file blocks are invalid, allowing background wear leveling and physical erasure. When disabled, deleted file contents remain in physical storage cells.",
            Some("Storage devices process TRIM notifications upon file deletion."),
            Some(
                "Standard modern solid-state drives handle TRIM natively with negligible performance overhead.",
            ),
            &[Source {
                url: FSUTIL_BEHAVIOR_DOCS,
                claim: "Documents filesystem delete notification TRIM behavior.",
                reviewed: "2026-10-01",
            }],
            probe_trim_notify,
            Some(|ctx, prepare| TRIM_NOTIFY.apply(ctx, prepare)),
            Some(|ctx, op| TRIM_NOTIFY.rollback(ctx, op)),
        ),
    ];

    controls.sort_by(|a, b| {
        (a.spec.section.clone(), a.spec.id.clone())
            .cmp(&(b.spec.section.clone(), b.spec.id.clone()))
    });
    controls
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::evaluate::{Mode, evaluate};
    use crate::model::host::{
        Architecture, ContainerKind, Fact, OsVersion, SessionFacts, WriteModel,
    };
    use crate::model::outcome::{ControlResult, Exception, Outcome};
    use crate::platform::windows::registry::{Registry, key};
    use std::collections::BTreeMap;

    /// A context reading recorded evidence rather than the live machine.
    fn recorded<'a>(host: &'a HostFacts, registry: &'a Registry) -> Context<'a> {
        Context {
            host,
            registry,
            clipboard: crate::platform::windows::clipboard::Reader::UNOBSERVED,
        }
    }

    /// Build a recording from target and evidence pairs.
    ///
    /// The recording holds the same `Evidence` type the live reader produces,
    /// so there is no separate fake that can drift from the real one.
    fn recording(entries: Vec<(Target, Evidence)>) -> Registry {
        Registry::Recorded(
            entries
                .into_iter()
                .map(|(target, evidence)| (key(&target), evidence))
                .collect::<BTreeMap<_, _>>(),
        )
    }

    fn windows_host() -> HostFacts {
        HostFacts {
            platform: Platform::Windows,
            version: Fact::Known(OsVersion::new(vec![10, 0, 26100], "10.0.26100")),
            architecture: Fact::Known(Architecture::X86_64),
            edition: Fact::Known("Professional".to_owned()),
            distribution: Fact::NotPresent,
            distribution_like: Vec::new(),
            managed: Fact::Known(crate::model::host::Management::Unmanaged),
            write_model: Fact::Known(WriteModel::Mutable),
            container: Fact::Known(ContainerKind::None),
            session: SessionFacts::not_present(),
            elevated: Fact::Known(false),
        }
    }

    #[test]
    fn the_lowest_diagnostic_level_is_gated_by_edition() {
        // The case this project exists for. Microsoft documents value 0 as
        // applying only to Enterprise, Education, and Server, and as equivalent
        // to 1 elsewhere. Reporting it as the security level on any other
        // edition is the most common false pass in this category.
        let mut host = windows_host();

        host.edition = Fact::Known("Enterprise".to_owned());
        assert_eq!(honors_security_level(&host), Some(true));

        for ordinary in [
            "Professional",
            "Core",
            "CoreSingleLanguage",
            "ProfessionalN",
        ] {
            host.edition = Fact::Known(ordinary.to_owned());
            assert_eq!(
                honors_security_level(&host),
                Some(false),
                "{ordinary} must not be treated as honoring level 0"
            );
        }
    }

    #[test]
    fn an_unrecognised_edition_is_assumed_not_to_honor_the_lowest_level() {
        // Enumerated rather than negated, so an edition nobody has checked is
        // treated as not honoring it until someone does.
        let mut host = windows_host();
        host.edition = Fact::Known("SomeFutureEdition".to_owned());
        assert_eq!(honors_security_level(&host), Some(false));
    }

    #[test]
    fn an_unknown_edition_leaves_the_level_undetermined() {
        // Without the edition, two different states are possible and neither
        // may be claimed.
        let mut host = windows_host();
        host.edition = Fact::Unknown;
        assert_eq!(honors_security_level(&host), None);
    }

    #[test]
    fn diagnostic_levels_map_to_documented_states_only() {
        assert_eq!(diagnostics_state(0), Some(SemanticState::new("security")));
        assert_eq!(diagnostics_state(1), Some(SemanticState::new("required")));
        assert_eq!(diagnostics_state(2), Some(SemanticState::new("enhanced")));
        assert_eq!(diagnostics_state(3), Some(SemanticState::new("optional")));
        // A value outside the documented set is not evidence of any level.
        assert_eq!(diagnostics_state(4), None);
        assert_eq!(diagnostics_state(99), None);
    }

    // Replayed evidence.
    //
    // These states cannot be produced on demand against a live machine without
    // changing it, which is why the failure paths had no coverage before. The
    // recording holds the same Evidence type the live probe produces, so there
    // is no separate fake that can drift from the real reader.

    #[test]
    fn a_denied_policy_read_never_falls_through_to_the_user_setting() {
        // The policy we were not allowed to read might be the thing governing
        // this value. Answering from the user setting would be a confident
        // guess, and it would look exactly like a real finding.
        let host = windows_host();
        let registry = recording(vec![
            (
                ADVERTISING_POLICY,
                Evidence::Denied {
                    source: ManagementSource::GroupPolicy,
                    reason: crate::model::evidence::DenialReason::Permission,
                },
            ),
            (
                ADVERTISING_USER,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::u32(0),
                },
            ),
        ]);

        let resolution = probe_advertising_id(&recorded(&host, &registry));
        assert_eq!(resolution.state, None, "answered despite a denied read");
        assert_eq!(resolution.uncertainty, Some(Uncertainty::Denied));

        let result = evaluate(
            &advertising_id().spec,
            Mode::Enforce,
            &resolution,
            &host,
            Exception::None,
        );
        assert_eq!(result.outcome, Outcome::Unknown);
        assert!(result.outcome.conceals_state());
    }

    #[test]
    fn a_policy_of_the_wrong_type_is_malformed_not_defaulted() {
        let host = windows_host();
        let registry = recording(vec![(
            ADVERTISING_POLICY,
            Evidence::Present {
                source: ManagementSource::GroupPolicy,
                value: RawValue::new(crate::model::evidence::ValueKind::String, b"1\0".to_vec()),
            },
        )]);

        let resolution = probe_advertising_id(&recorded(&host, &registry));
        assert_eq!(resolution.uncertainty, Some(Uncertainty::Malformed));
        assert_eq!(resolution.state, None);
    }

    #[test]
    fn a_governing_policy_overrides_the_user_setting() {
        // Opposite polarity in the two sources, so this also proves the
        // decoders are not shared.
        let host = windows_host();
        let registry = recording(vec![
            (
                ADVERTISING_POLICY,
                Evidence::Present {
                    source: ManagementSource::GroupPolicy,
                    value: RawValue::u32(1),
                },
            ),
            (
                ADVERTISING_USER,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::u32(1),
                },
            ),
        ]);

        let resolution = probe_advertising_id(&recorded(&host, &registry));
        // Policy 1 means disabled; user 1 means enabled. The policy governs.
        assert_eq!(resolution.state, Some(disabled()));
        assert_eq!(resolution.source, ManagementSource::GroupPolicy);
    }

    #[test]
    fn a_gated_diagnostic_level_is_reported_at_what_the_platform_does() {
        // The case the project exists for, replayed rather than depending on
        // the developer's machine happening to be configured this way.
        let mut host = windows_host();
        host.edition = Fact::Known("Professional".to_owned());

        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Present {
                    source: ManagementSource::LocalPolicy,
                    value: RawValue::u32(0),
                },
            ),
        ]);

        let resolution = probe_diagnostics_level(&recorded(&host, &registry));
        assert_eq!(
            resolution.state,
            Some(SemanticState::new("required")),
            "reported the stored value rather than the effective one"
        );
        assert_eq!(resolution.ineffective, Some(Ineffective::EditionGated));
        assert!(resolution.note.is_some());
    }

    #[test]
    fn the_same_configuration_on_enterprise_is_honored() {
        // Identical evidence, different edition, different truthful answer.
        let mut host = windows_host();
        host.edition = Fact::Known("Enterprise".to_owned());

        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Present {
                    source: ManagementSource::LocalPolicy,
                    value: RawValue::u32(0),
                },
            ),
        ]);

        let resolution = probe_diagnostics_level(&recorded(&host, &registry));
        assert_eq!(resolution.state, Some(SemanticState::new("security")));
        let result = evaluate(
            &diagnostics_level().spec,
            Mode::Enforce,
            &resolution,
            &host,
            Exception::None,
        );
        assert_eq!(result.observed.as_deref(), Some("security"));
        assert_eq!(result.outcome, Outcome::Pass);
        let recommendations = crate::engine::recommend::generate_recommendations(
            &[diagnostics_level()],
            &recorded(&host, &registry),
            &host,
            crate::model::posture::WorkloadPersona::General,
            None,
            None,
        );
        assert!(
            recommendations.is_empty(),
            "never suggest increasing diagnostic data"
        );
        assert_eq!(resolution.ineffective, None);
        assert!(resolution.note.is_none());
    }

    #[test]
    fn an_unknown_edition_leaves_a_gated_level_undetermined() {
        let mut host = windows_host();
        host.edition = Fact::Unknown;

        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Present {
                    source: ManagementSource::LocalPolicy,
                    value: RawValue::u32(0),
                },
            ),
        ]);

        let resolution = probe_diagnostics_level(&recorded(&host, &registry));
        assert_eq!(
            resolution.state, None,
            "claimed a level without the edition"
        );
        assert_eq!(resolution.uncertainty, Some(Uncertainty::Undetermined));
    }

    #[test]
    fn typing_personalisation_fails_closed_when_only_one_restriction_holds() {
        // Two values set independently. One in place is not the setting being
        // off, and reporting it as off would be a false pass.
        let host = windows_host();
        let registry = recording(vec![
            (
                IMPLICIT_TEXT,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::u32(1),
                },
            ),
            (
                IMPLICIT_INK,
                Evidence::Absent {
                    source: ManagementSource::User,
                },
            ),
        ]);

        let resolution = probe_input_personalization(&recorded(&host, &registry));
        assert_eq!(
            resolution.state,
            Some(enabled()),
            "one restriction read as off"
        );
    }

    #[test]
    fn a_target_the_recording_never_captured_is_undetermined() {
        // A fixture that omits a target has not observed it absent. Treating
        // silence as absence would let a recording assert a documented default
        // it never captured.
        let host = windows_host();
        let empty = recording(Vec::new());

        let resolution = TAILORED_EXPERIENCES.probe(&recorded(&host, &empty));
        assert_eq!(resolution.state, None);
        assert_eq!(resolution.uncertainty, Some(Uncertainty::Undetermined));
    }

    #[test]
    fn typing_personalisation_needs_both_restrictions() {
        // Two values, set independently, and either one left unrestricted means
        // collection continues. Reporting the setting as off because one of them
        // is in place would be a false pass.
        let host = windows_host();
        for (text, ink, expected) in [
            (0, 0, enabled()),
            (0, 1, enabled()),
            (1, 0, enabled()),
            (1, 1, disabled()),
        ] {
            let registry = recording(vec![
                (
                    IMPLICIT_TEXT,
                    Evidence::Present {
                        source: ManagementSource::User,
                        value: RawValue::u32(text),
                    },
                ),
                (
                    IMPLICIT_INK,
                    Evidence::Present {
                        source: ManagementSource::User,
                        value: RawValue::u32(ink),
                    },
                ),
            ]);
            let resolution = probe_input_personalization(&recorded(&host, &registry));
            assert_eq!(resolution.state, Some(expected), "text={text}, ink={ink}");
        }
    }

    #[test]
    fn wifi_data_access_decodes_recorded_values() {
        let host = windows_host();
        for (value, expected) in [("Deny", disabled()), ("Allow", enabled())] {
            let registry = recording(vec![(
                WIFI_DATA_ACCESS.target,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::string_utf16(value),
                },
            )]);
            let resolution = WIFI_DATA_ACCESS.probe(&recorded(&host, &registry));
            assert_eq!(resolution.state, Some(expected));
        }
    }

    #[test]
    fn a_toggle_reports_the_documented_default_when_absent() {
        // Absent is a positive observation: the documented default governs. It
        // is never confused with a failed read.
        let missing = Toggle {
            target: Target::new(
                Hive::CurrentUser,
                r"Software\Microsoft\PrivrKeyThatDoesNotExist",
                "Anything",
                View::Native,
            ),
            private_value: 0,
            absent_means: "enabled",
            desired_state: "disabled",
        };

        let host = windows_host();
        let registry = recording(vec![(
            missing.target,
            Evidence::Absent {
                source: ManagementSource::User,
            },
        )]);
        let resolution = missing.probe(&recorded(&host, &registry));
        assert_eq!(resolution.state, Some(enabled()));
        assert_eq!(resolution.source, ManagementSource::Default);
        assert!(resolution.uncertainty.is_none());
    }

    #[test]
    fn representative_toggles_decode_recorded_private_values() {
        for (name, toggle) in [
            ("tailored", &TAILORED_EXPERIENCES),
            ("clipboard", &CLOUD_CLIPBOARD),
            ("web search", &WEB_SEARCH),
            ("suggested apps", &SUGGESTED_APPS),
        ] {
            let host = windows_host();
            let registry = recording(vec![(
                toggle.target,
                Evidence::Present {
                    source: toggle.source(&host),
                    value: RawValue::u32(toggle.private_value),
                },
            )]);
            let resolution = toggle.probe(&recorded(&host, &registry));
            assert_eq!(
                resolution.state,
                Some(SemanticState::new(toggle.desired_state)),
                "{name}"
            );
        }
    }

    #[test]
    fn the_catalogue_is_sorted_by_section_then_identifier() {
        // Deterministic ordering is a published property, and grouping in the
        // report depends on it.
        let controls = controls();
        let keys: Vec<(String, String)> = controls
            .iter()
            .map(|c| (c.spec.section.clone(), c.spec.id.clone()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn every_control_states_a_desired_state_and_a_section() {
        for control in controls() {
            assert!(!control.spec.desired.0.is_empty(), "{}", control.spec.id);
            assert!(!control.spec.section.is_empty(), "{}", control.spec.id);
        }
    }

    #[test]
    fn user_values_and_policy_restrictions_are_distinct() {
        assert_eq!(decode_user_setting(&RawValue::u32(0)), Some(disabled()));
        assert_eq!(
            decode_policy(&RawValue::u32(0)),
            Some(AdvertisingPolicy::UserChoice)
        );

        assert_eq!(decode_user_setting(&RawValue::u32(1)), Some(enabled()));
        assert_eq!(
            decode_policy(&RawValue::u32(1)),
            Some(AdvertisingPolicy::Disabled)
        );
    }

    #[test]
    fn an_undocumented_value_decodes_to_nothing() {
        // Neither state, so the caller reports malformed rather than guessing.
        assert_eq!(decode_user_setting(&RawValue::u32(7)), None);
        assert_eq!(decode_policy(&RawValue::u32(7)), None);
    }

    #[test]
    fn a_value_of_the_wrong_type_decodes_to_nothing() {
        use crate::model::evidence::ValueKind;
        let text = RawValue::new(ValueKind::String, b"0\0".to_vec());
        assert_eq!(decode_user_setting(&text), None);
    }

    #[test]
    fn absent_diagnostic_values_use_the_documented_default() {
        let host = windows_host();
        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Absent {
                    source: ManagementSource::LocalPolicy,
                },
            ),
        ]);
        let resolution = probe_diagnostics_level(&recorded(&host, &registry));
        assert_eq!(resolution.state, Some(SemanticState::new("optional")));
        assert_eq!(resolution.source, ManagementSource::Default);
    }

    #[test]
    fn a_gated_level_is_classified_not_only_described() {
        // A caller must be able to branch on the failure rather than parse a
        // sentence, so the typed reason travels with the prose.
        let mut host = windows_host();
        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Present {
                    source: ManagementSource::LocalPolicy,
                    value: RawValue::u32(0),
                },
            ),
        ]);
        for edition in ["Professional", "Enterprise"] {
            host.edition = Fact::Known(edition.to_owned());
            let resolution = probe_diagnostics_level(&recorded(&host, &registry));
            assert_eq!(
                resolution.ineffective,
                if edition == "Professional" {
                    Some(Ineffective::EditionGated)
                } else {
                    None
                },
                "{edition}: a gated value must carry its typed reason"
            );
            assert_eq!(
                resolution.note.is_some(),
                resolution.ineffective.is_some(),
                "{edition}: prose and classification disagree"
            );
        }
    }

    #[test]
    fn every_ineffectiveness_reason_reads_as_a_sentence_fragment() {
        for reason in [
            Ineffective::EditionGated,
            Ineffective::SilentlyDiscarded,
            Ineffective::SupersededBySetting,
            Ineffective::RevertedByPlatform,
            Ineffective::ScopeIncomplete,
            Ineffective::WriteNotCommitted,
        ] {
            let summary = reason.summary();
            assert!(!summary.is_empty());
            // Phrased so it can follow "this setting is configured, but".
            assert!(
                !summary.ends_with('.'),
                "{reason:?} is a sentence not a clause"
            );
        }
    }

    #[test]
    fn a_gated_level_reports_what_the_platform_does_and_says_so() {
        // When the gated value is configured, the reported state
        // must be what the platform acts on, and the discrepancy must be
        // stated rather than left for the operator to discover.
        let host = windows_host();
        let registry = recording(vec![
            (
                DIAGNOSTICS_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                DIAGNOSTICS_SETTING,
                Evidence::Present {
                    source: ManagementSource::LocalPolicy,
                    value: RawValue::u32(0),
                },
            ),
        ]);
        let resolution = probe_diagnostics_level(&recorded(&host, &registry));
        assert_eq!(
            resolution.state,
            Some(SemanticState::new("required")),
            "a gated level must report the level actually in effect"
        );
        let note = resolution.note.as_deref().unwrap_or_default();
        assert!(note.contains("does not honor"), "note does not explain");
    }

    #[test]
    fn absent_advertising_values_produce_the_documented_default() {
        let host = windows_host();
        let registry = recording(vec![
            (
                ADVERTISING_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                ADVERTISING_USER,
                Evidence::Absent {
                    source: ManagementSource::User,
                },
            ),
        ]);
        let resolution = probe_advertising_id(&recorded(&host, &registry));
        assert_eq!(resolution.state, Some(enabled()));
        assert!(resolution.honored);
    }

    #[test]
    fn the_control_evaluates_recorded_evidence_end_to_end() {
        let host = windows_host();
        let registry = recording(vec![
            (
                ADVERTISING_POLICY,
                Evidence::Absent {
                    source: ManagementSource::GroupPolicy,
                },
            ),
            (
                ADVERTISING_USER,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::u32(0),
                },
            ),
        ]);
        let control = advertising_id();
        let resolution = control.observe(&recorded(&host, &registry));
        let result = evaluate(
            &control.spec,
            Mode::Enforce,
            &resolution,
            &host,
            Exception::None,
        );

        assert_eq!(result.id, "windows.advertising.id");
        assert_eq!(result.section, "advertising");
        assert_eq!(result.outcome, Outcome::Pass);
        assert!(result.is_coherent());
    }

    #[test]
    fn tidy_only_offers_verified_user_drift() {
        let mut host = windows_host();
        let registry = recording(vec![
            absent_at(ADVERTISING_POLICY),
            (
                ADVERTISING_USER,
                Evidence::Present {
                    source: ManagementSource::User,
                    value: RawValue::u32(1),
                },
            ),
        ]);
        let c = advertising_id();
        let mut result = evaluate(
            &c.spec,
            Mode::Enforce,
            &c.observe(&recorded(&host, &registry)),
            &host,
            Exception::None,
        );
        assert!(crate::tidy::eligible(&host, &c, &result));
        for outcome in [
            Outcome::Review,
            Outcome::Pass,
            Outcome::Unknown,
            Outcome::Error,
        ] {
            result.outcome = outcome;
            assert!(!crate::tidy::eligible(&host, &c, &result));
        }
        result.outcome = Outcome::Drift;
        for source in [
            ManagementSource::LocalPolicy,
            ManagementSource::GroupPolicy,
            ManagementSource::Mdm,
            ManagementSource::Unknown,
        ] {
            result.management_source = source;
            assert!(!crate::tidy::eligible(&host, &c, &result));
        }
        result.management_source = ManagementSource::User;
        result.confident = false;
        assert!(!crate::tidy::eligible(&host, &c, &result));
        result.confident = true;
        host.managed = Fact::Known(crate::model::host::Management::Managed(vec![]));
        assert!(!crate::tidy::eligible(&host, &c, &result));
    }

    #[test]
    fn error_reporting_probe_reads_policy() {
        let host = windows_host();
        let present = recording(vec![(
            ERROR_REPORTING_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(1),
            },
        )]);
        assert_eq!(
            probe_error_reporting(&recorded(&host, &present)).state,
            Some(disabled())
        );

        let present_enabled = recording(vec![(
            ERROR_REPORTING_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(0),
            },
        )]);
        assert_eq!(
            probe_error_reporting(&recorded(&host, &present_enabled)).state,
            Some(enabled())
        );

        let absent = recording(vec![(
            ERROR_REPORTING_POLICY,
            Evidence::Absent {
                source: ManagementSource::LocalPolicy,
            },
        )]);
        assert_eq!(
            probe_error_reporting(&recorded(&host, &absent)).state,
            Some(enabled())
        );
    }

    #[test]
    fn pagefile_clear_probe_reads_policy() {
        let host = windows_host();
        let present = recording(vec![(
            PAGEFILE_CLEAR_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(1),
            },
        )]);
        assert_eq!(
            probe_pagefile_clear(&recorded(&host, &present)).state,
            Some(enabled())
        );

        let present_disabled = recording(vec![(
            PAGEFILE_CLEAR_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(0),
            },
        )]);
        assert_eq!(
            probe_pagefile_clear(&recorded(&host, &present_disabled)).state,
            Some(disabled())
        );

        let absent = recording(vec![(
            PAGEFILE_CLEAR_POLICY,
            Evidence::Absent {
                source: ManagementSource::LocalPolicy,
            },
        )]);
        assert_eq!(
            probe_pagefile_clear(&recorded(&host, &absent)).state,
            Some(disabled())
        );
    }

    #[test]
    fn trim_notify_probe_reads_policy() {
        let host = windows_host();
        let present = recording(vec![(
            TRIM_NOTIFY_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(0),
            },
        )]);
        assert_eq!(
            probe_trim_notify(&recorded(&host, &present)).state,
            Some(enabled())
        );

        let disabled_trim = recording(vec![(
            TRIM_NOTIFY_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(1),
            },
        )]);
        assert_eq!(
            probe_trim_notify(&recorded(&host, &disabled_trim)).state,
            Some(disabled())
        );

        let absent = recording(vec![(
            TRIM_NOTIFY_POLICY,
            Evidence::Absent {
                source: ManagementSource::LocalPolicy,
            },
        )]);
        assert_eq!(
            probe_trim_notify(&recorded(&host, &absent)).state,
            Some(enabled())
        );
    }

    fn u32_at(target: Target, value: u32) -> (Target, Evidence) {
        (
            target,
            Evidence::Present {
                source: ManagementSource::Unknown,
                value: RawValue::u32(value),
            },
        )
    }

    fn absent_at(target: Target) -> (Target, Evidence) {
        (
            target,
            Evidence::Absent {
                source: ManagementSource::Unknown,
            },
        )
    }

    fn denied_at(target: Target) -> (Target, Evidence) {
        (
            target,
            Evidence::Denied {
                source: ManagementSource::Unknown,
                reason: crate::model::evidence::DenialReason::Permission,
            },
        )
    }

    fn undetermined_at(target: Target) -> (Target, Evidence) {
        (
            target,
            Evidence::Undetermined {
                source: ManagementSource::Unknown,
                reason: crate::model::evidence::UndeterminedReason::ProbeFailed,
            },
        )
    }

    fn string_at(target: Target, value: &str) -> (Target, Evidence) {
        (
            target,
            Evidence::Present {
                source: ManagementSource::Unknown,
                value: RawValue::string_utf16(value),
            },
        )
    }

    fn control(id: &str) -> Control {
        controls()
            .into_iter()
            .find(|c| c.spec.id == id)
            .expect("control exists")
    }

    /// Observe and evaluate one control against recorded evidence.
    fn run(id: &str, host: &HostFacts, entries: Vec<(Target, Evidence)>) -> ControlResult {
        let control = control(id);
        let registry = recording(entries);
        let resolution = control.observe(&recorded(host, &registry));
        let result = evaluate(
            &control.spec,
            Mode::Enforce,
            &resolution,
            host,
            Exception::None,
        );
        assert!(result.is_coherent(), "{id}: incoherent result {result:?}");
        result
    }

    fn managed_host() -> HostFacts {
        let mut host = windows_host();
        host.managed = Fact::Known(crate::model::host::Management::Managed(vec![
            crate::model::host::ManagementAuthority::GroupPolicy,
        ]));
        host
    }

    fn unknown_management_host() -> HostFacts {
        let mut host = windows_host();
        host.managed = Fact::Unknown;
        host
    }

    fn clipboard_result(
        id: &str,
        host: &HostFacts,
        policy: (Target, Evidence),
        history: Result<bool, Uncertainty>,
        roaming: Result<bool, Uncertainty>,
    ) -> ControlResult {
        let registry = recording(vec![policy]);
        let context = Context {
            host,
            registry: &registry,
            clipboard: crate::platform::windows::clipboard::Reader::Recorded { history, roaming },
        };
        let check = control(id);
        assert!(check.apply.is_none());
        let result = evaluate(
            &check.spec,
            Mode::Enforce,
            &check.observe(&context),
            host,
            Exception::None,
        );
        assert!(result.is_coherent(), "{result:?}");
        result
    }

    #[test]
    fn clipboard_history_and_sync_are_independent_and_policy_permission_is_not_consent() {
        let history = "windows.clipboard.history";
        let sync = "windows.clipboard.cloud-sync";
        for edition in ["Professional", "Core"] {
            let mut host = windows_host();
            host.edition = Fact::Known(edition.to_owned());
            for (local, remote) in [(true, false), (false, true), (false, false), (true, true)] {
                for policy in [absent_at(HISTORY_POLICY), u32_at(HISTORY_POLICY, 1)] {
                    for (id, on) in [(history, local), (sync, remote)] {
                        let result =
                            clipboard_result(id, &host, policy.clone(), Ok(local), Ok(remote));
                        assert_eq!(
                            result.outcome,
                            if on { Outcome::Drift } else { Outcome::Pass }
                        );
                        assert_eq!(result.remediation, Remediation::AuditOnly);
                    }
                }
            }
            let blocked = clipboard_result(
                history,
                &host,
                u32_at(HISTORY_POLICY, 0),
                Ok(false),
                Ok(false),
            );
            if edition == "Core" {
                assert_eq!(blocked.outcome, Outcome::Unknown);
            } else {
                assert_eq!(blocked.outcome, Outcome::Pass);
                assert_eq!(blocked.management_source, ManagementSource::LocalPolicy);
                assert!(blocked.note.unwrap().contains("policy blocks"));
            }
            let conflict = clipboard_result(
                history,
                &host,
                u32_at(HISTORY_POLICY, 0),
                Ok(true),
                Ok(false),
            );
            assert_eq!(conflict.outcome, Outcome::Unknown);
        }
        assert!(control(history).rollback.is_none());
        for id in [sync, "windows.clipboard.cross-device"] {
            assert!(
                control(id).rollback.is_some(),
                "legacy journals still need rollback"
            );
        }
    }

    #[test]
    fn clipboard_section_shows_off_states_without_manual_steps() {
        let host = windows_host();
        let registry = recording(vec![absent_at(HISTORY_POLICY)]);
        let context = Context {
            host: &host,
            registry: &registry,
            clipboard: crate::platform::windows::clipboard::Reader::Recorded {
                history: Ok(false),
                roaming: Ok(false),
            },
        };
        let report = crate::report::Report::build_with_context(
            &context,
            Some("strict"),
            None,
            &[],
            &["clipboard".into()],
        );
        assert_eq!(report.summary.pass, 2);
        assert_eq!(report.summary.not_applicable, 1);
        assert_eq!(report.summary.review, 0);
        assert_eq!(report.exit_code(), 0);
        let ui = crate::ui::Ui::plain();
        let text = report.overview(&ui, true);
        assert!(
            text.contains("Local history is off") && text.contains("Sync across devices is off")
        );
        assert!(text.contains("automatic upload is inactive"));
        for view in [text, report.overview(&ui, false), report.to_text(&ui, true)] {
            assert!(!view.contains("Settings > System > Clipboard"));
            assert!(!view.contains("manual sharing"));
        }
    }

    #[test]
    fn upload_explanation_distinguishes_inactive_from_unreadable_and_unverified() {
        let registry = recording(vec![absent_at(HISTORY_POLICY)]);
        let upload = control("windows.clipboard.cross-device");
        let explain = |host: &HostFacts, roaming| {
            let context = Context {
                host,
                registry: &registry,
                clipboard: crate::platform::windows::clipboard::Reader::Recorded {
                    history: Ok(false),
                    roaming,
                },
            };
            crate::explain::render_with_context(&upload, &context, &crate::ui::Ui::plain())
        };
        let mut host = windows_host();
        let inactive = explain(&host, Ok(false));
        assert!(
            inactive.contains("Finding n/a") && inactive.contains("automatic upload is inactive")
        );
        assert!(inactive.contains("Evidence") && inactive.contains("Why it matters"));
        for term in [
            "could not be determined",
            "not verified",
            "Set by",
            "Change ",
            "What it costs",
            "choose manual",
        ] {
            assert!(!inactive.contains(term), "{term}");
        }
        let active = explain(&host, Ok(true));
        assert!(
            active.contains("Settings > System > Clipboard") && active.contains("What it costs")
        );
        let denied = explain(&host, Err(Uncertainty::Denied));
        assert!(denied.contains("access was refused") && !denied.contains("No action needed"));
        host.version = Fact::Known(version(&[10, 0, 28000], "synthetic"));
        let stale = explain(&host, Ok(false));
        assert!(stale.contains("not verified") && !stale.contains("No action needed"));
    }

    #[test]
    fn upload_mode_needs_review_only_when_sync_is_on_or_cannot_be_verified() {
        let upload = "windows.clipboard.cross-device";
        for mut host in [windows_host(), managed_host(), unknown_management_host()] {
            for history in [Ok(true), Ok(false), Err(Uncertainty::Denied)] {
                for (roaming, outcome) in [
                    (Ok(false), Outcome::NotApplicable),
                    (Ok(true), Outcome::Review),
                    (Err(Uncertainty::Denied), Outcome::Unknown),
                    (Err(Uncertainty::Undetermined), Outcome::Unknown),
                    (Err(Uncertainty::Unsupported), Outcome::Review),
                ] {
                    let r = clipboard_result(
                        upload,
                        &host,
                        absent_at(HISTORY_POLICY),
                        history,
                        roaming,
                    );
                    assert_eq!(r.outcome, outcome);
                    assert!(!r.confident && r.observed.is_none());
                    if roaming == Ok(false) {
                        assert!(r.note.unwrap().contains("inactive"));
                        assert_eq!(r.remediation, Remediation::None);
                        assert_eq!(r.observation_reason, None);
                        assert_eq!(
                            r.observation_basis,
                            crate::model::outcome::ObservationBasis::NotApplicable
                        );
                    } else {
                        assert!(r.note.unwrap().contains("Settings > System > Clipboard"));
                    }
                }
            }
            host.version = Fact::Known(version(&[10, 0, 28000], "synthetic"));
            assert_eq!(
                clipboard_result(
                    upload,
                    &host,
                    absent_at(HISTORY_POLICY),
                    Ok(false),
                    Ok(false)
                )
                .outcome,
                Outcome::Unknown
            );
        }
    }

    #[test]
    fn clipboard_status_cannot_pass_on_unreadable_conflicting_or_unsupported_evidence() {
        let id = "windows.clipboard.history";
        for host in [windows_host(), managed_host(), unknown_management_host()] {
            for policy in [
                denied_at(HISTORY_POLICY),
                string_at(HISTORY_POLICY, "0"),
                u32_at(HISTORY_POLICY, 2),
                undetermined_at(HISTORY_POLICY),
            ] {
                let result = clipboard_result(id, &host, policy, Ok(false), Ok(false));
                assert_eq!(result.outcome, Outcome::Unknown);
                assert!(!result.confident);
            }
            for error in [
                Uncertainty::Denied,
                Uncertainty::Unsupported,
                Uncertainty::Undetermined,
            ] {
                for control in [id, "windows.clipboard.cloud-sync"] {
                    let result = clipboard_result(
                        control,
                        &host,
                        u32_at(HISTORY_POLICY, 0),
                        Err(error),
                        Err(error),
                    );
                    assert_eq!(result.outcome, Outcome::Unknown);
                    assert_eq!(result.observation_reason, Some(error));
                    assert!(
                        result
                            .note
                            .unwrap()
                            .contains("Settings > System > Clipboard")
                    );
                }
            }
        }
        let mut host = windows_host();
        for (build, expected) in [(17762, Outcome::NotApplicable), (28000, Outcome::Unknown)] {
            host.version = Fact::Known(version(&[10, 0, build], "synthetic"));
            assert_eq!(
                clipboard_result(id, &host, absent_at(HISTORY_POLICY), Ok(false), Ok(false))
                    .outcome,
                expected
            );
        }
    }

    #[test]
    fn display_options_and_manual_preferences_have_no_invented_reading_or_write() {
        for (id, hint) in [
            ("windows.explorer.recent-files", "Show recently used files"),
            (
                "windows.explorer.frequent-folders",
                "Show frequently used folders",
            ),
            ("windows.clipboard.cross-device", "manual sharing"),
            ("windows.shell.history-persistence", "HistorySaveStyle"),
        ] {
            for host in [windows_host(), managed_host()] {
                let result = if id == "windows.clipboard.cross-device" {
                    // A mode review is meaningful only with sync enabled.
                    clipboard_result(id, &host, absent_at(HISTORY_POLICY), Ok(false), Ok(true))
                } else {
                    run(id, &host, vec![])
                };
                assert_eq!(result.outcome, Outcome::Review);
                assert_eq!(result.observed, None);
                assert!(!result.confident);
                assert_eq!(result.remediation, Remediation::Guided);
                assert!(result.note.unwrap().contains(hint));
                assert!(control(id).apply.is_none());
            }
            if id.starts_with("windows.explorer.") {
                let mut host = windows_host();
                host.version = Fact::Known(version(&[10, 0, 19045], "10.0.19045"));
                assert_eq!(run(id, &host, vec![]).outcome, Outcome::NotApplicable);
                assert!(control(id).rollback.is_none());
            }
        }
    }

    #[test]
    fn recent_files_are_reported_off_only_when_the_documented_setting_is_off() {
        let id = "windows.explorer.recent-files";
        let read = |evidence| run(id, &windows_host(), vec![(RECENT_ITEMS, evidence)]);
        let source = ManagementSource::User;
        let off = read(Evidence::Present {
            source,
            value: RawValue::u32(0),
        });
        assert_eq!(off.outcome, Outcome::Review);
        assert_eq!(off.observed.as_deref(), Some("disabled"));
        assert!(off.note.unwrap().contains("Nothing to change here"));
        for evidence in [
            Evidence::Absent { source },
            Evidence::Present {
                source,
                value: RawValue::u32(1),
            },
            Evidence::Present {
                source,
                value: RawValue::u32(2),
            },
            Evidence::Denied {
                source,
                reason: crate::model::evidence::DenialReason::Permission,
            },
        ] {
            let result = read(evidence);
            assert_eq!(result.outcome, Outcome::Review);
            assert_eq!(result.observed, None);
        }
    }

    #[test]
    fn bitlocker_cipher_is_never_a_pass_on_policy_alone() {
        // XTS-AES 256 in policy says nothing about the drive: BitLocker may be
        // off, or the drive encrypted earlier at 128 bits.
        let host = windows_host();
        for value in [3, 4, 6, 7] {
            let result = run(
                "windows.storage.bitlocker-cipher",
                &host,
                vec![u32_at(BITLOCKER_CIPHER_POLICY, value)],
            );
            assert_eq!(result.outcome, Outcome::Review, "method {value}");
            assert_ne!(result.outcome, Outcome::Pass);
            assert_ne!(result.remediation, Remediation::Automatic);
            assert!(
                result
                    .note
                    .as_deref()
                    .is_some_and(|note| note.contains("manage-bde")),
                "the note must say how to confirm the drive itself"
            );
        }

        let result = run(
            "windows.storage.bitlocker-cipher",
            &host,
            vec![u32_at(BITLOCKER_CIPHER_POLICY, 7)],
        );
        assert_eq!(result.observed.as_deref(), Some("xts-aes-256"));

        let absent = run(
            "windows.storage.bitlocker-cipher",
            &host,
            vec![absent_at(BITLOCKER_CIPHER_POLICY)],
        );
        assert_eq!(absent.observed.as_deref(), Some("xts-aes-128"));

        let undocumented = run(
            "windows.storage.bitlocker-cipher",
            &host,
            vec![u32_at(BITLOCKER_CIPHER_POLICY, 5)],
        );
        assert_eq!(undocumented.outcome, Outcome::Unknown);
    }

    #[test]
    fn bitlocker_cipher_does_not_apply_to_home() {
        let mut host = windows_host();
        host.edition = Fact::Known("Core".to_owned());
        let result = run(
            "windows.storage.bitlocker-cipher",
            &host,
            vec![u32_at(BITLOCKER_CIPHER_POLICY, 7)],
        );
        assert_eq!(result.outcome, Outcome::NotApplicable);
        assert!(control("windows.storage.bitlocker-cipher").apply.is_none());
        assert!(
            control("windows.storage.bitlocker-cipher")
                .title
                .contains("policy only")
        );
    }

    #[test]
    fn dma_enumeration_values_follow_the_documented_semantics() {
        // 0 block all and 1 the default are both restricted; 2 allows all;
        // absent is the default 1, never "disabled".
        let host = windows_host();
        let probe = |entries| probe_dma_protection(&recorded(&host, &recording(entries))).state;
        assert_eq!(
            probe(vec![u32_at(DMA_PROTECTION_POLICY, 0)]),
            Some(SemanticState::new("restricted"))
        );
        assert_eq!(
            probe(vec![u32_at(DMA_PROTECTION_POLICY, 1)]),
            Some(SemanticState::new("restricted"))
        );
        assert_eq!(
            probe(vec![absent_at(DMA_PROTECTION_POLICY)]),
            Some(SemanticState::new("restricted"))
        );
        assert_eq!(
            probe(vec![u32_at(DMA_PROTECTION_POLICY, 2)]),
            Some(SemanticState::new("allow-all"))
        );
        assert_eq!(probe(vec![u32_at(DMA_PROTECTION_POLICY, 3)]), None);
    }

    #[test]
    fn dma_protection_is_never_a_pass_without_firmware_evidence() {
        let host = windows_host();
        for entries in [
            vec![u32_at(DMA_PROTECTION_POLICY, 0)],
            vec![u32_at(DMA_PROTECTION_POLICY, 1)],
            vec![absent_at(DMA_PROTECTION_POLICY)],
        ] {
            let result = run("windows.storage.dma-protection", &host, entries);
            assert_eq!(result.outcome, Outcome::Review);
            assert_ne!(result.remediation, Remediation::Automatic);
            assert!(
                result
                    .note
                    .as_deref()
                    .is_some_and(|note| note.contains("msinfo32"))
            );
        }
        let denied = run(
            "windows.storage.dma-protection",
            &host,
            vec![denied_at(DMA_PROTECTION_POLICY)],
        );
        assert_eq!(denied.outcome, Outcome::Unknown);

        let mut home = windows_host();
        home.edition = Fact::Known("Core".to_owned());
        let result = run(
            "windows.storage.dma-protection",
            &home,
            vec![u32_at(DMA_PROTECTION_POLICY, 0)],
        );
        assert_eq!(result.outcome, Outcome::NotApplicable);
        assert!(control("windows.storage.dma-protection").apply.is_none());
        assert!(control("windows.storage.dma-protection").rollback.is_some());
    }

    #[test]
    fn copilot_policy_never_passes_where_windows_ignores_it() {
        let disabled_by_policy = || vec![u32_at(COPILOT_SHELL.target, 1)];

        // Windows 11 24H2 and later replaced the pane the policy governs.
        for build in [vec![10, 0, 26100], vec![10, 0, 26300]] {
            let mut host = windows_host();
            host.version = Fact::Known(OsVersion::new(build, "new"));
            let result = run("windows.ai.copilot-shell", &host, disabled_by_policy());
            assert_eq!(result.outcome, Outcome::NotApplicable);
        }

        // Home does not act on the policy at all.
        let mut home = windows_host();
        home.version = Fact::Known(OsVersion::new(vec![10, 0, 22631, 4169], "23H2"));
        home.edition = Fact::Known("Core".to_owned());
        let result = run("windows.ai.copilot-shell", &home, disabled_by_policy());
        assert_eq!(result.outcome, Outcome::NotApplicable);

        // Before the servicing update that introduced it.
        let mut early = windows_host();
        early.version = Fact::Known(OsVersion::new(vec![10, 0, 22621, 2000], "22H2"));
        let result = run("windows.ai.copilot-shell", &early, disabled_by_policy());
        assert_eq!(result.outcome, Outcome::NotApplicable);

        // An unknown edition is never assumed to honour it.
        let mut unknown = windows_host();
        unknown.version = Fact::Known(OsVersion::new(vec![10, 0, 22631, 4169], "23H2"));
        unknown.edition = Fact::Unknown;
        let result = run("windows.ai.copilot-shell", &unknown, disabled_by_policy());
        assert_ne!(result.outcome, Outcome::Pass);

        // Builds that received the Copilot app, which the policy does not
        // govern, never pass on it.
        for build in [
            vec![10, 0, 22621, 4249],
            vec![10, 0, 22631, 4249],
            vec![10, 0, 22631, 4460],
            vec![10, 0, 22631, 7711],
            vec![10, 0, 19044, 5131],
            vec![10, 0, 19045, 5131],
            vec![10, 0, 19045, 6456],
        ] {
            let mut host = windows_host();
            host.version = Fact::Known(OsVersion::new(build.clone(), "with app"));
            let result = run("windows.ai.copilot-shell", &host, disabled_by_policy());
            assert_eq!(result.outcome, Outcome::NotApplicable, "{build:?}");
        }

        // Where it is honoured, it can pass.
        for build in [
            vec![10, 0, 22621, 4169],
            vec![10, 0, 22631, 4169],
            vec![10, 0, 19045, 5073],
            vec![10, 0, 19044, 5011],
        ] {
            let mut host = windows_host();
            host.version = Fact::Known(OsVersion::new(build.clone(), "before app"));
            let result = run("windows.ai.copilot-shell", &host, disabled_by_policy());
            assert_eq!(result.outcome, Outcome::Pass, "{build:?}");
        }
    }

    fn edge_installed(version: &str) -> (Target, Evidence) {
        string_at(EDGE_STABLE_VERSION, version)
    }

    #[test]
    fn the_obsolete_edge_metrics_value_never_passes() {
        // MetricsReportingEnabled = 0 is what earlier releases wrote. Edge
        // ignores it after version 88, so it must not read as compliant.
        let host = windows_host();
        let result = run(
            "windows.browser.edge.telemetry",
            &host,
            vec![
                edge_installed("158.0.4370.61"),
                u32_at(EDGE_METRICS_OBSOLETE, 0),
                absent_at(EDGE_DIAGNOSTIC_MACHINE),
                absent_at(EDGE_DIAGNOSTIC_USER),
            ],
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.observed.as_deref(), Some("user-choice"));
        assert_eq!(result.remediation, Remediation::Automatic);
        assert!(
            result
                .note
                .as_deref()
                .is_some_and(|note| note.contains("obsolete"))
        );
    }

    #[test]
    fn a_stored_crash_dump_setting_says_it_needs_a_restart() {
        let host = windows_host();
        let check = |row| run("windows.diagnostics.crash-dump-scope", &host, vec![row]);
        for value in [0, 3] {
            let result = check(u32_at(CRASH_DUMP_POLICY, value));
            assert_eq!(result.outcome, Outcome::Pass);
            assert_eq!(result.effect, crate::model::outcome::Effect::PendingReboot);
            assert!(result.note.unwrap().contains("after a restart"));
        }
        for row in [u32_at(CRASH_DUMP_POLICY, 7), absent_at(CRASH_DUMP_POLICY)] {
            let result = check(row);
            assert_eq!(result.outcome, Outcome::Drift);
            assert_eq!(result.effect, crate::model::outcome::Effect::Active);
        }
    }

    #[test]
    fn edge_diagnostic_data_decodes_the_documented_values() {
        let host = windows_host();
        let user = |value| {
            run(
                "windows.browser.edge.telemetry",
                &host,
                vec![
                    edge_installed("158.0.4370.61"),
                    absent_at(EDGE_METRICS_OBSOLETE),
                    absent_at(EDGE_DIAGNOSTIC_MACHINE),
                    u32_at(EDGE_DIAGNOSTIC_USER, value),
                ],
            )
        };
        assert_eq!(user(1).outcome, Outcome::Pass);
        assert_eq!(
            user(1).effect,
            crate::model::outcome::Effect::PendingRestart
        );
        assert!(user(1).note.unwrap().contains("Restart Edge"));
        assert_eq!(user(0).outcome, Outcome::Pass);
        assert!(
            user(0)
                .note
                .as_deref()
                .is_some_and(|note| note.contains("not recommend"))
        );
        assert_eq!(user(2).outcome, Outcome::Drift);
        assert_eq!(user(9).outcome, Outcome::Unknown);
    }

    #[test]
    fn verification_requires_the_local_policy_to_govern_even_if_machine_policy_matches() {
        let host = windows_host();
        let edge = control(super::super::EDGE_ID);
        for (machine, expected) in [
            (absent_at(EDGE_DIAGNOSTIC_MACHINE), true),
            (u32_at(EDGE_DIAGNOSTIC_MACHINE, 1), false),
            (u32_at(EDGE_DIAGNOSTIC_MACHINE, 2), false),
            (denied_at(EDGE_DIAGNOSTIC_MACHINE), false),
        ] {
            let registry = recording(vec![
                edge_installed("158.0.0.0"),
                machine,
                u32_at(EDGE_DIAGNOSTIC_USER, 1),
                absent_at(EDGE_METRICS_OBSOLETE),
            ]);
            let ctx = recorded(&host, &registry);
            assert_eq!(edge.verify_change(&ctx).is_ok(), expected);
            let mut guarded = control(super::super::EDGE_ID);
            guarded.apply = Some(|_, _| panic!("unchanged or shadowed value reached writer"));
            assert!(guarded.apply_verified(&ctx, &mut |_| Ok(())).is_err());
        }
    }

    #[test]
    fn all_compiled_writers_prepare_verify_and_restore_in_memory() {
        let mut host = windows_host();
        host.elevated = Fact::Known(true);
        let values = [
            ("windows.advertising.id", ADVERTISING_USER, 1, 0),
            ("windows.security.llmnr", LLMNR.target, 1, 0),
            ("windows.ai.copilot-shell", COPILOT_SHELL.target, 0, 1),
            (
                "windows.diagnostics.error-reporting",
                ERROR_REPORTING.target,
                0,
                1,
            ),
            (
                "windows.diagnostics.feedback",
                FEEDBACK_FREQUENCY.target,
                1,
                0,
            ),
            (
                "windows.diagnostics.inventory-collector",
                INVENTORY_COLLECTOR.target,
                0,
                1,
            ),
            (
                "windows.experience.start-suggestions",
                START_SUGGESTIONS.target,
                1,
                0,
            ),
            (
                "windows.experience.suggested-apps",
                SUGGESTED_APPS.target,
                1,
                0,
            ),
            (
                "windows.experience.system-suggestions",
                SYSTEM_SUGGESTIONS.target,
                1,
                0,
            ),
            (
                "windows.experience.tailored",
                TAILORED_EXPERIENCES.target,
                1,
                0,
            ),
            (
                "windows.search.device-history",
                DEVICE_SEARCH_HISTORY.target,
                1,
                0,
            ),
            ("windows.search.web", WEB_SEARCH.target, 1, 0),
            (
                "windows.delivery-optimization.mode",
                DELIVERY_OPTIMIZATION.target,
                1,
                0,
            ),
            ("windows.security.ncsi-probing", NCSI_PROBING.target, 0, 1),
            ("windows.security.wpad", WPAD.target, 0, 1),
            ("windows.browser.edge.telemetry", EDGE_DIAGNOSTIC_USER, 2, 1),
            (
                "windows.storage.pagefile-clear",
                PAGEFILE_CLEAR.target,
                0,
                1,
            ),
            (
                "windows.storage.thumbnail-cache",
                THUMBNAIL_CACHE.target,
                0,
                1,
            ),
            ("windows.storage.trim-notify", TRIM_NOTIFY.target, 1, 0),
        ];
        let strings = [
            (
                "windows.capability.account-info",
                ACCOUNT_INFO_ACCESS.target,
            ),
            ("windows.capability.activity", APP_ACTIVITY_ACCESS.target),
            ("windows.capability.wifi-data", WIFI_DATA_ACCESS.target),
        ];
        let mut writers: std::collections::BTreeSet<_> = controls()
            .into_iter()
            .filter(|c| c.apply.is_some())
            .map(|c| c.spec.id)
            .collect();
        let cases = values
            .into_iter()
            .map(|(id, target, from, to)| (id, target, RawValue::u32(from), RawValue::u32(to)))
            .chain(strings.into_iter().map(|(id, target)| {
                (
                    id,
                    target,
                    RawValue::string_utf16("Allow"),
                    RawValue::string_utf16("Deny"),
                )
            }));
        for (id, target, from, to) in cases {
            let mut host = host.clone();
            if id == "windows.ai.copilot-shell" {
                // Only supported before the app replaced the shell pane.
                host.version = Fact::Known(OsVersion::new(vec![10, 0, 22631, 4169], "23H2"));
            }
            assert!(writers.remove(id), "{id}");
            let source = ManagementSource::User;
            let before = Evidence::Present {
                source,
                value: from.clone(),
            };
            let mut entries = vec![
                (target, before.clone()),
                absent_at(ADVERTISING_POLICY),
                edge_installed("158.0.0.0"),
                absent_at(EDGE_DIAGNOSTIC_MACHINE),
                absent_at(EDGE_METRICS_OBSOLETE),
            ];
            entries.extend(app_privacy_policies_absent());
            let registry = Registry::Sandbox(std::sync::Mutex::new(
                entries
                    .into_iter()
                    .map(|(t, evidence)| (key(&t), evidence))
                    .collect(),
            ));
            let c = control(id);
            let ctx = recorded(&host, &registry);
            let mut tx = crate::journal::TransactionJournal {
                schema: crate::journal::JOURNAL_SCHEMA,
                transaction_id: "test".into(),
                timestamp: "2026-12-18".into(),
                platform: "windows".into(),
                profile: "strict".into(),
                operations: vec![],
                cleanup: None,
            };
            assert!(
                tx.apply_operation(
                    id,
                    |_| Err(std::io::ErrorKind::PermissionDenied.into()),
                    |prepare| c.apply_verified(&ctx, prepare)
                )
                .is_err()
            );
            assert!(tx.operations.is_empty());
            assert_eq!(registry.read(&target, source), before);
            tx.apply_operation(
                id,
                |record| {
                    let op = &record.operations[0];
                    assert_eq!(op.preimage.as_ref(), Some(&from));
                    assert_eq!(op.postimage, to);
                    assert_eq!(op.target_key, key(&target));
                    if !op.verified {
                        assert_eq!(registry.read(&target, source), before);
                    }
                    Ok(Default::default())
                },
                |prepare| c.apply_verified(&ctx, prepare),
            )
            .unwrap_or_else(|e| panic!("{id}: {e}"));
            let op = &tx.operations[0];
            assert!(op.verified);
            assert_eq!(
                registry.read(&target, source),
                Evidence::Present {
                    source,
                    value: to.clone()
                }
            );
            registry.store(&target, None).unwrap();
            assert!(c.rollback(&ctx, op).unwrap().is_err());
            registry.store(&target, Some(&to)).unwrap();
            assert!(c.rollback(&ctx, op).unwrap().unwrap());
            assert_eq!(registry.read(&target, source), before);
        }
        assert!(writers.is_empty(), "{writers:?}");
    }

    #[test]
    fn readback_rejects_a_failed_writer_and_an_unobserved_change() {
        let host = windows_host();
        let registry = recording(vec![
            absent_at(ADVERTISING_POLICY),
            u32_at(ADVERTISING_USER, 1),
        ]);
        let ctx = recorded(&host, &registry);
        let mut control = advertising_id();
        control.apply = Some(|_, _| Ok(()));
        assert!(control.apply_verified(&ctx, &mut |_| Ok(())).is_err());
        control.apply = Some(|_, _| Err("denied".into()));
        assert_eq!(
            control.apply_verified(&ctx, &mut |_| Ok(())).unwrap_err(),
            "denied"
        );
        let registry = recording(vec![
            absent_at(ADVERTISING_POLICY),
            u32_at(ADVERTISING_USER, 0),
        ]);
        assert!(control.verify_change(&recorded(&host, &registry)).is_ok());
    }

    /// Every app privacy policy value the capability toggles read, recorded
    /// as absent.
    fn app_privacy_policies_absent() -> Vec<(Target, Evidence)> {
        [&ACCOUNT_INFO_ACCESS, &APP_ACTIVITY_ACCESS]
            .into_iter()
            .filter_map(|toggle| toggle.policy.as_ref())
            .flat_map(|policy| {
                [
                    policy.default,
                    policy.force_allow_apps,
                    policy.user_in_control_apps,
                ]
            })
            .map(absent_at)
            .collect()
    }

    /// The capability controls governed by a documented app privacy policy.
    fn policy_governed_capabilities() -> [(&'static str, &'static StringToggle); 2] {
        [
            ("windows.capability.account-info", &ACCOUNT_INFO_ACCESS),
            ("windows.capability.activity", &APP_ACTIVITY_ACCESS),
        ]
    }

    /// Recorded reads for one capability: the per-user value, the policy
    /// default, and the two per-app lists the probe consults.
    fn capability_entries(
        toggle: &StringToggle,
        user: &str,
        default: (Target, Evidence),
        force_allow: Option<(Target, Evidence)>,
        user_in_control: Option<(Target, Evidence)>,
    ) -> Vec<(Target, Evidence)> {
        let policy = toggle.policy.as_ref().expect("documented policy");
        vec![
            string_at(toggle.target, user),
            default,
            force_allow.unwrap_or_else(|| absent_at(policy.force_allow_apps)),
            user_in_control.unwrap_or_else(|| absent_at(policy.user_in_control_apps)),
        ]
    }

    #[test]
    fn a_force_allow_app_privacy_policy_overrides_a_per_user_deny() {
        // The false pass this guards: the per-user value says Deny, but the
        // machine policy forces access on for every app.
        for (id, toggle) in policy_governed_capabilities() {
            let policy = toggle.policy.as_ref().expect("documented policy");
            for host in [windows_host(), managed_host(), unknown_management_host()] {
                let entries =
                    capability_entries(toggle, "Deny", u32_at(policy.default, 1), None, None);
                let result = run(id, &host, entries.clone());
                assert_ne!(result.outcome, Outcome::Pass, "{id}");
                assert_ne!(result.remediation, Remediation::Automatic, "{id}");
                if host.managed == windows_host().managed {
                    assert_eq!(result.outcome, Outcome::Drift, "{id}");
                    assert_eq!(
                        result.management_source,
                        ManagementSource::LocalPolicy,
                        "{id}"
                    );
                }

                // The writer refuses on its own, independent of the evaluator.
                let registry = recording(entries);
                let ctx = recorded(&host, &registry);
                let refusal = toggle
                    .apply(&ctx, &mut |_| Err("prepared despite policy".to_owned()))
                    .unwrap_err();
                assert!(refusal.starts_with("Refused"), "{id}: {refusal}");
                assert!(
                    control(id)
                        .apply_verified(&ctx, &mut |_| Err("prepared despite policy".to_owned()))
                        .is_err(),
                    "{id}"
                );
            }
            // Force allow is credited on every edition, since crediting it
            // can only withhold a pass.
            let mut host = windows_host();
            host.edition = Fact::Known("Core".to_owned());
            let result = run(
                id,
                &host,
                capability_entries(toggle, "Deny", u32_at(policy.default, 1), None, None),
            );
            assert_eq!(result.outcome, Outcome::Drift, "{id}");
            assert_ne!(result.remediation, Remediation::Automatic, "{id}");
        }
    }

    #[test]
    fn a_force_deny_app_privacy_policy_passes_from_the_policy_source() {
        for (id, toggle) in policy_governed_capabilities() {
            let policy = toggle.policy.as_ref().expect("documented policy");
            let host = windows_host();
            let result = run(
                id,
                &host,
                capability_entries(toggle, "Allow", u32_at(policy.default, 2), None, None),
            );
            assert_eq!(result.outcome, Outcome::Pass, "{id}");
            assert_eq!(
                result.management_source,
                ManagementSource::LocalPolicy,
                "{id}"
            );

            // Microsoft documents the policy for Pro and above only. Elsewhere
            // the per-user value decides.
            for edition in [Fact::Known("Core".to_owned()), Fact::Unknown] {
                let mut host = windows_host();
                host.edition = edition;
                let allowed = run(
                    id,
                    &host,
                    capability_entries(toggle, "Allow", u32_at(policy.default, 2), None, None),
                );
                assert_eq!(allowed.outcome, Outcome::Drift, "{id}");
                let denied = run(
                    id,
                    &host,
                    capability_entries(toggle, "Deny", u32_at(policy.default, 2), None, None),
                );
                assert_eq!(denied.outcome, Outcome::Pass, "{id}");
                assert_eq!(denied.management_source, ManagementSource::User, "{id}");
            }

            // Apps left to the user follow the per-user value.
            let listed = Some(string_at(
                policy.user_in_control_apps,
                "Contoso.App_8wekyb3d8bbwe",
            ));
            let allowed = run(
                id,
                &host,
                capability_entries(
                    toggle,
                    "Allow",
                    u32_at(policy.default, 2),
                    None,
                    listed.clone(),
                ),
            );
            assert_eq!(allowed.outcome, Outcome::Drift, "{id}");
            let denied = run(
                id,
                &host,
                capability_entries(toggle, "Deny", u32_at(policy.default, 2), None, listed),
            );
            assert_eq!(denied.outcome, Outcome::Pass, "{id}");
            assert_eq!(denied.management_source, ManagementSource::User, "{id}");
        }
    }

    #[test]
    fn a_user_in_control_app_privacy_policy_falls_through_to_the_user_value() {
        for (id, toggle) in policy_governed_capabilities() {
            let policy = toggle.policy.as_ref().expect("documented policy");
            let host = windows_host();
            for default in [absent_at(policy.default), u32_at(policy.default, 0)] {
                let denied = run(
                    id,
                    &host,
                    capability_entries(toggle, "Deny", default.clone(), None, None),
                );
                assert_eq!(denied.outcome, Outcome::Pass, "{id}");
                assert_eq!(denied.management_source, ManagementSource::User, "{id}");
                let allowed = run(
                    id,
                    &host,
                    capability_entries(toggle, "Allow", default, None, None),
                );
                assert_eq!(allowed.outcome, Outcome::Drift, "{id}");
                assert_eq!(allowed.remediation, Remediation::Automatic, "{id}");
            }
        }
    }

    #[test]
    fn unreadable_or_malformed_app_privacy_policy_is_unknown() {
        for (id, toggle) in policy_governed_capabilities() {
            let policy = toggle.policy.as_ref().expect("documented policy");
            let host = windows_host();
            for default in [
                denied_at(policy.default),
                undetermined_at(policy.default),
                string_at(policy.default, "2"),
                u32_at(policy.default, 3),
                (
                    policy.default,
                    Evidence::Present {
                        source: ManagementSource::Unknown,
                        value: RawValue::new(crate::model::evidence::ValueKind::U32, vec![2, 0]),
                    },
                ),
            ] {
                let result = run(
                    id,
                    &host,
                    capability_entries(toggle, "Deny", default.clone(), None, None),
                );
                assert_eq!(result.outcome, Outcome::Unknown, "{id}: {default:?}");
                assert_ne!(result.remediation, Remediation::Automatic, "{id}");
            }
            // An unreadable per-app list might be allowing access.
            for default in [absent_at(policy.default), u32_at(policy.default, 2)] {
                let result = run(
                    id,
                    &host,
                    capability_entries(
                        toggle,
                        "Deny",
                        default,
                        Some(denied_at(policy.force_allow_apps)),
                        None,
                    ),
                );
                assert_eq!(result.outcome, Outcome::Unknown, "{id}");
            }
            let result = run(
                id,
                &host,
                capability_entries(
                    toggle,
                    "Deny",
                    u32_at(policy.default, 2),
                    None,
                    Some(denied_at(policy.user_in_control_apps)),
                ),
            );
            assert_eq!(result.outcome, Outcome::Unknown, "{id}");
            // A policy read the recording never captured is not absence.
            let result = run(id, &host, vec![string_at(toggle.target, "Deny")]);
            assert_eq!(result.outcome, Outcome::Unknown, "{id}");
        }
    }

    #[test]
    fn a_force_allow_app_list_withholds_a_pass() {
        // Listed apps keep access whatever the default or the per-user value
        // says, so the capability is not off for every app.
        for (id, toggle) in policy_governed_capabilities() {
            let policy = toggle.policy.as_ref().expect("documented policy");
            let host = windows_host();
            for default in [
                absent_at(policy.default),
                u32_at(policy.default, 0),
                u32_at(policy.default, 2),
            ] {
                let entries = capability_entries(
                    toggle,
                    "Deny",
                    default,
                    Some(string_at(
                        policy.force_allow_apps,
                        "Contoso.App_8wekyb3d8bbwe",
                    )),
                    None,
                );
                let result = run(id, &host, entries.clone());
                assert_ne!(result.outcome, Outcome::Pass, "{id}");
                assert_eq!(result.outcome, Outcome::Unknown, "{id}");
                assert_ne!(result.remediation, Remediation::Automatic, "{id}");
                let registry = recording(entries);
                assert!(
                    toggle
                        .apply(&recorded(&host, &registry), &mut |_| Err(
                            "prepared despite policy".to_owned()
                        ))
                        .unwrap_err()
                        .starts_with("Refused"),
                    "{id}"
                );
            }
        }
    }

    #[test]
    fn wifi_data_has_no_documented_app_privacy_policy() {
        assert!(WIFI_DATA_ACCESS.policy.is_none());
    }

    #[test]
    fn edge_machine_policy_governs_and_blocks_a_per_user_write() {
        let host = windows_host();
        let result = run(
            "windows.browser.edge.telemetry",
            &host,
            vec![
                edge_installed("158.0.4370.61"),
                absent_at(EDGE_METRICS_OBSOLETE),
                u32_at(EDGE_DIAGNOSTIC_MACHINE, 2),
                u32_at(EDGE_DIAGNOSTIC_USER, 1),
            ],
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_ne!(result.remediation, Remediation::Automatic);

        // A machine policy we could not read must not fall through to the
        // user value.
        let result = run(
            "windows.browser.edge.telemetry",
            &host,
            vec![
                edge_installed("158.0.4370.61"),
                absent_at(EDGE_METRICS_OBSOLETE),
                denied_at(EDGE_DIAGNOSTIC_MACHINE),
                u32_at(EDGE_DIAGNOSTIC_USER, 1),
            ],
        );
        assert_eq!(result.outcome, Outcome::Unknown);
    }

    #[test]
    fn an_old_or_missing_edge_never_passes() {
        let host = windows_host();
        let compliant = |version: Option<(Target, Evidence)>| {
            let mut entries = vec![
                absent_at(EDGE_METRICS_OBSOLETE),
                absent_at(EDGE_DIAGNOSTIC_MACHINE),
                u32_at(EDGE_DIAGNOSTIC_USER, 1),
            ];
            entries.extend(version);
            run("windows.browser.edge.telemetry", &host, entries)
        };
        assert_eq!(
            compliant(Some(edge_installed("121.0.2277.128"))).outcome,
            Outcome::NotApplicable
        );
        assert_eq!(
            compliant(Some(absent_at(EDGE_STABLE_VERSION))).outcome,
            Outcome::NotApplicable
        );
        assert_eq!(
            compliant(Some(denied_at(EDGE_STABLE_VERSION))).outcome,
            Outcome::Unknown
        );
        assert_eq!(
            compliant(Some(edge_installed("not a version"))).outcome,
            Outcome::Unknown
        );
        assert_eq!(compliant(None).outcome, Outcome::Unknown);
        assert_eq!(
            compliant(Some(edge_installed("122.0.0.0"))).outcome,
            Outcome::Pass
        );
    }

    #[test]
    fn ncsi_never_falls_through_an_unreadable_policy() {
        // EnableActiveProbing = 0 would pass, but a policy we could not read
        // might be the value in force.
        let host = windows_host();
        for policy in [
            denied_at(NCSI_POLICY_OVERRIDE),
            undetermined_at(NCSI_POLICY_OVERRIDE),
            (
                NCSI_POLICY_OVERRIDE,
                Evidence::Unsupported {
                    source: ManagementSource::Unknown,
                },
            ),
            (
                NCSI_POLICY_OVERRIDE,
                Evidence::Malformed {
                    source: ManagementSource::Unknown,
                    expected: crate::model::evidence::ValueKind::U32,
                    found: crate::model::evidence::ValueKind::String,
                },
            ),
        ] {
            let result = run(
                "windows.security.ncsi-probing",
                &host,
                vec![policy, u32_at(NCSI_ACTIVE_PROBE, 0)],
            );
            assert_eq!(result.outcome, Outcome::Unknown);
            assert_ne!(result.outcome, Outcome::Pass);
        }
        // An omitted policy read is not an absent one either.
        let result = run(
            "windows.security.ncsi-probing",
            &host,
            vec![u32_at(NCSI_ACTIVE_PROBE, 0)],
        );
        assert_eq!(result.outcome, Outcome::Unknown);

        // A clean absent policy does fall through to the service setting.
        let result = run(
            "windows.security.ncsi-probing",
            &host,
            vec![
                absent_at(NCSI_POLICY_OVERRIDE),
                u32_at(NCSI_ACTIVE_PROBE, 0),
            ],
        );
        assert_eq!(result.outcome, Outcome::Pass);
    }

    #[test]
    fn policy_store_controls_are_never_written_on_a_managed_host() {
        // A Group Policy-set value on a domain-joined machine: the probe still
        // reports drift, but remediation is refused rather than offered.
        let host = managed_host();
        let result = run(
            "windows.security.llmnr",
            &host,
            vec![u32_at(LLMNR_MULTICAST, 1)],
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.remediation, Remediation::None);
        assert_eq!(
            result.remediation_reason,
            Some(crate::model::outcome::RemediationReason::ManagedExternally)
        );
        assert_eq!(result.management_source, ManagementSource::Unknown);

        // Absent is no different: the organization still owns the store.
        let result = run(
            "windows.security.llmnr",
            &host,
            vec![absent_at(LLMNR_MULTICAST)],
        );
        assert_eq!(result.remediation, Remediation::None);

        // Per-user policy stores are covered too on a managed host.
        let result = run(
            "windows.storage.thumbnail-cache",
            &host,
            vec![absent_at(THUMBNAIL_CACHE.target)],
        );
        assert_eq!(result.remediation, Remediation::None);

        // And the write itself refuses, independently of the evaluator.
        let registry = recording(vec![absent_at(LLMNR_MULTICAST)]);
        let refused = LLMNR.apply(&recorded(&host, &registry), &mut |_| {
            panic!("a refused apply must not journal anything")
        });
        assert!(refused.is_err());
    }

    #[test]
    fn machine_policy_stores_are_not_written_when_management_is_unknown() {
        let host = unknown_management_host();
        let result = run(
            "windows.security.llmnr",
            &host,
            vec![absent_at(LLMNR_MULTICAST)],
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.remediation, Remediation::AuditOnly);
        let registry = recording(vec![absent_at(LLMNR_MULTICAST)]);
        assert!(
            LLMNR
                .apply(&recorded(&host, &registry), &mut |_| {
                    panic!("a refused apply must not journal anything")
                })
                .is_err()
        );

        // A per-user policy store stays writable, as does an ordinary setting.
        let result = run(
            "windows.storage.thumbnail-cache",
            &host,
            vec![absent_at(THUMBNAIL_CACHE.target)],
        );
        assert_eq!(result.remediation, Remediation::Automatic);
        let result = run(
            "windows.search.web",
            &host,
            vec![absent_at(WEB_SEARCH.target)],
        );
        assert_eq!(result.remediation, Remediation::Automatic);
    }

    #[test]
    fn a_standalone_unmanaged_machine_can_still_apply() {
        let host = windows_host();
        let result = run(
            "windows.security.llmnr",
            &host,
            vec![absent_at(LLMNR_MULTICAST)],
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.remediation, Remediation::Automatic);
        let result = run(
            "windows.security.llmnr",
            &host,
            vec![u32_at(LLMNR_MULTICAST, 0)],
        );
        assert_eq!(result.outcome, Outcome::Pass);
        assert_eq!(result.management_source, ManagementSource::LocalPolicy);
    }

    #[test]
    fn catalogue_text_has_no_runs_of_embedded_spaces() {
        // A string continued across lines without a trailing backslash keeps
        // the indentation of the next line inside the text.
        for control in controls() {
            let mut texts = vec![control.title, control.summary, control.rationale];
            texts.extend(control.tradeoff);
            texts.extend(control.mitigation);
            texts.extend(control.sources.iter().map(|source| source.claim));
            for text in texts {
                assert!(
                    !text.contains("  "),
                    "{}: embedded spaces in {text:?}",
                    control.spec.id
                );
            }
        }
        let mut host = windows_host();
        host.edition = Fact::Known("Professional".to_owned());
        let registry = recording(vec![
            u32_at(DIAGNOSTICS_POLICY, 0),
            absent_at(DIAGNOSTICS_SETTING),
        ]);
        let note = probe_diagnostics_level(&recorded(&host, &registry))
            .note
            .expect("gated note");
        assert!(!note.contains("  "), "embedded spaces in {note:?}");
        for note in [BITLOCKER_POLICY_ONLY_NOTE, DMA_FIRMWARE_NOTE] {
            assert!(!note.contains("  "), "embedded spaces in {note:?}");
        }
    }

    #[test]
    fn recall_snapshots_version_gating_and_probe() {
        use crate::model::applicability::Applies;

        let controls = controls();
        let recall = controls
            .iter()
            .find(|c| c.spec.id == "windows.ai.recall-snapshot")
            .expect("recall control exists");

        // Windows 11 23H2 (build 22631) - Recall does not exist
        let mut pre_24h2_host = windows_host();
        pre_24h2_host.version = Fact::Known(OsVersion::new(vec![10, 0, 22631], "10.0.22631"));

        assert_eq!(
            recall.spec.applicability.resolve(&pre_24h2_host).applies,
            Applies::No
        );

        let empty = recording(vec![]);
        let pre_res = probe_recall_snapshots(&recorded(&pre_24h2_host, &empty));
        assert_eq!(pre_res.state, Some(disabled()));
        assert!(!pre_res.honored);
        assert_eq!(pre_res.source, ManagementSource::Default);
        assert!(
            pre_res
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("requires build 10.0.26100.3915")
        );

        // Windows 11 24H2 before 26100.3915 - DisableAIDataAnalysis floor not reached
        let mut pre_floor_host = windows_host();
        pre_floor_host.version =
            Fact::Known(OsVersion::new(vec![10, 0, 26100, 3914], "10.0.26100.3914"));
        assert_eq!(
            recall.spec.applicability.resolve(&pre_floor_host).applies,
            Applies::No
        );
        let pre_floor_res = probe_recall_snapshots(&recorded(&pre_floor_host, &empty));
        assert!(!pre_floor_res.honored);

        // Windows 11 24H2 (build 10.0.26100.3915+) - Recall exists
        let mut post_24h2_host = windows_host();
        post_24h2_host.version =
            Fact::Known(OsVersion::new(vec![10, 0, 26100, 3915], "10.0.26100.3915"));
        assert_eq!(
            recall.spec.applicability.resolve(&post_24h2_host).applies,
            Applies::Yes
        );

        // Disabled via policy on 24H2
        let disabled_policy = recording(vec![(
            RECALL_POLICY,
            Evidence::Present {
                source: ManagementSource::LocalPolicy,
                value: RawValue::u32(1),
            },
        )]);
        let post_res = probe_recall_snapshots(&recorded(&post_24h2_host, &disabled_policy));
        assert_eq!(post_res.state, Some(disabled()));

        // Absent policy on 24H2 defaults to enabled (drift)
        let absent_policy = recording(vec![(
            RECALL_POLICY,
            Evidence::Absent {
                source: ManagementSource::LocalPolicy,
            },
        )]);
        let post_res_absent = probe_recall_snapshots(&recorded(&post_24h2_host, &absent_policy));
        assert_eq!(post_res_absent.state, Some(enabled()));
    }

    #[test]
    fn recall_snapshots_is_irreversible_audit_only_and_never_auto_applied() {
        use crate::engine::evaluate::{Mode, evaluate};
        use crate::engine::recommend::generate_recommendations;
        use crate::engine::simulate::simulate_profile;
        use crate::model::outcome::{Exception, Outcome, Remediation, Reversibility};
        use crate::model::posture::WorkloadPersona;
        use crate::model::profile::Profile;

        let all_controls = controls();
        let recall = all_controls
            .iter()
            .find(|c| c.spec.id == "windows.ai.recall-snapshot")
            .expect("recall control exists");

        assert_eq!(recall.spec.reversibility, Reversibility::Irreversible);
        assert_eq!(recall.spec.remediation, Remediation::AuditOnly);
        assert!(recall.apply.is_none());
        assert!(recall.rollback.is_none());
        let tradeoff = recall.tradeoff.expect("recall tradeoff text");
        assert!(tradeoff.contains("deletes"));
        assert!(tradeoff.contains("cannot restore"));

        let mut host = windows_host();
        host.version = Fact::Known(OsVersion::new(vec![10, 0, 26100, 3915], "10.0.26100.3915"));
        let registry = recording(vec![absent_at(RECALL_POLICY)]);
        let ctx = recorded(&host, &registry);
        let resolution = recall.observe(&ctx);
        let mode = if recall.spec.min_profile <= Profile::Strict {
            Mode::Enforce
        } else {
            Mode::Ignore
        };
        assert_eq!(mode, Mode::Enforce);
        let eval = evaluate(&recall.spec, mode, &resolution, &host, Exception::None);
        assert_eq!(eval.outcome, Outcome::Drift);
        assert_eq!(eval.remediation, Remediation::AuditOnly);
        assert_ne!(eval.remediation, Remediation::Automatic);

        let sim = simulate_profile(
            std::slice::from_ref(recall),
            &ctx,
            &host,
            Profile::Strict,
            &[],
            &[],
        );
        assert_eq!(sim.simulated_changes, 0);
        assert!(sim.simulated_control_ids.is_empty());

        for persona in [
            WorkloadPersona::General,
            WorkloadPersona::Developer,
            WorkloadPersona::Creative,
            WorkloadPersona::Mobile,
        ] {
            let recs = generate_recommendations(
                std::slice::from_ref(recall),
                &ctx,
                &host,
                persona,
                None,
                None,
            );
            for rec in recs {
                assert_ne!(rec.remediation, Remediation::Automatic);
                assert_eq!(rec.reversibility, Reversibility::Irreversible);
            }
        }
    }

    #[test]
    fn windows_26h2_build_26300_is_within_verified_through_ceiling() {
        let mut host_26h2 = windows_host();
        host_26h2.version =
            Fact::Known(OsVersion::new(vec![10, 0, 26300, 9818], "10.0.26300.9818"));
        let catalogue = controls();
        for control in &catalogue {
            if let Some(ceiling) = &control.spec.verified_through {
                let actual = host_26h2.version.known().unwrap();
                assert!(
                    !actual.exceeds_ceiling(ceiling),
                    "Control {} verified_through ceiling ({:?}) is exceeded by Windows 26H2 ({:?})",
                    control.spec.id,
                    ceiling,
                    actual
                );
            }
        }
    }
}
