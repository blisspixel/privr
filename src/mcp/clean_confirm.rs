//! The `privr_clean` tool, including confirmation through MCP elicitation.
//!
//! Decision 8, as amended, allows exactly one operation class to be confirmed
//! in the person's MCP client instead of a terminal: a non-preview clean of
//! residue targets, with or without hardware TRIM. When a 2026-07-28 request
//! declares form elicitation, such a clean always returns an
//! `InputRequiredResult` carrying a one-field form and an integrity-protected
//! `requestState`; a caller-set `"yes": true` never skips it. The clean runs
//! only on a retry that accepts the form with `confirm: true` and presents a
//! state this process issued, before its expiry, for the same target set,
//! counts, byte estimates, filters, and TRIM status as a fresh preview. Anything else
//! removes nothing. Clients that do not declare elicitation keep the
//! `"yes": true` gate.

use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::model::residue::{
    NATIVE_HANDOFF_SKIPPED, PurgeMode, PurgeReport, ResiduePreviewItem, ResiduePurgeItem,
    ResidueSpec, TrimStatus,
};

use super::{optional_bool, optional_string_list, tool_error, tool_success};

/// Key of the single form request in `inputRequests` and `inputResponses`.
pub(super) const INPUT_KEY: &str = "privr_clean_confirm";
const STATE_VERSION: &str = "v1";
/// How long an issued confirmation form stays valid.
const STATE_TTL_SECS: u64 = 600;

pub(super) type Selection = Vec<(ResidueSpec, bool, Option<String>)>;

/// Host operations the clean tool needs. The live implementation reads and
/// cleans the real machine; tests substitute disposable roots.
pub(super) trait CleanHost {
    fn select(
        &self,
        mode: PurgeMode,
        controls: &[String],
        categories: &[String],
    ) -> Result<Selection, String>;
    fn validate_roots(&self, targets: &Selection) -> Result<(), String>;
    fn journal_root(&self) -> Result<PathBuf, String>;
    fn trim_status(&self) -> TrimStatus;
    fn inspect(
        &self,
        spec: &ResidueSpec,
        selected: bool,
        reason: Option<String>,
    ) -> ResiduePreviewItem;
    fn elevated(&self) -> bool;
    fn execute(
        &self,
        mode: PurgeMode,
        targets: &[ResidueSpec],
        trim: bool,
        journal_root: &Path,
    ) -> Result<PurgeReport, String>;
}

/// The running machine.
pub(super) struct LiveCleanHost;

impl CleanHost for LiveCleanHost {
    fn select(
        &self,
        mode: PurgeMode,
        controls: &[String],
        categories: &[String],
    ) -> Result<Selection, String> {
        crate::catalog::residue::validate_residue_selectors(controls, categories)?;
        Ok(crate::catalog::residue::select_residue_targets(
            mode, controls, categories,
        ))
    }

    fn validate_roots(&self, targets: &Selection) -> Result<(), String> {
        crate::platform::validate_residue_roots(targets)
    }

    fn journal_root(&self) -> Result<PathBuf, String> {
        crate::journal::transactions_dir().map_err(|error| error.to_string())
    }

    fn trim_status(&self) -> TrimStatus {
        crate::platform::check_volume_trim_support()
    }

    fn inspect(
        &self,
        spec: &ResidueSpec,
        selected: bool,
        reason: Option<String>,
    ) -> ResiduePreviewItem {
        crate::platform::inspect_residue_target(spec, selected, reason)
    }

    fn elevated(&self) -> bool {
        crate::platform::discover().elevated == crate::model::host::Fact::Known(true)
    }

    fn execute(
        &self,
        mode: PurgeMode,
        targets: &[ResidueSpec],
        trim: bool,
        journal_root: &Path,
    ) -> Result<PurgeReport, String> {
        crate::cleanup::execute(mode, targets, trim, journal_root, |_| {})
    }
}

/// Elicitation inputs of one `tools/call` request.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Elicitation<'a> {
    /// The request declared form-mode elicitation in its client capabilities.
    pub form: bool,
    pub responses: Option<&'a Map<String, Value>>,
    pub state: Option<&'a str>,
}

/// Whether client capabilities declare form-mode elicitation. An empty
/// `elicitation` object means form mode, per the 2026-07-28 revision.
pub(super) fn declares_form_elicitation(capabilities: &Value) -> bool {
    match capabilities.get("elicitation") {
        Some(Value::Object(modes)) => {
            modes.is_empty() || modes.get("form").is_some_and(Value::is_object)
        }
        _ => false,
    }
}

/// Run the `privr_clean` tool.
pub(super) fn clean_tool(
    arguments: &Value,
    allow_apply: bool,
    elicitation: Elicitation<'_>,
    host: &dyn CleanHost,
) -> Result<Value, (i64, String)> {
    let dry_run = optional_bool(arguments, "dry_run")?.unwrap_or(true);
    let polite = optional_bool(arguments, "polite")?.unwrap_or(false);
    let trim = optional_bool(arguments, "trim")?.unwrap_or(false);
    let yes = optional_bool(arguments, "yes")?.unwrap_or(false);
    let category_filter = optional_string_list(arguments, "category")?;
    let control_filter = optional_string_list(arguments, "control")?;
    let accept_risks = optional_string_list(arguments, "accept_risk")?;

    // A client that can show a form always confirms a non-preview clean
    // there, TRIM included: an agent-set "yes" must not skip the person.
    let elicit = !dry_run && elicitation.form;
    if !dry_run {
        if !allow_apply {
            return Err((
                -32600,
                "privr_clean mutating purge requires server launched with --allow-apply".to_owned(),
            ));
        }
        if !elicit && !yes {
            return Err((
                -32602,
                "Explicit confirmation 'yes': true required to execute residue clean".to_owned(),
            ));
        }
    }

    let mode = if polite {
        PurgeMode::Polite
    } else {
        PurgeMode::Aggressive
    };

    let target_specs = match host.select(mode, &control_filter, &category_filter) {
        Ok(specs) => specs,
        Err(msg) => return tool_error(msg),
    };
    if let Err(reason) = host.validate_roots(&target_specs) {
        return tool_error(reason);
    }
    let root = match host.journal_root() {
        Ok(root) => root,
        Err(error) => return tool_error(error),
    };

    if dry_run {
        let trim_status = trim.then(|| host.trim_status());
        let preview_items: Vec<_> = target_specs
            .iter()
            .map(|(spec, selected, reason)| host.inspect(spec, *selected, reason.clone()))
            .collect();
        let report = crate::report::purge_preview_report(mode, &preview_items, trim_status);
        return tool_success(serde_json::to_string_pretty(&report).unwrap_or_default());
    }

    for (spec, selected, _) in &target_specs {
        if *selected && spec.requires_risk_ack && !accept_risks.contains(&spec.id) {
            return tool_error(format!(
                "Target '{}' requires explicit acknowledgement via 'accept_risk'",
                spec.id
            ));
        }
    }

    let selected: Vec<_> = target_specs
        .iter()
        .filter(|(_, selected, _)| *selected)
        .map(|(spec, _, _)| spec.clone())
        .collect();
    let (handoff, automated): (Vec<_>, Vec<_>) = selected
        .into_iter()
        .partition(|spec| spec.is_native_handoff());
    let handoff_ids: Vec<String> = handoff.iter().map(|spec| spec.id.clone()).collect();
    let handoff_items: Vec<ResiduePurgeItem> = handoff
        .iter()
        .map(|spec| ResiduePurgeItem {
            id: spec.id.clone(),
            title: spec.title.clone(),
            category: spec.category,
            trade_off: spec.trade_off.clone(),
            files_removed: 0,
            bytes_reclaimed: 0,
            files_retained: 0,
            files_denied: 0,
            error: None,
            skipped_reason: Some(NATIVE_HANDOFF_SKIPPED.to_owned()),
            risk: spec.risk,
            sync_warning: spec.sync_warning.clone(),
            native_handoff: spec.native_handoff.clone(),
        })
        .collect();
    if automated.is_empty() && !trim {
        if !handoff_items.is_empty() {
            let report = PurgeReport {
                schema: 1,
                mode,
                dry_run: false,
                status: Some(crate::model::residue::CleanupStatus::HandoffRequired),
                transaction_id: None,
                journal_error: None,
                total_files_affected: 0,
                total_bytes_affected: 0,
                items: handoff_items,
                trim: None,
                elevated_transaction_id: None,
                not_run_requires_elevation: Vec::new(),
                not_run_native_handoff: handoff_ids,
            };
            // Never claim success when privr refused direct DB edits and requires a native UI handoff.
            return tool_error(serde_json::to_string_pretty(&report).unwrap_or_default());
        }
        let report = PurgeReport {
            schema: 1,
            mode,
            dry_run: false,
            status: Some(crate::model::residue::CleanupStatus::Completed),
            transaction_id: None,
            journal_error: None,
            total_files_affected: 0,
            total_bytes_affected: 0,
            items: Vec::new(),
            trim: None,
            elevated_transaction_id: None,
            not_run_requires_elevation: Vec::new(),
            not_run_native_handoff: Vec::new(),
        };
        return tool_success(serde_json::to_string_pretty(&report).unwrap_or_default());
    }
    // The MCP server never raises a UAC prompt. Machine-scope targets run
    // only when the server itself is elevated.
    let elevated = host.elevated();
    let (machine, runnable): (Vec<_>, Vec<_>) = automated
        .into_iter()
        .partition(|spec| spec.requires_elevation && !elevated);
    let not_run: Vec<String> = machine.into_iter().map(|spec| spec.id).collect();

    let mut trim = trim;
    if elicit {
        let items: Vec<_> = target_specs
            .iter()
            .map(|(spec, selected, reason)| {
                if *selected && not_run.contains(&spec.id) {
                    host.inspect(
                        spec,
                        false,
                        Some("needs an elevated server; not run".to_owned()),
                    )
                } else {
                    host.inspect(spec, *selected, reason.clone())
                }
            })
            .collect();
        let trim_status = trim.then(|| host.trim_status());
        let digest = selection_digest(&DigestInput {
            mode,
            controls: &control_filter,
            categories: &category_filter,
            accept_risks: &accept_risks,
            items: &items,
            not_run: &not_run,
            native_handoff: &handoff_ids,
            trim: trim_status.as_ref(),
        });
        let now = unix_now();
        match decide(elicitation, process_key(), consumed_states(), &digest, now) {
            Decision::Proceed => {
                trim = trim_status.as_ref().is_some_and(|status| status.supported);
            }
            Decision::Refused(what) => {
                return tool_error(format!(
                    "The clean was {what} in the confirmation form. Nothing was removed."
                ));
            }
            Decision::Ask => {
                let message = confirmation_message(
                    mode,
                    &items,
                    &not_run,
                    &handoff_ids,
                    elevated,
                    trim_status.as_ref(),
                );
                let state = issue_state(process_key(), &digest, now);
                return Ok(input_required(message, state));
            }
        }
    }

    match host.execute(mode, &runnable, trim, &root) {
        Ok(mut report) => {
            report.not_run_requires_elevation = not_run;
            if !handoff_items.is_empty() {
                report.items.extend(handoff_items);
                report.not_run_native_handoff.extend(handoff_ids);
            }
            let json = serde_json::to_string_pretty(&report).unwrap_or_default();
            if report.status == Some(crate::model::residue::CleanupStatus::Completed) {
                tool_success(json)
            } else {
                tool_error(json)
            }
        }
        Err(reason) => tool_error(reason),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    /// Show (or show again) the confirmation form.
    Ask,
    /// The person refused; nothing may be removed.
    Refused(&'static str),
    /// The person confirmed this exact selection.
    Proceed,
}

/// States already used for a clean, with their expiry. One confirmation
/// authorizes one clean: a replayed state asks again.
type Consumed = Mutex<Vec<(u64, String)>>;

fn consumed_states() -> &'static Consumed {
    static CONSUMED: Consumed = Mutex::new(Vec::new());
    &CONSUMED
}

/// Record `state` as used. False when it was used before.
fn consume(consumed: &Consumed, state: &str, expires: u64, now: u64) -> bool {
    let mut used = consumed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    used.retain(|(until, _)| *until >= now);
    if used.iter().any(|(_, seen)| seen == state) {
        return false;
    }
    used.push((expires, state.to_owned()));
    true
}

fn decide(
    elicitation: Elicitation<'_>,
    key: &[u8; 32],
    consumed: &Consumed,
    digest: &str,
    now: u64,
) -> Decision {
    let Some(response) = elicitation
        .responses
        .and_then(|responses| responses.get(INPUT_KEY))
    else {
        return Decision::Ask;
    };
    match response.get("action").and_then(Value::as_str) {
        Some("decline") => Decision::Refused("declined"),
        Some("cancel") => Decision::Refused("cancelled"),
        Some("accept") => {
            // A missing, forged, expired, replayed, or stale state asks
            // again: the person must confirm the selection that runs now.
            let Some((state, expires)) = elicitation
                .state
                .and_then(|state| verify_state(key, state, digest, now).map(|e| (state, e)))
            else {
                return Decision::Ask;
            };
            if response.pointer("/content/confirm") != Some(&Value::Bool(true)) {
                Decision::Refused("not confirmed")
            } else if consume(consumed, state, expires, now) {
                Decision::Proceed
            } else {
                Decision::Ask
            }
        }
        _ => Decision::Ask,
    }
}

fn input_required(message: String, state: String) -> Value {
    json!({
        "resultType": "input_required",
        "inputRequests": {
            INPUT_KEY: {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": message,
                    "requestedSchema": {
                        "type": "object",
                        "properties": {
                            "confirm": {
                                "type": "boolean",
                                "title": "Permanently delete these files",
                                "description": "Turn on and accept to run this clean. Deletion cannot be undone.",
                                "default": false
                            }
                        },
                        "required": ["confirm"]
                    }
                }
            }
        },
        "requestState": state
    })
}

fn confirmation_message(
    mode: PurgeMode,
    items: &[ResiduePreviewItem],
    not_run: &[String],
    native_handoff: &[String],
    elevated: bool,
    trim: Option<&TrimStatus>,
) -> String {
    use crate::report::{count_label, format_byte_size};
    let mut message =
        crate::report::render_purge_preview(&crate::ui::Ui::plain(), mode, items, trim, elevated);
    message.push_str("\nTargets to clean:\n");
    for item in items
        .iter()
        .filter(|item| item.selected && item.native_handoff.is_none())
    {
        message.push_str(&format!(
            "  {} ({} {}, {})\n",
            item.id,
            item.file_count,
            count_label(item.file_count, "file", "files"),
            format_byte_size(item.size_bytes)
        ));
    }
    if !not_run.is_empty() {
        message.push_str(&format!(
            "Not run, needs an elevated server: {}.\n",
            not_run.join(", ")
        ));
    }
    if !native_handoff.is_empty() {
        message.push_str(&format!(
            "Not deleted by privr, native browser UI handoff required: {}.\n",
            native_handoff.join(", ")
        ));
    }
    if let Some(status) = trim {
        message.push_str(if status.supported {
            "TRIM is included. A discard request can make previously deleted files unrecoverable, including files deleted by other programs. Erasure is not guaranteed.\n"
        } else {
            "TRIM was requested but is unavailable and will be skipped.\n"
        });
    } else {
        message.push_str("TRIM is not requested.\n");
    }
    message.push_str(
        "Files are deleted permanently, not moved to a trash or recycle bin. Files that are \
         locked or held open by a running application are skipped and stay on disk; close \
         affected applications first.\nAccept with confirm on to clean. Decline or cancel to \
         remove nothing.",
    );
    message
}

/// Inputs that determine what a confirmed clean removes or hands off.
struct DigestInput<'a> {
    mode: PurgeMode,
    controls: &'a [String],
    categories: &'a [String],
    accept_risks: &'a [String],
    items: &'a [ResiduePreviewItem],
    not_run: &'a [String],
    native_handoff: &'a [String],
    trim: Option<&'a TrimStatus>,
}

/// Digest of everything that decides what a confirmed clean removes.
fn selection_digest(input: &DigestInput<'_>) -> String {
    fn sorted(values: impl IntoIterator<Item = String>) -> Vec<String> {
        let mut values: Vec<String> = values.into_iter().collect();
        values.sort();
        values.dedup();
        values
    }
    // Bind the displayed estimates per target. Do not retain filenames or
    // assume that identical totals establish the identity of individual files.
    let mut estimates: Vec<_> = input
        .items
        .iter()
        .filter(|item| item.selected)
        .map(|item| {
            (
                &item.id,
                item.file_count,
                item.size_bytes,
                &item.retained_reason,
            )
        })
        .collect();
    estimates.sort_unstable();
    let canonical = json!({
        "tool": "privr_clean",
        "mode": input.mode.as_str(),
        "control": sorted(input.controls.iter().cloned()),
        "category": sorted(input.categories.iter().map(|c| c.to_ascii_lowercase())),
        "accept_risk": sorted(input.accept_risks.iter().cloned()),
        "run": estimates,
        "not_run": sorted(input.not_run.iter().cloned()),
        "native_handoff": sorted(input.native_handoff.iter().cloned()),
        "trim": input.trim,
    });
    hex(&Sha256::digest(canonical.to_string().as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A random key for this server process. States issued by another process,
/// or built by a client, fail verification.
fn process_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut seed = Sha256::new();
        // Each `RandomState` is keyed from operating system randomness.
        for round in 0u64..8 {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u64(round);
            hasher.write_u128(nanos);
            hasher.write_u32(std::process::id());
            seed.update(hasher.finish().to_le_bytes());
        }
        seed.update(nanos.to_le_bytes());
        seed.update(std::process::id().to_le_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&seed.finalize());
        key
    })
}

/// HMAC-SHA-256 (RFC 2104) for keys of at most one block.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    assert!(key.len() <= 64, "HMAC key longer than one block");
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let mut inner = Sha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&outer.finalize());
    mac
}

fn state_mac(key: &[u8; 32], expires: u64, nonce: u64, digest: &str) -> String {
    hex(&hmac_sha256(
        key,
        format!("privr_clean|{STATE_VERSION}|{expires}|{nonce}|{digest}").as_bytes(),
    ))
}

/// Issue a state for `digest`. The nonce makes every form distinct, so one
/// form authorizes at most one clean.
fn issue_state(key: &[u8; 32], digest: &str, now: u64) -> String {
    static NONCE: AtomicU64 = AtomicU64::new(0);
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let expires = now + STATE_TTL_SECS;
    format!(
        "{STATE_VERSION}.{expires}.{nonce}.{digest}.{}",
        state_mac(key, expires, nonce, digest)
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The expiry of `state` when it was issued by this process with `key`, has
/// not expired, and binds the selection whose digest is `digest`.
fn verify_state(key: &[u8; 32], state: &str, digest: &str, now: u64) -> Option<u64> {
    let mut parts = state.split('.');
    let (Some(version), Some(expires), Some(nonce), Some(bound), Some(mac), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let expires_at = expires.parse::<u64>().ok()?;
    let nonce_value = nonce.parse::<u64>().ok()?;
    let valid = version == STATE_VERSION
        && expires == expires_at.to_string()
        && nonce == nonce_value.to_string()
        && constant_time_eq(
            mac.as_bytes(),
            state_mac(key, expires_at, nonce_value, bound).as_bytes(),
        )
        && now <= expires_at
        && expires_at <= now.saturating_add(STATE_TTL_SECS)
        && constant_time_eq(bound.as_bytes(), digest.as_bytes());
    valid.then_some(expires_at)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn hmac_matches_rfc_4231_test_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn form_capability_follows_the_2026_07_28_rules() {
        assert!(declares_form_elicitation(&json!({"elicitation": {}})));
        assert!(declares_form_elicitation(
            &json!({"elicitation": {"form": {}}})
        ));
        assert!(declares_form_elicitation(
            &json!({"elicitation": {"form": {}, "url": {}}})
        ));
        assert!(!declares_form_elicitation(
            &json!({"elicitation": {"url": {}}})
        ));
        assert!(!declares_form_elicitation(&json!({})));
        assert!(!declares_form_elicitation(&json!({"elicitation": true})));
    }

    #[test]
    fn state_verification_rejects_forgery_expiry_other_keys_and_other_selections() {
        let key = [7u8; 32];
        let digest = "a".repeat(64);
        let now = 1_000_000;
        let expires = now + STATE_TTL_SECS;
        let state = issue_state(&key, &digest, now);
        assert_eq!(verify_state(&key, &state, &digest, now), Some(expires));
        assert_eq!(verify_state(&key, &state, &digest, expires), Some(expires));
        // Expired.
        assert_eq!(verify_state(&key, &state, &digest, expires + 1), None);
        // Another process key.
        assert_eq!(verify_state(&[8u8; 32], &state, &digest, now), None);
        // Another selection.
        assert_eq!(verify_state(&key, &state, &"b".repeat(64), now), None);
        // Client-built or altered states.
        let mac = state_mac(&key, expires, 0, &digest);
        for forged in [
            format!("v1.{expires}.0.{digest}.{}", "0".repeat(64)),
            format!("v1.{}.0.{digest}.{mac}", expires + 10_000),
            format!("v1.{expires}.1.{digest}.{mac}"),
            format!("v1.{expires}.00.{digest}.{mac}"),
            format!("v2.{expires}.0.{digest}.{mac}"),
            format!("v1.0{expires}.0.{digest}.{mac}"),
            format!("{state}.extra"),
            String::new(),
            "v1".to_owned(),
        ] {
            assert_eq!(verify_state(&key, &forged, &digest, now), None, "{forged}");
        }
        // A state whose expiry lies beyond one TTL is refused even when signed.
        let far = issue_state(&key, &digest, now + 5 * STATE_TTL_SECS);
        assert_eq!(verify_state(&key, &far, &digest, now), None);
        // Every issued form is distinct.
        assert_ne!(
            issue_state(&key, &digest, now),
            issue_state(&key, &digest, now)
        );
    }

    #[test]
    fn one_confirmation_authorizes_one_clean() {
        let key = [9u8; 32];
        let consumed = Consumed::new(Vec::new());
        let digest = "c".repeat(64);
        let now = 2_000_000;
        let state = issue_state(&key, &digest, now);
        let responses = json!({INPUT_KEY: {"action": "accept", "content": {"confirm": true}}});
        let elicitation = Elicitation {
            form: true,
            responses: responses.as_object(),
            state: Some(&state),
        };
        assert_eq!(
            decide(elicitation, &key, &consumed, &digest, now),
            Decision::Proceed
        );
        assert_eq!(
            decide(elicitation, &key, &consumed, &digest, now + 1),
            Decision::Ask
        );
        // The state then expires, and its record is pruned on the next use.
        let later = now + STATE_TTL_SECS + 1;
        assert_eq!(
            decide(elicitation, &key, &consumed, &digest, later),
            Decision::Ask
        );
        assert!(consume(&consumed, "next", later + STATE_TTL_SECS, later));
        assert_eq!(consumed.lock().unwrap().len(), 1);
    }

    /// Residue targets under a disposable temporary root.
    pub(in crate::mcp) struct DisposableHost {
        pub root: PathBuf,
        pub specs: Vec<ResidueSpec>,
        pub executions: Cell<usize>,
        /// Executions that asked for TRIM. Recorded, never performed.
        pub trims: Cell<usize>,
        pub trim_supported: bool,
    }

    impl DisposableHost {
        pub(in crate::mcp) fn new(name: &str, ids: &[&str]) -> Self {
            let root = std::env::temp_dir().join(format!(
                "privr-mcp-clean-{name}-{}-{}",
                std::process::id(),
                unix_now()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let specs = ids
                .iter()
                .map(|id| {
                    let dir = root.join(id);
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join("a.bin"), b"residue").unwrap();
                    std::fs::write(dir.join("b.bin"), b"residue").unwrap();
                    ResidueSpec {
                        id: (*id).to_owned(),
                        title: format!("Disposable {id}"),
                        category: crate::model::residue::ResidueCategory::AppCache,
                        description: "Disposable test target.".to_owned(),
                        trade_off: "None.".to_owned(),
                        polite_retained: false,
                        requires_risk_ack: false,
                        requires_elevation: false,
                        risk: crate::model::residue::ResidueRisk::SafeCache,
                        explicit_only: false,
                        sync_warning: None,
                        native_handoff: None,
                    }
                })
                .collect();
            Self {
                root,
                specs,
                executions: Cell::new(0),
                trims: Cell::new(0),
                trim_supported: true,
            }
        }

        pub(in crate::mcp) fn add_target(&mut self, id: &str) {
            let mut spec = self.specs[0].clone();
            spec.id = id.to_owned();
            let dir = self.root.join(id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("a.bin"), b"residue").unwrap();
            self.specs.push(spec);
        }

        pub(in crate::mcp) fn files_left(&self) -> usize {
            self.specs
                .iter()
                .map(|spec| {
                    std::fs::read_dir(self.root.join(&spec.id))
                        .map(|entries| entries.count())
                        .unwrap_or(0)
                })
                .sum()
        }
    }

    impl Drop for DisposableHost {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl CleanHost for DisposableHost {
        fn select(
            &self,
            mode: PurgeMode,
            controls: &[String],
            _categories: &[String],
        ) -> Result<Selection, String> {
            Ok(self
                .specs
                .iter()
                .map(|spec| {
                    let chosen = controls.is_empty()
                        || controls
                            .iter()
                            .any(|c| crate::model::id_selector_matches(&spec.id, c));
                    let polite = mode == PurgeMode::Polite && spec.polite_retained;
                    (spec.clone(), chosen && !polite, None)
                })
                .collect())
        }

        fn validate_roots(&self, _targets: &Selection) -> Result<(), String> {
            Ok(())
        }

        fn journal_root(&self) -> Result<PathBuf, String> {
            Ok(self.root.join("journal"))
        }

        fn trim_status(&self) -> TrimStatus {
            TrimStatus {
                volume: "<disposable>".to_owned(),
                media_type: "SSD".to_owned(),
                supported: self.trim_supported,
                executed: false,
                message: "Disposable TRIM check; nothing is sent to a drive.".to_owned(),
            }
        }

        fn inspect(
            &self,
            spec: &ResidueSpec,
            selected: bool,
            retained_reason: Option<String>,
        ) -> ResiduePreviewItem {
            let files: Vec<_> = std::fs::read_dir(self.root.join(&spec.id))
                .map(|entries| entries.flatten().collect())
                .unwrap_or_default();
            ResiduePreviewItem {
                id: spec.id.clone(),
                title: spec.title.clone(),
                category: spec.category,
                trade_off: spec.trade_off.clone(),
                path_display: format!("<disposable>/{}", spec.id),
                file_count: files.len(),
                size_bytes: files
                    .iter()
                    .filter_map(|entry| entry.metadata().ok())
                    .map(|metadata| metadata.len())
                    .sum(),
                selected,
                retained_reason,
                requires_risk_ack: spec.requires_risk_ack,
                requires_elevation: spec.requires_elevation,
                risk: spec.risk,
                sync_warning: spec.sync_warning.clone(),
                native_handoff: spec.native_handoff.clone(),
            }
        }

        fn elevated(&self) -> bool {
            false
        }

        fn execute(
            &self,
            mode: PurgeMode,
            targets: &[ResidueSpec],
            trim: bool,
            _journal_root: &Path,
        ) -> Result<PurgeReport, String> {
            // Never sends TRIM to a drive: a requested TRIM is only recorded.
            self.executions.set(self.executions.get() + 1);
            if trim {
                self.trims.set(self.trims.get() + 1);
            }
            let mut items = Vec::new();
            for spec in targets {
                let dir = self.root.join(&spec.id);
                let mut removed = 0;
                for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                    std::fs::remove_file(entry.path()).unwrap();
                    removed += 1;
                }
                items.push(crate::model::residue::ResiduePurgeItem {
                    id: spec.id.clone(),
                    title: spec.title.clone(),
                    category: spec.category,
                    trade_off: spec.trade_off.clone(),
                    files_removed: removed,
                    bytes_reclaimed: 0,
                    files_retained: 0,
                    files_denied: 0,
                    error: None,
                    skipped_reason: None,
                    risk: spec.risk,
                    sync_warning: spec.sync_warning.clone(),
                    native_handoff: spec.native_handoff.clone(),
                });
            }
            Ok(PurgeReport {
                schema: 1,
                mode,
                dry_run: false,
                status: Some(crate::model::residue::CleanupStatus::Completed),
                transaction_id: None,
                journal_error: None,
                total_files_affected: items.iter().map(|item| item.files_removed).sum(),
                total_bytes_affected: 0,
                items,
                trim: trim.then(|| TrimStatus {
                    executed: true,
                    ..self.trim_status()
                }),
                elevated_transaction_id: None,
                not_run_requires_elevation: Vec::new(),
                not_run_native_handoff: Vec::new(),
            })
        }
    }
}
