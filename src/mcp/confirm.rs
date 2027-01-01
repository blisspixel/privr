//! One-time confirmation of a mutation through MCP form elicitation.
//!
//! Decision 8, as amended, accepts the person's answer to a form in their own
//! MCP client as approval of one exact reviewed change. This module holds the
//! parts every such tool shares: reading the client's declared capability and
//! answer, and issuing and verifying the `requestState` receipt. The receipt is
//! protected by an HMAC keyed per server process, expires after ten minutes,
//! works once, and binds a digest of the tool, its arguments, and the plan that
//! was shown. Each tool recomputes that plan on the retry, so a receipt for a
//! plan that no longer holds asks again and changes nothing.

use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const STATE_VERSION: &str = "v1";
/// How long an issued confirmation form stays valid.
const STATE_TTL_SECS: u64 = 600;

/// The fixed text of one tool's confirmation form.
pub(super) struct Form {
    /// Key of the single form request in `inputRequests` and `inputResponses`.
    pub key: &'static str,
    /// Label of the one boolean field.
    pub title: &'static str,
    pub description: &'static str,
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

/// Settle one request that already carries a freshly computed plan.
///
/// `digest` identifies that plan. `message` renders it and is called only when
/// a form has to be shown.
pub(super) fn review(
    form: &Form,
    elicitation: Elicitation<'_>,
    digest: &str,
    message: impl FnOnce() -> String,
) -> Review {
    let now = unix_now();
    match decide(
        form.key,
        elicitation,
        process_key(),
        consumed_states(),
        digest,
        now,
    ) {
        Decision::Proceed => Review::Approved,
        Decision::Refused(what) => Review::Refused(what),
        Decision::Ask => Review::Ask(input_required(
            form,
            message(),
            issue_state(process_key(), digest, now),
        )),
    }
}

/// What a tool does next with its plan.
pub(super) enum Review {
    /// Return this `InputRequiredResult`. Nothing may change.
    Ask(Value),
    /// The person refused. Nothing may change.
    Refused(&'static str),
    /// The person confirmed this exact plan.
    Approved,
}

/// Digest of everything that decides what a confirmed call changes.
pub(super) fn plan_digest(canonical: &Value) -> String {
    hex(&Sha256::digest(canonical.to_string().as_bytes()))
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    /// Show (or show again) the confirmation form.
    Ask,
    /// The person refused; nothing may change.
    Refused(&'static str),
    /// The person confirmed this exact plan.
    Proceed,
}

/// States already used, with their expiry. One confirmation
/// authorizes one change: a replayed state asks again.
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
    input_key: &str,
    elicitation: Elicitation<'_>,
    key: &[u8; 32],
    consumed: &Consumed,
    digest: &str,
    now: u64,
) -> Decision {
    let Some(response) = elicitation
        .responses
        .and_then(|responses| responses.get(input_key))
    else {
        return Decision::Ask;
    };
    match response.get("action").and_then(Value::as_str) {
        Some("decline") => Decision::Refused("declined"),
        Some("cancel") => Decision::Refused("cancelled"),
        Some("accept") => {
            // A missing, forged, expired, replayed, or stale state asks
            // again: the person must confirm the plan that runs now.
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

fn input_required(form: &Form, message: String, state: String) -> Value {
    json!({
        "resultType": "input_required",
        "inputRequests": {
            form.key: {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": message,
                    "requestedSchema": {
                        "type": "object",
                        "properties": {
                            "confirm": {
                                "type": "boolean",
                                "title": form.title,
                                "description": form.description,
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn unix_now() -> u64 {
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
        format!("privr|{STATE_VERSION}|{expires}|{nonce}|{digest}").as_bytes(),
    ))
}

/// Issue a state for `digest`. The nonce makes every form distinct, so one
/// form authorizes at most one change.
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
/// not expired, and binds the plan whose digest is `digest`.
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
mod tests {
    use super::*;

    const KEY: &str = "privr_test_confirm";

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
    fn one_confirmation_authorizes_one_change() {
        let key = [9u8; 32];
        let consumed = Consumed::new(Vec::new());
        let digest = "c".repeat(64);
        let now = 2_000_000;
        let state = issue_state(&key, &digest, now);
        let responses = json!({KEY: {"action": "accept", "content": {"confirm": true}}});
        let elicitation = Elicitation {
            form: true,
            responses: responses.as_object(),
            state: Some(&state),
        };
        assert_eq!(
            decide(KEY, elicitation, &key, &consumed, &digest, now),
            Decision::Proceed
        );
        assert_eq!(
            decide(KEY, elicitation, &key, &consumed, &digest, now + 1),
            Decision::Ask
        );
        // The state then expires, and its record is pruned on the next use.
        let later = now + STATE_TTL_SECS + 1;
        assert_eq!(
            decide(KEY, elicitation, &key, &consumed, &digest, later),
            Decision::Ask
        );
        assert!(consume(&consumed, "next", later + STATE_TTL_SECS, later));
        assert_eq!(consumed.lock().unwrap().len(), 1);
    }
}
