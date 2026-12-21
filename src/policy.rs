//! Custom privacy policy schema, parser, and validator.
//!
//! A policy states privacy intent. It does not describe operating-system
//! mutation mechanics.
//!
//! A custom policy file:
//! - selects a base profile to extend (baseline, strict, or restrictive);
//! - optionally overrides modes (enforce, review, ignore) and desired states per control;
//! - declares exceptions with an accepted semantic state, a mandatory reason, and an expiry date.
//!
//! Invariant: An exception accepts a specific named state for a specific control.
//! It does not suppress the finding in `check`: drift remains drift, but carries
//! an active exception status that prevents remediation in `plan` and `apply`.
//! When the expiry date passes, the exception becomes expired and drift is remediated.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::outcome::{Exception, Mode};
use crate::model::profile::Profile;

/// Schema version for custom policy files.
pub const POLICY_SCHEMA: u32 = 1;

/// A parsed and validated custom policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CustomPolicy {
    pub schema: u32,
    pub extends: Profile,
    #[serde(default)]
    pub controls: BTreeMap<String, ControlOverride>,
    #[serde(default)]
    pub exceptions: Vec<PolicyException>,
}

/// A per-control override in a custom policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ControlOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired: Option<String>,
}

/// Applies a custom policy's `desired` override to `spec`.
///
/// Compiled apply adapters write only the control's built-in desired state, so
/// overriding `desired` to a different value downgrades automatic remediation
/// to audit-only so `check`, `plan`, and `apply` agree.
pub fn apply_desired_override(
    spec: &mut crate::engine::evaluate::ControlSpec,
    override_opt: Option<&ControlOverride>,
) {
    if let Some(ov) = override_opt
        && let Some(desired_val) = &ov.desired
    {
        let next = crate::engine::evaluate::SemanticState::new(desired_val);
        if next != spec.desired && spec.remediation == crate::model::outcome::Remediation::Automatic
        {
            spec.remediation = crate::model::outcome::Remediation::AuditOnly;
        }
        spec.desired = next;
    }
}

/// A policy exception accepting a specific state with justification and expiry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyException {
    pub control: String,
    pub accepted: String,
    pub reason: String,
    pub expires: String,
}

impl PolicyException {
    /// Whether this exception's expiry date is strictly in the past relative to `today`.
    pub fn is_expired(&self, today: &str) -> bool {
        self.expires.as_str() < today
    }

    /// Resolve exception state against `today` (ISO 8601 YYYY-MM-DD).
    pub fn status(&self, today: &str) -> Exception {
        if self.is_expired(today) {
            Exception::Expired
        } else {
            Exception::Active
        }
    }
}

/// Validate that a date string is formatted strictly as a valid calendar YYYY-MM-DD.
pub fn validate_date(date: &str) -> bool {
    if date.len() != 10 {
        return false;
    }
    let bytes = date.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let y: u32 = match date[0..4].parse() {
        Ok(val) => val,
        Err(_) => return false,
    };
    let m: u32 = match date[5..7].parse() {
        Ok(val) => val,
        Err(_) => return false,
    };
    let d: u32 = match date[8..10].parse() {
        Ok(val) => val,
        Err(_) => return false,
    };
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return false;
    }
    let is_leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_days).contains(&d)
}

/// Return the current UTC date as `(year, month, day)`.
pub fn current_date_utc() -> (i32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day, _, _, _) = crate::report::civil_from_seconds(secs);
    (year as i32, u32::from(month), u32::from(day))
}

/// Return today's UTC date in `YYYY-MM-DD` ISO format.
pub fn today_iso() -> String {
    let (y, m, d) = current_date_utc();
    format!("{y:04}-{m:02}-{d:02}")
}

fn is_valid_profile_version(version: &str) -> bool {
    !version.is_empty()
        && !version.starts_with('.')
        && !version.ends_with('.')
        && !version.contains("..")
        && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Parse an inheritance profile target from string.
pub fn parse_extends(extends: &str) -> Result<Profile, String> {
    let trimmed = extends.trim().trim_matches('"');
    let lower = trimmed.to_ascii_lowercase();
    let profile_name = if let Some(rest) = lower.strip_prefix("builtin:") {
        match rest.split_once('@') {
            Some((name, version)) if is_valid_profile_version(version) => name,
            Some(_) => {
                return Err(format!(
                    "unknown or unsupported profile inheritance '{trimmed}', expected 'baseline', 'strict', or 'restrictive'"
                ));
            }
            None => rest,
        }
    } else {
        lower.as_str()
    };
    match profile_name {
        "baseline" => Ok(Profile::Baseline),
        "strict" => Ok(Profile::Strict),
        "restrictive" => Ok(Profile::Restrictive),
        _ => Err(format!(
            "unknown or unsupported profile inheritance '{trimmed}', expected 'baseline', 'strict', or 'restrictive'"
        )),
    }
}

/// Parse a control policy mode from string.
pub fn parse_mode(mode: &str) -> Result<Mode, String> {
    let trimmed = mode.trim().trim_matches('"');
    match trimmed.to_ascii_lowercase().as_str() {
        "enforce" => Ok(Mode::Enforce),
        "review" => Ok(Mode::Review),
        "ignore" => Ok(Mode::Ignore),
        other => Err(format!(
            "unknown mode '{other}', expected 'enforce', 'review', or 'ignore'"
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyJson {
    schema: u32,
    extends: String,
    #[serde(default)]
    controls: BTreeMap<String, ControlOverrideJson>,
    #[serde(default)]
    exceptions: Vec<PolicyExceptionJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlOverrideJson {
    mode: Option<String>,
    desired: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyExceptionJson {
    control: String,
    accepted: String,
    reason: String,
    expires: String,
}

struct NoDuplicateKeys;

impl<'de> serde::Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = NoDuplicateKeys;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<NoDuplicateKeys>()?.is_some() {}
                Ok(NoDuplicateKeys)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate key '{key}'")));
                    }
                    let _: NoDuplicateKeys = map.next_value()?;
                }
                Ok(NoDuplicateKeys)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// The largest policy or saved report file privr reads. Real policies are a
/// few kilobytes; the cap stops a device or a huge file exhausting memory.
pub const MAX_INPUT_FILE_BYTES: u64 = 1024 * 1024;

/// Read a regular file of at most `limit` bytes as UTF-8 text.
///
/// The path is checked to be a regular file before it is opened, so a FIFO
/// or device is never opened, and the opened handle is checked again. The
/// limit is enforced while reading, not only from metadata, because a file
/// can grow and some special files report a size of zero.
pub fn read_bounded_text(path: &Path, limit: u64) -> Result<String, String> {
    use std::io::Read;
    let not_regular = || "is not a regular file".to_owned();
    let too_large = || format!("is larger than {} KiB", limit / 1024);
    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    if metadata.len() > limit {
        return Err(too_large());
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err(not_regular());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    String::from_utf8(bytes).map_err(|_| "is not UTF-8 text".to_owned())
}

impl CustomPolicy {
    /// Load, parse, and validate a custom policy from a file path.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = read_bounded_text(path, MAX_INPUT_FILE_BYTES).map_err(|e| {
            format!(
                "privr: failed to read policy file '{}': {e}",
                path.display()
            )
        })?;
        content.parse()
    }
}

impl std::str::FromStr for CustomPolicy {
    type Err = String;

    /// Parse and validate a custom policy string (JSON or TOML).
    fn from_str(content: &str) -> Result<Self, Self::Err> {
        let trimmed = content.trim();
        if trimmed.starts_with('{') {
            Self::from_json_str(trimmed)
        } else {
            Self::from_toml_str(trimmed)
        }
    }
}

fn parse_toml_value(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_idx) = rest.find('"') {
            let val = &rest[..end_idx];
            let after = rest[end_idx + 1..].trim();
            if !after.is_empty() && !after.starts_with('#') {
                return Err(format!("unexpected characters after string: '{after}'"));
            }
            Ok(val.to_string())
        } else {
            Err("unterminated double-quoted string".to_string())
        }
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        if let Some(end_idx) = rest.find('\'') {
            let val = &rest[..end_idx];
            let after = rest[end_idx + 1..].trim();
            if !after.is_empty() && !after.starts_with('#') {
                return Err(format!("unexpected characters after string: '{after}'"));
            }
            Ok(val.to_string())
        } else {
            Err("unterminated single-quoted string".to_string())
        }
    } else {
        let clean = match trimmed.split_once('#') {
            Some((before, _comment)) => before.trim(),
            None => trimmed,
        };
        Ok(clean.to_string())
    }
}

impl CustomPolicy {
    fn from_json_str(content: &str) -> Result<Self, String> {
        serde_json::from_str::<NoDuplicateKeys>(content)
            .map_err(|e| format!("privr: invalid policy JSON: {e}"))?;

        let raw: PolicyJson = serde_json::from_str(content)
            .map_err(|e| format!("privr: invalid policy JSON: {e}"))?;

        if raw.schema != POLICY_SCHEMA {
            return Err(format!(
                "privr: unsupported policy schema version {}, expected {POLICY_SCHEMA}",
                raw.schema
            ));
        }

        let extends = parse_extends(&raw.extends)?;

        let mut controls = BTreeMap::new();
        for (id, ov) in raw.controls {
            let mode = if let Some(m) = ov.mode {
                Some(parse_mode(&m)?)
            } else {
                None
            };
            controls.insert(
                id,
                ControlOverride {
                    mode,
                    desired: ov.desired,
                },
            );
        }

        let mut exceptions = Vec::new();
        for ex in raw.exceptions {
            exceptions.push(PolicyException {
                control: ex.control,
                accepted: ex.accepted,
                reason: ex.reason,
                expires: ex.expires,
            });
        }

        let policy = Self {
            schema: raw.schema,
            extends,
            controls,
            exceptions,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn from_toml_str(content: &str) -> Result<Self, String> {
        enum Section {
            TopLevel,
            Control(String),
            Exception,
        }

        #[derive(Default)]
        struct RawException {
            control: Option<String>,
            accepted: Option<String>,
            reason: Option<String>,
            expires: Option<String>,
        }

        let mut schema: Option<u32> = None;
        let mut extends: Option<String> = None;
        let mut controls: BTreeMap<String, ControlOverride> = BTreeMap::new();
        let mut exceptions: Vec<PolicyException> = Vec::new();

        let mut current_section = Section::TopLevel;
        let mut current_override = ControlOverride {
            mode: None,
            desired: None,
        };
        let mut current_ex = RawException::default();

        let flush_control = |id: &str,
                             ov: &ControlOverride,
                             controls: &mut BTreeMap<String, ControlOverride>|
         -> Result<(), String> {
            if !id.is_empty() && controls.insert(id.to_string(), ov.clone()).is_some() {
                return Err(format!(
                    "privr: duplicate control override for '{id}' in policy file"
                ));
            }
            Ok(())
        };

        let flush_exception = |ex: &RawException, exceptions: &mut Vec<PolicyException>| {
            exceptions.push(PolicyException {
                control: ex.control.clone().unwrap_or_default(),
                accepted: ex.accepted.clone().unwrap_or_default(),
                reason: ex.reason.clone().unwrap_or_default(),
                expires: ex.expires.clone().unwrap_or_default(),
            });
        };

        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let (line_clean, is_header) = if line.starts_with('[') {
                if let Some(end_bracket) = line.rfind(']') {
                    let header_content = &line[..=end_bracket];
                    let after = line[end_bracket + 1..].trim();
                    if !after.is_empty() && !after.starts_with('#') {
                        return Err(format!(
                            "privr: line {}: unexpected characters after header: '{after}'",
                            line_no + 1
                        ));
                    }
                    (header_content, true)
                } else {
                    (line, false)
                }
            } else {
                (line, false)
            };

            if is_header && line_clean == "[[exceptions]]" {
                match current_section {
                    Section::Control(ref id) => {
                        flush_control(id, &current_override, &mut controls)?;
                    }
                    Section::Exception => {
                        flush_exception(&current_ex, &mut exceptions);
                    }
                    Section::TopLevel => {}
                }
                current_section = Section::Exception;
                current_ex = RawException::default();
                continue;
            }

            if is_header && line_clean.starts_with('[') && line_clean.ends_with(']') {
                match current_section {
                    Section::Control(ref id) => {
                        flush_control(id, &current_override, &mut controls)?;
                    }
                    Section::Exception => {
                        flush_exception(&current_ex, &mut exceptions);
                    }
                    Section::TopLevel => {}
                }

                let inner = line_clean[1..line_clean.len() - 1].trim();
                if let Some(rest) = inner.strip_prefix("controls.") {
                    let id = rest.trim().trim_matches('"').to_string();
                    if id.is_empty() {
                        return Err(format!(
                            "privr: line {}: empty control identifier in [controls.X]",
                            line_no + 1
                        ));
                    }
                    if controls.contains_key(&id) {
                        return Err(format!(
                            "privr: line {}: duplicate control override for '{id}'",
                            line_no + 1
                        ));
                    }
                    current_override = ControlOverride {
                        mode: None,
                        desired: None,
                    };
                    current_section = Section::Control(id);
                } else {
                    return Err(format!(
                        "privr: line {}: unknown table header '[{inner}]'",
                        line_no + 1
                    ));
                }
                continue;
            }

            // Key-value pair
            let Some((key_raw, val_raw)) = line.split_once('=') else {
                return Err(format!(
                    "privr: line {}: expected 'key = value'",
                    line_no + 1
                ));
            };
            let key = key_raw.trim();
            let val = parse_toml_value(val_raw)
                .map_err(|e| format!("privr: line {}: {e}", line_no + 1))?;

            match current_section {
                Section::TopLevel => {
                    if key == "schema" {
                        if schema.is_some() {
                            return Err(format!(
                                "privr: line {}: duplicate top-level field 'schema'",
                                line_no + 1
                            ));
                        }
                        let parsed: u32 = val.parse().map_err(|_| {
                            format!(
                                "privr: line {}: invalid schema integer '{val}'",
                                line_no + 1
                            )
                        })?;
                        schema = Some(parsed);
                    } else if key == "extends" {
                        if extends.is_some() {
                            return Err(format!(
                                "privr: line {}: duplicate top-level field 'extends'",
                                line_no + 1
                            ));
                        }
                        extends = Some(val);
                    } else {
                        return Err(format!(
                            "privr: line {}: unknown top-level field '{key}'",
                            line_no + 1
                        ));
                    }
                }
                Section::Control(_) => {
                    if key == "mode" {
                        if current_override.mode.is_some() {
                            return Err(format!(
                                "privr: line {}: duplicate control field 'mode'",
                                line_no + 1
                            ));
                        }
                        current_override.mode = Some(parse_mode(&val)?);
                    } else if key == "desired" {
                        if current_override.desired.is_some() {
                            return Err(format!(
                                "privr: line {}: duplicate control field 'desired'",
                                line_no + 1
                            ));
                        }
                        current_override.desired = Some(val);
                    } else {
                        return Err(format!(
                            "privr: line {}: unknown control field '{key}'",
                            line_no + 1
                        ));
                    }
                }
                Section::Exception => {
                    let slot = match key {
                        "control" => &mut current_ex.control,
                        "accepted" => &mut current_ex.accepted,
                        "reason" => &mut current_ex.reason,
                        "expires" => &mut current_ex.expires,
                        _ => {
                            return Err(format!(
                                "privr: line {}: unknown exception field '{key}'",
                                line_no + 1
                            ));
                        }
                    };
                    if slot.is_some() {
                        return Err(format!(
                            "privr: line {}: duplicate exception field '{key}'",
                            line_no + 1
                        ));
                    }
                    *slot = Some(val);
                }
            }
        }

        // Final flush
        match current_section {
            Section::Control(ref id) => {
                flush_control(id, &current_override, &mut controls)?;
            }
            Section::Exception => {
                flush_exception(&current_ex, &mut exceptions);
            }
            Section::TopLevel => {}
        }

        let schema_val =
            schema.ok_or_else(|| "privr: policy missing 'schema' field".to_string())?;
        if schema_val != POLICY_SCHEMA {
            return Err(format!(
                "privr: unsupported policy schema version {schema_val}, expected {POLICY_SCHEMA}"
            ));
        }

        let extends_str =
            extends.ok_or_else(|| "privr: policy missing 'extends' field".to_string())?;
        let extends_profile = parse_extends(&extends_str)?;

        let policy = Self {
            schema: schema_val,
            extends: extends_profile,
            controls,
            exceptions,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validate the policy against compiled catalogue rules.
    pub fn validate(&self) -> Result<(), String> {
        // Control overrides must reference existing controls and carry a valid override.
        for (id, ov) in &self.controls {
            if !crate::catalog::is_known_control_id(id) {
                return Err(format!(
                    "privr: unknown control identifier '{id}' in policy file"
                ));
            }
            if ov.mode.is_none() && ov.desired.is_none() {
                return Err(format!(
                    "privr: empty control override for '{id}' in policy file"
                ));
            }
            if let Some(desired) = &ov.desired
                && (desired.trim().is_empty() || desired != desired.trim())
            {
                return Err(format!(
                    "privr: invalid desired state '{desired}' for control '{id}' in policy file"
                ));
            }
        }

        // Exceptions must reference existing controls, provide reasons, and valid expiry dates
        let mut seen_exceptions = BTreeSet::new();
        for ex in &self.exceptions {
            if !crate::catalog::is_known_control_id(&ex.control) {
                return Err(format!(
                    "privr: unknown control identifier '{}' in policy exception",
                    ex.control
                ));
            }
            if !seen_exceptions.insert(&ex.control) {
                return Err(format!(
                    "privr: duplicate exception for control '{}' in policy file",
                    ex.control
                ));
            }
            if ex.reason.trim().is_empty() {
                return Err(format!(
                    "privr: exception for control '{}' must provide a non-empty reason",
                    ex.control
                ));
            }
            if ex.accepted.trim().is_empty() {
                return Err(format!(
                    "privr: exception for control '{}' must provide an accepted state",
                    ex.control
                ));
            }
            if !validate_date(&ex.expires) {
                return Err(format!(
                    "privr: invalid expiry date '{}' in exception for control '{}': expected YYYY-MM-DD",
                    ex.expires, ex.control
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn policy_files_are_bounded_and_must_be_regular() {
        let path = std::env::temp_dir().join(format!(
            "privr-policy-bounded-test-{}.toml",
            std::process::id()
        ));
        let mut big = b"schema = 1\nextends = \"builtin:baseline@0.1\"\n".to_vec();
        big.resize(
            usize::try_from(MAX_INPUT_FILE_BYTES).expect("cap fits") + 1,
            b'#',
        );
        fs::write(&path, &big).expect("write");
        let error = CustomPolicy::from_file(&path).expect_err("oversized");
        assert!(error.contains("larger than"), "{error}");
        assert!(read_bounded_text(&path, 8).is_err());
        let text = read_bounded_text(&path, MAX_INPUT_FILE_BYTES + 1).expect("within cap");
        assert_eq!(text.len(), big.len());
        let _ = fs::remove_file(&path);

        let error = CustomPolicy::from_file(&std::env::temp_dir()).expect_err("directory");
        assert!(error.contains("regular file"), "{error}");
        #[cfg(unix)]
        {
            let error = CustomPolicy::from_file(Path::new("/dev/zero")).expect_err("device");
            assert!(error.contains("regular file"), "{error}");
        }
    }

    #[test]
    fn parse_valid_toml_policy() {
        let toml = r#"
schema = 1
extends = "builtin:baseline@0.1"

[controls."windows.advertising.id"]
mode = "review"

[controls."windows.security.wpad"]
mode = "enforce"
desired = "disabled"

[[exceptions]]
control = "windows.security.wpad"
accepted = "enabled"
reason = "Legacy intranet proxy compatibility"
expires = "2027-01-01"
"#;
        let policy = CustomPolicy::from_str(toml).expect("valid policy");
        assert_eq!(policy.schema, 1);
        assert_eq!(policy.extends, Profile::Baseline);
        assert_eq!(policy.controls.len(), 2);
        assert_eq!(
            policy.controls.get("windows.advertising.id").unwrap().mode,
            Some(Mode::Review)
        );
        assert_eq!(policy.exceptions.len(), 1);
        let ex = &policy.exceptions[0];
        assert_eq!(ex.control, "windows.security.wpad");
        assert_eq!(ex.accepted, "enabled");
        assert!(!ex.is_expired("2026-11-03"));
        assert_eq!(ex.status("2026-11-03"), Exception::Active);
        assert!(ex.is_expired("2027-02-01"));
        assert_eq!(ex.status("2027-02-01"), Exception::Expired);
    }

    #[test]
    fn parse_valid_json_policy() {
        let json = r#"{
  "schema": 1,
  "extends": "strict",
  "controls": {
    "windows.advertising.id": {
      "mode": "ignore"
    }
  },
  "exceptions": [
    {
      "control": "windows.security.wpad",
      "accepted": "enabled",
      "reason": "Test exception",
      "expires": "2028-12-31"
    }
  ]
}"#;
        let policy = CustomPolicy::from_str(json).expect("valid json policy");
        assert_eq!(policy.schema, 1);
        assert_eq!(policy.extends, Profile::Strict);
        assert_eq!(
            policy.controls.get("windows.advertising.id").unwrap().mode,
            Some(Mode::Ignore)
        );
        assert_eq!(policy.exceptions.len(), 1);
    }

    #[test]
    fn reject_unknown_control_in_policy() {
        let toml = r#"
schema = 1
extends = "baseline"

[controls."windows.fake.nonexistent"]
mode = "enforce"
"#;
        let err = CustomPolicy::from_str(toml).unwrap_err();
        assert!(err.contains("unknown control identifier 'windows.fake.nonexistent'"));
    }

    #[test]
    fn reject_unsupported_schema() {
        let toml = r#"
schema = 2
extends = "baseline"
"#;
        let err = CustomPolicy::from_str(toml).unwrap_err();
        assert!(err.contains("unsupported policy schema version 2"));
    }

    #[test]
    fn reject_invalid_expiry_date() {
        let toml = r#"
schema = 1
extends = "baseline"

[[exceptions]]
control = "windows.advertising.id"
accepted = "enabled"
reason = "Testing date format"
expires = "not-a-date"
"#;
        let err = CustomPolicy::from_str(toml).unwrap_err();
        assert!(err.contains("invalid expiry date 'not-a-date'"));
    }

    #[test]
    fn reject_empty_exception_reason() {
        let toml = r#"
schema = 1
extends = "baseline"

[[exceptions]]
control = "windows.advertising.id"
accepted = "enabled"
reason = "   "
expires = "2027-01-01"
"#;
        let err = CustomPolicy::from_str(toml).unwrap_err();
        assert!(err.contains("must provide a non-empty reason"));
    }

    #[test]
    fn reject_duplicate_exceptions() {
        let toml = r#"
schema = 1
extends = "baseline"

[[exceptions]]
control = "windows.advertising.id"
accepted = "enabled"
reason = "First"
expires = "2027-01-01"

[[exceptions]]
control = "windows.advertising.id"
accepted = "disabled"
reason = "Second"
expires = "2027-06-01"
"#;
        let err = CustomPolicy::from_str(toml).unwrap_err();
        assert!(err.contains("duplicate exception"));
    }

    #[test]
    fn test_date_utc_format() {
        let (y, m, d) = current_date_utc();
        assert!(y >= 2026);
        assert!((1..=12).contains(&m));
        assert!((1..=31).contains(&d));
        let iso = today_iso();
        assert_eq!(iso.len(), 10);
        assert_eq!(&iso[4..5], "-");
        assert_eq!(&iso[7..8], "-");
    }

    #[test]
    fn parse_toml_with_inline_comments_and_hashes_in_strings() {
        let toml = r#"
# Global policy comment
schema = 1 # schema version
extends = "builtin:baseline@0.1" # base profile

[controls."windows.advertising.id"] # disable ad id
mode = "review" # review mode

[[exceptions]] # exception table
control = "windows.security.wpad" # target control
accepted = "enabled" # keep enabled
reason = "Required for ticket #1234 legacy proxy" # contains hash inside string
expires = "2028-06-30" # expiration date
"#;
        let policy = CustomPolicy::from_str(toml).expect("parse toml with comments");
        assert_eq!(policy.schema, 1);
        assert_eq!(policy.extends, Profile::Baseline);
        assert_eq!(
            policy.controls.get("windows.advertising.id").unwrap().mode,
            Some(Mode::Review)
        );
        assert_eq!(policy.exceptions.len(), 1);
        assert_eq!(
            policy.exceptions[0].reason,
            "Required for ticket #1234 legacy proxy"
        );
        assert_eq!(policy.exceptions[0].expires, "2028-06-30");
    }

    #[test]
    fn validate_date_handles_calendar_boundaries_and_leap_years() {
        assert!(validate_date("2026-11-03"));
        assert!(validate_date("2024-02-29")); // leap year
        assert!(validate_date("2000-02-29")); // 400-year leap year
        assert!(validate_date("2026-01-31"));
        assert!(validate_date("2026-04-30"));

        assert!(!validate_date("2026-02-29")); // non-leap year
        assert!(!validate_date("1900-02-29")); // 100-year non-leap
        assert!(!validate_date("2026-04-31")); // April has 30 days
        assert!(!validate_date("2026-02-30"));
        assert!(!validate_date("2026-13-01"));
        assert!(!validate_date("2026-00-15"));
        assert!(!validate_date("2026-01-00"));
        assert!(!validate_date("2026-01-32"));
        assert!(!validate_date("invalid-date"));
        assert!(!validate_date("2026/01/01"));
        assert!(!validate_date("2027-+3-01"));
        assert!(!validate_date("2027-01-+9"));
        assert!(!validate_date("+202-01-01"));
    }

    #[test]
    fn custom_desired_override_downgrades_automatic_remediation_to_audit_only() {
        let mut spec = crate::catalog::all()
            .into_iter()
            .next()
            .expect("at least one control")
            .spec;
        spec.remediation = crate::model::outcome::Remediation::Automatic;
        let original_desired = spec.desired.0.clone();

        // Same desired keeps Automatic.
        apply_desired_override(
            &mut spec,
            Some(&ControlOverride {
                mode: None,
                desired: Some(original_desired),
            }),
        );
        assert_eq!(
            spec.remediation,
            crate::model::outcome::Remediation::Automatic
        );

        // Different desired downgrades Automatic to AuditOnly.
        apply_desired_override(
            &mut spec,
            Some(&ControlOverride {
                mode: None,
                desired: Some("custom-non-default-state".to_owned()),
            }),
        );
        assert_eq!(spec.desired.0, "custom-non-default-state");
        assert_eq!(
            spec.remediation,
            crate::model::outcome::Remediation::AuditOnly
        );
    }

    #[test]
    fn reject_duplicate_toml_tables_and_keys() {
        let dup_control = r#"
schema = 1
extends = "baseline"

[controls."windows.advertising.id"]
mode = "enforce"

[controls."windows.advertising.id"]
mode = "ignore"
"#;
        assert!(
            CustomPolicy::from_str(dup_control)
                .expect_err("duplicate control table")
                .contains("duplicate control override")
        );

        let dup_extends = r#"
schema = 1
extends = "baseline"
extends = "strict"
"#;
        assert!(
            CustomPolicy::from_str(dup_extends)
                .expect_err("duplicate extends")
                .contains("duplicate top-level field 'extends'")
        );

        let dup_mode = r#"
schema = 1
extends = "baseline"

[controls."windows.advertising.id"]
mode = "enforce"
mode = "ignore"
"#;
        assert!(
            CustomPolicy::from_str(dup_mode)
                .expect_err("duplicate mode")
                .contains("duplicate control field 'mode'")
        );

        let dup_expires = r#"
schema = 1
extends = "baseline"

[[exceptions]]
control = "windows.advertising.id"
accepted = "enabled"
reason = "Test"
expires = "2027-01-01"
expires = "2028-01-01"
"#;
        assert!(
            CustomPolicy::from_str(dup_expires)
                .expect_err("duplicate expires")
                .contains("duplicate exception field 'expires'")
        );
    }

    #[test]
    fn reject_unknown_json_policy_fields() {
        let top = r#"{"schema": 1, "extends": "baseline", "extra": true}"#;
        assert!(CustomPolicy::from_str(top).is_err());

        let control = r#"{
            "schema": 1,
            "extends": "baseline",
            "controls": {
                "windows.advertising.id": {"mode": "review", "extra": 1}
            }
        }"#;
        assert!(CustomPolicy::from_str(control).is_err());

        let exception = r#"{
            "schema": 1,
            "extends": "baseline",
            "exceptions": [{
                "control": "windows.advertising.id",
                "accepted": "enabled",
                "reason": "Test",
                "expires": "2027-01-01",
                "extra": "bad"
            }]
        }"#;
        assert!(CustomPolicy::from_str(exception).is_err());
    }

    #[test]
    fn reject_duplicate_keys_in_json_policy() {
        let dup_extends = r#"{
            "schema": 1,
            "extends": "strict",
            "extends": "baseline"
        }"#;
        assert!(
            CustomPolicy::from_str(dup_extends)
                .expect_err("duplicate extends")
                .contains("duplicate key 'extends'")
        );

        let dup_control = r#"{
            "schema": 1,
            "extends": "baseline",
            "controls": {
                "windows.advertising.id": {"mode": "enforce"},
                "windows.advertising.id": {"mode": "ignore"}
            }
        }"#;
        assert!(
            CustomPolicy::from_str(dup_control)
                .expect_err("duplicate control")
                .contains("duplicate key 'windows.advertising.id'")
        );
    }

    #[test]
    fn reject_toml_exception_without_control_or_empty_control() {
        let missing_control = r#"
schema = 1
extends = "baseline"

[[exceptions]]
accepted = "enabled"
reason = "Missing control"
expires = "2027-01-01"
"#;
        assert!(CustomPolicy::from_str(missing_control).is_err());

        let empty_control = r#"
schema = 1
extends = "baseline"

[[exceptions]]
control = ""
accepted = "enabled"
reason = "Empty control"
expires = "2027-01-01"
"#;
        assert!(CustomPolicy::from_str(empty_control).is_err());
    }

    #[test]
    fn reject_empty_or_whitespace_desired_and_empty_control_override() {
        for toml in [
            "schema = 1\nextends = \"baseline\"\n[controls.\"windows.advertising.id\"]\ndesired = \"\"\n",
            "schema = 1\nextends = \"baseline\"\n[controls.\"windows.advertising.id\"]\ndesired = \" disabled \"\n",
            "schema = 1\nextends = \"baseline\"\n[controls.\"windows.advertising.id\"]\n",
        ] {
            assert!(CustomPolicy::from_str(toml).is_err(), "{toml}");
        }

        for json in [
            r#"{"schema":1,"extends":"baseline","controls":{"windows.advertising.id":{"desired":""}}}"#,
            r#"{"schema":1,"extends":"baseline","controls":{"windows.advertising.id":{"desired":" disabled "}}}"#,
            r#"{"schema":1,"extends":"baseline","controls":{"windows.advertising.id":{}}}"#,
        ] {
            assert!(CustomPolicy::from_str(json).is_err(), "{json}");
        }
    }

    #[test]
    fn parse_extends_requires_exact_profile_and_valid_version() {
        assert_eq!(parse_extends("baseline").unwrap(), Profile::Baseline);
        assert_eq!(
            parse_extends("builtin:baseline").unwrap(),
            Profile::Baseline
        );
        assert_eq!(
            parse_extends("builtin:baseline@0.1").unwrap(),
            Profile::Baseline
        );
        assert_eq!(
            parse_extends("builtin:strict@1.2.3").unwrap(),
            Profile::Strict
        );
        assert_eq!(
            parse_extends("builtin:restrictive@2").unwrap(),
            Profile::Restrictive
        );

        for invalid in [
            "builtin:baseline-strict",
            "builtin:baseline@",
            "builtin:baseline@.1",
            "builtin:baseline@1.",
            "builtin:baseline@1..2",
            "builtin:baseline@0.1-beta",
            "baseline@0.1",
        ] {
            assert!(parse_extends(invalid).is_err(), "{invalid}");
        }
    }
}
