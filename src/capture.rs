//! Native evidence captures: what each probe read, in a file a person reviews.
//!
//! A capture records the reduced evidence a compiled probe consumed, so the
//! same control can be replayed later without the machine it came from. It
//! proves what `privr` read, never what the platform enforces.
//!
//! Nothing is sent anywhere. Files go only to a new directory the operator
//! names. Text is replaced with a placeholder unless it is one of the fixed
//! words a control compares, and every capture is replayed before it is
//! written: one that would not reproduce the live reading is refused.

/// Wire marker for one captured control.
#[cfg(windows)]
const KIND: &str = "privr_capture";
#[cfg(windows)]
const SCHEMA: u8 = 1;

/// Record the controls a check evaluated. Returns how many files it wrote.
#[cfg(not(windows))]
pub fn write(
    _directory: &std::path::Path,
    _report: &crate::report::Report,
) -> Result<usize, String> {
    Err("captures are available on Windows only so far".to_owned())
}

#[cfg(windows)]
pub use windows::write;

#[cfg(windows)]
mod windows {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::path::Path;

    use serde::{Deserialize, Serialize};

    use super::{KIND, SCHEMA};
    use crate::catalog::{self, Context, Control};
    use crate::engine::evaluate::{Mode, Resolution, SemanticState, evaluate};
    use crate::model::applicability::Applies;
    use crate::model::evidence::{Evidence, RawValue, ValueKind};
    use crate::model::host::{HostFacts, ManagementSource};
    use crate::model::outcome::{Exception, Ineffective, Outcome, Uncertainty};
    use crate::platform::windows::clipboard;
    use crate::platform::windows::registry::Registry;

    /// Text a control compares against. Anything else is replaced.
    const KNOWN_TEXT: &[&str] = &["Allow", "Deny"];
    const PLACEHOLDER: &str = "PRIVR-REDACTED";

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capture {
        kind: String,
        schema: u8,
        control: String,
        provenance: Provenance,
        host: HostFacts,
        /// Every registry value the probe asked for, by compiled target.
        registry: BTreeMap<String, Evidence>,
        /// The text values above, readable, so a reviewer can check them.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        text: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clipboard: Option<Clipboard>,
        recorded: Reading,
        /// Left empty here. A reviewer states what the result should be.
        expected: Option<Outcome>,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Provenance {
        origin: String,
        captured_on: String,
        tool_version: String,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Clipboard {
        history: Result<bool, Uncertainty>,
        roaming: Result<bool, Uncertainty>,
    }

    /// The conclusion drawn from the evidence, for differential replay.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reading {
        state: Option<SemanticState>,
        source: ManagementSource,
        uncertainty: Option<Uncertainty>,
        honored: bool,
        ineffective: Option<Ineffective>,
        outcome: Outcome,
    }

    impl Reading {
        fn of(control: &Control, resolution: &Resolution, host: &HostFacts) -> Self {
            let outcome = evaluate(
                &control.spec,
                Mode::Enforce,
                resolution,
                host,
                Exception::None,
            )
            .outcome;
            Self {
                state: resolution.state.clone(),
                source: resolution.source,
                uncertainty: resolution.uncertainty,
                honored: resolution.honored,
                ineffective: resolution.ineffective,
                outcome,
            }
        }
    }

    /// Keep numbers and the fixed words controls compare. Replace everything
    /// else, which can name installed applications, people or places.
    fn redact(target: &str, evidence: Evidence) -> Evidence {
        let Evidence::Present { source, value } = evidence else {
            return evidence;
        };
        let keep = match value.kind {
            ValueKind::U32 | ValueKind::U64 | ValueKind::Bool => value.bytes.len() <= 8,
            ValueKind::String | ValueKind::ExpandableString => {
                value.as_str_lossy().is_some_and(|text| {
                    KNOWN_TEXT.iter().any(|known| text == *known)
                        || (target.ends_with("|pv#wow6432")
                            && !text.is_empty()
                            && text.len() <= 24
                            && text.split('.').count() >= 2
                            && text.chars().all(|c| c.is_ascii_digit() || c == '.'))
                })
            }
            _ => false,
        };
        let value = if keep {
            value
        } else {
            let kind = value.kind;
            RawValue::new(kind, RawValue::string_utf16(PLACEHOLDER).bytes)
        };
        Evidence::Present { source, value }
    }

    /// Every stored byte sequence that is not a plain number, as text.
    fn readable(registry: &BTreeMap<String, Evidence>) -> BTreeMap<String, String> {
        registry
            .iter()
            .filter_map(|(key, evidence)| match evidence {
                Evidence::Present { value, .. }
                    if !matches!(
                        value.kind,
                        ValueKind::U32 | ValueKind::U64 | ValueKind::Bool
                    ) || value.bytes.len() > 8 =>
                {
                    let units: Vec<u16> = value
                        .bytes
                        .chunks(2)
                        .map(|pair| u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
                        .collect();
                    let text = String::from_utf16_lossy(&units);
                    Some((key.clone(), text.trim_end_matches('\0').to_owned()))
                }
                _ => None,
            })
            .collect()
    }

    fn replay(capture: &Capture, control: &Control) -> Reading {
        let registry = Registry::Recorded(capture.registry.clone());
        let clipboard = match capture.clipboard {
            Some(Clipboard { history, roaming }) => {
                clipboard::Reader::Recorded { history, roaming }
            }
            None => clipboard::Reader::UNOBSERVED,
        };
        let context = Context {
            host: &capture.host,
            registry: &registry,
            clipboard,
        };
        Reading::of(control, &control.observe(&context), &capture.host)
    }

    /// Observe one control against `base`, recording what it asked for.
    fn record(
        control: &Control,
        host: &HostFacts,
        base: Registry,
        reader: clipboard::Reader,
    ) -> Result<Capture, String> {
        let registry = Registry::tracing(base);
        let flags = (control.spec.section == "clipboard").then(|| Clipboard {
            history: reader.history(),
            roaming: reader.roaming(),
        });
        let context = Context {
            host,
            registry: &registry,
            clipboard: match flags {
                // The recorded flags are the ones the probe is given, so the
                // capture cannot describe a different moment.
                Some(Clipboard { history, roaming }) => {
                    clipboard::Reader::Recorded { history, roaming }
                }
                None => reader,
            },
        };
        let recorded = Reading::of(control, &control.observe(&context), host);
        let seen: BTreeMap<String, Evidence> = registry
            .traced()
            .into_iter()
            .map(|(key, evidence)| {
                let evidence = redact(&key, evidence);
                (key, evidence)
            })
            .collect();
        let capture = Capture {
            kind: KIND.to_owned(),
            schema: SCHEMA,
            control: control.spec.id.clone(),
            provenance: Provenance {
                origin: "native".to_owned(),
                captured_on: crate::policy::today_iso(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            host: host.clone(),
            text: readable(&seen),
            registry: seen,
            clipboard: flags,
            recorded,
            expected: None,
        };
        if replay(&capture, control) != capture.recorded {
            return Err(format!(
                "the capture of {} would not reproduce this reading, so nothing was written",
                control.spec.id
            ));
        }
        Ok(capture)
    }

    pub fn write(directory: &Path, report: &crate::report::Report) -> Result<usize, String> {
        let host = crate::platform::discover();
        let mut files = Vec::new();
        for control in catalog::all() {
            let evaluated = report
                .results
                .iter()
                .any(|r| r.id == control.spec.id && r.outcome != Outcome::NotSelected);
            if !evaluated || control.spec.applicability.resolve(&host).applies != Applies::Yes {
                continue;
            }
            let live = Context::live(&host);
            let capture = record(&control, &host, Registry::Live, live.clipboard)?;
            let mut text = serde_json::to_string_pretty(&capture).map_err(|e| e.to_string())?;
            text.push('\n');
            files.push((format!("{}.json", control.spec.id), text));
        }
        // Everything is read and verified before the first file is created.
        if directory.symlink_metadata().is_ok() {
            return Err("the directory must be new".to_owned());
        }
        let mut partial = directory.as_os_str().to_owned();
        partial.push(".partial");
        let partial = Path::new(&partial);
        std::fs::create_dir(partial)
            .map_err(|e| format!("could not create {}: {e}", partial.display()))?;
        for (name, text) in &files {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(partial.join(name))
                .and_then(|mut file| file.write_all(text.as_bytes()))
                .map_err(|e| format!("{name}: {e}"))?;
        }
        // The named directory appears only once it is complete.
        std::fs::rename(partial, directory).map_err(|e| format!("could not finish: {e}"))?;
        Ok(files.len())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::model::host::{Architecture, ContainerKind, Fact, Management, OsVersion};
        use crate::model::host::{Platform, SessionFacts, WriteModel};

        fn host() -> HostFacts {
            HostFacts {
                platform: Platform::Windows,
                version: Fact::Known(OsVersion::new(vec![10, 0, 26200], "10.0.26200")),
                architecture: Fact::Known(Architecture::X86_64),
                edition: Fact::Known("Professional".to_owned()),
                distribution: Fact::NotPresent,
                distribution_like: Vec::new(),
                managed: Fact::Known(Management::Unmanaged),
                write_model: Fact::Known(WriteModel::Mutable),
                container: Fact::Known(ContainerKind::None),
                session: SessionFacts::not_present(),
                elevated: Fact::Known(false),
            }
        }

        fn control(id: &str) -> Control {
            catalog::all()
                .into_iter()
                .find(|control| control.spec.id == id)
                .expect("compiled control")
        }

        fn present(value: RawValue) -> Evidence {
            Evidence::Present {
                source: ManagementSource::User,
                value,
            }
        }

        const VERSION: &str = "HKLM|Edge|pv#wow6432";

        #[test]
        fn identifying_text_never_reaches_a_capture_and_numbers_do() {
            let canary = "CANARY-S-1-5-21-user";
            for value in [
                RawValue::string_utf16(canary),
                RawValue::string_utf16("1.2.3.4.5.6.7.8.9.10.11.12.13"),
                RawValue::new(ValueKind::StringList, RawValue::string_utf16(canary).bytes),
                RawValue::new(ValueKind::Binary, canary.as_bytes().to_vec()),
                RawValue::new(ValueKind::Other(99), canary.as_bytes().to_vec()),
                RawValue::new(ValueKind::U32, canary.as_bytes().to_vec()),
            ] {
                let Evidence::Present { value: kept, .. } = redact(VERSION, present(value.clone()))
                else {
                    panic!("presence is evidence and must survive");
                };
                assert_eq!(kept.kind, value.kind, "the type is evidence too");
                assert_eq!(kept.bytes, RawValue::string_utf16(PLACEHOLDER).bytes);
            }
            for value in [
                RawValue::u32(1),
                RawValue::string_utf16("Deny"),
                RawValue::string_utf16("158.0.1.2"),
            ] {
                assert_eq!(redact(VERSION, present(value.clone())), present(value));
            }
            // Dotted numbers are kept only where a version is expected.
            let address = present(RawValue::string_utf16("192.0.2.7"));
            assert_ne!(redact("HKCU|Other|Name#native", address.clone()), address);
        }

        #[test]
        fn a_capture_replays_to_the_reading_it_was_taken_from() {
            let control = control("windows.advertising.id");
            let entries = [
                (
                    r"HKLM|SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy#native",
                    Evidence::Absent {
                        source: ManagementSource::GroupPolicy,
                    },
                ),
                (
                    r"HKCU|Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled#native",
                    present(RawValue::u32(0)),
                ),
            ]
            .map(|(key, evidence)| (key.to_owned(), evidence));
            let capture = record(
                &control,
                &host(),
                Registry::Recorded(entries.into()),
                clipboard::Reader::UNOBSERVED,
            )
            .expect("faithful capture");
            assert_eq!(capture.recorded.outcome, Outcome::Pass);
            assert_eq!(capture.registry.len(), 2);
            let text = serde_json::to_string(&capture).unwrap();
            let read: Capture = serde_json::from_str(&text).unwrap();
            assert_eq!(read, capture);
            assert_eq!(replay(&read, &control), capture.recorded);
        }

        /// Captures taken on real machines, replayed through today's probes.
        #[test]
        fn reviewed_native_captures_still_replay() {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/native");
            let mut replayed = 0;
            for machine in std::fs::read_dir(&root).expect("native captures") {
                for file in std::fs::read_dir(machine.unwrap().path()).unwrap() {
                    let path = file.unwrap().path();
                    let text = std::fs::read_to_string(&path).unwrap();
                    let name = path.display();
                    for leak in ["S-1-5-", "Users\\\\", "@"] {
                        assert!(!text.contains(leak), "{name}: identifier {leak}");
                    }
                    let capture: Capture =
                        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!((capture.kind.as_str(), capture.schema), (KIND, SCHEMA));
                    assert_eq!(capture.provenance.origin, "native", "{name}");
                    let expected = capture.expected.unwrap_or_else(|| {
                        panic!("{name}: a reviewer must state the expected outcome")
                    });
                    assert_eq!(capture.text, readable(&capture.registry), "{name}");
                    for (key, evidence) in &capture.registry {
                        // Redacting again changes nothing, so every value left
                        // is a number, a fixed word, a version or the placeholder.
                        let clean = redact(key, evidence.clone()) == *evidence
                            || capture.text.get(key).is_some_and(|t| t == PLACEHOLDER);
                        assert!(clean, "{name}: unredacted text at {key}");
                    }
                    let reading = replay(&capture, &control(&capture.control));
                    assert_eq!(reading.outcome, expected, "{name}");
                    assert_eq!(reading, capture.recorded, "{name}");
                    replayed += 1;
                }
            }
            assert!(replayed > 0, "no native captures were found");
        }
    }
}
