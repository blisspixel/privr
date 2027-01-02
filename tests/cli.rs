use assert_cmd::Command;
use predicates::prelude::*;

struct DoctorStorage(std::path::PathBuf);

impl DoctorStorage {
    fn new() -> Self {
        Self::under(std::env::temp_dir())
    }

    fn under(parent: std::path::PathBuf) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = parent.join(format!("privr-cli-doctor-{}-{next}", std::process::id()));
        std::fs::create_dir(&path).expect("private doctor storage");
        Self(std::fs::canonicalize(path).expect("canonical private doctor storage"))
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("privr").expect("binary");
        self.isolate(&mut command);
        command
    }

    fn cleanup_command(&self) -> Command {
        let mut command = self.command();
        for var in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
        ] {
            command.env(var, &self.0);
        }
        command
    }

    fn isolate(&self, command: &mut Command) {
        command
            .env("XDG_DATA_HOME", &self.0)
            .env("XDG_STATE_HOME", &self.0)
            .env("LOCALAPPDATA", &self.0);
    }
}

impl Drop for DoctorStorage {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).expect("remove private doctor storage");
    }
}

#[test]
fn help_exposes_the_canonical_workflow() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("say no to optional telemetry"))
        .stdout(predicate::str::contains("clean"))
        .stdout(predicate::str::contains("update"))
        .stdout(predicate::str::contains("check"))
        .stdout(predicate::str::contains("plan"))
        .stdout(predicate::str::contains("apply"))
        .stdout(predicate::str::contains("rollback"));
}

#[test]
fn completions_print_a_script_and_reject_unknown_shells() {
    Command::cargo_bin("privr")
        .expect("binary")
        .args(["completions", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("_privr()"))
        .stdout(predicate::str::contains("clean"));
    Command::cargo_bin("privr")
        .expect("binary")
        .args(["completions", "nushell"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty());
}

#[test]
fn version_reports_build_identity_and_preserves_the_version_flag() {
    let fixture = DoctorStorage::new();
    let output = fixture
        .command()
        .args(["version", "--format", "json", "--strict-journal"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["commit"], env!("PRIVR_BUILD_COMMIT"));
    assert_eq!(
        report["dirty"],
        serde_json::json!(env!("PRIVR_BUILD_DIRTY").parse::<bool>().ok())
    );
    assert_eq!(report["target"], env!("PRIVR_BUILD_TARGET"));
    assert_eq!(report["rustc"], env!("PRIVR_BUILD_RUSTC"));
    assert_eq!(report["profile"], env!("PRIVR_BUILD_PROFILE"));
    assert_eq!(report["channel"], env!("PRIVR_BUILD_CHANNEL"));
    fixture
        .command()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("privr {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn check_emits_a_versioned_json_report() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["check", "--format", "json"])
        .assert()
        .stdout(predicate::str::contains("\"schema\": 3"))
        .stdout(predicate::str::contains("\"status\":"))
        .stdout(predicate::str::contains("\"statement\":"))
        .stdout(predicate::str::contains("\"next\":"))
        .stdout(predicate::str::contains("\"profile\": \"strict\""))
        .stdout(predicate::str::contains("\"summary\""))
        .stdout(predicate::str::contains("\"results\""));
}

#[test]
fn check_never_reports_a_machine_identifier() {
    // The report is designed to be safe to forward, including to a model. A
    // security identifier or a profile path appearing here would defeat the
    // agent integration the tool is built for.
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["check", "--format", "json", "--all"])
        .assert()
        .stdout(predicate::str::contains("S-1-5").not())
        .stdout(predicate::str::contains("Users\\").not());
}

#[test]
fn a_custom_policy_file_is_refused_rather_than_substituted() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["check", "--policy", "nonexistent.toml"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("failed to read policy file"));
}

#[test]
fn apply_without_confirmation_fails_closed() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .arg("apply")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no terminal for approval"))
        .stderr(predicate::str::contains("privr apply --yes"));
}

#[test]
fn rollback_fails_when_transaction_record_missing() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let isolated =
        std::env::temp_dir().join(format!("privr-cli-history-{}-{nanos}", std::process::id()));
    // Override only the child process. The isolated location has no journals,
    // so an existing real tx-123 can never be selected by this test.
    command
        .env("LOCALAPPDATA", &isolated)
        .env("XDG_DATA_HOME", &isolated);
    command
        .args(["rollback", "tx-123", "--yes"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "no transaction record found with ID 'tx-123'",
        ));
}

#[test]
fn doctor_reports_health_and_exposes_no_identifiers() {
    let storage = DoctorStorage::new();
    let mut command = storage.command();
    command
        .args(["doctor", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema\": 1"))
        .stdout(predicate::str::contains("\"healthy\": true"))
        .stdout(predicate::str::contains("\"storage\""))
        .stdout(predicate::str::contains("S-1-5").not())
        .stdout(predicate::str::contains("Users\\").not());
}

#[test]
fn doctor_text_output_is_informative_and_clean() {
    let storage = DoctorStorage::new();
    let mut command = storage.command();
    command
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("privr doctor"))
        .stdout(predicate::str::contains("Platform"))
        .stdout(predicate::str::contains("Platform Adapters"))
        .stdout(predicate::str::contains("Storage and State"))
        .stdout(predicate::str::contains("Catalogue and Schemas"))
        .stdout(predicate::str::contains(
            "Transaction storage checks passed",
        ))
        .stdout(predicate::str::contains(
            "Other host capabilities remain unverified",
        ));
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_does_not_trust_user_environment_for_privilege() {
    let storage = DoctorStorage::new();
    let run = |user: &str| {
        let output = storage
            .command()
            .env("USER", user)
            .args(["doctor", "--format", "json"])
            .output()
            .expect("doctor process");
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("doctor JSON")
    };
    let root_label = run("root");
    let ordinary_label = run("synthetic-user");
    assert_eq!(root_label["privilege"], ordinary_label["privilege"]);
    assert_eq!(root_label["os"]["edition"], "not applicable");
    assert_eq!(root_label["schema"], 1);
    let adapters = root_label["adapters"].as_array().expect("adapters");
    assert!(
        !adapters
            .iter()
            .any(|adapter| adapter == "systemd_dbus" || adapter == "pkexec")
    );
    assert!(adapters.iter().any(|adapter| adapter == "gsettings"));
    assert!(
        adapters
            .iter()
            .any(|adapter| adapter == "networkmanager_dbus")
    );
}

#[test]
fn inspect_packages_emits_schema_one_inventory_without_running_package_managers() {
    let fixture = DoctorStorage::new();
    let yay = fixture.0.join(".cache/yay/pkg-a");
    std::fs::create_dir_all(&yay).unwrap();
    std::fs::write(yay.join("archive.tar.zst"), b"abcdef").unwrap();
    let output = fixture
        .cleanup_command()
        .env("XDG_CACHE_HOME", fixture.0.join(".cache"))
        .args(["inspect", "packages", "--format", "json"])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["schema"], 1);
    assert!(
        report["guidance"]
            .as_str()
            .unwrap()
            .contains("No package manager was run")
    );
    #[cfg(target_os = "linux")]
    {
        let locs = report["locations"].as_array().unwrap();
        let yay_loc = locs.iter().find(|l| l["title"] == "yay AUR cache").unwrap();
        assert_eq!(yay_loc["state"], "measured");
        assert_eq!(yay_loc["files"], 1);
        assert_eq!(yay_loc["bytes"], 6);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn no_recommendations_in_an_empty_dimension_does_not_claim_compliance() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["recommend", "--dimension", "ambient-sensor"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "full compiled catalogue across profiles",
        ))
        .stdout(predicate::str::contains(
            "No confirmed drift recommendations matched",
        ))
        .stdout(predicate::str::contains("do not establish compliance"))
        .stdout(predicate::str::contains("machine matches target posture").not());
}

#[test]
fn plan_reports_planned_changes_or_honest_drift_summary() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["plan", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema\": 1"))
        .stdout(predicate::str::contains("\"planned_changes\""))
        .stdout(predicate::str::contains("\"unautomated_drift\""));
}

#[test]
fn check_profile_ladder_escalation() {
    let mut cmd_base = Command::cargo_bin("privr").expect("binary");
    cmd_base
        .args(["check", "--profile", "baseline", "--format", "json"])
        .assert()
        .stdout(predicate::str::contains("\"profile\": \"baseline\""));

    let mut cmd_strict = Command::cargo_bin("privr").expect("binary");
    cmd_strict
        .args(["check", "--profile", "strict", "--format", "json"])
        .assert()
        .stdout(predicate::str::contains("\"profile\": \"strict\""));

    let mut cmd_restrictive = Command::cargo_bin("privr").expect("binary");
    cmd_restrictive
        .args(["check", "--profile", "restrictive", "--format", "json"])
        .assert()
        .stdout(predicate::str::contains("\"profile\": \"restrictive\""));
}

#[test]
fn profiles_list_show_and_validate_work_offline_in_text_and_json() {
    let fixture = DoctorStorage::new();
    let list = fixture
        .command()
        .args(["profiles", "list", "--format", "json"])
        .assert()
        .success();
    let list_json: serde_json::Value = serde_json::from_slice(&list.get_output().stdout).unwrap();
    assert_eq!(list_json["schema"], 1);
    assert_eq!(list_json["default"], "strict");
    assert_eq!(list_json["profiles"].as_array().unwrap().len(), 3);

    let show = fixture
        .command()
        .args(["profiles", "show", "baseline", "--format", "json"])
        .assert()
        .success();
    let show_json: serde_json::Value = serde_json::from_slice(&show.get_output().stdout).unwrap();
    assert_eq!(show_json["profile"], "baseline");
    assert!(!show_json["controls"].as_array().unwrap().is_empty());

    fixture
        .command()
        .args(["profiles", "show", "nonexistent"])
        .assert()
        .code(2);

    let good = fixture.0.join("good.toml");
    std::fs::write(&good, "schema = 1\nextends = \"strict\"\n").unwrap();
    let ok = fixture
        .command()
        .args([
            "profiles",
            "validate",
            good.to_str().unwrap(),
            "--format",
            "json",
        ])
        .assert()
        .success();
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.get_output().stdout).unwrap();
    assert_eq!(ok_json["valid"], true);
    assert_eq!(ok_json["extends"], "strict");

    let bad = fixture.0.join("bad.json");
    std::fs::write(
        &bad,
        r#"{"schema":1,"extends":"strict","unknown_key":true}"#,
    )
    .unwrap();
    let err = fixture
        .command()
        .args([
            "profiles",
            "validate",
            bad.to_str().unwrap(),
            "--format",
            "json",
        ])
        .assert()
        .code(2);
    let err_json: serde_json::Value = serde_json::from_slice(&err.get_output().stdout).unwrap();
    assert_eq!(err_json["valid"], false);
}

#[test]
fn list_exposes_profile_tiers() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["list", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"profile\": \"baseline\""))
        .stdout(predicate::str::contains("\"profile\": \"strict\""))
        .stdout(predicate::str::contains("\"profile\": \"restrictive\""));
}

#[test]
fn recommend_cli_generates_persona_recommendations() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["recommend", "--workload", "developer", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema\": 1"))
        .stdout(predicate::str::contains("\"workload\": \"developer\""))
        .stdout(predicate::str::contains("\"recommendations\""));
}

#[test]
fn simulate_cli_projects_counterfactual_posture() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["simulate", "--profile", "baseline", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema\": 1"))
        .stdout(predicate::str::contains("\"current_posture\""))
        .stdout(predicate::str::contains("\"simulated_posture\""));
}

#[test]
fn simulate_text_output_uses_dimension_display_names_and_legend() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["simulate", "--profile", "baseline"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Posture Comparison"))
        .stdout(predicate::str::contains("Diagnostic & Crash"))
        .stdout(predicate::str::contains(
            "c/d/c = compliant / drift / could not tell",
        ))
        .stdout(predicate::str::contains("diagnostic_crash").not());
}

#[test]
fn check_cli_with_section_filter() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args([
            "check",
            "--section",
            "advertising",
            "--format",
            "json",
            "--all",
        ])
        .assert()
        .stdout(predicate::str::contains("\"schema\": 3"));
}

#[test]
fn plan_cli_with_section_filter() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["plan", "--section", "advertising", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema\": 1"));
}

#[test]
fn plan_defaults_to_sensible_daily_driver_workload() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["plan", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"workload\": \"general\""));
}

#[test]
fn recommend_suggests_reviewing_a_plan_or_reports_no_confirmed_drift() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command.arg("recommend").assert().success().stdout(
        predicate::str::contains("Run privr plan to review eligible changes before applying.").or(
            predicate::str::contains("No confirmed drift recommendations matched"),
        ),
    );
}

#[test]
fn apply_help_shows_elevate_flag() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["apply", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--elevate"))
        .stdout(predicate::str::contains("-e"));
}

#[test]
fn apply_help_shows_interactive_sections_flag() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["apply", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--interactive-sections"))
        .stdout(predicate::str::contains("-i"));
}

#[test]
fn a_mistyped_command_exits_two_and_names_the_right_one() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .arg("chek")
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("Did you mean 'privr check'?"));
}

#[test]
fn explain_posture_shows_scoring_and_critical_controls() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["explain", "posture"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "privr Posture Model & Critical Controls",
        ))
        .stdout(predicate::str::contains("How Posture Is Calculated"))
        .stdout(predicate::str::contains(
            "Five Orthogonal Posture Dimensions",
        ))
        .stdout(predicate::str::contains(
            "Compiled Controls For This Platform",
        ));
}

#[test]
fn explain_topic_keywords_show_scoring_model() {
    for topic in ["score", "posture", "critical"] {
        let mut command = Command::cargo_bin("privr").expect("binary");
        command
            .args(["explain", topic])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "privr Posture Model & Critical Controls",
            ));
    }
}

#[test]
fn explain_storage_topic_shows_flash_mechanics_and_sanitization() {
    for topic in ["storage", "trim", "wipe"] {
        let mut command = Command::cargo_bin("privr").expect("binary");
        command
            .args(["explain", topic])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "privr Storage Privacy & Forensic Sanitization Architecture",
            ))
            .stdout(predicate::str::contains("Physical Reality: Flash Storage"))
            .stdout(predicate::str::contains("Hardware TRIM"))
            .stdout(predicate::str::contains("Physical Access and Encryption"))
            .stdout(predicate::str::contains("NIST SP 800-88 Rev. 2"));
    }
}

#[test]
fn explain_residue_topic_shows_forensics_and_hygiene() {
    for topic in ["residue", "clean", "purge", "forensics"] {
        let mut command = Command::cargo_bin("privr").expect("binary");
        command
            .args(["explain", topic])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "privr Disposable Residue & Forensic Sanitization Architecture",
            ))
            .stdout(predicate::str::contains("Forensic Residue"))
            .stdout(predicate::str::contains("Thorough Mode vs Polite Mode"))
            .stdout(predicate::str::contains("Scientific Sanitization"))
            .stdout(predicate::str::contains(
                "AI Agent & Developer Workspace Hygiene",
            ));
    }
}

#[test]
fn privacy_guide_is_local_read_only_and_consistent_in_json() {
    let storage = DoctorStorage::new();
    let guide = storage
        .command()
        .args(["explain", "privacy", "--format", "json"])
        .assert()
        .success();
    let json: serde_json::Value = serde_json::from_slice(&guide.get_output().stdout).unwrap();
    assert_eq!(
        json["platform"],
        privr::model::host::Platform::current().as_str()
    );
    let text = storage
        .command()
        .args(["explain", "privacy"])
        .assert()
        .success();
    let flat = std::str::from_utf8(&text.get_output().stdout)
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for step in json["steps"].as_array().unwrap() {
        assert!(flat.contains(step.as_str().unwrap()));
    }
    assert!(flat.contains("privr clean --quick --preview"));
    assert!(flat.contains(if cfg!(windows) {
        "Diagnostics & feedback"
    } else if cfg!(target_os = "macos") {
        "Share Mac Analytics"
    } else {
        "Ubuntu Insights"
    }));
    assert_eq!(std::fs::read_dir(&storage.0).unwrap().count(), 0);
}

#[test]
fn residue_index_lists_all_compiled_targets_even_on_an_empty_machine() {
    let storage = DoctorStorage::new();
    let mut command = storage.command();
    let text = command.args(["explain", "residue"]).assert().success();
    let text = std::str::from_utf8(&text.get_output().stdout).unwrap();
    let json = storage
        .command()
        .args(["explain", "residue", "--format", "json"])
        .assert()
        .success();
    let index: serde_json::Value = serde_json::from_slice(&json.get_output().stdout).unwrap();
    let targets = privr::catalog::residue::compiled_residue_targets();
    assert_eq!(index["schema"], 1);
    assert_eq!(
        index["platform"],
        privr::model::host::Platform::current().as_str()
    );
    assert_eq!(index["targets"], serde_json::json!(targets));
    for spec in targets {
        let mut rows = text
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(&spec.id));
        assert!(rows.next().unwrap().contains(&spec.title));
        assert!(rows.next().is_none());
    }
    assert_eq!(std::fs::read_dir(&storage.0).unwrap().count(), 0);
}

#[test]
fn firefox_cleanup_matches_preview_and_preserves_profile_data() {
    let fixture = DoctorStorage::new();
    let root = &fixture.0;
    let profile = root
        .join(if cfg!(windows) {
            "Mozilla/Firefox/Profiles"
        } else if cfg!(target_os = "macos") {
            "Library/Caches/Firefox/Profiles"
        } else {
            "mozilla/firefox"
        })
        .join("hidden-canary");
    let cached = profile.join("cache2/entries/cache");
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, b"cache").unwrap();
    let sentinels = [
        profile.join("startupCache/state"),
        profile.join("storage/default/app"),
        profile.join("places.sqlite"),
        profile.join("cookies.sqlite"),
        profile.join("prefs.js"),
        profile.join("logins.json"),
        profile.join("extensions/item"),
        profile.join("key4.db"),
        root.join("Downloads/download"),
        root.join(".var/app/org.mozilla.firefox/cache/mozilla/firefox/other/cache2/entry"),
    ];
    for path in &sentinels {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"keep").unwrap();
    }
    for (flag, expected) in [("--preview", 1), ("--yes", 1), ("--preview", 0)] {
        let output = fixture
            .cleanup_command()
            .args([
                "clean",
                "--target",
                "browser.residue.firefox-cache",
                "--format",
                "json",
                flag,
            ])
            .assert()
            .success();
        let text = std::str::from_utf8(&output.get_output().stdout).unwrap();
        assert!(!text.contains("hidden-canary"));
        let report: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(report["total_files_affected"], expected);
        assert_eq!(cached.exists(), flag == "--preview" && expected == 1);
        for path in &sentinels {
            assert_eq!(std::fs::read(path).unwrap(), b"keep");
        }
    }
}

#[test]
fn inspect_scratch_reports_closed_jobs_without_names_or_changes() {
    let fixture = DoctorStorage::under(env!("CARGO_TARGET_TMPDIR").into());
    // The shared directory check refuses linked ancestors, such as a linked
    // build directory, so name the root by its real path.
    let root = std::fs::canonicalize(&fixture.0)
        .unwrap()
        .join("hidden-canary");
    let receipt = |state: &str| {
        format!(r#"{{"schema":1,"kind":"privr.job-scratch","state":"{state}","resumable":false}}"#)
    };
    for state in ["completed", "active"] {
        let job = root.join(format!("hidden-canary-{state}"));
        std::fs::create_dir_all(&job).unwrap();
        std::fs::write(job.join(".privr-job.json"), receipt(state)).unwrap();
        std::fs::write(job.join("output"), b"12345").unwrap();
    }
    let run = |args: &[&str]| {
        let output = fixture
            .cleanup_command()
            .current_dir(&root)
            .args(["inspect"])
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap()
            + std::str::from_utf8(&output.stderr).unwrap();
        assert!(!text.contains("hidden-canary"), "{text}");
        assert!(!text.contains("privr-cli-doctor"), "{text}");
        (output.status.code(), text)
    };
    let named = root.to_str().unwrap();
    let (code, json) = run(&["scratch", named, "--format", "json"]);
    assert_eq!(code, Some(0), "{json}");
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(json["state"], "measured");
    assert_eq!(json["disposable"]["jobs"], 1);
    assert_eq!(json["disposable"]["files"], 2);
    let bytes = receipt("completed").len() + 5;
    assert_eq!(json["disposable"]["logical_bytes"], bytes);
    // Allocated size depends on the filesystem and is not read on Windows.
    assert_eq!(
        json["disposable"]["reclaimable_bytes"].is_u64(),
        cfg!(unix),
        "{json}"
    );
    assert!(json["disposable"].get("reclaimable_bytes").is_some());
    assert_eq!(
        json["kept"],
        serde_json::json!([{"reason": "active", "entries": 1}])
    );
    let (code, text) = run(&["scratch", named]);
    assert_eq!(code, Some(0));
    assert!(text.contains("owner reports the job is active"), "{text}");
    assert_eq!(
        text.contains("allocated size is not read on this platform"),
        cfg!(windows),
        "{text}"
    );

    let missing = root.join("absent");
    let (code, json) = run(&["scratch", missing.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, Some(0));
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["state"], "missing");
    assert!(json["disposable"].is_null());

    // The root is never guessed, and no other scope accepts one.
    assert_eq!(run(&["scratch"]).0, Some(2));
    assert_eq!(run(&["workspace", named]).0, Some(2));
    for state in ["completed", "active"] {
        let job = root.join(format!("hidden-canary-{state}"));
        assert_eq!(std::fs::read(job.join("output")).unwrap(), b"12345");
    }
}

#[test]
fn inspect_never_counts_history_or_unmarked_workspaces() {
    // Windows TEMP can be under the real user profile, inheriting a Cargo
    // config even when the fixture supplies an isolated CARGO_HOME.
    let fixture = DoctorStorage::under(env!("CARGO_TARGET_TMPDIR").into());
    let root = &fixture.0;
    let inspect = |scope: &str, custom: bool| {
        let mut cmd = fixture.cleanup_command();
        cmd.current_dir(root)
            .env("CARGO_HOME", root.join("cargo-home"))
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .env_remove("HOMEBREW_CACHE");
        if custom {
            cmd.env("CARGO_TARGET_DIR", root.join("other"));
        }
        let output = cmd
            .args(["inspect", scope, "--format", "json"])
            .assert()
            .success();
        let text = std::str::from_utf8(&output.get_output().stdout).unwrap();
        assert!(!text.contains("hidden-canary"));
        assert!(!text.contains("privr-cli-doctor"));
        serde_json::from_str::<serde_json::Value>(text).unwrap()["locations"].clone()
    };
    let profiles = if cfg!(windows) {
        "Mozilla/Firefox/Profiles"
    } else if cfg!(target_os = "macos") {
        "Library/Caches/Firefox/Profiles"
    } else {
        "mozilla/firefox"
    };
    assert_eq!(inspect("firefox", false)[0]["state"], "missing");
    let profile = root.join(profiles).join("hidden-canary");
    std::fs::create_dir_all(profile.join("cache2/entries")).unwrap();
    std::fs::write(profile.join("cache2/entries/a"), b"abc").unwrap();
    for file in [
        "places.sqlite",
        "cookies.sqlite",
        "logins.json",
        "prefs.js",
        "key4.db",
    ] {
        std::fs::write(profile.join(file), b"preserve").unwrap();
    }
    let locations = inspect("firefox", false);
    assert_eq!(locations[0]["bytes"], 3);
    assert_eq!(locations[0]["files"], 1);
    if cfg!(target_os = "linux") {
        assert_eq!(locations[1]["state"], "missing");
        let other =
            root.join(".var/app/org.mozilla.firefox/cache/mozilla/firefox/hidden-canary/cache2");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("different"), b"flatpak").unwrap();
        let results = inspect("firefox", false);
        assert_eq!(results[0]["bytes"], 3);
        assert_eq!(results[1]["bytes"], 7);
        assert_eq!(std::fs::read(other.join("different")).unwrap(), b"flatpak");
    }
    let homebrew = root.join("Library/Caches/Homebrew/downloads");
    std::fs::create_dir_all(&homebrew).unwrap();
    std::fs::write(homebrew.join("cached"), b"download").unwrap();
    let brew = inspect("homebrew", false);
    if cfg!(target_os = "macos") {
        assert_eq!(brew[0]["bytes"], 8);
    } else {
        assert_eq!(brew[0]["state"], "unsupported");
    }
    let target = root.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(root.join("Cargo.toml"), b"never execute").unwrap();
    std::fs::write(target.join("hidden-canary"), b"build").unwrap();
    assert_eq!(inspect("workspace", false)[0]["state"], "unknown");
    let tag = b"Signature: 8a477f597d28d172789f06886806bc55";
    std::fs::write(target.join("CACHEDIR.TAG"), tag).unwrap();
    assert_eq!(inspect("workspace", false)[0]["bytes"], tag.len() + 5);
    #[cfg(unix)]
    {
        std::fs::hard_link(target.join("hidden-canary"), target.join("second-name")).unwrap();
        let linked = inspect("workspace", false);
        assert_eq!(linked[0]["files"], 3);
        assert_eq!(linked[0]["bytes"], tag.len() + 5);
    }
    assert_eq!(inspect("workspace", true)[0]["state"], "configured");
    let global = root.join("cargo-home/config");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    std::fs::write(&global, b"never parse").unwrap();
    assert_eq!(inspect("workspace", false)[0]["state"], "configured");
    std::fs::remove_file(global).unwrap();
    std::fs::create_dir_all(root.join(".cargo")).unwrap();
    std::fs::write(root.join(".cargo/config.toml"), b"never read").unwrap();
    assert_eq!(inspect("workspace", false)[0]["state"], "configured");
    let nested = root.join("child");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("Cargo.toml"), b"never execute").unwrap();
    fixture
        .cleanup_command()
        .current_dir(&nested)
        .env("CARGO_HOME", root.join("cargo-home"))
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .args(["inspect", "workspace", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("configured"));
    assert_eq!(
        std::fs::read(target.join("hidden-canary")).unwrap(),
        b"build"
    );
    assert_eq!(
        std::fs::read(profile.join("places.sqlite")).unwrap(),
        b"preserve"
    );
    fixture
        .cleanup_command()
        .args(["inspect", "firefox"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sign you out"));
}

#[cfg(unix)]
#[test]
fn inspect_refuses_linked_profiles_and_partial_estimates() {
    let fixture = DoctorStorage::new();
    let profiles = fixture.0.join(if cfg!(target_os = "macos") {
        "Library/Caches/Firefox/Profiles"
    } else {
        "mozilla/firefox"
    });
    std::fs::create_dir_all(profiles.join("one/cache2")).unwrap();
    std::fs::write(profiles.join("one/cache2/cached"), b"ok").unwrap();
    std::os::unix::fs::symlink(&fixture.0, profiles.join("two")).unwrap();
    let output = fixture
        .cleanup_command()
        .args(["inspect", "firefox", "--format", "json"])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["locations"][0]["state"], "linked");
    assert!(report["locations"][0]["bytes"].is_null());
}

#[test]
fn tidy_is_read_only_in_pipes_and_excludes_before_review() {
    let fixture = DoctorStorage::new();
    let dir = fixture.0.join(".cargo/registry/cache");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hidden-canary.crate");
    std::fs::write(&file, b"test").unwrap();
    let preview = |args: &[&str]| {
        let output = fixture
            .cleanup_command()
            .args(["tidy", "--files-only"])
            .args(args)
            .write_stdin("yes\n")
            .assert()
            .success();
        let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
        assert!(!text.contains("hidden-canary"));
        assert_eq!(std::fs::read(&file).unwrap(), b"test");
        text
    };
    let text = preview(&[]);
    assert!(text.contains("Preview only") && text.contains("4 B"));
    let json: serde_json::Value = serde_json::from_str(&preview(&["--format", "json"])).unwrap();
    assert_eq!(json["preview"], true);
    assert!(json["review"]["privacy"].is_null());
    assert_eq!(json["review"]["files"][0]["id"], "dev.residue.cargo-cache");
    assert!(!preview(&["--exclude", "dev", "--preview"]).contains("Cargo"));
    assert!(!preview(&["--exclude", "dev.residue.cargo-cache", "--no-input"]).contains("Cargo"));
    fixture
        .cleanup_command()
        .args(["tidy", "--files-only", "--exclude", "made-up"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("Unknown exclusion"));
    fixture
        .cleanup_command()
        .args(["tidy", "--files-only", "--settings-only"])
        .assert()
        .code(2);
    assert!(file.exists());
}

#[test]
fn tidy_yes_approves_only_the_reviewed_selection_and_preview_still_wins() {
    let fixture = DoctorStorage::new();
    let cache = fixture.0.join(".cargo/registry/cache");
    std::fs::create_dir_all(&cache).unwrap();
    let file = cache.join("canary.crate");
    let keep = fixture.0.join(".cargo/credentials.toml");
    std::fs::write(&file, b"test").unwrap();
    std::fs::write(&keep, b"secret").unwrap();
    let cargo = "dev.residue.cargo-cache";
    for args in [
        vec!["--preview", "--yes"],
        vec!["--no-input"],
        vec!["--format", "json"],
    ] {
        fixture
            .cleanup_command()
            .args(["tidy", "--only", cargo])
            .args(args)
            .write_stdin("yes\n")
            .assert()
            .success();
        assert!(file.exists(), "a preview must not delete");
    }
    let output = fixture
        .cleanup_command()
        .args(["tidy", "--only", cargo, "--yes"])
        .write_stdin("")
        .assert()
        .success();
    let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(text.contains("Approved with --yes."), "{text}");
    assert!(
        text.contains("Removed 4 B in 1 file (estimated 4 B)"),
        "{text}"
    );
    assert!(!file.exists() && keep.exists());

    std::fs::write(&file, b"again").unwrap();
    let output = fixture
        .cleanup_command()
        .args(["tidy", "--only", cargo, "-y", "--format", "json"])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["preview"], false);
    assert_eq!(report["result"]["cleanup"], "completed");
    assert_eq!(report["result"]["files_removed"], 1);
    assert!(report["result"]["stopped"].is_null());
    assert!(!file.exists() && keep.exists());

    let output = fixture
        .cleanup_command()
        .args(["tidy", "--only", cargo, "--yes"])
        .assert()
        .success();
    let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(text.contains("Nothing selected"), "{text}");
}

#[test]
fn tidy_only_accepts_exact_quick_ids_and_never_expands_the_selection() {
    let storage = DoctorStorage::new();
    let first = storage.0.join(".cargo/registry/cache/canary.crate");
    let second = storage.0.join(if cfg!(windows) {
        "npm-cache/_cacache/file"
    } else {
        ".npm/_cacache/file"
    });
    for path in [&first, &second] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"test").unwrap();
    }
    let cargo = "dev.residue.cargo-cache";
    let npm = "dev.residue.npm-cache";
    for (extra, count) in [(vec![], 1), (vec!["--only", npm], 2)] {
        let result = storage
            .cleanup_command()
            .args(["tidy", "--only", cargo, "--format", "json"])
            .args(extra)
            .write_stdin("yes\n")
            .assert()
            .success();
        let report: serde_json::Value =
            serde_json::from_slice(&result.get_output().stdout).unwrap();
        assert!(report["review"]["privacy"].is_null());
        let files = report["review"]["files"].as_array().unwrap();
        assert_eq!(files.len(), count);
        assert!(files.iter().any(|row| row["id"] == cargo));
        assert_eq!(files.iter().any(|row| row["id"] == npm), count == 2);
    }
    for id in [
        "dev",
        "dev.residue",
        "windows.browser.edge",
        "windows.security.ncsi-probing",
        "windows.residue.recycle-bin",
        "../path",
        cargo,
    ] {
        storage
            .cleanup_command()
            .args(["tidy", "--only", cargo, "--only", id])
            .write_stdin("yes\n")
            .assert()
            .code(5);
    }
    for flag in [
        vec!["--settings-only"],
        vec!["--files-only"],
        vec!["--exclude", "temp"],
    ] {
        storage
            .cleanup_command()
            .args(["tidy", "--only", cargo])
            .args(flag)
            .assert()
            .code(2);
    }
    assert!(first.exists() && second.exists());
}

#[test]
fn quick_cleanup_preserves_history_credentials_and_unrelated_data() {
    let storage = DoctorStorage::new();
    let root = &storage.0;
    let mut removed = vec![".cargo/registry/cache/probe.crate"];
    let mut protected = vec![".cargo/credentials.toml", "Downloads/keep", "unrelated"];
    if cfg!(windows) {
        removed.extend([
            "Temp/nested/stale.tmp",
            "CrashDumps/app.exe.1.dmp",
            "Microsoft/Windows/WER/ReportArchive/AppCrash_old/Report.wer",
            "npm-cache/_cacache/package",
            "Code/Cache/resource",
        ]);
        protected.extend([
            "Temp/fresh.tmp",
            "Temp/future.tmp",
            "CrashDumps/app.exe.2.dmp",
            "CrashDumps/notes.txt",
            "Microsoft/Windows/WER/ReportArchive/AppCrash_new/Report.wer",
            "Microsoft/Windows/WER/ReportArchive/AppCrash_new/attached.log",
            "npm-cache/_logs/log",
            "Code/Service Worker/CacheStorage/offline",
            "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
        ]);
    } else {
        removed.push(".npm/_cacache/package");
        protected.extend([
            ".npm/_logs/log",
            "powershell/PSReadLine/ConsoleHost_history.txt",
            "recently-used.xbel",
        ]);
    }
    for relative in removed.iter().chain(&protected) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"private-canary").unwrap();
    }
    if cfg!(windows) {
        let now = std::time::SystemTime::now();
        let week = std::time::Duration::from_hours(7 * 24);
        for (path, time) in [
            ("Temp/nested/stale.tmp", now - week),
            ("CrashDumps/app.exe.1.dmp", now - week),
            ("CrashDumps/notes.txt", now - week),
            (
                "Microsoft/Windows/WER/ReportArchive/AppCrash_old/Report.wer",
                now - week,
            ),
            // An old file attached to a new report belongs to the new report.
            (
                "Microsoft/Windows/WER/ReportArchive/AppCrash_new/attached.log",
                now - week,
            ),
            ("Temp/future.tmp", now + week),
        ] {
            std::fs::File::options()
                .write(true)
                .open(root.join(path))
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
    }
    for phase in ["preview", "clean", "repeat"] {
        let mut cmd = storage.command();
        for var in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
        ] {
            cmd.env(var, root);
        }
        cmd.env("TEMP", root.join("Downloads"))
            .env("TMP", root.join("Downloads"))
            .args(["clean", "--quick", "--yes", "--format", "json"]);
        if phase == "preview" {
            cmd.arg("--preview");
        }
        let output = cmd
            .assert()
            .success()
            .stdout(predicate::str::contains("private-canary").not());
        let report: serde_json::Value =
            serde_json::from_slice(&output.get_output().stdout).unwrap();
        assert_eq!(
            report["total_files_affected"],
            if phase == "repeat" { 0 } else { removed.len() },
            "{report}"
        );
        for item in report["items"].as_array().unwrap() {
            assert!(matches!(
                item["category"].as_str().unwrap(),
                "browser_cache"
                    | "app_cache"
                    | "shader_cache"
                    | "thumbnail_cache"
                    | "package_cache"
                    | "temporary_files"
                    | "crash_dumps"
            ));
        }
        for file in &protected {
            assert_eq!(
                std::fs::read(root.join(file)).unwrap(),
                b"private-canary",
                "{file}"
            );
        }
        for file in &removed {
            assert_eq!(root.join(file).exists(), phase == "preview", "{file}");
        }
        if cfg!(windows) {
            let report = root.join("Microsoft/Windows/WER/ReportArchive/AppCrash_old");
            assert_eq!(report.exists(), phase == "preview", "the emptied report");
        }
    }
}

#[cfg(windows)]
#[test]
fn temp_cleanup_keeps_directories_and_rechecks_age_after_preview() {
    let storage = DoctorStorage::new();
    let temp = storage.0.join("Temp");
    let empty = temp.join("install/staging");
    let nested = temp.join("nested");
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::create_dir_all(&nested).unwrap();
    let active = temp.join("active.tmp");
    let stale = nested.join("old.tmp");
    let protected = nested.join("keep.tmp");
    let old = std::time::SystemTime::now() - std::time::Duration::from_hours(8 * 24);
    for file in [&active, &stale, &protected] {
        std::fs::File::create(file)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let original = std::fs::metadata(&protected).unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&protected, readonly).unwrap();
    let run = |flag: &str| {
        let result = storage
            .cleanup_command()
            .args([
                "clean",
                "--target",
                "windows.residue.temp",
                "--format",
                "json",
                flag,
            ])
            .assert()
            .success();
        let report: serde_json::Value =
            serde_json::from_slice(&result.get_output().stdout).unwrap();
        report["total_files_affected"].as_u64().unwrap()
    };
    assert_eq!(run("--preview"), 2);
    std::fs::write(&active, b"in use").unwrap();
    assert_eq!(run("--yes"), 1);
    assert!(
        empty.is_dir(),
        "an empty staging directory is not a stale file"
    );
    assert!(
        nested.is_dir(),
        "deleting a file must not remove its directory"
    );
    assert!(!stale.exists());
    assert_eq!(std::fs::read(&active).unwrap(), b"in use");
    assert_eq!(run("--preview"), 0);
    assert_eq!(run("--yes"), 0);
    assert!(empty.is_dir() && nested.is_dir());
    assert!(
        std::fs::metadata(&protected)
            .unwrap()
            .permissions()
            .readonly()
    );
    std::fs::set_permissions(&protected, original).unwrap();
}

#[test]
fn short_cleanup_has_the_same_totals_and_keeps_destructive_warnings() {
    let storage = DoctorStorage::new();
    let dir = storage.0.join(".cargo/registry/cache");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hidden-canary.crate");
    std::fs::write(&path, b"test").unwrap();
    let preview = |flags: &[&str]| {
        let result = storage
            .cleanup_command()
            .args(["clean", "--preview"])
            .args(flags)
            .assert()
            .success()
            .stderr(predicate::str::is_empty());
        String::from_utf8(result.get_output().stdout.clone()).unwrap()
    };
    let brief = preview(&["--quick"]);
    let full = preview(&["--quick", "--details"]);
    assert!(brief.lines().count() < full.lines().count());
    assert!(brief.contains("4 B") && full.contains("4 B"));
    assert!(brief.contains("Cargo") && !brief.contains("dev.residue.cargo-cache"));
    assert!(full.contains("dev.residue.cargo-cache"));
    assert!(brief.contains("Deletion is permanent") && brief.contains("downloading"));
    assert!(!brief.contains("hidden-canary") && !brief.contains("administrator"));
    assert!(path.exists());
    let other = preview(&[]);
    assert!(other.contains("History and recent activity will be removed"));
    if cfg!(windows) {
        assert!(other.contains("Windows.old") && other.contains("Recycle Bin"));
    }
}

#[test]
fn unknown_section_shorthand_and_conflicting_scope_fail_closed() {
    for args in [
        vec!["check", "missing-section"],
        vec!["check", "clipboard", "--section", "shell"],
        vec![
            "check",
            "clipboard",
            "--control",
            "windows.clipboard.history",
        ],
    ] {
        Command::cargo_bin("privr")
            .unwrap()
            .args(args)
            .assert()
            .code(2)
            .stdout(predicate::str::is_empty());
    }
}

#[test]
fn quick_scope_cannot_be_broadened_and_target_alias_is_exact() {
    for option in ["--category=all", "--trim", "--elevate"] {
        Command::cargo_bin("privr")
            .unwrap()
            .args(["clean", "--quick", "--preview", option])
            .assert()
            .code(2);
    }
    let storage = DoctorStorage::new();
    let output = storage
        .command()
        .env("HOME", &storage.0)
        .env("USERPROFILE", &storage.0)
        .args([
            "clean",
            "--quick",
            "--target",
            "dev.residue.cargo-cache",
            "--preview",
            "--format",
            "json",
        ])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["items"].as_array().unwrap().len(), 1);
    assert_eq!(report["items"][0]["id"], "dev.residue.cargo-cache");
}

#[test]
fn explain_help_lists_topics_and_cleanup_targets() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["explain", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("residue"))
        .stdout(predicate::str::contains("storage"))
        .stdout(predicate::str::contains("shell"))
        .stdout(predicate::str::contains("windows.residue.temp"));
}

#[test]
fn explain_residue_target_and_near_miss_work_while_check_rejects_residue_ids() {
    let target_id = if cfg!(windows) {
        "windows.residue.temp"
    } else if cfg!(target_os = "macos") {
        "browser.residue.safari-cache"
    } else {
        "linux.residue.thumbnails"
    };

    let mut explain_cmd = Command::cargo_bin("privr").expect("binary");
    explain_cmd
        .args(["explain", target_id])
        .assert()
        .success()
        .stdout(predicate::str::contains(target_id))
        .stdout(predicate::str::contains("cleanup target"))
        .stdout(predicate::str::contains("What it cleans"))
        .stdout(predicate::str::contains("What it costs"))
        .stdout(predicate::str::contains("irreversible"))
        .stdout(predicate::str::contains(format!(
            "privr clean --preview --control {target_id}"
        )));

    let near_miss = &target_id[..target_id.len() - 2];
    let mut miss_cmd = Command::cargo_bin("privr").expect("binary");
    miss_cmd
        .args(["explain", near_miss])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(target_id))
        .stderr(predicate::str::contains("privr explain residue"));

    // False-pass / boundary guard: posture commands must reject residue IDs
    // with exit 2 and never suggest residue target IDs.
    let mut check_cmd = Command::cargo_bin("privr").expect("binary");
    let check_assert = check_cmd
        .args(["check", "--control", target_id])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("no control matching"));
    let stderr = String::from_utf8_lossy(&check_assert.get_output().stderr);
    let suggestion_block = stderr.split("Did you mean:").nth(1).unwrap_or("");
    assert!(
        !suggestion_block.contains(target_id),
        "check must not suggest residue target {target_id}: {stderr}"
    );
    assert!(
        !suggestion_block.contains(".residue."),
        "check must not suggest any residue target: {stderr}"
    );
}

#[test]
fn explain_known_control_shows_evidence_and_rationale() {
    let control_id = if cfg!(windows) {
        "windows.advertising.id"
    } else if cfg!(target_os = "macos") {
        "macos.analytics.share-mac"
    } else {
        "debian.popularity-contest.participation"
    };
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["explain", control_id])
        .assert()
        .success()
        .stdout(predicate::str::contains("Why it matters"))
        .stdout(predicate::str::contains("Evidence"));
}

#[test]
fn explain_shell_topic_shows_history_architecture() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["explain", "shell"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "privr Shell Command History Privacy Architecture",
        ))
        .stdout(predicate::str::contains(
            "1. Physical Retention: How Shells Record Commands",
        ))
        .stdout(predicate::str::contains(
            "3. Recommended Posture: Session-Only Command History",
        ));
}

#[test]
fn clean_preview_defaults_to_dry_run_and_shows_plan() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--preview"])
        .assert()
        .success()
        .stdout(predicate::str::contains("privr clean (preview"))
        .stdout(predicate::str::contains("Plan:"));
}

#[test]
fn clean_dry_run_alias_works() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("privr clean (preview"))
        .stdout(predicate::str::contains("Plan:"));
}

#[test]
fn clean_category_filter_scopes_selection() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--preview", "--category", "ai"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Claude desktop"))
        .stdout(predicate::str::contains(" in 2 targets ("));
}

#[test]
fn clean_help_shows_examples_and_categories() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Categories:"))
        .stdout(predicate::str::contains("Examples:"))
        .stdout(predicate::str::contains("privr clean --category"))
        .stdout(predicate::str::contains("privr clean -c caches"))
        .stdout(predicate::str::contains("privr explain residue"))
        .stdout(predicate::str::contains("privr clean --quick"))
        .stdout(predicate::str::contains("Google Chrome web cache").not())
        .stdout(
            predicate::str::is_match(r"Google\s+Chrome")
                .unwrap()
                .count(1),
        )
        .stdout(
            predicate::str::is_match(r"Mozilla\s+Firefox")
                .unwrap()
                .count(1),
        );
}

#[test]
fn purge_alias_still_works() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["purge", "--preview"])
        .assert()
        .success()
        .stdout(predicate::str::contains("privr clean (preview"));
}

#[test]
fn purge_preview_json_is_valid() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    let assert = command
        .args(["clean", "--preview", "--format", "json"])
        .assert()
        .success();

    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    let parsed: serde_json::Value = serde_json::from_str(&output).expect("valid json report");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["mode"], "aggressive");
    assert_eq!(parsed["dry_run"], true);
    assert!(parsed["items"].is_array());

    let mut polite_cmd = storage.cleanup_command();
    let polite_assert = polite_cmd
        .args(["clean", "--preview", "--polite", "--format", "json"])
        .assert()
        .success();
    let polite_output =
        String::from_utf8(polite_assert.get_output().stdout.clone()).expect("utf-8");
    let polite_parsed: serde_json::Value =
        serde_json::from_str(&polite_output).expect("valid polite json report");
    assert_eq!(polite_parsed["schema"], 1);
    assert_eq!(polite_parsed["mode"], "polite");
    assert_eq!(polite_parsed["dry_run"], true);
}

#[test]
fn purge_polite_retains_thumbnail_cache() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--preview", "--polite"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("(?i)kept by --polite:[^.]*thumbnail").unwrap());
}

#[test]
fn purge_with_control_filter_scopes_selection() {
    let ctrl_id = if cfg!(windows) {
        "windows.residue.temp"
    } else if cfg!(target_os = "linux") {
        "linux.residue.mesa-shader"
    } else {
        "browser.residue.safari-cache"
    };
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--preview", "--control", ctrl_id])
        .assert()
        .success()
        .stdout(predicate::str::contains(" in 1 target ("));
}

#[test]
fn clean_preview_with_trim_shows_hardware_maintenance() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    command
        .args(["clean", "--preview", "--trim"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Hardware Storage Maintenance"));
}

#[test]
fn clean_preview_with_trim_json_contains_trim_status() {
    let storage = DoctorStorage::new();
    let mut command = storage.cleanup_command();
    let assert = command
        .args(["clean", "--preview", "--trim", "--format", "json"])
        .assert()
        .success();

    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    let parsed: serde_json::Value = serde_json::from_str(&output).expect("valid json report");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["dry_run"], true);
    assert!(parsed["trim"].is_object());
    assert!(parsed["trim"]["volume"].is_string());
    assert!(parsed["trim"]["media_type"].is_string());
}

#[test]
fn history_purge_with_yes_executes_safely() {
    let inherited = DoctorStorage::new();
    let isolated = DoctorStorage::new();
    let record = br#"{"schema":1,"transaction_id":"apply-test","timestamp":"1.000","platform":"linux","profile":"baseline","operations":[]}"#;
    let seed = |storage: &DoctorStorage| {
        let root = storage.0.join("privr/state/transactions");
        std::fs::create_dir_all(&root).expect("create fixture journal root");
        let path = root.join("apply-test.json");
        std::fs::write(&path, record).expect("seed fixture journal");
        path
    };
    let sentinel = seed(&inherited);
    let selected = seed(&isolated);
    // Simulate inherited user storage using a second disposable root. Override
    // only this child, never the process-wide environment of parallel tests.
    let mut command = inherited.command();
    isolated.isolate(&mut command);
    command
        .args(["history", "--purge", "-y"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Purged 1 transaction history record(s).",
        ));
    assert!(!selected.exists(), "the isolated record must be purged");
    assert_eq!(std::fs::read(sentinel).expect("preserved sentinel"), record);
}

#[test]
fn check_compare_identifies_regression_and_outputs_provenance() {
    let mut check_cmd = Command::cargo_bin("privr").expect("binary");
    let assert = check_cmd.args(["check", "--format", "json"]).assert();

    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    let temp_file =
        std::env::temp_dir().join(format!("privr-prior-test-{}.json", std::process::id()));
    std::fs::write(&temp_file, output).expect("write temp report");

    let mut compare_cmd = Command::cargo_bin("privr").expect("binary");
    let result = compare_cmd
        .args(["check", "--compare", temp_file.to_str().expect("str")])
        .assert();

    let _ = std::fs::remove_file(&temp_file);

    result
        .stdout(predicate::str::contains(
            "privr check (post-update comparison)",
        ))
        .stdout(predicate::str::contains("Observation Provenance"))
        .stdout(predicate::str::contains("Prior check:"))
        .stdout(predicate::str::contains("Current check:"))
        .stdout(predicate::str::contains("Summary:"));
}

#[test]
fn check_compare_format_json_emits_structured_comparison() {
    let mut check_cmd = Command::cargo_bin("privr").expect("binary");
    let assert = check_cmd.args(["check", "--format", "json"]).assert();

    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    let temp_file =
        std::env::temp_dir().join(format!("privr-prior-json-test-{}.json", std::process::id()));
    std::fs::write(&temp_file, output).expect("write temp report");

    let mut compare_cmd = Command::cargo_bin("privr").expect("binary");
    let assert_cmp = compare_cmd
        .args([
            "check",
            "--compare",
            temp_file.to_str().expect("str"),
            "--format",
            "json",
        ])
        .assert();

    let _ = std::fs::remove_file(&temp_file);

    let cmp_output = String::from_utf8(assert_cmp.get_output().stdout.clone()).expect("utf-8");
    let parsed: serde_json::Value =
        serde_json::from_str(&cmp_output).expect("valid comparison json");
    assert_eq!(parsed["schema"], 3);
    assert!(parsed["status"].is_string());
    assert!(parsed["statement"].is_string());
    assert!(parsed["next"].is_string());
    assert!(parsed["prior"].is_object());
    assert!(parsed["current"].is_object());
    assert!(parsed["regressions"].is_array());
    assert!(parsed["remediations"].is_array());
    assert!(parsed["newly_applicable"].is_array());
}

#[test]
fn check_with_valid_custom_toml_policy_evaluates_overrides_and_exceptions() {
    let toml = r#"
schema = 1
extends = "builtin:baseline@0.1"

[controls."windows.advertising.id"]
mode = "ignore"

[[exceptions]]
control = "windows.security.wpad"
accepted = "enabled"
reason = "Intranet proxy routing required"
expires = "2029-01-01"
"#;
    let temp_file = std::env::temp_dir().join(format!(
        "privr-custom-policy-test-{}.toml",
        std::process::id()
    ));
    std::fs::write(&temp_file, toml).expect("write custom policy");

    let mut cmd = Command::cargo_bin("privr").expect("binary");
    let assert = cmd
        .args([
            "check",
            "--policy",
            temp_file.to_str().expect("str"),
            "--all",
        ])
        .assert();

    let _ = std::fs::remove_file(&temp_file);

    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    assert!(output.contains("custom (extends baseline)"));
}

#[test]
fn rollback_help_shows_section_filter() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["rollback", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--section"))
        .stdout(predicate::str::contains("-s"));
}

#[test]
fn apply_help_shows_accept_risk_and_force() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["apply", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--accept-risk"))
        .stdout(predicate::str::contains("--force"));
}

#[test]
fn clean_help_shows_accept_risk() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["clean", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--accept-risk"));
}

#[test]
fn rollback_refuses_cross_platform_transaction() {
    let storage = DoctorStorage::new();
    let tx_dir = storage.0.join("privr").join("state").join("transactions");
    std::fs::create_dir_all(&tx_dir).expect("create tx dir");
    let foreign_platform = if cfg!(windows) { "linux" } else { "windows" };
    let tx = privr::journal::TransactionJournal {
        schema: privr::journal::JOURNAL_SCHEMA,
        cleanup: None,
        transaction_id: "tx-foreign-99".to_owned(),
        timestamp: "2026-11-03T01:00:00Z".to_owned(),
        platform: foreign_platform.to_owned(),
        profile: "baseline".to_owned(),
        operations: vec![privr::journal::OperationJournal {
            control_id: "fake.control".to_owned(),
            target_key: "fake.key".to_owned(),
            preimage: None,
            postimage: privr::model::evidence::RawValue::new(
                privr::model::evidence::ValueKind::U32,
                vec![0, 0, 0, 0],
            ),
            verified: true,
            created: None,
        }],
    };
    let content = serde_json::to_string_pretty(&tx).expect("serialize foreign tx");
    std::fs::write(tx_dir.join("tx-foreign-99.json"), content).expect("write foreign tx");

    let mut cmd = storage.command();
    cmd.args(["rollback", "tx-foreign-99", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("was recorded on"))
        .stderr(predicate::str::contains("and cannot be rolled back on"));
}

#[test]
fn simulate_cli_with_custom_policy() {
    let toml = r#"
schema = 1
extends = "builtin:baseline@0.1"

[controls."windows.advertising.id"]
mode = "ignore"
"#;
    let temp_file =
        std::env::temp_dir().join(format!("privr-sim-policy-test-{}.toml", std::process::id()));
    std::fs::write(&temp_file, toml).expect("write policy");

    let mut cmd = Command::cargo_bin("privr").expect("binary");
    let assert = cmd
        .args(["simulate", "--policy", temp_file.to_str().expect("path")])
        .assert()
        .success();

    let _ = std::fs::remove_file(&temp_file);
    let output = String::from_utf8(assert.get_output().stdout.clone()).expect("utf-8");
    assert!(output.contains("custom (extends baseline)"));
}

#[test]
fn console_history_cleanup_uses_the_documented_platform_root() {
    let storage = DoctorStorage::new();
    let root = if cfg!(windows) {
        storage.0.join("Microsoft/Windows/PowerShell/PSReadLine")
    } else {
        storage.0.join("powershell/PSReadLine")
    };
    std::fs::create_dir_all(&root).expect("fixture history directory");
    let history = root.join("ConsoleHost_history.txt");
    std::fs::write(&history, "fixture command recall").expect("seed history");
    let id = if cfg!(windows) {
        "windows.residue.powershell-history"
    } else if cfg!(target_os = "macos") {
        "macos.residue.powershell-history"
    } else {
        "linux.residue.powershell-history"
    };
    for preview in [true, false] {
        let mut command = storage.command();
        command
            .env("HOME", &storage.0)
            .env("USERPROFILE", &storage.0)
            .env("APPDATA", &storage.0)
            .env("XDG_CACHE_HOME", &storage.0)
            .env("XDG_CONFIG_HOME", &storage.0)
            .env("TEMP", &storage.0)
            .env("TMP", &storage.0)
            .args(["clean", "--control", id, "--yes", "--format", "json"]);
        if preview {
            command.arg("--preview");
        }
        let output = command.assert().success();
        let report: serde_json::Value =
            serde_json::from_slice(&output.get_output().stdout).expect("JSON");
        assert_eq!(report["total_files_affected"], 1);
        assert_eq!(report["dry_run"], preview);
        assert_eq!(history.exists(), preview);
        assert!(
            report["items"][0]["trade_off"]
                .as_str()
                .expect("tradeoff")
                .contains("Close PowerShell first")
        );
    }
}

#[test]
fn legacy_cleanup_history_is_unknown_and_never_a_reversible_transaction() {
    let storage = DoctorStorage::new();
    let root = storage.0.join("privr/state/transactions");
    std::fs::create_dir_all(&root).expect("isolated journal root");
    let record = br#"{"schema":1,"transaction_id":"clean-legacy","timestamp":"1.000","platform":"linux","profile":"clean:aggressive","operations":[]}"#;
    let path = root.join("clean-legacy.json");
    std::fs::write(&path, record).expect("legacy fixture");
    storage
        .command()
        .arg("history")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "legacy record: completion and removal totals unknown",
        ))
        .stdout(predicate::str::contains("To reverse the most recent changes").not());
    storage
        .command()
        .args(["rollback", "--yes"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("1 cleanup record;"))
        .stderr(predicate::str::contains("no reversible transactions"));
    assert_eq!(
        std::fs::read(path).expect("legacy journal preserved"),
        record
    );
}

#[test]
fn no_input_flag_is_accepted_globally() {
    let mut command = Command::cargo_bin("privr").expect("binary");
    command
        .args(["check", "--no-input"])
        .assert()
        .code(predicate::in_iter([0, 1, 3]));

    let mut apply_cmd = Command::cargo_bin("privr").expect("binary");
    apply_cmd
        .args(["apply", "--no-input"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no terminal for approval"));

    let storage = DoctorStorage::new();
    storage
        .command()
        .args(["rollback", "tx-test-id", "--no-input"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no terminal for approval"));

    let storage_clean = DoctorStorage::new();
    storage_clean
        .cleanup_command()
        .args(["clean", "--no-input"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "privr: no terminal for approval; review with privr clean --preview, then run privr clean --yes",
        ));

    storage_clean
        .cleanup_command()
        .args(["clean", "--no-input", "--format", "json"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "privr: no terminal for approval; review with privr clean --preview, then run privr clean --yes",
        ));

    storage_clean
        .cleanup_command()
        .args(["clean", "--no-input", "--preview"])
        .assert()
        .success()
        .stdout(predicate::str::contains("privr clean (preview"));

    storage_clean
        .cleanup_command()
        .args(["clean", "--no-input", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("privr clean (preview"));

    let tx_dir = storage_clean.0.join("privr/state/transactions");
    assert!(
        !tx_dir.exists()
            || std::fs::read_dir(&tx_dir)
                .expect("read tx dir")
                .next()
                .is_none(),
        "failed clean --no-input must not write a transaction journal"
    );

    let storage_history = DoctorStorage::new();
    storage_history
        .command()
        .args(["history", "--purge", "--no-input"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no terminal for approval"));
}

#[test]
fn inspect_flatpak_emits_schema_one_inventory_without_running_flatpak() {
    let storage = DoctorStorage::new();
    let app_cache = storage.0.join(".var/app/org.example.Demo/cache");
    std::fs::create_dir_all(&app_cache).expect("create flatpak cache");
    std::fs::write(app_cache.join("item.bin"), b"1234567890").expect("write cache");

    let output = storage
        .cleanup_command()
        .args(["inspect", "flatpak", "--format", "json"])
        .output()
        .expect("run inspect flatpak");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid inventory json");
    assert_eq!(json["schema"], 1);
    assert!(
        json["guidance"]
            .as_str()
            .is_some_and(|g| g.contains("No flatpak command was run"))
    );
    let locations = json["locations"].as_array().expect("locations array");
    assert!(!locations.is_empty());
    #[cfg(target_os = "linux")]
    {
        let app_caches = locations
            .iter()
            .find(|l| l["title"] == "Flatpak app caches")
            .expect("Flatpak app caches entry");
        assert_eq!(app_caches["state"], "measured");
        assert_eq!(app_caches["files"], 1);
        assert_eq!(app_caches["bytes"], 10);
    }
}

fn sha256_file(path: &std::path::Path) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Sha256::digest(&bytes).into()
}

#[test]
fn browser_cache_cleanup_preserves_planted_history_cookies_site_data_and_logins_byte_identical() {
    let fixture = DoctorStorage::new();
    let root = &fixture.0;

    // Disposable Firefox profile: cache2 + planted negative controls (history, cookies,
    // logins, keys, site storage, bookmarks, preferences, extensions, downloads, 2nd profile).
    let ff_profile = root
        .join(if cfg!(windows) {
            "Mozilla/Firefox/Profiles"
        } else if cfg!(target_os = "macos") {
            "Library/Caches/Firefox/Profiles"
        } else {
            "mozilla/firefox"
        })
        .join("canary-ff-profile");
    let ff_cache = ff_profile.join("cache2/entries/http_cached_asset");

    // Disposable Chrome profile: Cache/Code Cache/GPUCache + planted negative controls
    // (History, Visited Links, Cookies, Network/Cookies, Local Storage, IndexedDB, Sessions,
    // Login Data, Web Data, Bookmarks, Preferences, Extensions, untouched Profile 2).
    let chrome_cache_root = root.join(if cfg!(windows) {
        "Google/Chrome/User Data"
    } else if cfg!(target_os = "macos") {
        "Library/Caches/Google/Chrome"
    } else {
        "google-chrome"
    });
    let chrome_data_root = root.join(if cfg!(windows) {
        "Google/Chrome/User Data"
    } else if cfg!(target_os = "macos") {
        "Library/Application Support/Google/Chrome"
    } else {
        "google-chrome"
    });
    let chrome_cache_files = [
        chrome_cache_root.join("Default/Cache/f_0001"),
        chrome_cache_root.join("Default/Code Cache/js/chunk.bin"),
        chrome_cache_root.join("Default/GPUCache/data_0"),
        chrome_cache_root.join("ShaderCache/shader.bin"),
    ];

    let mut cache_files = vec![ff_cache];
    cache_files.extend(chrome_cache_files);
    for (idx, path) in cache_files.iter().enumerate() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("disposable-cache-payload-{idx}")).unwrap();
    }

    let protected_sentinels = [
        // Firefox history, bookmarks, cookies, site storage, logins, keys, prefs, extensions
        ff_profile.join("places.sqlite"),
        ff_profile.join("cookies.sqlite"),
        ff_profile.join("storage/default/https+++example.test/idb/data.sqlite"),
        ff_profile.join("storage/default/https+++example.test/ls/data.sqlite"),
        ff_profile.join("logins.json"),
        ff_profile.join("key4.db"),
        ff_profile.join("prefs.js"),
        ff_profile.join("extensions/addon.xpi"),
        ff_profile.join("startupCache/state.bin"),
        // Chrome history, cookies, sessions, localStorage, IndexedDB, Service Worker, logins, bookmarks
        chrome_data_root.join("Default/History"),
        chrome_data_root.join("Default/History-journal"),
        chrome_data_root.join("Default/Visited Links"),
        chrome_data_root.join("Default/Cookies"),
        chrome_data_root.join("Default/Network/Cookies"),
        chrome_data_root.join("Default/Local Storage/leveldb/000003.ldb"),
        chrome_data_root
            .join("Default/IndexedDB/https_example.test_0.indexeddb.leveldb/000003.ldb"),
        chrome_data_root.join("Default/Session Storage/000003.log"),
        chrome_data_root.join("Default/Sessions/Session_1001"),
        chrome_data_root.join("Default/Service Worker/CacheStorage/app.bin"),
        chrome_data_root.join("Default/Login Data"),
        chrome_data_root.join("Default/Login Data For Account"),
        chrome_data_root.join("Default/Web Data"),
        chrome_data_root.join("Default/Bookmarks"),
        chrome_data_root.join("Default/Preferences"),
        chrome_data_root.join("Default/Secure Preferences"),
        chrome_data_root.join("Default/Extensions/ext-id/manifest.json"),
        // Second profile protected data + Safari paths + user download sentinel
        chrome_data_root.join("Profile 2/History"),
        chrome_data_root.join("Profile 2/Cookies"),
        chrome_data_root.join("Profile 2/Bookmarks"),
        root.join("Library/Safari/History.db"),
        root.join("Library/Safari/Bookmarks.plist"),
        root.join("Library/Cookies/Cookies.binarycookies"),
        root.join("Downloads/downloaded-report.pdf"),
    ];

    let mut expected_hashes = Vec::with_capacity(protected_sentinels.len());
    for (idx, path) in protected_sentinels.iter().enumerate() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            format!("protected-sentinel-{idx}-must-remain-byte-identical"),
        )
        .unwrap();
        expected_hashes.push((path.clone(), sha256_file(path)));
    }

    let assert_all_sentinels_byte_identical = |stage: &str| {
        for (path, expected) in &expected_hashes {
            assert!(
                path.exists(),
                "stage '{stage}': protected sentinel deleted: {}",
                path.display()
            );
            assert_eq!(
                sha256_file(path),
                *expected,
                "stage '{stage}': protected sentinel modified: {}",
                path.display()
            );
        }
    };

    // 1. Safe cache-only preview (-c browser-cache) reports only caches, zero profile canaries.
    let preview_out = fixture
        .cleanup_command()
        .args([
            "clean",
            "--preview",
            "-c",
            "browser-cache",
            "--format",
            "json",
        ])
        .assert()
        .success();
    let preview_text = std::str::from_utf8(&preview_out.get_output().stdout).unwrap();
    assert!(!preview_text.contains("canary-ff-profile"));
    let preview_json: serde_json::Value = serde_json::from_str(preview_text).unwrap();
    assert_eq!(preview_json["total_files_affected"], cache_files.len());
    for item in preview_json["items"].as_array().unwrap() {
        assert_eq!(item["category"], "browser_cache");
        assert_eq!(item["risk"], "safe_cache");
        assert!(item.get("native_handoff").is_none());
    }
    assert_all_sentinels_byte_identical("cache-preview");

    // 2. Safe cache-only cleanup (-c browser-cache --yes) deletes ONLY disposable caches
    //    and leaves every history, cookie, session, localStorage, IndexedDB, login, bookmark,
    //    extension, and download file byte-identical.
    let clean_out = fixture
        .cleanup_command()
        .args(["clean", "-c", "browser-cache", "--yes", "--format", "json"])
        .assert()
        .success();
    let clean_text = std::str::from_utf8(&clean_out.get_output().stdout).unwrap();
    assert!(!clean_text.contains("canary-ff-profile"));
    let clean_json: serde_json::Value = serde_json::from_str(clean_text).unwrap();
    assert_eq!(clean_json["status"], "completed");
    assert_eq!(clean_json["total_files_affected"], cache_files.len());
    for path in &cache_files {
        assert!(
            !path.exists(),
            "cache file should be removed: {}",
            path.display()
        );
    }
    assert_all_sentinels_byte_identical("after-cache-clean");

    // 3. Repeat cache preview finds zero remaining files.
    let repeat_out = fixture
        .cleanup_command()
        .args([
            "clean",
            "--preview",
            "-c",
            "browser-cache",
            "--format",
            "json",
        ])
        .assert()
        .success();
    let repeat_json: serde_json::Value =
        serde_json::from_slice(&repeat_out.get_output().stdout).unwrap();
    assert_eq!(repeat_json["total_files_affected"], 0);

    // 4. Explicit browser-history and browser-site-data previews work read-only without --accept-risk,
    //    expose risk labels, sync warnings, and native handoff instructions, and touch nothing.
    for (category, expected_risk) in [
        ("browser-history", "browser_history_sync_risk"),
        ("browser-site-data", "site_data_sign_out_risk"),
    ] {
        let out = fixture
            .cleanup_command()
            .args(["clean", "--preview", "-c", category, "--format", "json"])
            .assert()
            .success();
        let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(json["total_files_affected"], 0);
        let items = json["items"].as_array().unwrap();
        assert!(!items.is_empty(), "{category} preview must list targets");
        for item in items {
            assert_eq!(item["risk"], expected_risk);
            assert!(item["sync_warning"].as_str().is_some());
            assert!(item["native_handoff"].as_str().is_some());
            assert!(item["skipped_reason"].as_str().is_some());
        }
    }
    assert_all_sentinels_byte_identical("after-history-and-site-data-preview");

    // 5. Non-preview execution of browser-history or browser-site-data WITHOUT --accept-risk fails closed (exit 2).
    for category in ["browser-history", "browser-site-data"] {
        fixture
            .cleanup_command()
            .args(["clean", "-c", category, "--yes"])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--accept-risk"));
    }
    assert_all_sentinels_byte_identical("after-refused-missing-accept-risk");

    // 6. Non-preview execution WITH --accept-risk refuses direct browser DB/store edits,
    //    exits 5 with status=handoff_required (never claiming success), and preserves all sentinels.
    for (target, expected_risk) in [
        ("browser.history.firefox", "browser_history_sync_risk"),
        ("browser.site-data.firefox", "site_data_sign_out_risk"),
        ("browser.history.chrome", "browser_history_sync_risk"),
        ("browser.site-data.chrome", "site_data_sign_out_risk"),
    ] {
        let out = fixture
            .cleanup_command()
            .args([
                "clean",
                "--target",
                target,
                "--yes",
                "--accept-risk",
                target,
                "--format",
                "json",
            ])
            .assert()
            .code(5);
        let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(json["status"], "handoff_required");
        assert_eq!(json["total_files_affected"], 0);
        assert_eq!(json["not_run_native_handoff"], serde_json::json!([target]));
        assert_eq!(json["items"][0]["risk"], expected_risk);
        assert!(json["items"][0]["sync_warning"].as_str().is_some());
        assert!(json["items"][0]["native_handoff"].as_str().is_some());
    }
    assert_all_sentinels_byte_identical("after-handoff-execution");
}

#[test]
fn browser_history_and_site_data_never_enter_default_quick_or_tidy_selection() {
    let fixture = DoctorStorage::new();
    for args in [
        vec!["clean", "--preview", "--format", "json"],
        vec!["clean", "--quick", "--preview", "--format", "json"],
        vec!["clean", "-c", "browser", "--preview", "--format", "json"],
        vec!["clean", "-c", "all", "--preview", "--format", "json"],
    ] {
        let out = fixture.cleanup_command().args(&args).assert().success();
        let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        for item in json["items"].as_array().unwrap() {
            let category = item["category"].as_str().unwrap();
            assert_ne!(
                category, "browser_history",
                "args={args:?} selected history"
            );
            assert_ne!(
                category, "browser_site_data",
                "args={args:?} selected site data"
            );
        }
    }

    let tidy_out = fixture
        .cleanup_command()
        .args(["tidy", "--preview", "--files-only", "--format", "json"])
        .assert()
        .success();
    let tidy_text = std::str::from_utf8(&tidy_out.get_output().stdout).unwrap();
    assert!(!tidy_text.contains("browser.history."));
    assert!(!tidy_text.contains("browser.site-data."));
}
