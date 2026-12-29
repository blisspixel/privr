use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use assert_cmd::Command;
use privr::regrowth::{
    AllocationCounterKind, ArmCheckpoint, DEFAULT_CHECKPOINTS, DEFAULT_PAIRED_RUNS,
    FixtureExperimentReport, PairedRunInput, REGROWTH_SCHEMA, SavingsVerdict, UncertaintyFlag,
    aggregate_paired_runs, compare_fixture_ordering, evaluate_paired_run, free_space_delta_bytes,
    measure_directory_allocation, probe_volume_free_space,
};
use sha2::{Digest, Sha256};

/// Aligned to 16 KiB (multiple of 4 KiB and 16 KiB filesystem block sizes on
/// Windows NTFS, Linux ext4/tmpfs, and macOS APFS) with non-zero bytes so
/// sparse-file detection never collapses block allocation.
const PAYLOAD_BYTES: usize = 16 * 1024;

struct DisposableRoot {
    path: PathBuf,
}

impl DisposableRoot {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        // Use CARGO_TARGET_TMPDIR rather than std::env::temp_dir() so Windows
        // hosts whose TEMP lives under %USERPROFILE% do not inherit a real
        // ancestor `.cargo/config.toml`.
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&base).expect("create CARGO_TARGET_TMPDIR");
        let raw = base.join(format!(
            "privr-regrowth-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw).expect("create disposable root");
        let canonical = fs::canonicalize(&raw).unwrap_or(raw);
        Self { path: canonical }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Build a strictly isolated `privr` command pinned to this disposable root.
    /// Never touches real user profiles, real XDG roots, or real Cargo caches.
    fn privr_command(&self) -> Command {
        let mut cmd = Command::cargo_bin("privr").expect("compiled privr binary");
        for var in [
            "HOME",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CONFIG_HOME",
        ] {
            cmd.env(var, &self.path);
        }
        cmd.env("CARGO_HOME", self.path.join(".cargo"));
        // Clear outer Cargo target overrides so `privr inspect workspace`
        // measures the disposable synthetic workspace cleanly.
        for var in [
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET_DIR",
            "CARGO_BUILD_BUILD_DIR",
        ] {
            cmd.env_remove(var);
        }
        cmd
    }
}

impl Drop for DisposableRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn deterministic_payload(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let b = seed
            .wrapping_mul(37)
            .wrapping_add((i & 0xFF) as u8)
            .wrapping_add(((i >> 8) & 0xFF) as u8)
            ^ 0xA5;
        // Avoid zero bytes to prevent sparse-block elision.
        out.push(if b == 0 { 0x5A } else { b });
    }
    out
}

fn sha256_file(path: &Path) -> [u8; 32] {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Sha256::digest(&bytes).into()
}

fn hash_tree(root: &Path) -> BTreeMap<PathBuf, [u8; 32]> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, [u8; 32]>) {
        if !dir.exists() {
            return;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                let rel = path.strip_prefix(base).expect("strip prefix").to_path_buf();
                out.insert(rel, sha256_file(&path));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("src entry");
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path).expect("src metadata");
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).expect("copy file");
        }
    }
}

fn preview_target_json(root: &DisposableRoot, target_id: &str) -> (u64, u64) {
    let output = root
        .privr_command()
        .args([
            "clean",
            "--preview",
            "--target",
            target_id,
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).expect("preview JSON");
    assert_eq!(report["dry_run"], true);
    let files = report["total_files_affected"]
        .as_u64()
        .expect("total_files_affected");
    let bytes = report["total_bytes_affected"]
        .as_u64()
        .expect("total_bytes_affected");
    (files, bytes)
}

fn clean_target_json(root: &DisposableRoot, target_id: &str) -> (u64, u64) {
    let output = root
        .privr_command()
        .args(["clean", "--target", target_id, "--yes", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).expect("clean JSON");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["status"], "completed");
    let files = report["total_files_affected"]
        .as_u64()
        .expect("total_files_affected");
    let bytes = report["total_bytes_affected"]
        .as_u64()
        .expect("total_bytes_affected");
    (files, bytes)
}

fn inspect_workspace_json(root: &DisposableRoot, workspace_dir: &Path) -> (u64, u64) {
    let output = root
        .privr_command()
        .current_dir(workspace_dir)
        .args(["inspect", "workspace", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value =
        serde_json::from_slice(&output).expect("inspect workspace JSON");
    assert_eq!(report["schema"], 1);
    let loc = &report["locations"][0];
    assert_eq!(
        loc["state"], "measured",
        "expected measured workspace inventory, got: {report}"
    );
    (
        loc["files"].as_u64().expect("workspace files"),
        loc["bytes"].as_u64().expect("workspace bytes"),
    )
}

fn inspect_firefox_json(root: &DisposableRoot) -> (u64, u64) {
    let output = root
        .privr_command()
        .args(["inspect", "firefox", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).expect("inspect firefox JSON");
    assert_eq!(report["schema"], 1);
    let loc = report["locations"]
        .as_array()
        .expect("locations")
        .iter()
        .find(|l| l["title"] == "Firefox host cache")
        .expect("Firefox host cache location");
    match loc["state"].as_str().expect("state") {
        "measured" => (
            loc["files"].as_u64().expect("firefox files"),
            loc["bytes"].as_u64().expect("firefox bytes"),
        ),
        "missing" => (0, 0),
        other => panic!("unexpected firefox inspect state '{other}': {report}"),
    }
}

fn firefox_profile_dir(root: &Path, profile_name: &str) -> PathBuf {
    root.join(if cfg!(windows) {
        "Mozilla/Firefox/Profiles"
    } else if cfg!(target_os = "macos") {
        "Library/Caches/Firefox/Profiles"
    } else {
        "mozilla/firefox"
    })
    .join(profile_name)
}

fn seed_cargo_snapshot(
    snapshot_root: &Path,
    template_workspace: &Path,
    stale_crate_count: usize,
    active_crate_count: usize,
) {
    // 1. Copy the real offline-built synthetic Cargo workspace (inspect-only target).
    copy_dir_recursive(template_workspace, &snapshot_root.join("workspace"));

    // 2. Populate `.cargo/registry/cache/index.synthetic-0001/` with stale and active
    //    crate archives, and mirror the active archives in a local offline vendor store
    //    so simulated offline rebuilds can repopulate missing active caches with zero network.
    let cache_dir = snapshot_root
        .join(".cargo")
        .join("registry")
        .join("cache")
        .join("index.synthetic-0001");
    let vendor_dir = snapshot_root.join("offline-vendor");
    fs::create_dir_all(&cache_dir).expect("create cargo cache dir");
    fs::create_dir_all(&vendor_dir).expect("create offline vendor dir");

    for idx in 0..stale_crate_count {
        let name = format!("stale-dep-0.{idx}.0.crate");
        let payload = deterministic_payload((idx as u8).wrapping_add(1), PAYLOAD_BYTES);
        fs::write(cache_dir.join(name), payload).expect("write stale crate");
    }
    for idx in 0..active_crate_count {
        let name = format!("active-dep-1.{idx}.0.crate");
        let payload = deterministic_payload((idx as u8).wrapping_add(101), PAYLOAD_BYTES);
        fs::write(cache_dir.join(&name), &payload).expect("write active crate in cache");
        fs::write(vendor_dir.join(&name), &payload).expect("write active crate in offline vendor");
    }
}

/// Simulate one offline Cargo build cycle on `arm_root`:
/// verifies active crate archives in `.cargo/registry/cache`; on cache miss
/// (after cleanup), repopulates ONLY active crates from the local offline vendor
/// store and computes SHA-256 checksums, leaving stale crates gone and leaving
/// the inspect-only `workspace/target` untouched.
fn run_simulated_cargo_build_cycle(arm_root: &Path, active_crate_count: usize) -> u64 {
    let start = Instant::now();
    let cache_dir = arm_root
        .join(".cargo")
        .join("registry")
        .join("cache")
        .join("index.synthetic-0001");
    let vendor_dir = arm_root.join("offline-vendor");
    fs::create_dir_all(&cache_dir).expect("ensure cache dir");

    let mut digest_acc = Sha256::new();
    for idx in 0..active_crate_count {
        let name = format!("active-dep-1.{idx}.0.crate");
        let cached_path = cache_dir.join(&name);
        let bytes = if cached_path.exists() {
            fs::read(&cached_path).expect("read cached active crate")
        } else {
            let vendor_bytes = fs::read(vendor_dir.join(&name)).expect("read offline vendor crate");
            // Repopulate active crate archive and hash it (cold-cache cost).
            fs::write(&cached_path, &vendor_bytes).expect("repopulate active crate");
            let mut verify = Sha256::new();
            verify.update(&vendor_bytes);
            digest_acc.update(verify.finalize());
            vendor_bytes
        };
        digest_acc.update(&bytes);
    }
    let _ = digest_acc.finalize();
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn run_cargo_paired_experiment(
    fixture_id: &str,
    template_workspace: &Path,
    stale_crate_count: usize,
    active_crate_count: usize,
) -> FixtureExperimentReport {
    let target_id = "dev.residue.cargo-cache";
    let mut runs = Vec::with_capacity(DEFAULT_PAIRED_RUNS);

    for run_index in 0..DEFAULT_PAIRED_RUNS {
        let untouched = DisposableRoot::new(&format!("{fixture_id}-u-{run_index}"));
        let cleaned = DisposableRoot::new(&format!("{fixture_id}-c-{run_index}"));

        seed_cargo_snapshot(
            untouched.path(),
            template_workspace,
            stale_crate_count,
            active_crate_count,
        );
        seed_cargo_snapshot(
            cleaned.path(),
            template_workspace,
            stale_crate_count,
            active_crate_count,
        );

        let ws_untouched = untouched.path().join("workspace");
        let ws_cleaned = cleaned.path().join("workspace");
        let ws_hashes_before = hash_tree(&ws_cleaned);

        // Matched clean snapshot check: initial preview must match identically.
        let (preview_u_files, preview_u_bytes) = preview_target_json(&untouched, target_id);
        let (preview_c_files, preview_c_bytes) = preview_target_json(&cleaned, target_id);
        assert_eq!(preview_u_files, preview_c_files);
        assert_eq!(preview_u_bytes, preview_c_bytes);
        assert_eq!(
            preview_u_files,
            (stale_crate_count + active_crate_count) as u64
        );

        let vol_u_before = probe_volume_free_space(untouched.path());
        let vol_c_before = probe_volume_free_space(cleaned.path());

        // Apply existing supported cleanup ONLY to the cleaned arm.
        let (removed_files, removed_bytes) = clean_target_json(&cleaned, target_id);
        assert_eq!(removed_files, preview_c_files);
        assert_eq!(removed_bytes, preview_c_bytes);

        // Immediately after cleanup, repeat preview on cleaned arm must be 0.
        assert_eq!(preview_target_json(&cleaned, target_id), (0, 0));

        // Inspect-only workspace target must remain byte-identical after cleanup.
        assert_eq!(
            hash_tree(&ws_cleaned),
            ws_hashes_before,
            "privr clean must never modify inspect-only Cargo workspace"
        );

        let cache_u = untouched.path().join(".cargo/registry/cache");
        let cache_c = cleaned.path().join(".cargo/registry/cache");
        let mut checkpoint_pairs = Vec::new();
        let mut uncertainties = Vec::new();

        for cycle in 1..=DEFAULT_CHECKPOINTS[1] {
            let u_ms = run_simulated_cargo_build_cycle(untouched.path(), active_crate_count);
            let c_ms = run_simulated_cargo_build_cycle(cleaned.path(), active_crate_count);

            if DEFAULT_CHECKPOINTS.contains(&cycle) {
                let (u_elig_f, u_elig_b) = preview_target_json(&untouched, target_id);
                let (c_elig_f, c_elig_b) = preview_target_json(&cleaned, target_id);
                let u_alloc = measure_directory_allocation(&cache_u).expect("measure untouched");
                let c_alloc = measure_directory_allocation(&cache_c).expect("measure cleaned");
                if u_alloc.has_shared_extents || c_alloc.has_shared_extents {
                    uncertainties.push(UncertaintyFlag::SharedExtents);
                }

                let vol_u_now = probe_volume_free_space(untouched.path());
                let vol_c_now = probe_volume_free_space(cleaned.path());

                let (u_ws_f, u_ws_b) = inspect_workspace_json(&untouched, &ws_untouched);
                let (c_ws_f, c_ws_b) = inspect_workspace_json(&cleaned, &ws_cleaned);

                // Inspect-only workspace must remain byte-identical after inspect.
                assert_eq!(hash_tree(&ws_cleaned), ws_hashes_before);

                checkpoint_pairs.push((
                    ArmCheckpoint {
                        uses: cycle,
                        eligible_files: u_elig_f,
                        eligible_bytes: u_elig_b,
                        logical_bytes: u_alloc.logical_bytes,
                        allocated_bytes: u_alloc.allocated_bytes,
                        volume_free_space_delta_bytes: free_space_delta_bytes(
                            vol_u_before.available_bytes,
                            vol_u_now.available_bytes,
                        ),
                        task_duration_ms: u_ms,
                        inspect_only_files: Some(u_ws_f),
                        inspect_only_bytes: Some(u_ws_b),
                    },
                    ArmCheckpoint {
                        uses: cycle,
                        eligible_files: c_elig_f,
                        eligible_bytes: c_elig_b,
                        logical_bytes: c_alloc.logical_bytes,
                        allocated_bytes: c_alloc.allocated_bytes,
                        volume_free_space_delta_bytes: free_space_delta_bytes(
                            vol_c_before.available_bytes,
                            vol_c_now.available_bytes,
                        ),
                        task_duration_ms: c_ms,
                        inspect_only_files: Some(c_ws_f),
                        inspect_only_bytes: Some(c_ws_b),
                    },
                ));
            }
        }

        runs.push(evaluate_paired_run(PairedRunInput {
            run_index,
            preview_eligible_files: preview_c_files,
            preview_eligible_bytes: preview_c_bytes,
            cleaned_removed_files: removed_files,
            cleaned_removed_bytes: removed_bytes,
            allocation_counter: AllocationCounterKind::IsolatedDirectoryTree,
            checkpoints: checkpoint_pairs,
            uncertainties,
        }));
    }

    aggregate_paired_runs(fixture_id, target_id, runs)
}

fn seed_browser_snapshot(
    snapshot_root: &Path,
    profile_name: &str,
    stale_asset_count: usize,
    reloaded_asset_count: usize,
) -> Vec<PathBuf> {
    let profile_dir = firefox_profile_dir(snapshot_root, profile_name);
    let cache_entries = profile_dir.join("cache2").join("entries");
    let bundle_dir = snapshot_root.join("offline-browser-assets");
    fs::create_dir_all(&cache_entries).expect("create firefox cache2/entries");
    fs::create_dir_all(&bundle_dir).expect("create offline browser asset bundle");

    for idx in 0..stale_asset_count {
        let name = format!("stale-page-asset-{idx:03}");
        let payload = deterministic_payload((idx as u8).wrapping_add(11), PAYLOAD_BYTES);
        fs::write(cache_entries.join(name), payload).expect("write stale browser cache asset");
    }
    for idx in 0..reloaded_asset_count {
        let name = format!("pinned-tab-asset-{idx:03}");
        let payload = deterministic_payload((idx as u8).wrapping_add(111), PAYLOAD_BYTES);
        fs::write(cache_entries.join(&name), &payload).expect("write reloaded browser asset");
        fs::write(bundle_dir.join(&name), &payload).expect("write offline browser bundle asset");
    }

    // Protected profile sentinels that must remain byte-identical across cleanup and launches.
    let sentinels = vec![
        profile_dir.join("places.sqlite"),
        profile_dir.join("cookies.sqlite"),
        profile_dir.join("logins.json"),
        profile_dir.join("key4.db"),
        profile_dir.join("prefs.js"),
        profile_dir.join("storage/default/https+++example.test/idb/data.sqlite"),
    ];
    for (idx, sentinel) in sentinels.iter().enumerate() {
        fs::create_dir_all(sentinel.parent().unwrap()).expect("sentinel parent");
        fs::write(
            sentinel,
            format!("protected-browser-sentinel-{idx}-must-never-change"),
        )
        .expect("write sentinel");
    }
    sentinels
}

fn run_simulated_browser_launch(
    arm_root: &Path,
    profile_name: &str,
    reloaded_asset_count: usize,
) -> u64 {
    let start = Instant::now();
    let cache_entries = firefox_profile_dir(arm_root, profile_name)
        .join("cache2")
        .join("entries");
    let bundle_dir = arm_root.join("offline-browser-assets");
    fs::create_dir_all(&cache_entries).expect("ensure cache2/entries");

    let mut digest_acc = Sha256::new();
    for idx in 0..reloaded_asset_count {
        let name = format!("pinned-tab-asset-{idx:03}");
        let cached = cache_entries.join(&name);
        let bytes = if cached.exists() {
            fs::read(&cached).expect("read cached asset")
        } else {
            let reloaded = fs::read(bundle_dir.join(&name)).expect("read offline bundle asset");
            fs::write(&cached, &reloaded).expect("repopulate browser cache asset");
            reloaded
        };
        digest_acc.update(&bytes);
    }
    let _ = digest_acc.finalize();
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn run_browser_paired_experiment(
    fixture_id: &str,
    profile_canary: &str,
    stale_asset_count: usize,
    reloaded_asset_count: usize,
) -> FixtureExperimentReport {
    let target_id = "browser.residue.firefox-cache";
    let mut runs = Vec::with_capacity(DEFAULT_PAIRED_RUNS);

    for run_index in 0..DEFAULT_PAIRED_RUNS {
        let untouched = DisposableRoot::new(&format!("{fixture_id}-u-{run_index}"));
        let cleaned = DisposableRoot::new(&format!("{fixture_id}-c-{run_index}"));

        let sentinels_u = seed_browser_snapshot(
            untouched.path(),
            profile_canary,
            stale_asset_count,
            reloaded_asset_count,
        );
        let sentinels_c = seed_browser_snapshot(
            cleaned.path(),
            profile_canary,
            stale_asset_count,
            reloaded_asset_count,
        );
        let expected_u: Vec<_> = sentinels_u
            .iter()
            .map(|p| (p.clone(), sha256_file(p)))
            .collect();
        let expected_c: Vec<_> = sentinels_c
            .iter()
            .map(|p| (p.clone(), sha256_file(p)))
            .collect();

        let (preview_u_files, preview_u_bytes) = preview_target_json(&untouched, target_id);
        let (preview_c_files, preview_c_bytes) = preview_target_json(&cleaned, target_id);
        assert_eq!(preview_u_files, preview_c_files);
        assert_eq!(preview_u_bytes, preview_c_bytes);
        assert_eq!(
            preview_u_files,
            (stale_asset_count + reloaded_asset_count) as u64
        );

        let vol_u_before = probe_volume_free_space(untouched.path());
        let vol_c_before = probe_volume_free_space(cleaned.path());

        let (removed_files, removed_bytes) = clean_target_json(&cleaned, target_id);
        assert_eq!(removed_files, preview_c_files);
        assert_eq!(removed_bytes, preview_c_bytes);
        assert_eq!(preview_target_json(&cleaned, target_id), (0, 0));

        // Verify read-only `privr inspect firefox` agrees immediately after cleanup.
        assert_eq!(inspect_firefox_json(&cleaned), (0, 0));

        let cache_u = firefox_profile_dir(untouched.path(), profile_canary).join("cache2");
        let cache_c = firefox_profile_dir(cleaned.path(), profile_canary).join("cache2");
        let mut checkpoint_pairs = Vec::new();
        let mut uncertainties = Vec::new();

        for cycle in 1..=DEFAULT_CHECKPOINTS[1] {
            let u_ms = run_simulated_browser_launch(
                untouched.path(),
                profile_canary,
                reloaded_asset_count,
            );
            let c_ms =
                run_simulated_browser_launch(cleaned.path(), profile_canary, reloaded_asset_count);

            if DEFAULT_CHECKPOINTS.contains(&cycle) {
                let (u_elig_f, u_elig_b) = preview_target_json(&untouched, target_id);
                let (c_elig_f, c_elig_b) = preview_target_json(&cleaned, target_id);
                let u_alloc = measure_directory_allocation(&cache_u).expect("measure untouched");
                let c_alloc = measure_directory_allocation(&cache_c).expect("measure cleaned");
                if u_alloc.has_shared_extents || c_alloc.has_shared_extents {
                    uncertainties.push(UncertaintyFlag::SharedExtents);
                }

                // Read-only `privr inspect firefox` must match preview counts and touch nothing.
                let (u_insp_f, u_insp_b) = inspect_firefox_json(&untouched);
                let (c_insp_f, c_insp_b) = inspect_firefox_json(&cleaned);
                assert_eq!((u_insp_f, u_insp_b), (u_elig_f, u_elig_b));
                assert_eq!((c_insp_f, c_insp_b), (c_elig_f, c_elig_b));

                let vol_u_now = probe_volume_free_space(untouched.path());
                let vol_c_now = probe_volume_free_space(cleaned.path());

                checkpoint_pairs.push((
                    ArmCheckpoint {
                        uses: cycle,
                        eligible_files: u_elig_f,
                        eligible_bytes: u_elig_b,
                        logical_bytes: u_alloc.logical_bytes,
                        allocated_bytes: u_alloc.allocated_bytes,
                        volume_free_space_delta_bytes: free_space_delta_bytes(
                            vol_u_before.available_bytes,
                            vol_u_now.available_bytes,
                        ),
                        task_duration_ms: u_ms,
                        inspect_only_files: None,
                        inspect_only_bytes: None,
                    },
                    ArmCheckpoint {
                        uses: cycle,
                        eligible_files: c_elig_f,
                        eligible_bytes: c_elig_b,
                        logical_bytes: c_alloc.logical_bytes,
                        allocated_bytes: c_alloc.allocated_bytes,
                        volume_free_space_delta_bytes: free_space_delta_bytes(
                            vol_c_before.available_bytes,
                            vol_c_now.available_bytes,
                        ),
                        task_duration_ms: c_ms,
                        inspect_only_files: None,
                        inspect_only_bytes: None,
                    },
                ));
            }
        }

        // All protected profile sentinels must remain byte-identical across all launches.
        for (path, expected_hash) in expected_u.iter().chain(expected_c.iter()) {
            assert_eq!(
                sha256_file(path),
                *expected_hash,
                "protected browser sentinel changed: {}",
                path.display()
            );
        }

        runs.push(evaluate_paired_run(PairedRunInput {
            run_index,
            preview_eligible_files: preview_c_files,
            preview_eligible_bytes: preview_c_bytes,
            cleaned_removed_files: removed_files,
            cleaned_removed_bytes: removed_bytes,
            allocation_counter: AllocationCounterKind::IsolatedDirectoryTree,
            checkpoints: checkpoint_pairs,
            uncertainties,
        }));
    }

    aggregate_paired_runs(fixture_id, target_id, runs)
}

fn build_synthetic_offline_cargo_workspace() -> DisposableRoot {
    let template = DisposableRoot::new("cargo-template");
    let ws = template.path().join("workspace");
    fs::create_dir_all(ws.join("src")).expect("create synthetic cargo src");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"privr-synthetic-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write synthetic Cargo.toml");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn synthetic_sum(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n",
    )
    .expect("write synthetic src/lib.rs");

    // Run one real offline `cargo check --offline` inside this disposable directory
    // to generate a genuine `target/CACHEDIR.TAG` and build artifacts.
    let status = ProcessCommand::new(env!("CARGO"))
        .current_dir(&ws)
        .args(["check", "--offline"])
        .env("HOME", template.path())
        .env("USERPROFILE", template.path())
        .env("CARGO_HOME", template.path().join(".cargo"))
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .status()
        .expect("invoke cargo check --offline");
    assert!(
        status.success(),
        "synthetic offline cargo check failed: {status}"
    );
    assert!(
        ws.join("target/CACHEDIR.TAG").is_file(),
        "expected Cargo to write target/CACHEDIR.TAG"
    );
    template
}

#[test]
fn cargo_workspace_paired_regrowth_distinguishes_sustained_from_tenfold_gap_across_five_runs() {
    let template = build_synthetic_offline_cargo_workspace();
    let ws_template = template.path().join("workspace");

    // Sustained fixture: 20 stale archived crates + 1 active crate (~95.2% retained).
    let sustained = run_cargo_paired_experiment("cargo-stale-archives", &ws_template, 20, 1);
    // Tenfold-gap negative control: 1 stale crate + 19 active crates (5.0% retained, 20x gap).
    let rapid = run_cargo_paired_experiment("cargo-active-rebuild", &ws_template, 1, 19);

    assert_eq!(sustained.schema, REGROWTH_SCHEMA);
    assert_eq!(sustained.paired_runs, DEFAULT_PAIRED_RUNS);
    assert!(sustained.inspect_only_preserved);
    assert_eq!(sustained.verdict, SavingsVerdict::SustainedSavings);

    assert_eq!(rapid.schema, REGROWTH_SCHEMA);
    assert_eq!(rapid.paired_runs, DEFAULT_PAIRED_RUNS);
    assert!(rapid.inspect_only_preserved);
    assert_eq!(rapid.verdict, SavingsVerdict::RapidRegrowth);
    assert_ne!(rapid.verdict, SavingsVerdict::SustainedSavings);

    for uses in DEFAULT_CHECKPOINTS {
        let s_cp = sustained
            .checkpoint_summaries
            .iter()
            .find(|c| c.uses == uses)
            .expect("sustained checkpoint");
        let r_cp = rapid
            .checkpoint_summaries
            .iter()
            .find(|c| c.uses == uses)
            .expect("rapid checkpoint");

        assert!(s_cp.inspect_only_untouched_all_runs);
        assert!(r_cp.inspect_only_untouched_all_runs);
        assert!(s_cp.median_retained_free_space_fraction.unwrap() > 0.90);
        assert!(r_cp.median_retained_free_space_fraction.unwrap() <= 0.10);
        assert_eq!(s_cp.median_eligible_files_diff, 20);
        assert_eq!(r_cp.median_eligible_files_diff, 1);

        let cmp = compare_fixture_ordering(&sustained, &rapid, uses);
        assert!(cmp.reliable, "expected reliable ordering: {cmp:?}");
        assert!(cmp.ordering_repeated_all_runs);
        assert!(cmp.tenfold_gap_detected);
        assert_eq!(cmp.runs_matching_expected_order, DEFAULT_PAIRED_RUNS);
        assert!(cmp.uncertainties.is_empty());

        // Aggregate JSON must never leak temp paths or usernames.
        let json = serde_json::to_string(&cmp).expect("serialize ordering comparison");
        assert!(!json.contains("privr-regrowth-"));
        assert!(!json.contains("Users\\"));
        assert!(!json.contains("/home/"));
    }

    // Aggregate fixture reports must also stay strictly path-free.
    for report in [&sustained, &rapid] {
        let json = serde_json::to_string(report).expect("serialize fixture report");
        assert!(!json.contains("privr-regrowth-"));
        assert!(!json.contains("Users\\"));
        assert!(!json.contains("/home/"));
    }
}

#[test]
fn browser_cache_paired_regrowth_distinguishes_sustained_from_rapid_regrowth_and_preserves_sentinels()
 {
    let canary = "canary-profile-regrowth-189";
    // Sustained fixture: 20 stale one-off site cache files + 1 startup asset (~95.2% retained).
    let sustained = run_browser_paired_experiment("browser-stale-cache", canary, 20, 1);
    // Rapid-regrowth negative control: 1 stale file + 19 pinned-tab assets (5.0% retained, 20x gap).
    let rapid = run_browser_paired_experiment("browser-pinned-tabs", canary, 1, 19);

    assert_eq!(sustained.verdict, SavingsVerdict::SustainedSavings);
    assert_eq!(rapid.verdict, SavingsVerdict::RapidRegrowth);
    assert_ne!(rapid.verdict, SavingsVerdict::SustainedSavings);

    for uses in DEFAULT_CHECKPOINTS {
        let cmp = compare_fixture_ordering(&sustained, &rapid, uses);
        assert!(cmp.reliable, "expected reliable browser ordering: {cmp:?}");
        assert!(cmp.ordering_repeated_all_runs);
        assert!(cmp.tenfold_gap_detected);
        assert_eq!(cmp.runs_matching_expected_order, DEFAULT_PAIRED_RUNS);
    }

    // Neither profile canary nor history/path data may appear in serialized aggregate reports.
    for report in [&sustained, &rapid] {
        let json = serde_json::to_string(report).expect("serialize browser report");
        assert!(!json.contains(canary));
        assert!(!json.contains("places.sqlite"));
        assert!(!json.contains("cookies.sqlite"));
        assert!(!json.contains("privr-regrowth-"));
    }
}

#[test]
fn planted_negative_controls_for_immediate_regrowth_shared_extents_and_uncertainty() {
    // 1. Immediate 100% regrowth negative control: all 10 cleaned cache files return immediately.
    let canary = "canary-immediate-regrowth-189";
    let immediate = run_browser_paired_experiment("browser-immediate-regrowth", canary, 0, 10);
    assert_eq!(immediate.verdict, SavingsVerdict::RapidRegrowth);
    assert_ne!(immediate.verdict, SavingsVerdict::SustainedSavings);
    assert!(
        immediate
            .preview_explanation
            .contains("Do not expect permanent free space")
    );
    for cp in &immediate.checkpoint_summaries {
        assert_eq!(cp.median_retained_free_space_fraction, Some(0.0));
        assert_eq!(cp.median_eligible_files_diff, 0);
        assert_eq!(cp.median_eligible_bytes_diff, 0);
        assert_eq!(
            cp.median_regrown_eligible_bytes,
            (10 * PAYLOAD_BYTES) as u64
        );
    }

    // 2. Real filesystem hard-link / shared-extent negative control:
    //    shared extents must force UncertaintyFlag::SharedExtents -> SavingsVerdict::Uncertain.
    let linked_root = DisposableRoot::new("shared-extents-neg");
    let cache_dir = linked_root.path().join("shared-cache");
    fs::create_dir_all(&cache_dir).expect("create shared cache dir");
    let original = cache_dir.join("blob-a.bin");
    let alias = cache_dir.join("blob-b.bin");
    fs::write(&original, deterministic_payload(42, PAYLOAD_BYTES)).expect("write blob-a");
    fs::hard_link(&original, &alias).expect("create hard link");

    let alloc = measure_directory_allocation(&cache_dir).expect("measure linked cache");
    assert!(
        alloc.has_shared_extents,
        "hard link must be detected as a shared extent"
    );
    let mut flags = Vec::new();
    if alloc.has_shared_extents {
        flags.push(UncertaintyFlag::SharedExtents);
    }
    let linked_run = evaluate_paired_run(PairedRunInput {
        run_index: 0,
        preview_eligible_files: 2,
        preview_eligible_bytes: (2 * PAYLOAD_BYTES) as u64,
        cleaned_removed_files: 2,
        cleaned_removed_bytes: (2 * PAYLOAD_BYTES) as u64,
        allocation_counter: AllocationCounterKind::IsolatedDirectoryTree,
        checkpoints: vec![(
            ArmCheckpoint {
                uses: 1,
                eligible_files: 2,
                eligible_bytes: (2 * PAYLOAD_BYTES) as u64,
                logical_bytes: alloc.logical_bytes,
                allocated_bytes: alloc.allocated_bytes,
                volume_free_space_delta_bytes: None,
                task_duration_ms: 5,
                inspect_only_files: None,
                inspect_only_bytes: None,
            },
            ArmCheckpoint {
                uses: 1,
                eligible_files: 0,
                eligible_bytes: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                volume_free_space_delta_bytes: None,
                task_duration_ms: 8,
                inspect_only_files: None,
                inspect_only_bytes: None,
            },
        )],
        uncertainties: flags,
    });
    let linked_report = aggregate_paired_runs(
        "shared-extent-negative-control",
        "dev.residue.cargo-cache",
        vec![linked_run],
    );
    assert_eq!(linked_report.verdict, SavingsVerdict::Uncertain);
    assert!(
        linked_report
            .uncertainties
            .contains(&UncertaintyFlag::SharedExtents)
    );

    // 3. Background writes and unsupported allocation counter negative controls.
    for flag in [
        UncertaintyFlag::BackgroundWrites,
        UncertaintyFlag::UnsupportedAllocationCounter,
    ] {
        let uncertain_run = evaluate_paired_run(PairedRunInput {
            run_index: 0,
            preview_eligible_files: 10,
            preview_eligible_bytes: 160_000,
            cleaned_removed_files: 10,
            cleaned_removed_bytes: 160_000,
            allocation_counter: if flag == UncertaintyFlag::UnsupportedAllocationCounter {
                AllocationCounterKind::Unsupported
            } else {
                AllocationCounterKind::IsolatedDirectoryTree
            },
            checkpoints: vec![(
                ArmCheckpoint {
                    uses: 1,
                    eligible_files: 10,
                    eligible_bytes: 160_000,
                    logical_bytes: 160_000,
                    allocated_bytes: 160_000,
                    volume_free_space_delta_bytes: None,
                    task_duration_ms: 4,
                    inspect_only_files: None,
                    inspect_only_bytes: None,
                },
                ArmCheckpoint {
                    uses: 1,
                    eligible_files: 0,
                    eligible_bytes: 0,
                    logical_bytes: 0,
                    allocated_bytes: 0,
                    volume_free_space_delta_bytes: None,
                    task_duration_ms: 9,
                    inspect_only_files: None,
                    inspect_only_bytes: None,
                },
            )],
            uncertainties: vec![flag],
        });
        let report = aggregate_paired_runs(
            "uncertainty-negative-control",
            "dev.residue.cargo-cache",
            vec![uncertain_run],
        );
        assert_eq!(report.verdict, SavingsVerdict::Uncertain);
        assert!(report.uncertainties.contains(&flag));
    }
}

#[test]
fn inspect_only_targets_and_preview_explanation_remain_strictly_read_only() {
    let template = build_synthetic_offline_cargo_workspace();
    let root = DisposableRoot::new("inspect-readonly");
    seed_cargo_snapshot(root.path(), &template.path().join("workspace"), 3, 1);
    let _sentinels = seed_browser_snapshot(root.path(), "canary-ro-189", 2, 1);

    let full_tree_before = hash_tree(root.path());

    // Run inspect-only commands: workspace, firefox, browsers.
    let (ws_files, ws_bytes) = inspect_workspace_json(&root, &root.path().join("workspace"));
    assert!(ws_files > 0 && ws_bytes > 0);
    let (ff_files, ff_bytes) = inspect_firefox_json(&root);
    assert_eq!(ff_files, 3);
    assert_eq!(ff_bytes, (3 * PAYLOAD_BYTES) as u64);

    root.privr_command()
        .args(["inspect", "browsers", "--format", "json"])
        .assert()
        .success();

    // Run clean previews (brief and detailed): verify preview-only regrowth explanation
    // is shown and nothing on disk is mutated.
    for args in [
        vec!["clean", "--preview", "--target", "dev.residue.cargo-cache"],
        vec![
            "clean",
            "--preview",
            "--details",
            "--target",
            "dev.residue.cargo-cache",
        ],
        vec![
            "clean",
            "--preview",
            "--target",
            "browser.residue.firefox-cache",
        ],
    ] {
        let out = root.privr_command().args(&args).assert().success();
        let text = String::from_utf8(out.get_output().stdout.clone()).expect("utf8 preview");
        let normalized: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains("lasting free space can be smaller than this preview"),
            "missing preview regrowth explanation for {args:?}: {text}"
        );
    }

    assert_eq!(
        hash_tree(root.path()),
        full_tree_before,
        "inspect-only commands and previews must never modify or create files in the fixture root"
    );
}
