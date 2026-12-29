# Offline cache persistence and regrowth measurement

This document records the reproducible offline experiment and decision criteria
for issue #189 ("Consider measuring how much cache space stays free after the
next launch"). It is separate from the privacy-setting baseline workflow in
issue #181 (`docs/POST_UPDATE_WORKFLOW.md`).

## Scope and boundaries

- Strictly offline and disposable: every run creates fresh test-owned temporary
  directories under `CARGO_TARGET_TMPDIR` and isolates `HOME`, `USERPROFILE`,
  `CARGO_HOME`, `LOCALAPPDATA`, `APPDATA`, and XDG environment variables. The
  harness never inspects or modifies a real user profile or real Cargo cache.
- Inspect-only targets stay strictly read-only: `privr inspect workspace`,
  `privr inspect firefox`, and `privr inspect browsers` never mutate files, and
  `privr clean` never modifies inspect-only Cargo `target/` directories or
  protected browser profile databases (`places.sqlite`, `cookies.sqlite`,
  `logins.json`, `key4.db`, `prefs.js`, and IndexedDB storage).
- Aggregate local results only: `privr::regrowth` reports carry only compiled
  fixture and target identifiers, file counts, byte aggregates, monotonic
  durations, typed uncertainty flags, and preview-only explanations. Raw local
  paths, usernames, profile names, and browsing history are excluded.
- No new persistent watcher, background daemon, or network reporting.
- Preview-only authority boundary: even a clear separation between sustained
  savings and rapid regrowth justifies only an explanatory note in cleanup
  previews (`privr clean --preview`). Cleanup authority and confirmation rules
  remain unchanged.

## Experimental protocol

The measurement model lives in `src/regrowth.rs` and the end-to-end disposable
harness lives in `tests/cache_regrowth.rs`.

For each fixture, the harness runs five paired trials (`DEFAULT_PAIRED_RUNS = 5`):

1. Create two byte-identical clean snapshots (`untouched` arm and `cleaned` arm)
   and verify their initial `privr clean --preview --format json` counts and
   bytes match exactly.
2. Run the existing supported cleanup (`privr clean --target <id> --yes --format json`)
   on the `cleaned` arm only, and confirm a repeat preview immediately reports
   zero eligible files and zero bytes.
3. Run the exact same deterministic offline workload sequence on both arms and
   record checkpoints after 1 and 10 uses (`DEFAULT_CHECKPOINTS = [1, 10]`):
   - **Synthetic Cargo workspace (`dev.residue.cargo-cache` plus read-only
     `privr inspect workspace`)**: compares a sustained-savings fixture (20
     stale archived crate files + 1 active crate file, 16 KiB each) against a
     tenfold-gap negative control (1 stale archive + 19 active crate files that
     repopulate from a local offline vendor store on build 1). A real offline
     `cargo check --offline` builds the disposable workspace so
     `target/CACHEDIR.TAG` is verified read-only by `privr inspect workspace`
     and SHA-256 checked before and after cleanup.
   - **Local browser cache fixture (`browser.residue.firefox-cache` plus
     read-only `privr inspect firefox` and `privr inspect browsers`)**:
     compares a sustained-savings fixture (20 stale one-off site cache assets +
     1 startup asset) against a tenfold-gap negative control (1 stale asset +
     19 pinned-tab assets that immediately reload on launch 1) and an immediate
     100% regrowth negative control (10/10 assets immediately reload).
4. Compare untouched and cleaned arms at each checkpoint:
   - Eligible file count difference (`untouched - cleaned`)
   - Eligible byte difference (`untouched - cleaned`)
   - Allocated-space difference inside the isolated fixture tree (using 16 KiB
     non-zero aligned payloads; logical bytes plus Unix 512-byte block counts
     where available, and hard-link detection on Windows, Linux, and macOS)
   - Volume free-space delta (`statvfs` on Linux and macOS; explicitly reported
     as `unsupported` on Windows without adding OS crates)
   - Retained free-space fraction (`retained_savings_bytes / preview_eligible_bytes`)
   - Repeat-task monotonic duration overhead (`cleaned_ms - untouched_ms`)
   - Inspect-only preservation check across both arms

## Uncertainty and negative controls

`classify_checkpoint_savings` and `compare_fixture_ordering` fail closed so
uncertain measurements can never claim `sustained_savings`:

| Condition | Recorded state | Verdict |
|---|---|---|
| Retained fraction <= 10% (at least a 10x gap between preview and lasting savings, or 0% immediate return) | `retained_free_space_fraction <= 0.10` | `rapid_regrowth` (never claims permanent savings) |
| Hard links or shared extents detected (`nlink > 1` on Unix, `number_of_links > 1` on Windows) | `UncertaintyFlag::SharedExtents` | `uncertain` |
| External/concurrent writes outside the measured workload | `UncertaintyFlag::BackgroundWrites` | `uncertain` |
| Missing or unsupported allocation counter | `UncertaintyFlag::UnsupportedAllocationCounter` | `uncertain` |
| Ordering flips in any of the 5 paired runs | `UncertaintyFlag::NoisyOrdering` | `reliable = false` (document uncertainty and stop) |

## Decision outcome and remaining limits

Across five paired runs at both 1 and 10 simulated uses on the disposable
offline fixtures:

- Both the synthetic Cargo workspace and local browser cache fixtures cleanly
  separated sustained savings (~95.2% retained) from tenfold-gap rapid regrowth
  (5.0% retained, 20x preview-to-lasting gap) in 5/5 paired runs, and reported
  0.0% retained (`rapid_regrowth`) on immediate 100% regrowth negative controls.
- Cleanup preview output (`src/report.rs`) now states plainly in both brief and
  `--details` views that caches rebuild on next launch or build, so lasting
  free space can be smaller than the preview estimate.
- **Limits that remain open:** synthetic disposable fixtures do not qualify
  real live developer workspaces, live reopened browsers, or volume-level
  free-space attribution on copy-on-write filesystems (APFS/Btrfs/ZFS) or
  Windows volumes where background OS writers and unavailable volume counters
  introduce noise. Those conditions stay classified as uncertain.

## Reproducing locally

```sh
cargo test --locked --lib regrowth
cargo test --locked --test cache_regrowth
```
