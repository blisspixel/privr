//! Offline cache persistence and regrowth measurement primitives.
//!
//! Supports paired-arm comparisons on disposable synthetic fixtures (untouched
//! snapshot vs. supported cleanup) across repeated simulated launches or
//! builds (for example after 1 and 10 uses) and repeated paired runs (default
//! 5) to evaluate whether lasting free space can be distinguished reliably from
//! rapid cache regrowth.
//!
//! Scope and privacy rules:
//! - Operates strictly on aggregate counts, byte totals, monotonic durations,
//!   and typed uncertainty flags. Never stores raw filesystem paths, usernames,
//!   profile identifiers, or browsing history.
//! - Treats background writes, shared extents (including hard links),
//!   unsupported allocation counters, and inconsistent paired-run ordering as
//!   uncertainty rather than claiming sustained savings.
//! - Even a clear result justifies a preview explanation only; cleanup
//!   authority and consent remain unchanged.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Schema version for aggregate cache-regrowth experiment reports.
pub const REGROWTH_SCHEMA: u8 = 1;

/// Default number of paired runs used to test ordering repeatability.
pub const DEFAULT_PAIRED_RUNS: usize = 5;

/// Default repeat-use checkpoints (after 1 and 10 simulated launches or builds).
pub const DEFAULT_CHECKPOINTS: [usize; 2] = [1, 10];

/// Maximum retained free-space fraction representing at least a tenfold gap
/// between preview bytes and lasting savings (<= 10 percent retained).
pub const TENFOLD_GAP_MAX_RETAINED_FRACTION: f64 = 0.10;

/// Minimum retained free-space fraction required to classify savings as
/// sustained when no uncertainty flags are present.
pub const SUSTAINED_MIN_RETAINED_FRACTION: f64 = 0.50;

/// Minimum ratio between sustained and rapid-regrowth retained fractions used
/// when checking tenfold-gap separation across paired runs.
pub const TENFOLD_SEPARATION_FACTOR: f64 = 10.0;

/// Maximum recursion depth when measuring a disposable fixture directory tree.
const MAX_WALK_DEPTH: usize = 32;

/// Maximum entries visited when measuring a disposable fixture directory tree.
const MAX_WALK_ENTRIES: u64 = 100_000;

/// Kind of space counter backing an allocation or free-space measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllocationCounterKind {
    /// Logical file sizes (and block-allocated bytes on Unix) inside the isolated fixture root.
    IsolatedDirectoryTree,
    /// Isolated directory tree paired with an OS volume free-space counter.
    VolumeFreeSpaceAndDirectory,
    /// Required allocation or free-space counter is unavailable on this host or filesystem.
    Unsupported,
}

/// Reading returned by a read-only probe of available volume free space.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeFreeSpaceReading {
    /// Available unprivileged free bytes on the volume, if supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    /// Counter capability reported by the platform probe.
    pub counter_kind: AllocationCounterKind,
}

/// Typed source of measurement uncertainty that prevents claiming sustained savings.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertaintyFlag {
    /// Concurrent or external background writes altered storage outside the measured workload.
    BackgroundWrites,
    /// Hard links, deduplication, copy-on-write clones, or shared extents obscure reclaimed space.
    SharedExtents,
    /// Volume free-space or filesystem block allocation counters are unsupported or unavailable.
    UnsupportedAllocationCounter,
    /// Ordering between comparison fixtures did not repeat consistently across all paired runs.
    NoisyOrdering,
}

impl UncertaintyFlag {
    /// Human-readable description of the uncertainty source.
    pub fn description(self) -> &'static str {
        match self {
            Self::BackgroundWrites => {
                "background writes outside the measured workload introduced allocation noise"
            }
            Self::SharedExtents => {
                "shared extents or hard links prevent equating deleted bytes with freed disk space"
            }
            Self::UnsupportedAllocationCounter => {
                "volume free-space or allocation counters are unsupported on this host"
            }
            Self::NoisyOrdering => {
                "ordering between fixtures did not repeat reliably across paired runs"
            }
        }
    }
}

/// Honest classification of post-cleanup cache persistence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavingsVerdict {
    /// A majority of cleaned bytes stayed free after repeated launches or builds,
    /// with no blocking allocation uncertainty.
    SustainedSavings,
    /// Part of the cache returned, leaving moderate retained space.
    PartialRegrowth,
    /// Cache regrew rapidly (at least a tenfold gap between preview bytes and
    /// lasting savings, or full immediate return).
    RapidRegrowth,
    /// No eligible cache bytes were present in the preview.
    NothingEligible,
    /// Measurement uncertainty prevents claiming lasting free-space savings.
    Uncertain,
}

impl SavingsVerdict {
    /// Preview-only explanation text. Cleanup authority and consent stay unchanged.
    pub fn preview_explanation(self) -> &'static str {
        match self {
            Self::SustainedSavings => {
                "Preview-only note: in repeated offline runs this fixture retained most cleaned space after reuse. Cleanup authority and consent remain unchanged."
            }
            Self::PartialRegrowth => {
                "Preview-only note: part of this cache returned after reuse, so lasting free space was smaller than the preview estimate. Cleanup authority and consent remain unchanged."
            }
            Self::RapidRegrowth => {
                "Preview-only note: most or all cleaned bytes returned immediately on reuse (at least a tenfold gap between preview and lasting savings). Do not expect permanent free space; cleanup authority and consent remain unchanged."
            }
            Self::NothingEligible => {
                "Preview-only note: no eligible cache bytes were present to measure regrowth. Cleanup authority and consent remain unchanged."
            }
            Self::Uncertain => {
                "Preview-only note: lasting free space could not be established reliably because of allocation uncertainty (background writes, shared extents, unsupported counters, or noisy runs). Cleanup authority and consent remain unchanged."
            }
        }
    }
}

/// Read-only measurement of a disposable fixture directory tree.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DirectoryAllocation {
    /// Regular files counted inside the directory tree (symlinks skipped).
    pub file_count: u64,
    /// Sum of logical file sizes in bytes (deduplicated per inode on Unix).
    pub logical_bytes: u64,
    /// Sum of filesystem block-allocated bytes where reported by the OS, else logical bytes.
    pub allocated_bytes: u64,
    /// Whether any regular file had more than one hard link (shared extent / alias).
    pub has_shared_extents: bool,
    /// Whether any symlink or reparse point was encountered and skipped.
    pub skipped_links: u64,
}

/// Measure regular files inside an isolated disposable directory without following links.
///
/// Never follows symlinks or Windows reparse points. Detects hard links on all
/// three supported platforms so shared extents are surfaced as uncertainty.
pub fn measure_directory_allocation(root: &Path) -> io::Result<DirectoryAllocation> {
    let mut alloc = DirectoryAllocation::default();
    if !root.exists() {
        return Ok(alloc);
    }
    let meta = fs::symlink_metadata(root)?;
    if is_link_or_reparse(&meta) {
        alloc.skipped_links += 1;
        return Ok(alloc);
    }
    let mut visited = 0u64;
    #[cfg(unix)]
    let mut seen_inodes = std::collections::HashSet::<(u64, u64)>::new();
    walk_allocation(
        root,
        0,
        &mut visited,
        &mut alloc,
        #[cfg(unix)]
        &mut seen_inodes,
    )?;
    Ok(alloc)
}

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x0400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn walk_allocation(
    dir: &Path,
    depth: usize,
    visited: &mut u64,
    alloc: &mut DirectoryAllocation,
    #[cfg(unix)] seen_inodes: &mut std::collections::HashSet<(u64, u64)>,
) -> io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Err(io::Error::other("directory walk depth limit exceeded"));
    }
    for entry in fs::read_dir(dir)? {
        *visited += 1;
        if *visited > MAX_WALK_ENTRIES {
            return Err(io::Error::other("directory walk entry limit exceeded"));
        }
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_link_or_reparse(&meta) {
            alloc.skipped_links += 1;
            continue;
        }
        if meta.is_dir() {
            walk_allocation(
                &path,
                depth + 1,
                visited,
                alloc,
                #[cfg(unix)]
                seen_inodes,
            )?;
        } else if meta.is_file() {
            alloc.file_count += 1;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    alloc.has_shared_extents = true;
                    if !seen_inodes.insert((meta.dev(), meta.ino())) {
                        continue;
                    }
                }
                alloc.logical_bytes = alloc.logical_bytes.saturating_add(meta.len());
                let block_bytes = meta.blocks().saturating_mul(512);
                // Some tmpfs/sparse files report 0 blocks for tiny inline files;
                // fall back to logical bytes only when blocks is 0 and len > 0.
                let effective = if block_bytes == 0 && meta.len() > 0 {
                    meta.len()
                } else {
                    block_bytes
                };
                alloc.allocated_bytes = alloc.allocated_bytes.saturating_add(effective);
            }
            #[cfg(windows)]
            {
                if let Ok(file) = fs::File::open(&path)
                    && let Ok(info) = winapi_util::file::information(&file)
                    && info.number_of_links() > 1
                {
                    alloc.has_shared_extents = true;
                }
                alloc.logical_bytes = alloc.logical_bytes.saturating_add(meta.len());
                alloc.allocated_bytes = alloc.allocated_bytes.saturating_add(meta.len());
            }
            #[cfg(not(any(unix, windows)))]
            {
                alloc.logical_bytes = alloc.logical_bytes.saturating_add(meta.len());
                alloc.allocated_bytes = alloc.allocated_bytes.saturating_add(meta.len());
            }
        }
    }
    Ok(())
}

/// Probe unprivileged available free space on the volume containing `path`.
///
/// Uses `statvfs` on Linux and macOS. On Windows, returns `Unsupported` without
/// adding extra OS dependencies so callers treat volume free-space deltas as
/// unavailable rather than fabricating a number.
pub fn probe_volume_free_space(path: &Path) -> VolumeFreeSpaceReading {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match nix::sys::statvfs::statvfs(path) {
            Ok(stat) => {
                // `blocks_available()` is u64 on Linux and u32 on macOS.
                #[allow(clippy::unnecessary_cast)]
                let avail_blocks = stat.blocks_available() as u64;
                #[allow(clippy::unnecessary_cast)]
                let frag = stat.fragment_size() as u64;
                #[allow(clippy::unnecessary_cast)]
                let block = stat.block_size() as u64;
                let unit = if frag > 0 { frag } else { block };
                VolumeFreeSpaceReading {
                    available_bytes: Some(avail_blocks.saturating_mul(unit)),
                    counter_kind: AllocationCounterKind::VolumeFreeSpaceAndDirectory,
                }
            }
            Err(_) => VolumeFreeSpaceReading {
                available_bytes: None,
                counter_kind: AllocationCounterKind::Unsupported,
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        VolumeFreeSpaceReading {
            available_bytes: None,
            counter_kind: AllocationCounterKind::Unsupported,
        }
    }
}

/// Compute a signed volume free-space change (`after - before`), or `None` when
/// either reading is unavailable or out of `i64` range.
pub fn free_space_delta_bytes(before: Option<u64>, after: Option<u64>) -> Option<i64> {
    let diff = i128::from(after?) - i128::from(before?);
    i64::try_from(diff).ok()
}

/// Aggregate observations recorded for one experimental arm at a checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArmCheckpoint {
    /// Number of simulated launches or builds completed at this checkpoint (e.g. 1 or 10).
    pub uses: usize,
    /// Eligible file count reported by `privr clean --preview`.
    pub eligible_files: u64,
    /// Eligible bytes reported by `privr clean --preview`.
    pub eligible_bytes: u64,
    /// Logical bytes measured inside the isolated fixture cache tree.
    pub logical_bytes: u64,
    /// Allocated bytes measured inside the isolated fixture cache tree.
    pub allocated_bytes: u64,
    /// Volume free-space change since snapshot creation, if supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_free_space_delta_bytes: Option<i64>,
    /// Elapsed monotonic duration (milliseconds) to repeat the task at this checkpoint.
    pub task_duration_ms: u64,
    /// Read-only inspect-only target file count (if observed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_only_files: Option<u64>,
    /// Read-only inspect-only target bytes (if observed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_only_bytes: Option<u64>,
}

/// Comparison between untouched and cleaned arms at the same repeat-use checkpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairedCheckpointComparison {
    /// Repeat-use checkpoint (e.g. 1 or 10).
    pub uses: usize,
    /// Untouched arm measurements at this checkpoint.
    pub untouched: ArmCheckpoint,
    /// Cleaned arm measurements at this checkpoint.
    pub cleaned: ArmCheckpoint,
    /// `untouched.eligible_files - cleaned.eligible_files`.
    pub eligible_files_diff: i64,
    /// `untouched.eligible_bytes - cleaned.eligible_bytes`.
    pub eligible_bytes_diff: i64,
    /// `untouched.allocated_bytes - cleaned.allocated_bytes`.
    /// Positive means the cleaned arm still occupies less allocated space.
    pub allocated_space_diff_bytes: i64,
    /// Difference in volume free-space delta (`cleaned_delta - untouched_delta`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_free_space_diff_bytes: Option<i64>,
    /// Non-negative lasting savings derived from `allocated_space_diff_bytes`.
    pub retained_savings_bytes: u64,
    /// Eligible bytes that regrew in the cleaned arm at this checkpoint.
    pub regrown_eligible_bytes: u64,
    /// Fraction of preview bytes still saved (`retained_savings_bytes / preview_eligible_bytes`).
    /// `None` when `preview_eligible_bytes == 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_free_space_fraction: Option<f64>,
    /// Ratio of preview bytes to lasting savings (`preview / retained`).
    /// `None` when `preview_eligible_bytes == 0` or `retained_savings_bytes == 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_to_lasting_ratio: Option<f64>,
    /// Repeat-task time overhead in milliseconds (`cleaned.task_duration_ms - untouched.task_duration_ms`).
    pub repeat_task_overhead_ms: i64,
    /// Whether inspect-only target counts and bytes stayed identical across both arms.
    pub inspect_only_untouched: bool,
    /// Classification at this checkpoint, taking uncertainties into account.
    pub verdict: SavingsVerdict,
}

/// Input bundle for evaluating one paired run (untouched arm vs. cleaned arm).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairedRunInput {
    pub run_index: usize,
    pub preview_eligible_files: u64,
    pub preview_eligible_bytes: u64,
    pub cleaned_removed_files: u64,
    pub cleaned_removed_bytes: u64,
    pub allocation_counter: AllocationCounterKind,
    pub checkpoints: Vec<(ArmCheckpoint, ArmCheckpoint)>,
    pub uncertainties: Vec<UncertaintyFlag>,
}

/// Evaluated result of a single paired run across all checkpoints.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairedRunResult {
    pub run_index: usize,
    pub preview_eligible_files: u64,
    pub preview_eligible_bytes: u64,
    pub cleaned_removed_files: u64,
    pub cleaned_removed_bytes: u64,
    pub allocation_counter: AllocationCounterKind,
    pub checkpoints: Vec<PairedCheckpointComparison>,
    pub uncertainties: Vec<UncertaintyFlag>,
    pub inspect_only_preserved: bool,
}

/// Aggregate statistics across paired runs at one repeat-use checkpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckpointAggregate {
    pub uses: usize,
    pub paired_runs: usize,
    pub median_eligible_files_diff: i64,
    pub median_eligible_bytes_diff: i64,
    pub median_allocated_space_diff_bytes: i64,
    pub min_allocated_space_diff_bytes: i64,
    pub max_allocated_space_diff_bytes: i64,
    pub median_regrown_eligible_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_retained_free_space_fraction: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_retained_free_space_fraction: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retained_free_space_fraction: Option<f64>,
    pub median_repeat_task_overhead_ms: i64,
    pub per_run_retained_fractions: Vec<Option<f64>>,
    pub inspect_only_untouched_all_runs: bool,
    pub verdict: SavingsVerdict,
}

/// Aggregate privacy-safe report for one fixture across N paired runs.
///
/// Contains only compiled fixture/target IDs, counts, byte aggregates,
/// monotonic durations, uncertainty flags, and preview-only explanations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FixtureExperimentReport {
    pub schema: u8,
    pub fixture_id: String,
    pub target_id: String,
    pub paired_runs: usize,
    pub allocation_counter: AllocationCounterKind,
    pub checkpoint_summaries: Vec<CheckpointAggregate>,
    pub runs: Vec<PairedRunResult>,
    pub uncertainties: Vec<UncertaintyFlag>,
    pub inspect_only_preserved: bool,
    pub verdict: SavingsVerdict,
    pub preview_explanation: String,
}

/// Comparison testing whether a sustained-savings fixture reliably outranks a
/// tenfold-gap (rapid-regrowth) fixture across all paired runs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrderingComparison {
    pub schema: u8,
    pub checkpoint_uses: usize,
    pub sustained_fixture_id: String,
    pub rapid_regrowth_fixture_id: String,
    pub paired_runs_compared: usize,
    pub runs_matching_expected_order: usize,
    pub ordering_repeated_all_runs: bool,
    pub tenfold_gap_detected: bool,
    pub reliable: bool,
    pub uncertainties: Vec<UncertaintyFlag>,
    pub summary: String,
    pub preview_explanation: String,
}

fn signed_diff_u64(a: u64, b: u64) -> i64 {
    let diff = i128::from(a) - i128::from(b);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn signed_diff_i64(a: i64, b: i64) -> i64 {
    let diff = i128::from(a) - i128::from(b);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Classify a single checkpoint's retained savings honestly.
///
/// Any uncertainty flag forces `SavingsVerdict::Uncertain`; uncertain evidence
/// can never become `SustainedSavings`.
pub fn classify_checkpoint_savings(
    preview_eligible_bytes: u64,
    retained_free_space_fraction: Option<f64>,
    uncertainties: &[UncertaintyFlag],
) -> SavingsVerdict {
    if !uncertainties.is_empty() {
        return SavingsVerdict::Uncertain;
    }
    if preview_eligible_bytes == 0 {
        return SavingsVerdict::NothingEligible;
    }
    let Some(fraction) = retained_free_space_fraction else {
        return SavingsVerdict::Uncertain;
    };
    if !fraction.is_finite() {
        return SavingsVerdict::Uncertain;
    }
    if fraction <= TENFOLD_GAP_MAX_RETAINED_FRACTION {
        SavingsVerdict::RapidRegrowth
    } else if fraction >= SUSTAINED_MIN_RETAINED_FRACTION {
        SavingsVerdict::SustainedSavings
    } else {
        SavingsVerdict::PartialRegrowth
    }
}

/// Compare matched untouched and cleaned arm checkpoints.
pub fn compare_arm_checkpoints(
    preview_eligible_bytes: u64,
    untouched: ArmCheckpoint,
    cleaned: ArmCheckpoint,
    uncertainties: &[UncertaintyFlag],
) -> PairedCheckpointComparison {
    let uses = untouched.uses;
    let eligible_files_diff = signed_diff_u64(untouched.eligible_files, cleaned.eligible_files);
    let eligible_bytes_diff = signed_diff_u64(untouched.eligible_bytes, cleaned.eligible_bytes);
    let allocated_space_diff_bytes =
        signed_diff_u64(untouched.allocated_bytes, cleaned.allocated_bytes);
    let volume_free_space_diff_bytes = match (
        cleaned.volume_free_space_delta_bytes,
        untouched.volume_free_space_delta_bytes,
    ) {
        (Some(cleaned_delta), Some(untouched_delta)) => {
            Some(signed_diff_i64(cleaned_delta, untouched_delta))
        }
        _ => None,
    };

    let retained_savings_bytes = if allocated_space_diff_bytes > 0 {
        (allocated_space_diff_bytes as u64).min(preview_eligible_bytes)
    } else {
        0
    };
    let retained_free_space_fraction = if preview_eligible_bytes == 0 {
        None
    } else {
        Some((retained_savings_bytes as f64 / preview_eligible_bytes as f64).clamp(0.0, 1.0))
    };
    let preview_to_lasting_ratio = if preview_eligible_bytes == 0 || retained_savings_bytes == 0 {
        None
    } else {
        Some(preview_eligible_bytes as f64 / retained_savings_bytes as f64)
    };
    let repeat_task_overhead_ms =
        signed_diff_u64(cleaned.task_duration_ms, untouched.task_duration_ms);
    let inspect_only_untouched = untouched.inspect_only_files == cleaned.inspect_only_files
        && untouched.inspect_only_bytes == cleaned.inspect_only_bytes;
    let regrown_eligible_bytes = cleaned.eligible_bytes;
    let verdict = classify_checkpoint_savings(
        preview_eligible_bytes,
        retained_free_space_fraction,
        uncertainties,
    );

    PairedCheckpointComparison {
        uses,
        untouched,
        cleaned,
        eligible_files_diff,
        eligible_bytes_diff,
        allocated_space_diff_bytes,
        volume_free_space_diff_bytes,
        retained_savings_bytes,
        regrown_eligible_bytes,
        retained_free_space_fraction,
        preview_to_lasting_ratio,
        repeat_task_overhead_ms,
        inspect_only_untouched,
        verdict,
    }
}

/// Evaluate one paired run across its ordered checkpoints.
pub fn evaluate_paired_run(input: PairedRunInput) -> PairedRunResult {
    let mut uncertainty_set: BTreeSet<UncertaintyFlag> =
        input.uncertainties.iter().copied().collect();
    if input.allocation_counter == AllocationCounterKind::Unsupported {
        uncertainty_set.insert(UncertaintyFlag::UnsupportedAllocationCounter);
    }
    let uncertainties: Vec<UncertaintyFlag> = uncertainty_set.into_iter().collect();

    let checkpoints: Vec<PairedCheckpointComparison> = input
        .checkpoints
        .into_iter()
        .map(|(untouched, cleaned)| {
            compare_arm_checkpoints(
                input.preview_eligible_bytes,
                untouched,
                cleaned,
                &uncertainties,
            )
        })
        .collect();
    let inspect_only_preserved = checkpoints.iter().all(|c| c.inspect_only_untouched);

    PairedRunResult {
        run_index: input.run_index,
        preview_eligible_files: input.preview_eligible_files,
        preview_eligible_bytes: input.preview_eligible_bytes,
        cleaned_removed_files: input.cleaned_removed_files,
        cleaned_removed_bytes: input.cleaned_removed_bytes,
        allocation_counter: input.allocation_counter,
        checkpoints,
        uncertainties,
        inspect_only_preserved,
    }
}

fn median_i64(values: &mut [i64]) -> i64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        ((i128::from(values[mid - 1]) + i128::from(values[mid])) / 2) as i64
    }
}

fn median_u64(values: &mut [u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        ((u128::from(values[mid - 1]) + u128::from(values[mid])) / 2) as u64
    }
}

fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

/// Aggregate multiple paired runs for a single fixture into one privacy-safe report.
pub fn aggregate_paired_runs(
    fixture_id: impl Into<String>,
    target_id: impl Into<String>,
    runs: Vec<PairedRunResult>,
) -> FixtureExperimentReport {
    let fixture_id = fixture_id.into();
    let target_id = target_id.into();
    let paired_runs = runs.len();

    let mut uncertainty_set = BTreeSet::new();
    let mut allocation_counter = AllocationCounterKind::IsolatedDirectoryTree;
    let mut checkpoint_uses = BTreeSet::new();
    for run in &runs {
        for flag in &run.uncertainties {
            uncertainty_set.insert(*flag);
        }
        if run.allocation_counter == AllocationCounterKind::Unsupported {
            allocation_counter = AllocationCounterKind::Unsupported;
            uncertainty_set.insert(UncertaintyFlag::UnsupportedAllocationCounter);
        } else if run.allocation_counter == AllocationCounterKind::VolumeFreeSpaceAndDirectory
            && allocation_counter != AllocationCounterKind::Unsupported
        {
            allocation_counter = AllocationCounterKind::VolumeFreeSpaceAndDirectory;
        }
        for cp in &run.checkpoints {
            checkpoint_uses.insert(cp.uses);
        }
    }
    let uncertainties: Vec<UncertaintyFlag> = uncertainty_set.into_iter().collect();
    let inspect_only_preserved = runs.iter().all(|r| r.inspect_only_preserved);

    let mut checkpoint_summaries = Vec::new();
    for uses in checkpoint_uses {
        let matching: Vec<&PairedCheckpointComparison> = runs
            .iter()
            .filter_map(|r| r.checkpoints.iter().find(|c| c.uses == uses))
            .collect();
        let mut files_diffs: Vec<i64> = matching.iter().map(|c| c.eligible_files_diff).collect();
        let mut bytes_diffs: Vec<i64> = matching.iter().map(|c| c.eligible_bytes_diff).collect();
        let mut alloc_diffs: Vec<i64> = matching
            .iter()
            .map(|c| c.allocated_space_diff_bytes)
            .collect();
        let mut regrown: Vec<u64> = matching.iter().map(|c| c.regrown_eligible_bytes).collect();
        let mut overheads: Vec<i64> = matching.iter().map(|c| c.repeat_task_overhead_ms).collect();
        let per_run_retained_fractions: Vec<Option<f64>> = matching
            .iter()
            .map(|c| c.retained_free_space_fraction)
            .collect();
        let mut finite_fractions: Vec<f64> = per_run_retained_fractions
            .iter()
            .copied()
            .flatten()
            .filter(|v| v.is_finite())
            .collect();
        let min_alloc = alloc_diffs.iter().copied().min().unwrap_or(0);
        let max_alloc = alloc_diffs.iter().copied().max().unwrap_or(0);
        let median_retained = median_f64(&mut finite_fractions);
        let min_retained = finite_fractions.first().copied();
        let max_retained = finite_fractions.last().copied();
        let inspect_only_untouched_all_runs = matching.iter().all(|c| c.inspect_only_untouched);
        let any_eligible = runs.iter().any(|r| r.preview_eligible_bytes > 0);
        let verdict = classify_checkpoint_savings(
            if any_eligible { 1 } else { 0 },
            median_retained,
            &uncertainties,
        );

        checkpoint_summaries.push(CheckpointAggregate {
            uses,
            paired_runs: matching.len(),
            median_eligible_files_diff: median_i64(&mut files_diffs),
            median_eligible_bytes_diff: median_i64(&mut bytes_diffs),
            median_allocated_space_diff_bytes: median_i64(&mut alloc_diffs),
            min_allocated_space_diff_bytes: min_alloc,
            max_allocated_space_diff_bytes: max_alloc,
            median_regrown_eligible_bytes: median_u64(&mut regrown),
            median_retained_free_space_fraction: median_retained,
            min_retained_free_space_fraction: min_retained,
            max_retained_free_space_fraction: max_retained,
            median_repeat_task_overhead_ms: median_i64(&mut overheads),
            per_run_retained_fractions,
            inspect_only_untouched_all_runs,
            verdict,
        });
    }

    // Overall verdict tracks the final (largest repeat-use) checkpoint so early
    // temporary savings cannot hide later regrowth.
    let overall_verdict = if !uncertainties.is_empty() {
        SavingsVerdict::Uncertain
    } else if let Some(last) = checkpoint_summaries.last() {
        last.verdict
    } else {
        SavingsVerdict::NothingEligible
    };

    FixtureExperimentReport {
        schema: REGROWTH_SCHEMA,
        fixture_id,
        target_id,
        paired_runs,
        allocation_counter,
        checkpoint_summaries,
        runs,
        uncertainties,
        inspect_only_preserved,
        verdict: overall_verdict,
        preview_explanation: overall_verdict.preview_explanation().to_owned(),
    }
}

/// Test whether a sustained-savings fixture reliably outranks a tenfold-gap
/// (rapid-regrowth) fixture across every paired run at `checkpoint_uses`.
///
/// If any paired run reverses the ordering or either fixture reports blocking
/// allocation uncertainty, `reliable` is `false` and the report instructs to
/// document uncertainty and stop.
pub fn compare_fixture_ordering(
    sustained: &FixtureExperimentReport,
    rapid_regrowth: &FixtureExperimentReport,
    checkpoint_uses: usize,
) -> OrderingComparison {
    let mut uncertainty_set = BTreeSet::new();
    for flag in &sustained.uncertainties {
        uncertainty_set.insert(*flag);
    }
    for flag in &rapid_regrowth.uncertainties {
        uncertainty_set.insert(*flag);
    }

    let sustained_cp = sustained
        .checkpoint_summaries
        .iter()
        .find(|c| c.uses == checkpoint_uses);
    let rapid_cp = rapid_regrowth
        .checkpoint_summaries
        .iter()
        .find(|c| c.uses == checkpoint_uses);

    let (paired_runs_compared, runs_matching_expected_order, tenfold_gap_detected) =
        match (sustained_cp, rapid_cp) {
            (Some(s_cp), Some(r_cp)) => {
                let count = s_cp
                    .per_run_retained_fractions
                    .len()
                    .min(r_cp.per_run_retained_fractions.len());
                let mut matching = 0usize;
                for i in 0..count {
                    if let (Some(s_frac), Some(r_frac)) = (
                        s_cp.per_run_retained_fractions[i],
                        r_cp.per_run_retained_fractions[i],
                    ) && s_frac > r_frac
                    {
                        matching += 1;
                    }
                }
                let tenfold = match (
                    s_cp.median_retained_free_space_fraction,
                    r_cp.median_retained_free_space_fraction,
                ) {
                    (Some(s_med), Some(r_med)) => {
                        r_med <= TENFOLD_GAP_MAX_RETAINED_FRACTION
                            && s_med >= SUSTAINED_MIN_RETAINED_FRACTION
                            && (r_med == 0.0 || (s_med / r_med) >= TENFOLD_SEPARATION_FACTOR)
                    }
                    _ => false,
                };
                (count, matching, tenfold)
            }
            _ => (0, 0, false),
        };

    let ordering_repeated_all_runs =
        paired_runs_compared > 0 && runs_matching_expected_order == paired_runs_compared;
    if !ordering_repeated_all_runs {
        uncertainty_set.insert(UncertaintyFlag::NoisyOrdering);
    }

    let uncertainties: Vec<UncertaintyFlag> = uncertainty_set.into_iter().collect();
    let reliable = ordering_repeated_all_runs && tenfold_gap_detected && uncertainties.is_empty();

    let summary = if reliable {
        format!(
            "Reliable separation at {checkpoint_uses} uses: '{}' outranked '{}' in {runs_matching_expected_order}/{paired_runs_compared} paired runs with a >=10x preview-to-lasting-savings gap.",
            sustained.fixture_id, rapid_regrowth.fixture_id
        )
    } else if !ordering_repeated_all_runs {
        format!(
            "Noisy ordering at {checkpoint_uses} uses: '{}' outranked '{}' in only {runs_matching_expected_order}/{paired_runs_compared} paired runs. Document uncertainty and stop.",
            sustained.fixture_id, rapid_regrowth.fixture_id
        )
    } else if !uncertainties.is_empty() {
        format!(
            "Uncertain comparison at {checkpoint_uses} uses despite {runs_matching_expected_order}/{paired_runs_compared} ordered runs: blocking allocation uncertainty present. Document uncertainty and stop."
        )
    } else {
        format!(
            "Insufficient gap at {checkpoint_uses} uses ({runs_matching_expected_order}/{paired_runs_compared} ordered runs did not reach the 10x preview-to-lasting-savings threshold). Document uncertainty and stop."
        )
    };

    let preview_explanation = if reliable {
        "Preview-only note: repeated offline runs reliably separated sustained cache savings from rapid regrowth. Cleanup previews show bytes eligible now, not guaranteed lasting free space; cleanup authority and consent remain unchanged."
            .to_owned()
    } else {
        SavingsVerdict::Uncertain.preview_explanation().to_owned()
    };

    OrderingComparison {
        schema: REGROWTH_SCHEMA,
        checkpoint_uses,
        sustained_fixture_id: sustained.fixture_id.clone(),
        rapid_regrowth_fixture_id: rapid_regrowth.fixture_id.clone(),
        paired_runs_compared,
        runs_matching_expected_order,
        ordering_repeated_all_runs,
        tenfold_gap_detected,
        reliable,
        uncertainties,
        summary,
        preview_explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_checkpoint(
        uses: usize,
        eligible_files: u64,
        eligible_bytes: u64,
        allocated_bytes: u64,
        task_duration_ms: u64,
        inspect_only: Option<(u64, u64)>,
    ) -> ArmCheckpoint {
        ArmCheckpoint {
            uses,
            eligible_files,
            eligible_bytes,
            logical_bytes: allocated_bytes,
            allocated_bytes,
            volume_free_space_delta_bytes: None,
            task_duration_ms,
            inspect_only_files: inspect_only.map(|(f, _)| f),
            inspect_only_bytes: inspect_only.map(|(_, b)| b),
        }
    }

    fn make_paired_runs(
        retained_per_run: &[u64],
        preview_bytes: u64,
        uncertainties: &[UncertaintyFlag],
    ) -> Vec<PairedRunResult> {
        retained_per_run
            .iter()
            .enumerate()
            .map(|(idx, &retained)| {
                let regrown = preview_bytes.saturating_sub(retained);
                evaluate_paired_run(PairedRunInput {
                    run_index: idx,
                    preview_eligible_files: 20,
                    preview_eligible_bytes: preview_bytes,
                    cleaned_removed_files: 20,
                    cleaned_removed_bytes: preview_bytes,
                    allocation_counter: AllocationCounterKind::IsolatedDirectoryTree,
                    checkpoints: vec![
                        (
                            sample_checkpoint(
                                1,
                                20,
                                preview_bytes,
                                preview_bytes,
                                10,
                                Some((12, 4096)),
                            ),
                            sample_checkpoint(1, 2, regrown, regrown, 25, Some((12, 4096))),
                        ),
                        (
                            sample_checkpoint(
                                10,
                                20,
                                preview_bytes,
                                preview_bytes,
                                10,
                                Some((12, 4096)),
                            ),
                            sample_checkpoint(10, 2, regrown, regrown, 11, Some((12, 4096))),
                        ),
                    ],
                    uncertainties: uncertainties.to_vec(),
                })
            })
            .collect()
    }

    #[test]
    fn immediate_full_regrowth_is_reported_as_rapid_regrowth_never_sustained() {
        let runs = make_paired_runs(&[0, 0, 0, 0, 0], 100_000, &[]);
        let report = aggregate_paired_runs(
            "negative-control-immediate-regrowth",
            "dev.residue.cargo-cache",
            runs,
        );
        assert_eq!(report.verdict, SavingsVerdict::RapidRegrowth);
        assert_ne!(report.verdict, SavingsVerdict::SustainedSavings);
        assert!(report.preview_explanation.contains("tenfold gap"));
        assert!(report.preview_explanation.contains("unchanged"));
        for cp in &report.checkpoint_summaries {
            assert_eq!(cp.median_retained_free_space_fraction, Some(0.0));
            assert_eq!(cp.median_regrown_eligible_bytes, 100_000);
            assert_eq!(cp.verdict, SavingsVerdict::RapidRegrowth);
        }
    }

    #[test]
    fn tenfold_gap_and_sustained_savings_separate_reliably_across_five_paired_runs() {
        let sustained = aggregate_paired_runs(
            "cargo-stale-archives",
            "dev.residue.cargo-cache",
            make_paired_runs(&[95_000, 94_000, 96_000, 95_000, 95_000], 100_000, &[]),
        );
        let rapid = aggregate_paired_runs(
            "cargo-active-rebuild",
            "dev.residue.cargo-cache",
            make_paired_runs(&[5_000, 4_000, 5_000, 6_000, 5_000], 100_000, &[]),
        );

        assert_eq!(sustained.verdict, SavingsVerdict::SustainedSavings);
        assert_eq!(rapid.verdict, SavingsVerdict::RapidRegrowth);

        let cmp_1 = compare_fixture_ordering(&sustained, &rapid, 1);
        let cmp_10 = compare_fixture_ordering(&sustained, &rapid, 10);
        for cmp in [&cmp_1, &cmp_10] {
            assert!(cmp.reliable);
            assert!(cmp.ordering_repeated_all_runs);
            assert!(cmp.tenfold_gap_detected);
            assert_eq!(cmp.runs_matching_expected_order, 5);
            assert_eq!(cmp.paired_runs_compared, 5);
            assert!(cmp.uncertainties.is_empty());
        }
    }

    #[test]
    fn noisy_ordering_across_five_runs_stops_and_documents_uncertainty() {
        let sustained = aggregate_paired_runs(
            "fixture-a",
            "browser.residue.firefox-cache",
            make_paired_runs(&[90_000, 90_000, 2_000, 90_000, 90_000], 100_000, &[]),
        );
        let rapid = aggregate_paired_runs(
            "fixture-b",
            "browser.residue.firefox-cache",
            make_paired_runs(&[5_000, 5_000, 10_000, 5_000, 5_000], 100_000, &[]),
        );

        let cmp = compare_fixture_ordering(&sustained, &rapid, 10);
        assert!(!cmp.reliable);
        assert!(!cmp.ordering_repeated_all_runs);
        assert_eq!(cmp.runs_matching_expected_order, 4);
        assert!(cmp.uncertainties.contains(&UncertaintyFlag::NoisyOrdering));
        assert!(cmp.summary.contains("Document uncertainty and stop"));
    }

    #[test]
    fn allocation_uncertainties_always_prevent_sustained_savings_claim() {
        for flag in [
            UncertaintyFlag::BackgroundWrites,
            UncertaintyFlag::SharedExtents,
            UncertaintyFlag::UnsupportedAllocationCounter,
        ] {
            assert!(!flag.description().is_empty());
            let runs =
                make_paired_runs(&[95_000, 95_000, 95_000, 95_000, 95_000], 100_000, &[flag]);
            let report =
                aggregate_paired_runs("uncertain-fixture", "dev.residue.cargo-cache", runs);
            assert_eq!(report.verdict, SavingsVerdict::Uncertain);
            assert!(report.uncertainties.contains(&flag));
            assert!(report.preview_explanation.contains("uncertainty"));
        }

        // Unsupported allocation counter kind automatically inserts UnsupportedAllocationCounter.
        let run = evaluate_paired_run(PairedRunInput {
            run_index: 0,
            preview_eligible_files: 5,
            preview_eligible_bytes: 50_000,
            cleaned_removed_files: 5,
            cleaned_removed_bytes: 50_000,
            allocation_counter: AllocationCounterKind::Unsupported,
            checkpoints: vec![(
                sample_checkpoint(1, 5, 50_000, 50_000, 5, None),
                sample_checkpoint(1, 0, 0, 0, 10, None),
            )],
            uncertainties: Vec::new(),
        });
        assert!(
            run.uncertainties
                .contains(&UncertaintyFlag::UnsupportedAllocationCounter)
        );
        assert_eq!(run.checkpoints[0].verdict, SavingsVerdict::Uncertain);
    }

    #[test]
    fn partial_regrowth_and_nothing_eligible_and_free_space_delta_behave_honestly() {
        assert_eq!(
            classify_checkpoint_savings(0, None, &[]),
            SavingsVerdict::NothingEligible
        );
        assert_eq!(
            classify_checkpoint_savings(1000, Some(0.30), &[]),
            SavingsVerdict::PartialRegrowth
        );
        assert_eq!(
            classify_checkpoint_savings(1000, Some(f64::NAN), &[]),
            SavingsVerdict::Uncertain
        );
        assert!(
            SavingsVerdict::PartialRegrowth
                .preview_explanation()
                .contains("smaller")
        );
        assert!(
            SavingsVerdict::NothingEligible
                .preview_explanation()
                .contains("no eligible")
        );
        assert_eq!(free_space_delta_bytes(Some(1000), Some(1500)), Some(500));
        assert_eq!(free_space_delta_bytes(Some(1500), Some(1000)), Some(-500));
        assert_eq!(free_space_delta_bytes(None, Some(1000)), None);
        assert_eq!(free_space_delta_bytes(Some(0), Some(u64::MAX)), None);
    }

    #[test]
    fn measure_directory_allocation_detects_hard_links_and_skips_missing_root() {
        let base = std::env::temp_dir().join(format!("privr-regrowth-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        assert_eq!(
            measure_directory_allocation(&base).unwrap(),
            DirectoryAllocation::default()
        );

        fs::create_dir_all(base.join("sub")).unwrap();
        let file_a = base.join("a.bin");
        let file_b = base.join("sub/b.bin");
        fs::write(&file_a, vec![0xAB; 4096]).unwrap();
        let clean_alloc = measure_directory_allocation(&base).unwrap();
        assert_eq!(clean_alloc.file_count, 1);
        assert_eq!(clean_alloc.logical_bytes, 4096);
        assert!(!clean_alloc.has_shared_extents);

        fs::hard_link(&file_a, &file_b).unwrap();
        let linked_alloc = measure_directory_allocation(&base).unwrap();
        assert_eq!(linked_alloc.file_count, 2);
        assert!(linked_alloc.has_shared_extents);

        // Read-only probe never panics and returns a typed counter state.
        let vol = probe_volume_free_space(&base);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert_eq!(
                vol.counter_kind,
                AllocationCounterKind::VolumeFreeSpaceAndDirectory
            );
            assert!(vol.available_bytes.is_some());
        }
        #[cfg(windows)]
        {
            assert_eq!(vol.counter_kind, AllocationCounterKind::Unsupported);
            assert_eq!(vol.available_bytes, None);
        }

        let _ = fs::remove_dir_all(&base);
    }
}
