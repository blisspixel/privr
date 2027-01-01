//! Read-only inventory of one explicitly named, harness-owned scratch root.
//!
//! Each direct child is one job. Only a valid closing receipt makes its bytes
//! count, and any doubt met while walking keeps the whole job out.
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, Metadata};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use super::{Check, Count, MAX_DEPTH, directory, metadata, reason};
use crate::model::inventory::State;
use crate::model::scratch::{
    Disposable, Kept, RECEIPT_MAX_BYTES, RECEIPT_NAME, ScratchInventory, judge_receipt,
};

const MEASUREMENT: &str = if cfg!(unix) {
    "Point-in-time snapshot of closed jobs only, receipts included. Reclaimable bytes are allocated blocks and exclude files hard-linked outside those jobs. Compression and shared extents can still free less."
} else {
    "Point-in-time snapshot of closed jobs only, receipts included. Sizes are logical. Reclaimable bytes are not available because allocated size is not read on this platform."
};

/// Called after each job is walked, then with `None` before totals are
/// finished. Tests use it to change the tree at those moments.
type Observe<'a> = &'a mut dyn FnMut(Option<&Path>);

/// Why a job stopped: kept on its own, or the whole root cannot be reported.
enum Stop {
    Keep(Kept),
    Root(State),
}

impl From<State> for Stop {
    fn from(state: State) -> Self {
        match state {
            State::Limit => Self::Root(State::Limit),
            State::Linked => Self::Keep(Kept::Linked),
            _ => Self::Keep(Kept::Unreadable),
        }
    }
}

/// The facts every entry must share with the root.
#[derive(Clone, Copy)]
struct Boundary {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    owner: u32,
}

impl Boundary {
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn of(root: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            #[cfg(unix)]
            device: root.dev(),
            #[cfg(unix)]
            owner: root.uid(),
        }
    }

    /// Windows mount points are reparse points, which `metadata` refuses.
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn contains(self, entry: &Metadata) -> Result<(), Kept> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if entry.dev() != self.device {
                return Err(Kept::OtherFilesystem);
            }
            if entry.uid() != self.owner {
                return Err(Kept::ForeignOwner);
            }
        }
        Ok(())
    }
}

/// Ties a later look at a path to the directory first seen there. Creation
/// time, where known, tells apart a directory that reused a freed file number.
#[derive(Debug, Eq, PartialEq)]
struct Identity {
    file: (u64, u64),
    created: Option<SystemTime>,
}

#[cfg(unix)]
fn file_number(_: &Path, m: &Metadata) -> Check<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Ok((m.dev(), m.ino()))
}

#[cfg(windows)]
fn file_number(path: &Path, _: &Metadata) -> Check<(u64, u64)> {
    let handle = winapi_util::Handle::from_path_any(path).map_err(reason)?;
    let info = winapi_util::file::information(&handle).map_err(reason)?;
    Ok((info.volume_serial_number(), info.file_index()))
}

#[cfg(not(any(unix, windows)))]
fn file_number(_: &Path, _: &Metadata) -> Check<(u64, u64)> {
    Err(State::Unsupported)
}

fn identity(path: &Path, m: &Metadata) -> Check<Identity> {
    Ok(Identity {
        file: file_number(path, m)?,
        created: m.created().ok(),
    })
}

/// The user running the command, where a safe call for it is available.
fn effective_user() -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return Some(nix::unistd::geteuid().as_raw());
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

/// Allocated bytes. Zero is a real answer for a fully sparse file, so it never
/// falls back to the logical size.
#[cfg_attr(not(unix), allow(unused_variables))]
fn allocated(m: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    0
}

/// The identity and total name count of a file with several hard links.
type Link = ((u64, u64), u64);

#[cfg(unix)]
fn shared_link(_: &Path, m: &Metadata) -> Check<Option<Link>> {
    use std::os::unix::fs::MetadataExt;
    Ok((m.nlink() > 1).then(|| ((m.dev(), m.ino()), m.nlink())))
}

#[cfg(windows)]
fn shared_link(path: &Path, _: &Metadata) -> Check<Option<Link>> {
    let file = fs::File::open(path).map_err(reason)?;
    let info = winapi_util::file::information(&file).map_err(reason)?;
    let links = info.number_of_links();
    Ok((links > 1).then(|| ((info.volume_serial_number(), info.file_index()), links)))
}

#[cfg(not(any(unix, windows)))]
fn shared_link(_: &Path, _: &Metadata) -> Check<Option<Link>> {
    Err(State::Unsupported)
}

#[derive(Clone, Copy, Default)]
struct Size {
    logical: u64,
    allocated: u64,
}

impl Size {
    fn plus(self, other: Self) -> Option<Self> {
        Some(Self {
            logical: self.logical.checked_add(other.logical)?,
            allocated: self.allocated.checked_add(other.allocated)?,
        })
    }
}

#[derive(Default)]
struct Shared {
    size: Size,
    /// Names seen inside disposable jobs.
    seen: u64,
    /// Names the filesystem reports in total.
    links: u64,
}

#[derive(Default)]
struct Tally {
    files: u64,
    /// Files with exactly one name.
    single: Size,
    shared: HashMap<(u64, u64), Shared>,
}

impl Tally {
    fn add(&mut self, size: Size, link: Option<Link>) -> Check<()> {
        self.files += 1;
        if let Some((id, links)) = link {
            let seen = 1;
            self.merge_link(id, Shared { size, seen, links });
        } else {
            self.single = self.single.plus(size).ok_or(State::Limit)?;
        }
        Ok(())
    }

    fn merge_link(&mut self, id: (u64, u64), other: Shared) {
        let entry = self.shared.entry(id).or_default();
        entry.size.logical = entry.size.logical.max(other.size.logical);
        entry.size.allocated = entry.size.allocated.max(other.size.allocated);
        entry.seen += other.seen;
        entry.links = entry.links.max(other.links);
    }

    fn merge(&mut self, job: Self) -> Check<()> {
        self.files += job.files;
        self.single = self.single.plus(job.single).ok_or(State::Limit)?;
        for (id, shared) in job.shared {
            self.merge_link(id, shared);
        }
        Ok(())
    }

    fn finish(self, jobs: u64) -> Check<Disposable> {
        let sum = |only_inside: bool| {
            self.shared
                .values()
                .filter(|s| !only_inside || s.seen == s.links)
                .try_fold(self.single, |total, s| total.plus(s.size))
                .ok_or(State::Limit)
        };
        Ok(Disposable {
            jobs,
            files: self.files,
            logical_bytes: sum(false)?.logical,
            reclaimable_bytes: if cfg!(unix) {
                Some(sum(true)?.allocated)
            } else {
                None
            },
        })
    }
}

fn open_receipt(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        // A receipt swapped for a link or a pipe must neither redirect nor block.
        options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits());
    }
    options.open(path)
}

fn check_receipt(job: &Path, boundary: Boundary) -> Result<(), Kept> {
    let path = job.join(RECEIPT_NAME);
    let m = metadata(&path).map_err(|state| match state {
        State::Missing => Kept::NoReceipt,
        State::Linked => Kept::Linked,
        _ => Kept::Unreadable,
    })?;
    boundary.contains(&m)?;
    if !m.is_file() || m.len() > RECEIPT_MAX_BYTES {
        return Err(Kept::MalformedReceipt);
    }
    let mut bytes = Vec::new();
    open_receipt(&path)
        .and_then(|file| file.take(RECEIPT_MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| Kept::Unreadable)?;
    if bytes.len() as u64 > RECEIPT_MAX_BYTES {
        return Err(Kept::MalformedReceipt);
    }
    judge_receipt(&bytes)
}

fn walk(
    dir: &Path,
    depth: usize,
    boundary: Boundary,
    count: &mut Count,
    tally: &mut Tally,
) -> Result<(), Stop> {
    if depth > MAX_DEPTH {
        return Err(Stop::Keep(Kept::TooDeep));
    }
    directory(dir)?;
    for entry in fs::read_dir(dir).map_err(reason)? {
        count.visit()?;
        let entry = entry.map_err(reason)?;
        let name = entry.file_name();
        if depth > 0 && name.eq_ignore_ascii_case(RECEIPT_NAME) {
            return Err(Stop::Keep(Kept::NestedJob));
        }
        if name.eq_ignore_ascii_case(".git") {
            return Err(Stop::Keep(Kept::Repository));
        }
        let path = entry.path();
        let m = metadata(&path)?;
        boundary.contains(&m).map_err(Stop::Keep)?;
        if m.is_dir() {
            walk(&path, depth + 1, boundary, count, tally)?;
        } else if m.is_file() {
            let size = Size {
                logical: m.len(),
                allocated: allocated(&m),
            };
            tally.add(size, shared_link(&path, &m)?)?;
        } else {
            return Err(Stop::Keep(Kept::UnsupportedEntry));
        }
    }
    Ok(())
}

/// A closed job and the directory its bytes were measured in.
struct Measured {
    path: PathBuf,
    identity: Identity,
    tally: Tally,
}

impl Measured {
    /// The same directory is still there, and its owner still calls it closed.
    fn recheck(&self, boundary: Boundary) -> Result<(), Kept> {
        let now = metadata(&self.path).and_then(|m| identity(&self.path, &m));
        match now {
            Ok(now) if now == self.identity => check_receipt(&self.path, boundary),
            Ok(_) | Err(State::Missing) => Err(Kept::Changed),
            Err(State::Linked) => Err(Kept::Linked),
            Err(_) => Err(Kept::Unreadable),
        }
    }
}

fn job(
    path: PathBuf,
    boundary: Boundary,
    count: &mut Count,
    observe: Observe,
) -> Result<Measured, Stop> {
    let m = metadata(&path)?;
    if !m.is_dir() {
        return Err(Stop::Keep(Kept::NotAJob));
    }
    boundary.contains(&m).map_err(Stop::Keep)?;
    let identity = identity(&path, &m)?;
    check_receipt(&path, boundary).map_err(Stop::Keep)?;
    let mut tally = Tally::default();
    walk(&path, 0, boundary, count, &mut tally)?;
    let job = Measured {
        path,
        identity,
        tally,
    };
    observe(Some(&job.path));
    job.recheck(boundary).map_err(Stop::Keep)?;
    Ok(job)
}

/// A root that is itself a job or a repository does not hold separate jobs.
fn holds_only_jobs(root: &Path) -> Check<()> {
    for (name, state) in [(RECEIPT_NAME, State::Job), (".git", State::Repository)] {
        match metadata(&root.join(name)) {
            Err(State::Missing) => (),
            _ => return Err(state),
        }
    }
    Ok(())
}

fn measure_with(
    root: &Path,
    user: Option<u32>,
    count: &mut Count,
    observe: Observe,
) -> Check<(Disposable, BTreeMap<Kept, u64>)> {
    // Windows would resolve a parent component by text alone. Refuse it on
    // every platform before the path is made absolute.
    if root.components().any(|part| part == Component::ParentDir) {
        return Err(State::Unknown);
    }
    let root = &std::path::absolute(root).map_err(reason)?;
    directory(root)?;
    let m = metadata(root)?;
    let boundary = Boundary::of(&m);
    #[cfg(unix)]
    if user.is_some_and(|user| user != boundary.owner) {
        return Err(State::ForeignOwner);
    }
    #[cfg(not(unix))]
    let _ = user;
    let started = identity(root, &m)?;
    holds_only_jobs(root)?;

    let mut measured = Vec::new();
    let mut kept = BTreeMap::new();
    for entry in fs::read_dir(root).map_err(reason)? {
        count.visit()?;
        match job(entry.map_err(reason)?.path(), boundary, count, observe) {
            Ok(job) => measured.push(job),
            Err(Stop::Keep(reason)) => *kept.entry(reason).or_insert(0) += 1,
            Err(Stop::Root(state)) => return Err(state),
        }
    }

    // Measuring later jobs takes time, so look at every counted job again.
    observe(None);
    let mut total = Tally::default();
    let mut jobs = 0;
    for job in measured {
        match job.recheck(boundary) {
            Ok(()) => {
                total.merge(job.tally)?;
                jobs += 1;
            }
            Err(reason) => *kept.entry(reason).or_insert(0) += 1,
        }
    }
    let ended = metadata(root).and_then(|m| identity(root, &m));
    if ended != Ok(started) {
        return Err(State::Changed);
    }
    holds_only_jobs(root)?;
    Ok((total.finish(jobs)?, kept))
}

fn measure(root: &Path) -> Check<(Disposable, BTreeMap<Kept, u64>)> {
    measure_with(root, effective_user(), &mut Count::default(), &mut |_| ())
}

pub(crate) fn inspect(root: &Path) -> ScratchInventory {
    ScratchInventory::new(MEASUREMENT, measure(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOSED: &str =
        r#"{"schema":1,"kind":"privr.job-scratch","state":"completed","resumable":false}"#;

    struct Root(PathBuf);

    impl Root {
        fn new(name: &str) -> Self {
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
            let root = base.join(format!("privr-scratch-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn job(&self, name: &str, receipt: Option<&str>) -> PathBuf {
            let job = self.0.join(name);
            fs::create_dir(&job).unwrap();
            if let Some(receipt) = receipt {
                fs::write(job.join(RECEIPT_NAME), receipt).unwrap();
            }
            job
        }

        fn measure(&self) -> (Disposable, BTreeMap<Kept, u64>) {
            measure(&self.0).unwrap()
        }
    }

    /// What the given files hold on disk, or nothing where that is not read.
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn on_disk(files: &[PathBuf]) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let size = |path: &PathBuf| {
                // Settle delayed allocation so both reads agree.
                let file = fs::File::open(path).unwrap();
                file.sync_all().unwrap();
                file.metadata().unwrap().blocks() * 512
            };
            Some(files.iter().map(size).sum())
        }
        #[cfg(not(unix))]
        None
    }

    fn swap(one: &Path, other: &Path) {
        let aside = other.with_extension("aside");
        fs::rename(one, &aside).unwrap();
        fs::rename(other, one).unwrap();
        fs::rename(aside, other).unwrap();
    }

    fn observed(
        root: &Root,
        mut observe: impl FnMut(Option<&Path>),
    ) -> Check<(Disposable, BTreeMap<Kept, u64>)> {
        measure_with(
            &root.0,
            effective_user(),
            &mut Count::default(),
            &mut observe,
        )
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_closed_jobs_count_and_every_other_entry_keeps_its_reason() {
        let root = Root::new("reasons");
        let closed = root.job("closed", Some(CLOSED));
        fs::create_dir(closed.join("nested")).unwrap();
        fs::write(closed.join("nested/a"), b"12345").unwrap();
        for (name, receipt) in [
            ("active", Some(CLOSED.replace("completed", "active"))),
            ("resumable", Some(CLOSED.replace("false", "true"))),
            ("bare", None),
            ("broken", Some("{".to_owned())),
            (
                "later",
                Some(CLOSED.replace("\"schema\":1", "\"schema\":9")),
            ),
            ("large", Some(format!("{CLOSED}{}", " ".repeat(5000)))),
        ] {
            let job = root.job(name, receipt.as_deref());
            fs::write(job.join("keep"), b"never counted").unwrap();
        }
        let outer = root.job("outer", Some(CLOSED));
        fs::create_dir(outer.join("inner")).unwrap();
        fs::write(outer.join("inner").join(RECEIPT_NAME), CLOSED).unwrap();
        let repository = root.job("repository", Some(CLOSED));
        fs::write(repository.join(".git"), b"gitdir: elsewhere").unwrap();
        let receipt_directory = root.job("receipt-directory", None);
        fs::create_dir(receipt_directory.join(RECEIPT_NAME)).unwrap();
        fs::write(root.0.join("loose-file"), b"x").unwrap();

        let on_disk = on_disk(&[closed.join(RECEIPT_NAME), closed.join("nested/a")]);
        let (disposable, kept) = root.measure();
        let bytes = CLOSED.len() as u64 + 5;
        assert_eq!(
            disposable,
            Disposable {
                jobs: 1,
                files: 2,
                logical_bytes: bytes,
                reclaimable_bytes: on_disk,
            }
        );
        assert_eq!(
            kept,
            BTreeMap::from([
                (Kept::Active, 1),
                (Kept::Resumable, 1),
                (Kept::NoReceipt, 1),
                (Kept::MalformedReceipt, 3),
                (Kept::UnsupportedReceipt, 1),
                (Kept::NestedJob, 1),
                (Kept::Repository, 1),
                (Kept::NotAJob, 1),
            ])
        );
    }

    #[test]
    fn a_hard_link_outside_the_closed_jobs_is_not_reclaimable() {
        let root = Root::new("links");
        let first = root.job("first", Some(CLOSED));
        let second = root.job("second", Some(CLOSED));
        let active = root.job("active", Some(&CLOSED.replace("completed", "active")));
        // One name survives in a job that is still active.
        fs::write(first.join("shared"), vec![0; 1000]).unwrap();
        fs::hard_link(first.join("shared"), active.join("shared")).unwrap();
        // Every name is inside closed jobs, so the file goes away with them.
        fs::write(first.join("internal"), vec![0; 200]).unwrap();
        fs::hard_link(first.join("internal"), second.join("internal")).unwrap();
        fs::write(second.join("unshared"), vec![0; 30]).unwrap();

        let on_disk = on_disk(&[
            first.join(RECEIPT_NAME),
            second.join(RECEIPT_NAME),
            first.join("internal"),
            second.join("unshared"),
        ]);
        let (disposable, kept) = root.measure();
        let receipts = 2 * CLOSED.len() as u64;
        assert_eq!(disposable.jobs, 2);
        assert_eq!(disposable.files, 6);
        assert_eq!(disposable.logical_bytes, receipts + 1230);
        assert_eq!(disposable.reclaimable_bytes, on_disk);
        assert_eq!(kept, BTreeMap::from([(Kept::Active, 1)]));
    }

    #[test]
    fn an_empty_or_unusable_root_is_distinguished() {
        let root = Root::new("root");
        assert_eq!(root.measure(), (root_total(), BTreeMap::new()));
        assert_eq!(
            measure(&root.0.join("missing")).unwrap_err(),
            State::Missing
        );
        let file = root.0.join("file");
        fs::write(&file, b"x").unwrap();
        assert_eq!(measure(&file).unwrap_err(), State::Unknown);
        for path in ["..", "missing/.."] {
            assert_eq!(
                measure(Path::new(path)).unwrap_err(),
                State::Unknown,
                "a parent component is never resolved"
            );
        }
    }

    #[test]
    fn a_root_that_is_a_job_or_a_repository_is_refused() {
        for (name, content, state) in [
            (RECEIPT_NAME, CLOSED, State::Job),
            (RECEIPT_NAME, "{", State::Job),
            (".git", "gitdir: elsewhere", State::Repository),
        ] {
            let root = Root::new("root-job");
            root.job("closed", Some(CLOSED));
            fs::write(root.0.join(name), content).unwrap();
            assert_eq!(measure(&root.0).unwrap_err(), state);
            // The same entry appearing while the root is measured.
            fs::remove_file(root.0.join(name)).unwrap();
            let late = observed(&root, |job| {
                if job.is_none() {
                    fs::write(root.0.join(name), content).unwrap();
                }
            });
            assert_eq!(late.unwrap_err(), state);
        }
    }

    #[test]
    fn a_job_past_the_depth_limit_is_kept_without_hiding_the_others() {
        let root = Root::new("depth");
        root.job("closed", Some(CLOSED));
        let mut deep = root.job("deep", Some(CLOSED));
        for _ in 0..=MAX_DEPTH {
            deep.push("d");
        }
        fs::create_dir_all(deep).unwrap();
        let (disposable, kept) = root.measure();
        assert_eq!(disposable.jobs, 1);
        assert_eq!(kept, BTreeMap::from([(Kept::TooDeep, 1)]));
    }

    #[test]
    fn the_entry_limit_covers_the_root_and_every_job_together() {
        let limited = |root: &Root, visited| {
            let mut count = Count {
                visited,
                ..Count::default()
            };
            measure_with(&root.0, effective_user(), &mut count, &mut |_| ())
        };
        let entries = Root::new("entries");
        fs::write(entries.0.join("loose-file"), b"x").unwrap();
        assert!(limited(&entries, super::super::MAX_ENTRIES - 1).is_ok());
        assert_eq!(
            limited(&entries, super::super::MAX_ENTRIES).unwrap_err(),
            State::Limit
        );
        // The job directory itself fits. The receipt inside it does not.
        let inside = Root::new("entries-inside");
        inside.job("closed", Some(CLOSED));
        assert_eq!(
            limited(&inside, super::super::MAX_ENTRIES - 1).unwrap_err(),
            State::Limit
        );
    }

    #[test]
    fn a_job_reopened_during_inspection_is_kept() {
        let root = Root::new("reopened");
        let receipt = root.job("job", Some(CLOSED)).join(RECEIPT_NAME);
        let active = CLOSED.replace("completed", "active");
        let kept = BTreeMap::from([(Kept::Active, 1)]);
        // Reopened after its walk, then closed again before the totals.
        let result = observed(&root, |job| {
            let now = if job.is_some() { &active } else { CLOSED };
            fs::write(&receipt, now).unwrap();
        });
        assert_eq!(result.unwrap(), (root_total(), kept.clone()));
        // Reopened only once every job was walked.
        let result = observed(&root, |job| {
            if job.is_none() {
                fs::write(&receipt, &active).unwrap();
            }
        });
        assert_eq!(result.unwrap(), (root_total(), kept));
    }

    #[test]
    fn a_job_or_root_replaced_during_inspection_is_not_counted() {
        let root = Root::new("replaced");
        let job = root.job("job", Some(CLOSED));
        let other = Root::new("replacement");
        let spare = other.job("job", Some(CLOSED));
        let kept = BTreeMap::from([(Kept::Changed, 1)]);
        // Replaced after its walk, then put back before the totals.
        let result = observed(&root, |_| swap(&job, &spare));
        assert_eq!(result.unwrap(), (root_total(), kept.clone()));
        let result = observed(&root, |step| {
            if step.is_none() {
                swap(&job, &spare);
            }
        });
        assert_eq!(result.unwrap(), (root_total(), kept));
        let result = observed(&root, |step| {
            if step.is_none() {
                swap(&root.0, &other.0);
            }
        });
        assert_eq!(result.unwrap_err(), State::Changed);
    }

    /// Totals when no job counted.
    fn root_total() -> Disposable {
        Disposable {
            reclaimable_bytes: on_disk(&[]),
            ..Disposable::default()
        }
    }

    #[cfg(unix)]
    #[test]
    fn sparse_files_are_reclaimable_only_for_what_they_allocate() {
        let root = Root::new("sparse");
        let job = root.job("job", Some(CLOSED));
        let sparse = job.join("sparse");
        let length = 64 * 1024 * 1024;
        fs::File::create(&sparse).unwrap().set_len(length).unwrap();
        let on_disk = on_disk(&[job.join(RECEIPT_NAME), sparse]);
        #[cfg(target_os = "linux")]
        assert!(on_disk.unwrap() < length, "the fixture must be sparse");
        let (disposable, _) = root.measure();
        assert_eq!(disposable.logical_bytes, length + CLOSED.len() as u64);
        assert_eq!(disposable.reclaimable_bytes, on_disk);
    }

    #[cfg(unix)]
    #[test]
    fn a_job_that_cannot_be_read_completely_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let root = Root::new("unreadable");
        let locked = root.job("directory", Some(CLOSED)).join("locked");
        fs::create_dir(&locked).unwrap();
        let receipt = root.job("receipt", Some(CLOSED)).join(RECEIPT_NAME);
        let mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&locked, 0);
        mode(&receipt, 0);
        // Root, or a similar privilege, reads past the mode bits.
        let privileged = fs::read_dir(&locked).is_ok();
        let result = measure(&root.0);
        mode(&locked, 0o700);
        mode(&receipt, 0o600);
        let (disposable, kept) = result.unwrap();
        if privileged {
            assert_eq!(disposable.jobs, 2);
        } else {
            assert_eq!(disposable, root_total());
            assert_eq!(kept, BTreeMap::from([(Kept::Unreadable, 2)]));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn links_and_special_files_keep_the_whole_job_and_a_linked_root_is_refused() {
        use std::os::unix::fs::symlink;
        let root = Root::new("symlinks");
        let inside = root.job("inside", Some(CLOSED));
        symlink("/", inside.join("link")).unwrap();
        fs::write(inside.join("data"), b"not partly counted").unwrap();
        let receipt = root.job("receipt", None);
        fs::write(root.0.join("closed.json"), CLOSED).unwrap();
        symlink(root.0.join("closed.json"), receipt.join(RECEIPT_NAME)).unwrap();
        symlink(&inside, root.0.join("linked-job")).unwrap();
        let special = root.job("special", Some(CLOSED));
        nix::unistd::mkfifo(&special.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();

        let (disposable, kept) = root.measure();
        assert_eq!(disposable, root_total());
        assert_eq!(
            kept,
            BTreeMap::from([
                (Kept::Linked, 3),
                (Kept::UnsupportedEntry, 1),
                (Kept::NotAJob, 1),
            ])
        );

        let linked_root = root.0.join("linked-root");
        symlink(&inside, &linked_root).unwrap();
        assert_eq!(measure(&linked_root).unwrap_err(), State::Linked);
        assert_eq!(
            measure(&linked_root.join("below")).unwrap_err(),
            State::Linked
        );
    }

    #[cfg(unix)]
    #[test]
    fn another_owner_or_filesystem_is_outside_the_boundary() {
        let root = Root::new("boundary");
        let m = metadata(&root.0).unwrap();
        let here = Boundary::of(&m);
        assert_eq!(here.contains(&m), Ok(()));
        let foreign = Boundary {
            owner: here.owner.wrapping_add(1),
            ..here
        };
        let elsewhere = Boundary {
            device: here.device.wrapping_add(1),
            ..here
        };
        // Without a receipt, only the check on the job directory itself can
        // give these reasons.
        let bare = root.job("bare", None);
        let closed = root.job("closed", Some(CLOSED));
        for (boundary, expected) in [
            (foreign, Kept::ForeignOwner),
            (elsewhere, Kept::OtherFilesystem),
        ] {
            let mut count = Count::default();
            let result = job(bare.clone(), boundary, &mut count, &mut |_| ());
            assert!(matches!(result, Err(Stop::Keep(kept)) if kept == expected));
            assert_eq!(check_receipt(&closed, boundary), Err(expected));
            let result = walk(&closed, 0, boundary, &mut count, &mut Tally::default());
            assert!(matches!(result, Err(Stop::Keep(kept)) if kept == expected));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_root_of_another_user_is_refused() {
        let root = Root::new("user");
        root.job("closed", Some(CLOSED));
        let owner = Boundary::of(&metadata(&root.0).unwrap()).owner;
        let run = |user| measure_with(&root.0, Some(user), &mut Count::default(), &mut |_| ());
        assert_eq!(run(owner).unwrap().0.jobs, 1);
        assert_eq!(run(owner.wrapping_add(1)).unwrap_err(), State::ForeignOwner);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(effective_user(), Some(owner));
    }
}
