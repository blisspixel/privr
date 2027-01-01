//! Read-only inventory of one explicitly named, harness-owned scratch root.
//!
//! Each direct child is one job. Only a valid closing receipt makes its bytes
//! count, and any doubt met while walking keeps the whole job out.
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, Metadata};
use std::io::Read;
use std::path::Path;

use super::{Check, Count, MAX_DEPTH, directory, metadata, reason};
use crate::model::inventory::State;
use crate::model::scratch::{
    Disposable, Kept, RECEIPT_MAX_BYTES, RECEIPT_NAME, ScratchInventory, judge_receipt,
};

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

struct Shared {
    bytes: u64,
    /// Names seen inside disposable jobs.
    seen: u64,
    /// Names the filesystem reports in total.
    links: u64,
}

#[derive(Default)]
struct Tally {
    files: u64,
    /// Bytes of files with exactly one name.
    single: u64,
    shared: HashMap<(u64, u64), Shared>,
}

impl Tally {
    fn add(&mut self, bytes: u64, link: Option<Link>) -> Check<()> {
        self.files += 1;
        let Some((id, links)) = link else {
            self.single = self.single.checked_add(bytes).ok_or(State::Limit)?;
            return Ok(());
        };
        self.merge_link(
            id,
            Shared {
                bytes,
                seen: 1,
                links,
            },
        );
        Ok(())
    }

    fn merge_link(&mut self, id: (u64, u64), other: Shared) {
        let entry = self.shared.entry(id).or_insert(Shared {
            bytes: 0,
            seen: 0,
            links: 0,
        });
        entry.bytes = entry.bytes.max(other.bytes);
        entry.seen += other.seen;
        entry.links = entry.links.max(other.links);
    }

    fn merge(&mut self, job: Self) -> Check<()> {
        self.files += job.files;
        self.single = self.single.checked_add(job.single).ok_or(State::Limit)?;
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
                .try_fold(self.single, |total, s| total.checked_add(s.bytes))
                .ok_or(State::Limit)
        };
        Ok(Disposable {
            jobs,
            files: self.files,
            logical_bytes: sum(false)?,
            reclaimable_bytes: sum(true)?,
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
        return Err(Stop::Root(State::Limit));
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
            tally.add(m.len(), shared_link(&path, &m)?)?;
        } else {
            return Err(Stop::Keep(Kept::UnsupportedEntry));
        }
    }
    Ok(())
}

fn job(path: &Path, boundary: Boundary, count: &mut Count) -> Result<Tally, Stop> {
    let m = metadata(path)?;
    if !m.is_dir() {
        return Err(Stop::Keep(Kept::NotAJob));
    }
    boundary.contains(&m).map_err(Stop::Keep)?;
    check_receipt(path, boundary).map_err(Stop::Keep)?;
    let mut tally = Tally::default();
    walk(path, 0, boundary, count, &mut tally)?;
    // The owner may have reopened the job while it was being measured.
    check_receipt(path, boundary).map_err(Stop::Keep)?;
    Ok(tally)
}

fn measure(root: &Path) -> Check<(Disposable, BTreeMap<Kept, u64>)> {
    directory(root)?;
    let boundary = Boundary::of(&metadata(root)?);
    let mut count = Count::default();
    let mut total = Tally::default();
    let mut jobs = 0;
    let mut kept = BTreeMap::new();
    for entry in fs::read_dir(root).map_err(reason)? {
        count.visit()?;
        match job(&entry.map_err(reason)?.path(), boundary, &mut count) {
            Ok(tally) => {
                total.merge(tally)?;
                jobs += 1;
            }
            Err(Stop::Keep(reason)) => *kept.entry(reason).or_insert(0) += 1,
            Err(Stop::Root(state)) => return Err(state),
        }
    }
    Ok((total.finish(jobs)?, kept))
}

pub(crate) fn inspect(root: &Path) -> ScratchInventory {
    ScratchInventory::new(
        std::path::absolute(root)
            .map_err(reason)
            .and_then(|root| measure(&root)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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

        let (disposable, kept) = root.measure();
        let bytes = CLOSED.len() as u64 + 5;
        assert_eq!(
            disposable,
            Disposable {
                jobs: 1,
                files: 2,
                logical_bytes: bytes,
                reclaimable_bytes: bytes,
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

        let (disposable, kept) = root.measure();
        let receipts = 2 * CLOSED.len() as u64;
        assert_eq!(disposable.jobs, 2);
        assert_eq!(disposable.files, 6);
        assert_eq!(disposable.logical_bytes, receipts + 1230);
        assert_eq!(disposable.reclaimable_bytes, receipts + 230);
        assert_eq!(kept, BTreeMap::from([(Kept::Active, 1)]));
    }

    #[test]
    fn an_empty_or_unusable_root_is_distinguished() {
        let root = Root::new("root");
        assert_eq!(root.measure(), (Disposable::default(), BTreeMap::new()));
        assert_eq!(
            measure(&root.0.join("missing")).unwrap_err(),
            State::Missing
        );
        let file = root.0.join("file");
        fs::write(&file, b"x").unwrap();
        assert_eq!(measure(&file).unwrap_err(), State::Unknown);
        // Windows resolves parent components lexically before any read.
        #[cfg(unix)]
        assert_eq!(
            measure(&root.0.join("..")).unwrap_err(),
            State::Unknown,
            "a parent component is never resolved"
        );
    }

    #[test]
    fn a_tree_past_the_depth_limit_reports_no_totals() {
        let root = Root::new("depth");
        let mut deep = root.job("deep", Some(CLOSED));
        for _ in 0..=MAX_DEPTH {
            deep.push("d");
        }
        fs::create_dir_all(deep).unwrap();
        assert_eq!(measure(&root.0).unwrap_err(), State::Limit);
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
        assert_eq!(disposable, Disposable::default());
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
        assert_eq!(foreign.contains(&m), Err(Kept::ForeignOwner));
        let elsewhere = Boundary {
            device: here.device.wrapping_add(1),
            ..here
        };
        assert_eq!(elsewhere.contains(&m), Err(Kept::OtherFilesystem));
    }
}
