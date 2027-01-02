//! Read-only cleanup scan shared by Linux and macOS.
//!
//! A cold preview waits on storage, one directory entry at a time. A few
//! walkers per target therefore share its folders, and a folder with many
//! files is split between them. Every folder is opened one component at a time
//! from a pinned target root without following links, so a folder swapped for
//! a link during the scan is skipped, never entered.

use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use nix::dir::{Dir, Type};
use nix::fcntl::{AtFlags, OFlag, open, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstatat, lstat};

use crate::platform::xdg::link_free_root;

/// Walkers for one target. At most four targets are inspected at a time.
const WALKERS: usize = 8;

/// Files handed to one walker at a time from a large folder.
const BATCH: usize = 256;

/// Relative parent folder, file name and metadata.
pub(crate) type FileRule<'a> = &'a (dyn Fn(&Path, &str, &FileStat) -> bool + Sync);

/// What a target counts.
#[derive(Clone, Copy)]
pub(crate) struct Rules<'a> {
    pub(crate) file: Option<FileRule<'a>>,
    pub(crate) recurse: Option<&'a (dyn Fn(&Path) -> bool + Sync)>,
    pub(crate) max_depth: usize,
    /// Count the bytes of a file with several links only once.
    pub(crate) links_once: bool,
}

type SeenLinks = Mutex<HashSet<(nix::libc::dev_t, nix::libc::ino_t)>>;

/// Count files and bytes under every root that is not reached through a
/// symlink, and say whether any root was skipped for that reason.
pub(crate) fn scan_roots(
    home: Option<&Path>,
    paths: Vec<PathBuf>,
    rules: Rules,
) -> ((usize, u64), bool) {
    let seen = SeenLinks::default();
    let mut totals = (0, 0);
    let mut linked = false;
    for path in paths {
        match link_free_root(home, &path) {
            Some(root) => add(&mut totals, scan_root(&root, rules, &seen, WALKERS)),
            None => linked = true,
        }
    }
    (totals, linked)
}

/// Count files and bytes under one root, which may itself be a file.
#[cfg(test)]
pub(crate) fn scan_path(path: &Path, rules: Rules) -> (usize, u64) {
    scan_root(path, rules, &SeenLinks::default(), WALKERS)
}

fn scan_root(path: &Path, rules: Rules, seen: &SeenLinks, walkers: usize) -> (usize, u64) {
    let Ok(stat) = lstat(path) else {
        return (0, 0);
    };
    if rules.max_depth == 0 {
        return (0, 0);
    }
    if kind(&stat) == SFlag::S_IFREG {
        let name = path.file_name().unwrap_or_default();
        return count_file(rules, seen, Path::new(""), name, &stat);
    }
    if kind(&stat) != SFlag::S_IFDIR {
        return (0, 0);
    }
    let Ok(root) = open(path, dir_flags(), Mode::empty()) else {
        return (0, 0);
    };
    let scan = Scan {
        root,
        rules,
        seen,
        queue: Mutex::default(),
        ready: Condvar::new(),
    };
    let mut totals = scan.folder(&Folder {
        rel: PathBuf::new(),
        depth: 1,
    });
    // Most targets are absent or hold a single small folder.
    if scan.lock().is_empty() {
        return totals;
    }
    std::thread::scope(|scope| {
        // A helper that cannot start only makes the scan slower.
        let helpers: Vec<_> = (1..walkers)
            .map_while(|_| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || scan.walk())
                    .ok()
            })
            .collect();
        add(&mut totals, scan.walk());
        for helper in helpers {
            add(&mut totals, helper.join().expect("scan walker"));
        }
    });
    totals
}

fn add(totals: &mut (usize, u64), more: (usize, u64)) {
    totals.0 += more.0;
    totals.1 = totals.1.saturating_add(more.1);
}

fn dir_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

fn kind(stat: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits())
}

/// Modification time, exact to the nanosecond and valid before 1970.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn modified(stat: &FileStat) -> Option<std::time::SystemTime> {
    use std::time::{Duration, SystemTime};
    let whole = Duration::from_secs(stat.st_mtime.unsigned_abs());
    let second = if stat.st_mtime < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(whole)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(whole)
    }?;
    second.checked_add(Duration::from_nanos(
        u64::try_from(stat.st_mtime_nsec).ok()?,
    ))
}

fn count_file(
    rules: Rules,
    seen: &SeenLinks,
    rel_dir: &Path,
    name: &OsStr,
    stat: &FileStat,
) -> (usize, u64) {
    if let Some(wanted) = rules.file
        && !wanted(rel_dir, name.to_str().unwrap_or(""), stat)
    {
        return (0, 0);
    }
    let repeated = rules.links_once
        && stat.st_nlink > 1
        && !seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((stat.st_dev, stat.st_ino));
    let bytes = if repeated {
        0
    } else {
        u64::try_from(stat.st_size).unwrap_or(0)
    };
    (1, bytes)
}

/// A folder still to be listed. It is named, not held open, so waiting folders
/// use no descriptors.
struct Folder {
    rel: PathBuf,
    /// 1 for the target root.
    depth: usize,
}

/// Part of a large folder that is already listed.
struct Batch {
    dir: Arc<(OwnedFd, PathBuf)>,
    names: Vec<CString>,
}

#[derive(Default)]
struct Queue {
    folders: Vec<Folder>,
    batches: VecDeque<Batch>,
    busy: usize,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.batches.is_empty()
    }
}

struct Scan<'a> {
    root: OwnedFd,
    rules: Rules<'a>,
    seen: &'a SeenLinks,
    queue: Mutex<Queue>,
    ready: Condvar,
}

/// Marks a walker idle again, also when its work panics, so others never wait
/// for it forever.
struct Busy<'a>(&'a Scan<'a>);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut queue = self.0.lock();
        queue.busy -= 1;
        // New work wakes the others itself; this is the last walker leaving.
        if queue.busy == 0 {
            self.0.ready.notify_all();
        }
    }
}

impl Scan<'_> {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take work until none is left and no walker can add more.
    fn walk(&self) -> (usize, u64) {
        let mut totals = (0, 0);
        loop {
            let mut queue = self.lock();
            while queue.is_empty() && queue.busy > 0 {
                queue = self
                    .ready
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            // Listed files first: only batches hold a descriptor.
            let batch = queue.batches.pop_front();
            let folder = match batch {
                Some(_) => None,
                None => queue.folders.pop(),
            };
            if batch.is_none() && folder.is_none() {
                return totals;
            }
            queue.busy += 1;
            drop(queue);
            let _busy = Busy(self);
            if let Some(batch) = batch {
                let (dir, rel) = &*batch.dir;
                for name in &batch.names {
                    add(&mut totals, self.file(dir, rel, name));
                }
            }
            if let Some(folder) = folder {
                add(&mut totals, self.folder(&folder));
            }
        }
    }

    /// Open a folder below the pinned root, refusing a link at every step.
    fn open(&self, rel: &Path) -> nix::Result<OwnedFd> {
        let mut dir = openat(&self.root, ".", dir_flags(), Mode::empty())?;
        for name in rel {
            dir = openat(&dir, name, dir_flags(), Mode::empty())?;
        }
        Ok(dir)
    }

    /// List one folder: count its files and queue its subfolders. A folder
    /// that cannot be read counts as empty.
    fn folder(&self, folder: &Folder) -> (usize, u64) {
        let rel = &folder.rel;
        let Ok(mut dir) = self.open(rel).and_then(Dir::from_fd) else {
            return (0, 0);
        };
        let mut files = Vec::new();
        let mut folders = Vec::new();
        let mut unknown = Vec::new();
        for entry in dir.iter().map_while(Result::ok) {
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let item = name.to_owned();
            match entry.file_type() {
                Some(Type::File) => files.push(item),
                Some(Type::Directory) => folders.push(item),
                Some(_) => {}
                None => unknown.push(item),
            }
        }
        // Some filesystems do not say what an entry is.
        for item in unknown {
            match fstatat(&dir, item.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) if kind(&stat) == SFlag::S_IFREG => files.push(item),
                Ok(stat) if kind(&stat) == SFlag::S_IFDIR => folders.push(item),
                _ => {}
            }
        }

        if folder.depth < self.rules.max_depth {
            let wanted: Vec<_> = folders
                .iter()
                .map(|name| rel.join(OsStr::from_bytes(name.to_bytes())))
                .filter(|rel| match self.rules.recurse {
                    Some(recurse) => recurse(rel),
                    None => self.rules.file.is_none(),
                })
                .map(|rel| Folder {
                    rel,
                    depth: folder.depth + 1,
                })
                .collect();
            if !wanted.is_empty() {
                self.lock().folders.extend(wanted);
                self.ready.notify_all();
            }
        }

        // Share the rest of a large folder. Without a descriptor to share,
        // count it all here.
        let mut own = files.as_slice();
        if files.len() > BATCH
            && let Ok(shared) = dir.as_fd().try_clone_to_owned()
        {
            let (first, rest) = files.split_at(BATCH);
            own = first;
            let shared = Arc::new((shared, rel.clone()));
            let batches = rest.chunks(BATCH).map(|names| Batch {
                dir: Arc::clone(&shared),
                names: names.to_vec(),
            });
            self.lock().batches.extend(batches);
            self.ready.notify_all();
        }
        let mut totals = (0, 0);
        for name in own {
            add(&mut totals, self.file(&dir, rel, name));
        }
        totals
    }

    fn file(&self, dir: impl AsFd, rel_dir: &Path, name: &CStr) -> (usize, u64) {
        match fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) if kind(&stat) == SFlag::S_IFREG => {
                let name = OsStr::from_bytes(name.to_bytes());
                count_file(self.rules, self.seen, rel_dir, name, &stat)
            }
            _ => (0, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    /// A scratch folder that is readable again and removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
            let base = temp.join(format!("privr-scan-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            Self(base)
        }

        fn file(&self, rel: &str, len: usize) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, vec![b'x'; len]).unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::set_permissions(
                self.0.join("root/locked"),
                fs::Permissions::from_mode(0o700),
            );
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// One plain recursive pass, one path at a time, in directory order.
    fn reference(
        root: &Path,
        dir: &Path,
        rules: Rules,
        depth: usize,
        seen: &mut HashSet<(u64, u64)>,
    ) -> (usize, u64) {
        let mut totals = (0, 0);
        if depth == 0 {
            return totals;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return totals;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let rel = path.strip_prefix(root).unwrap();
            if meta.is_file() {
                let name = entry.file_name();
                let stat = lstat(&path).unwrap();
                if rules.file.is_some_and(|wanted| {
                    !wanted(rel.parent().unwrap(), name.to_str().unwrap_or(""), &stat)
                }) {
                    continue;
                }
                let repeated =
                    rules.links_once && meta.nlink() > 1 && !seen.insert((meta.dev(), meta.ino()));
                add(&mut totals, (1, if repeated { 0 } else { meta.len() }));
            } else if meta.is_dir()
                && rules
                    .recurse
                    .map_or(rules.file.is_none(), |recurse| recurse(rel))
            {
                add(&mut totals, reference(root, &path, rules, depth - 1, seen));
            }
        }
        totals
    }

    fn awkward_tree(label: &str) -> (Scratch, PathBuf) {
        let base = Scratch::new(label);
        // Several batches in one folder, and many folders.
        for i in 0..BATCH * 3 + 7 {
            base.file(&format!("root/wide/f{i}"), i % 11);
        }
        for i in 0..60 {
            base.file(&format!("root/many/{i:02}/a.log"), i);
            base.file(&format!("root/many/{i:02}/b.bin"), 3);
        }
        let deep: String = (0..70).map(|i| format!("d{i}/")).collect();
        base.file(&format!("root/{deep}bottom"), 1000);
        base.file("root/d0/d1/d2/shallow.log", 5);
        base.file("root/keep/kept.log", 9);
        base.file("root/locked/hidden", 77);
        base.file("outside/secret", 5000);
        let root = base.0.join("root");
        // Hard links within a folder, across folders and from outside.
        for i in 0..40 {
            let first = root.join(format!("wide/f{}", i * 17));
            fs::hard_link(&first, root.join(format!("wide/again{i}"))).unwrap();
            fs::hard_link(&first, root.join(format!("many/{i:02}/linked.log"))).unwrap();
        }
        fs::hard_link(base.0.join("outside/secret"), root.join("shared")).unwrap();
        symlink(base.0.join("outside"), root.join("linked-dir")).unwrap();
        symlink(base.0.join("outside/secret"), root.join("wide/linked-file")).unwrap();
        symlink("missing", root.join("dangling")).unwrap();
        #[cfg(target_os = "linux")]
        fs::write(root.join(OsStr::from_bytes(b"not-utf8-\xff")), b"raw").unwrap();
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        (base, root)
    }

    #[test]
    fn a_shared_scan_matches_a_plain_walk_over_an_awkward_tree() {
        let (_base, root) = awkward_tree("awkward");
        let logs = |rel: &Path, name: &str, stat: &FileStat| {
            (name.ends_with(".log") || rel.ends_with("wide")) && stat.st_size != 4
        };
        let recurse = |rel: &Path| !rel.ends_with("keep");
        let mut seen_totals = HashSet::new();
        for file in [None, Some(&logs as FileRule)] {
            for recurse in [None, Some(&recurse as &(dyn Fn(&Path) -> bool + Sync))] {
                for max_depth in [0, 1, 2, 64, 80] {
                    for links_once in [true, false] {
                        let rules = Rules {
                            file,
                            recurse,
                            max_depth,
                            links_once,
                        };
                        let expected =
                            reference(&root, &root, rules, max_depth, &mut HashSet::new());
                        for walkers in [1, 2, WALKERS] {
                            assert_eq!(
                                scan_root(&root, rules, &SeenLinks::default(), walkers),
                                expected,
                                "depth {max_depth}, once {links_once}, walkers {walkers}"
                            );
                        }
                        seen_totals.insert(expected);
                    }
                }
            }
        }
        // The cases really differ, so agreement is not trivial.
        assert!(seen_totals.len() > 10, "{seen_totals:?}");
    }

    #[test]
    fn hard_links_are_counted_once_across_the_roots_of_a_target() {
        let base = Scratch::new("roots");
        base.file("one/a", 10);
        base.file("two/own", 1);
        fs::hard_link(base.0.join("one/a"), base.0.join("two/a")).unwrap();
        symlink(base.0.join("one"), base.0.join("link")).unwrap();
        let roots = |names: &[&str]| names.iter().map(|n| base.0.join(n)).collect::<Vec<_>>();
        let mut rules = Rules {
            file: None,
            recurse: None,
            max_depth: 64,
            links_once: true,
        };
        let scan = |names: &[&str], rules| scan_roots(Some(&base.0), roots(names), rules);
        assert_eq!(scan(&["one", "two", "missing"], rules), ((3, 11), false));
        // A root may be one file, and a linked root is skipped and reported.
        assert_eq!(scan(&["link", "two/own", "link/a"], rules), ((1, 1), true));
        assert_eq!(scan_path(&base.0.join("link"), rules), (0, 0));
        rules.links_once = false;
        assert_eq!(scan(&["one", "two"], rules), ((3, 21), false));
    }

    #[test]
    fn a_folder_swapped_for_a_link_during_the_scan_is_not_followed() {
        let base = Scratch::new("swap");
        base.file("root/cache/inner/old", 1);
        base.file("outside/inner/secret", 500);
        base.file("outside/secret", 500);
        let root = base.0.join("root");
        for swapped_at in ["cache", "cache/inner"] {
            let _ = fs::remove_file(root.join("cache"));
            if base.0.join("moved").exists() {
                fs::rename(base.0.join("moved"), root.join("cache")).unwrap();
            }
            // Runs after the folder is listed and before it is opened.
            let swap = |rel: &Path| {
                if rel == Path::new(swapped_at) {
                    fs::rename(root.join("cache"), base.0.join("moved")).unwrap();
                    symlink(base.0.join("outside"), root.join("cache")).unwrap();
                }
                true
            };
            let rules = Rules {
                file: None,
                recurse: Some(&swap),
                max_depth: 64,
                links_once: true,
            };
            assert_eq!(scan_path(&root, rules), (0, 0), "{swapped_at}");
        }
    }

    #[test]
    fn modification_times_match_the_standard_library() {
        let base = Scratch::new("times");
        base.file("f", 1);
        let path = base.0.join("f");
        let epoch = std::time::SystemTime::UNIX_EPOCH;
        let offset = std::time::Duration::new(90, 250_000_000);
        for time in [epoch + offset, epoch - offset] {
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
            let expected = fs::symlink_metadata(&path).unwrap().modified().ok();
            assert_eq!(modified(&lstat(&path).unwrap()), expected);
        }
    }
}
