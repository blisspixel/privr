//! Release mode for `privr update`: replace a release-installed binary with
//! the latest published GitHub release.
//!
//! Decisions are pure functions over the address of the latest release page,
//! the published `SHA256SUMS`, and the running version. Every side effect goes through
//! [`ReleaseHost`], so tests use recorded responses and never reach the
//! network. The live host runs the operating system's `curl` and `tar` with
//! fixed argument lists; the only variable arguments are URLs built from
//! compiled constants and a validated version, and paths inside a scratch
//! directory this process created.
//!
//! Nothing is replaced until the archive's SHA-256 matches the published
//! checksum and the extracted binary reports the expected version.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{Options, SCHEMA, UpdateResult};
use crate::cli::OutputFormat;
use crate::platform::self_update::{self, PackageManager, ReplaceFailure};

/// Redirects to the page of the latest published release. Unlike the API, it has
/// no small hourly limit shared by everyone behind one address.
const LATEST_PAGE: &str = "https://github.com/blisspixel/privr/releases/latest";
/// The only address, up to the version, accepted as that page.
const TAG_PAGE_BASE: &str = "https://github.com/blisspixel/privr/releases/tag/v";
/// Release downloads are built from this base, never taken from a response.
const DOWNLOAD_BASE: &str = "https://github.com/blisspixel/privr/releases/download";
/// Checksum file published with every release.
pub(crate) const SUMS: &str = "SHA256SUMS";
/// Upper bound on a response or checksum file read into memory.
const TEXT_LIMIT: usize = 4 * 1024 * 1024;

/// A release version, `MAJOR.MINOR.PATCH` with no pre-release or build part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    /// Parse a strict `MAJOR.MINOR.PATCH`. Leading zeros, signs, and extra
    /// parts are rejected so two spellings never name one version.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let mut next = || {
            let part = parts.next()?;
            let valid = !part.is_empty()
                && part.len() <= 19
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'));
            valid.then(|| part.parse().ok()).flatten()
        };
        let version = Self {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        parts.next().is_none().then_some(version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The release target published for an operating system and architecture,
/// named as in `std::env::consts`. Linux uses the static musl build.
pub(crate) fn release_target(os: &str, arch: &str) -> Option<&'static str> {
    Some(match (os, arch) {
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        _ => return None,
    })
}

fn is_windows_target(target: &str) -> bool {
    target.contains("-windows-")
}

/// Archive name published for `version` and `target`.
pub(crate) fn archive_name(version: Version, target: &str) -> String {
    let extension = if is_windows_target(target) {
        "zip"
    } else {
        "tar.gz"
    };
    format!("privr-{version}-{target}.{extension}")
}

/// Path of the executable inside the archive.
pub(crate) fn binary_member(version: Version, target: &str) -> String {
    let binary = if is_windows_target(target) {
        "privr.exe"
    } else {
        "privr"
    };
    format!("privr-{version}-{target}/{binary}")
}

/// The version in the address that GitHub's "latest release" page redirected to.
/// Only this repository's release page for an exact version is accepted, so a
/// sign-in page, another host or a pre-release tag is never mistaken for one.
pub(crate) fn parse_latest(address: &str) -> Option<Version> {
    address.strip_prefix(TAG_PAGE_BASE).and_then(Version::parse)
}

/// Why a checksum could not be taken from `SHA256SUMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SumsError {
    Malformed,
    Missing,
    Duplicate,
}

impl SumsError {
    fn describe(self) -> &'static str {
        match self {
            Self::Malformed => "SHA256SUMS is malformed",
            Self::Missing => "SHA256SUMS has no entry for the archive",
            Self::Duplicate => "SHA256SUMS lists the archive more than once",
        }
    }
}

/// The lowercase SHA-256 for `name` in a `sha256sum`-format file. Every line
/// must be well formed, and `name` must appear exactly once.
pub(crate) fn expected_sum(sums: &str, name: &str) -> Result<String, SumsError> {
    let mut found = None;
    for line in sums.lines().map(|line| line.trim_end_matches('\r')) {
        if line.is_empty() {
            continue;
        }
        let (hash, rest) = line.split_once(' ').ok_or(SumsError::Malformed)?;
        let file = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or(SumsError::Malformed)?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || file.is_empty() {
            return Err(SumsError::Malformed);
        }
        if file == name {
            if found.is_some() {
                return Err(SumsError::Duplicate);
            }
            found = Some(hash.to_ascii_lowercase());
        }
    }
    found.ok_or(SumsError::Missing)
}

/// Lowercase hexadecimal SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseDecision {
    UpToDate,
    /// The running version is newer than the latest release. Never downgrade.
    AheadOfLatest,
    UpdateAvailable,
}

pub(crate) fn decide(current: Version, latest: Version) -> ReleaseDecision {
    match current.cmp(&latest) {
        std::cmp::Ordering::Equal => ReleaseDecision::UpToDate,
        std::cmp::Ordering::Greater => ReleaseDecision::AheadOfLatest,
        std::cmp::Ordering::Less => ReleaseDecision::UpdateAvailable,
    }
}

/// Side effects of release mode, replaced by recorded responses in tests.
pub(crate) trait ReleaseHost {
    /// Address that the latest-release page redirects to.
    fn fetch_latest(&mut self) -> io::Result<String>;
    /// Content of the checksum file at `url`. `NotFound` means that GitHub
    /// answered and has no such file; any other error establishes nothing.
    fn fetch_sums(&mut self, url: &str) -> io::Result<Vec<u8>>;
    /// Download `url` to the new file `dest`.
    fn download(&mut self, url: &str, dest: &Path) -> io::Result<()>;
    /// Extract only `member` from `archive` into the directory `into`.
    fn extract(&mut self, archive: &Path, member: &str, into: &Path) -> io::Result<()>;
    /// Standard output of `<binary> --version`.
    fn binary_version(&mut self, binary: &Path) -> io::Result<String>;
    /// Replace the running executable with a copy of `new`.
    fn replace(&mut self, new: &Path) -> Result<(), ReplaceFailure>;
    /// Redacted path of the running executable, for prompts and reports.
    fn executable(&self) -> String;
}

/// Running build, as compiled in.
pub(crate) struct Running<'a> {
    pub(crate) version: &'a str,
    pub(crate) channel: &'a str,
    pub(crate) target: Option<&'a str>,
    /// Owner of the running executable, when a package manager installed it.
    pub(crate) managed: Option<PackageManager>,
}

#[derive(Serialize)]
struct ReleaseReport<'a> {
    schema: u8,
    mode: &'static str,
    installed_version: &'a str,
    build: &'a str,
    latest_version: String,
    target: Option<&'a str>,
    archive: Option<&'a str>,
    archive_published: bool,
    up_to_date: bool,
    update_available: bool,
    result: UpdateResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_to: Option<String>,
    /// Package manager that owns this copy, which `update` then leaves alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_by: Option<&'static str>,
}

struct Context<'a> {
    running: &'a Running<'a>,
    latest: Version,
    decision: ReleaseDecision,
    archive: Option<&'a str>,
    archive_published: bool,
}

fn finish(
    out: &mut dyn Write,
    options: &Options,
    context: &Context,
    result: UpdateResult,
    installed_to: Option<String>,
    code: i32,
) -> i32 {
    if options.format == OutputFormat::Json {
        let report = ReleaseReport {
            schema: SCHEMA,
            mode: "release",
            installed_version: context.running.version,
            build: context.running.channel,
            latest_version: context.latest.to_string(),
            target: context.running.target,
            archive: context.archive,
            archive_published: context.archive_published,
            up_to_date: context.decision != ReleaseDecision::UpdateAvailable,
            update_available: context.decision == ReleaseDecision::UpdateAvailable,
            result,
            installed_to,
            managed_by: context.running.managed.map(PackageManager::name),
        };
        if serde_json::to_writer_pretty(&mut *out, &report).is_ok() {
            let _ = writeln!(out);
        }
    }
    code
}

fn write_status(out: &mut dyn Write, context: &Context) {
    let running = context.running;
    let target = running.target.unwrap_or("no published release target");
    let _ = writeln!(
        out,
        "Installed:      {} ({} build, {target})",
        running.version, running.channel
    );
    let _ = writeln!(out, "Latest release: {}", context.latest);
    let status = match context.decision {
        ReleaseDecision::UpToDate => "up to date with the latest release",
        ReleaseDecision::AheadOfLatest => {
            "newer than the latest release; privr update never downgrades"
        }
        ReleaseDecision::UpdateAvailable => "update available",
    };
    let _ = writeln!(out, "Status:         {status}");
    if context.decision == ReleaseDecision::UpdateAvailable && !context.archive_published {
        let _ = writeln!(
            out,
            "Note:           the latest release has no archive and checksum for this platform"
        );
    }
}

/// Removes the scratch directory however the run ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run release mode against `host`. `read_line` supplies the confirmation.
pub(crate) fn run_with(
    host: &mut impl ReleaseHost,
    running: &Running,
    options: &Options,
    read_line: &mut dyn FnMut() -> io::Result<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    // Before any network access: a file another tool owns is never replaced,
    // whatever the latest release is and whatever --yes says.
    if let Some(manager) = running.managed
        && !options.check
    {
        let _ = writeln!(
            err,
            "privr: refusing to update: {} installed this copy and keeps track of it. Nothing was changed.\nUpdate it with: {}",
            manager.name(),
            manager.update_command()
        );
        return 5;
    }
    let Some(current) = Version::parse(running.version) else {
        let _ = writeln!(
            err,
            "privr: the running version {} is not a release version. Nothing was changed.",
            running.version
        );
        return 5;
    };
    let address = match host.fetch_latest() {
        Ok(address) => address,
        Err(error) => {
            let _ = writeln!(
                err,
                "privr: could not read the latest release from GitHub (is curl available and the network reachable?): {error}. Nothing was changed."
            );
            return 3;
        }
    };
    let Some(latest) = parse_latest(&address) else {
        let _ = writeln!(
            err,
            "privr: could not establish update state: GitHub did not lead to a release page of the form vMAJOR.MINOR.PATCH. Nothing was changed."
        );
        return 3;
    };
    let decision = decide(current, latest);
    let archive = running.target.map(|target| archive_name(latest, target));
    // What the release publishes matters only when there is something to
    // install, and to the JSON report, which always states it.
    let needs_sums =
        decision == ReleaseDecision::UpdateAvailable || options.format == OutputFormat::Json;
    let expected = match archive.as_deref().filter(|_| needs_sums) {
        None => Err(SumsError::Missing),
        Some(archive) => match host.fetch_sums(&format!("{DOWNLOAD_BASE}/v{latest}/{SUMS}")) {
            Ok(sums) => std::str::from_utf8(&sums)
                .map_err(|_| SumsError::Malformed)
                .and_then(|sums| expected_sum(sums, archive)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(SumsError::Missing),
            Err(error) => {
                let _ = writeln!(
                    err,
                    "privr: could not read {SUMS} of release v{latest} from GitHub: {error}. Nothing was changed."
                );
                return 3;
            }
        },
    };
    let context = Context {
        running,
        latest,
        decision,
        archive: archive.as_deref(),
        archive_published: expected.is_ok(),
    };
    let text = options.format == OutputFormat::Text;
    if text {
        write_status(out, &context);
    }

    if let Some(expected) = &options.expect_release
        && Version::parse(expected) != Some(latest)
    {
        let _ = writeln!(
            err,
            "privr: release changed. Check again before installing."
        );
        return finish(out, options, &context, UpdateResult::Refused, None, 5);
    }
    if options.check {
        let code = if context.decision == ReleaseDecision::UpdateAvailable {
            if text && let Some(manager) = running.managed {
                let _ = writeln!(
                    out,
                    "{} installed this copy. Update it with: {}\nIts package can be a little behind the newest release.",
                    manager.name(),
                    manager.update_command()
                );
            } else if text {
                let hint = if context.archive_published {
                    "Run privr update to install."
                } else {
                    "privr update will refuse until the release publishes an archive for this platform."
                };
                let _ = writeln!(out, "{hint}");
            }
            1
        } else {
            0
        };
        return finish(out, options, &context, UpdateResult::Checked, None, code);
    }
    if context.decision != ReleaseDecision::UpdateAvailable {
        if text {
            let _ = writeln!(out, "Nothing to install.");
        }
        return finish(out, options, &context, UpdateResult::UpToDate, None, 0);
    }
    let (Some(target), Some(archive)) = (running.target, context.archive) else {
        let _ = writeln!(
            err,
            "privr: refusing to update: no release is published for this platform. Nothing was changed."
        );
        return finish(out, options, &context, UpdateResult::Refused, None, 5);
    };
    let expected = match expected {
        Ok(expected) => expected,
        Err(SumsError::Missing) => {
            let _ = writeln!(
                err,
                "privr: refusing to update: release v{latest} does not publish {archive} and {SUMS}. Nothing was changed."
            );
            return finish(out, options, &context, UpdateResult::Refused, None, 5);
        }
        Err(error) => {
            let _ = writeln!(
                err,
                "privr: refusing to install: {}. Nothing was changed.",
                error.describe()
            );
            return finish(out, options, &context, UpdateResult::Refused, None, 4);
        }
    };

    let executable = host.executable();
    if !options.yes {
        if !options.interactive {
            let _ = writeln!(
                err,
                "privr: no terminal for approval; rerun with privr update --yes"
            );
            return 2;
        }
        let prompt: &mut dyn Write = if text { &mut *out } else { &mut *err };
        let _ = write!(
            prompt,
            "Download privr {} for {target}, verify it, and replace {executable}? [y/N]: ",
            latest
        );
        let _ = prompt.flush();
        match crate::app::interpret_confirmation(read_line()) {
            Ok(true) => {}
            Ok(false) => {
                if text {
                    let _ = writeln!(out, "privr: update cancelled. Nothing was changed.");
                }
                return finish(out, options, &context, UpdateResult::Cancelled, None, 0);
            }
            Err(code) => {
                let _ = writeln!(err, "privr: failed to read confirmation input");
                return code;
            }
        }
    }

    let scratch = match self_update::create_scratch_dir() {
        Ok(dir) => Scratch(dir),
        Err(_) => {
            let _ = writeln!(
                err,
                "privr: could not create a temporary directory. Nothing was changed."
            );
            return finish(out, options, &context, UpdateResult::Failed, None, 3);
        }
    };
    let archive_path = scratch.0.join(archive);
    let url = format!("{DOWNLOAD_BASE}/v{latest}/{archive}");
    if let Err(error) = host.download(&url, &archive_path) {
        let _ = writeln!(
            err,
            "privr: could not download {archive} from release v{latest}: {error}. Nothing was changed."
        );
        return finish(out, options, &context, UpdateResult::Failed, None, 3);
    }

    let verify_failed = |err: &mut dyn Write, out: &mut dyn Write, reason: &str| {
        let _ = writeln!(
            err,
            "privr: refusing to install: {reason}. Nothing was changed."
        );
        finish(out, options, &context, UpdateResult::Refused, None, 4)
    };
    // `tar` reads the archive from disk, so the bytes hashed here must be the
    // bytes extracted. The scratch directory is private to this user, the
    // archive is hashed through a handle that (on Windows) denies every
    // other writer until extraction ends, and the file is hashed again
    // immediately before `tar` runs. A same-user process could still race
    // the last re-hash on Unix, but it could equally replace this
    // executable, so that is not a privilege boundary.
    let Ok((pinned, bytes)) = open_pinned(&archive_path) else {
        return verify_failed(err, out, "the downloaded archive could not be read");
    };
    let actual = sha256_hex(&bytes);
    drop(bytes);
    if actual != expected {
        return verify_failed(
            err,
            out,
            &format!("SHA-256 mismatch for {archive} (expected {expected}, got {actual})"),
        );
    }
    if text {
        let _ = writeln!(out, "Verified SHA-256 of {archive}.");
    }

    let member = binary_member(latest, target);
    let extracted = scratch.0.join("extract");
    let binary = extracted.join(&member);
    if !archive_matches(&archive_path, &expected) {
        return verify_failed(
            err,
            out,
            &format!("{archive} changed on disk after its SHA-256 was verified"),
        );
    }
    let extracted_ok = fs::create_dir(&extracted).is_ok()
        && host.extract(&archive_path, &member, &extracted).is_ok()
        && fs::symlink_metadata(&binary).is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    drop(pinned);
    if !extracted_ok {
        return verify_failed(err, out, "the archive does not contain the expected binary");
    }
    let reported = host.binary_version(&binary).unwrap_or_default();
    if reported.trim() != format!("privr {latest}") {
        return verify_failed(
            err,
            out,
            "the downloaded binary does not report the expected version",
        );
    }

    let _ = out.flush();
    if let Err(failure) = host.replace(&binary) {
        let _ = writeln!(err, "privr: {}", failure.note);
        if !failure.previous_intact {
            let _ = writeln!(
                err,
                "privr: reinstall with the installer described in docs/INSTALL.md if privr no longer starts."
            );
        }
        return finish(out, options, &context, UpdateResult::Failed, None, 4);
    }
    if text {
        let _ = writeln!(
            out,
            "Installed privr {} to {executable}. Run privr version to confirm.",
            latest
        );
    }
    finish(
        out,
        options,
        &context,
        UpdateResult::Installed,
        Some(executable),
        0,
    )
}

/// Open the downloaded archive and read it through the returned handle.
///
/// On Windows the handle shares only read access, so no other process can
/// open the file for writing, rename it, or delete it while the handle is
/// held; `tar` can still read it. Elsewhere the handle is an ordinary read
/// handle and [`archive_matches`] closes the remaining gap.
fn open_pinned(path: &Path) -> io::Result<(fs::File, Vec<u8>)> {
    use std::io::Read;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ
        options.share_mode(0x0000_0001);
    }
    let mut file = options.open(path)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_ARCHIVE_BYTES)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 >= MAX_ARCHIVE_BYTES {
        return Err(io::Error::other("archive too large"));
    }
    Ok((file, bytes))
}

/// Upper bound on a release archive read into memory.
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Whether the archive on disk still has the verified SHA-256.
fn archive_matches(path: &Path, expected: &str) -> bool {
    use std::io::Read;
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_ARCHIVE_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 >= MAX_ARCHIVE_BYTES
    {
        return false;
    }
    sha256_hex(&bytes) == expected
}

/// Fixed HTTPS-only `curl` arguments for release fetches.
///
/// `--disable` must come first: it stops curl reading a user config file that
/// could weaken transport security or add arguments. The TLS minimum is 1.3,
/// or 1.2 where the system `curl` cannot require 1.3. HTTPS alone still does
/// not prove negotiated hybrid post-quantum key exchange.
pub(crate) const CURL_BASE_ARGS: &[&str] = &[
    "--disable",
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    self_update::TLS_MINIMUM.0,
    "--fail",
    "--silent",
    "--location",
    "--retry",
    "2",
    "--connect-timeout",
    "30",
];

/// The operating system's `curl` with fixed, HTTPS-only arguments.
fn curl() -> io::Result<Command> {
    let mut command = Command::new(self_update::system_tool("curl")?);
    command
        .args(CURL_BASE_ARGS)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

/// Ends the output of [`request`] with a line holding the final status and address.
const CURL_OUTCOME: &str = "\\n%{http_code} %{url_effective}";

/// Body and final address of a small GET or HEAD request.
fn request(extra: &[&str]) -> io::Result<(Vec<u8>, String)> {
    let mut child = curl()?
        .arg("--max-filesize")
        .arg(TEXT_LIMIT.to_string())
        .args(["--max-time", "60", "--write-out", CURL_OUTCOME])
        .args(extra)
        .stdout(Stdio::piped())
        .spawn()?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing response"))
        .and_then(bounded_bytes);
    if output.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    parse_outcome(output?, status.success(), status.code())
}

/// Split the line that [`CURL_OUTCOME`] added from the body. `curl` exits 22 for
/// every HTTP error, so only the status tells a missing file from a refusal.
fn parse_outcome(
    mut output: Vec<u8>,
    success: bool,
    code: Option<i32>,
) -> io::Result<(Vec<u8>, String)> {
    let line = output
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|end| output.split_off(end))
        .and_then(|line| String::from_utf8(line).ok());
    let (http, address) = line
        .as_deref()
        .and_then(|line| line.trim().split_once(' '))
        .unwrap_or_default();
    if success && http == "200" {
        return Ok((output, address.to_owned()));
    }
    let code = code.map_or_else(|| "a signal".to_owned(), |code| format!("exit {code}"));
    Err(match http {
        "404" => io::Error::new(io::ErrorKind::NotFound, "HTTP status 404"),
        "" | "000" => io::Error::other(format!("curl ended with {code}")),
        // Digits only: this is printed.
        http if http.bytes().all(|byte| byte.is_ascii_digit()) => {
            io::Error::other(format!("HTTP status {http}, curl {code}"))
        }
        _ => io::Error::other("unexpected curl output"),
    })
}

/// Enforce the limit even without Content-Length and on older curl builds.
fn bounded_bytes(reader: impl io::Read) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader.take(TEXT_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > TEXT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the response was unexpectedly large",
        ));
    }
    Ok(bytes)
}

/// Stream `reader` into a new file `dest`, refusing and removing `dest` if the
/// stream exceeds `limit` bytes.
fn bounded_copy(reader: impl io::Read, dest: &Path, limit: u64) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(dest)?;
    let result = (|| {
        let copied = io::copy(&mut reader.take(limit.saturating_add(1)), &mut file)?;
        if copied > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "download exceeded size limit",
            ));
        }
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = result {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    Ok(())
}

/// Require a zero exit status before trusting `<binary> --version` stdout.
fn parse_version_output(output: std::process::Output) -> io::Result<String> {
    if !output.status.success() {
        return Err(io::Error::other("binary exited with non-zero status"));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

/// Real `curl`, `tar`, and file replacement for the running executable.
struct SystemReleaseHost {
    exe: PathBuf,
}

impl ReleaseHost for SystemReleaseHost {
    fn fetch_latest(&mut self) -> io::Result<String> {
        request(&["--head", LATEST_PAGE]).map(|(_, address)| address)
    }

    fn fetch_sums(&mut self, url: &str) -> io::Result<Vec<u8>> {
        request(&[url]).map(|(body, _)| body)
    }

    fn download(&mut self, url: &str, dest: &Path) -> io::Result<()> {
        let limit = MAX_ARCHIVE_BYTES - 1;
        let mut child = curl()?
            .arg("--max-filesize")
            .arg(limit.to_string())
            .args(["--max-time", "900"])
            .arg(url)
            .stdout(Stdio::piped())
            .spawn()?;
        let copy_result = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing response"))
            .and_then(|stdout| bounded_copy(stdout, dest, limit));
        if copy_result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        copy_result?;
        if status.success() && dest.is_file() {
            Ok(())
        } else {
            let _ = fs::remove_file(dest);
            Err(io::Error::other("curl failed"))
        }
    }

    fn extract(&mut self, archive: &Path, member: &str, into: &Path) -> io::Result<()> {
        // bsdtar (Windows, macOS) reads zip and gzip; GNU tar detects gzip.
        let status = Command::new(self_update::system_tool("tar")?)
            .arg("-xf")
            .arg(archive)
            .arg("-C")
            .arg(into)
            .arg(member)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("tar failed"))
        }
    }

    fn binary_version(&mut self, binary: &Path) -> io::Result<String> {
        let output = Command::new(binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        parse_version_output(output)
    }

    fn replace(&mut self, new: &Path) -> Result<(), ReplaceFailure> {
        self_update::replace_executable(&self.exe, new)
    }

    fn executable(&self) -> String {
        super::redact(&self.exe)
    }
}

/// Entry point for release mode.
pub(crate) fn run(
    running: &Running,
    options: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    // Replace the file a symlink points to, never the link itself.
    let exe = std::env::current_exe()
        .ok()
        .and_then(|exe| match fs::symlink_metadata(&exe) {
            Ok(meta) if meta.file_type().is_symlink() => exe.canonicalize().ok(),
            Ok(_) => Some(exe),
            Err(_) => None,
        });
    let Some(exe) = exe else {
        let _ = writeln!(
            err,
            "privr: could not locate the running executable. Nothing was changed."
        );
        return 3;
    };
    let mut read_line = || {
        let mut input = String::new();
        io::stdin().read_line(&mut input).map(|_| input)
    };
    run_with(
        &mut SystemReleaseHost { exe },
        running,
        options,
        &mut read_line,
        out,
        err,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "x86_64-unknown-linux-musl";
    const ARCHIVE: &str = "privr-0.2.0-x86_64-unknown-linux-musl.tar.gz";
    const ARCHIVE_BYTES: &[u8] = b"recorded archive bytes";

    fn v(text: &str) -> Version {
        Version::parse(text).expect("version")
    }

    fn tag_page(tag: &str) -> String {
        format!("https://github.com/blisspixel/privr/releases/tag/{tag}")
    }

    fn sums_for(bytes: &[u8]) -> String {
        format!(
            "{}  privr-0.2.0-aarch64-apple-darwin.tar.gz\n{}  {ARCHIVE}\n",
            "0".repeat(64),
            sha256_hex(bytes)
        )
    }

    /// Recorded responses and a call log. Nothing reaches the network.
    struct Recorded {
        latest: Option<String>,
        /// Failure other than 404 for the checksum file.
        sums_error: Option<&'static str>,
        files: Vec<(String, Vec<u8>)>,
        binary: Option<Vec<u8>>,
        version_output: String,
        replace_fails: bool,
        calls: Vec<String>,
        managed: Option<PackageManager>,
        replaced_with: Option<Vec<u8>>,
    }

    impl Default for Recorded {
        fn default() -> Self {
            let base = format!("{DOWNLOAD_BASE}/v0.2.0");
            Self {
                latest: Some(tag_page("v0.2.0")),
                sums_error: None,
                files: vec![
                    (format!("{base}/{ARCHIVE}"), ARCHIVE_BYTES.to_vec()),
                    (
                        format!("{base}/{SUMS}"),
                        sums_for(ARCHIVE_BYTES).into_bytes(),
                    ),
                ],
                binary: Some(b"new privr".to_vec()),
                version_output: "privr 0.2.0\n".to_owned(),
                replace_fails: false,
                calls: Vec::new(),
                managed: None,
                replaced_with: None,
            }
        }
    }

    impl Recorded {
        fn ran(&self, prefix: &str) -> bool {
            self.calls.iter().any(|call| call.starts_with(prefix))
        }

        fn without_file(mut self, name: &str) -> Self {
            let url = format!("{DOWNLOAD_BASE}/v0.2.0/{name}");
            self.files.retain(|(known, _)| *known != url);
            self
        }

        fn with_file(self, name: &str, bytes: &[u8]) -> Self {
            let url = format!("{DOWNLOAD_BASE}/v0.2.0/{name}");
            let mut host = self.without_file(name);
            host.files.push((url, bytes.to_vec()));
            host
        }
    }

    impl ReleaseHost for Recorded {
        fn fetch_latest(&mut self) -> io::Result<String> {
            self.calls.push("fetch latest".to_owned());
            self.latest
                .clone()
                .ok_or_else(|| io::Error::other("offline"))
        }

        fn fetch_sums(&mut self, url: &str) -> io::Result<Vec<u8>> {
            self.calls.push(format!("sums {url}"));
            if let Some(error) = self.sums_error {
                return Err(io::Error::other(error));
            }
            self.files
                .iter()
                .find(|(known, _)| known == url)
                .map(|(_, bytes)| bytes.clone())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn download(&mut self, url: &str, dest: &Path) -> io::Result<()> {
            self.calls.push(format!("download {url}"));
            let (_, bytes) = self
                .files
                .iter()
                .find(|(known, _)| known == url)
                .ok_or_else(|| io::Error::other("404"))?;
            fs::write(dest, bytes)
        }

        fn extract(&mut self, _archive: &Path, member: &str, into: &Path) -> io::Result<()> {
            self.calls.push(format!("extract {member}"));
            let Some(binary) = &self.binary else {
                return Err(io::Error::other("member not found"));
            };
            let path = into.join(member);
            fs::create_dir_all(path.parent().expect("parent"))?;
            fs::write(path, binary)
        }

        fn binary_version(&mut self, _binary: &Path) -> io::Result<String> {
            self.calls.push("binary version".to_owned());
            Ok(self.version_output.clone())
        }

        fn replace(&mut self, new: &Path) -> Result<(), ReplaceFailure> {
            self.calls.push("replace".to_owned());
            if self.replace_fails {
                return Err(ReplaceFailure {
                    note: "replacing the executable failed; the previous executable was restored"
                        .to_owned(),
                    previous_intact: true,
                });
            }
            self.replaced_with = fs::read(new).ok();
            Ok(())
        }

        fn executable(&self) -> String {
            "~/.local/bin/privr".to_owned()
        }
    }

    fn options(check: bool, yes: bool, interactive: bool, format: OutputFormat) -> Options {
        Options {
            check,
            yes,
            expect_release: None,
            interactive,
            format,
        }
    }

    fn drive_as(
        host: &mut Recorded,
        version: &str,
        target: Option<&str>,
        options: &Options,
        answer: &str,
    ) -> (i32, String, String) {
        let running = Running {
            version,
            channel: "release",
            target,
            managed: host.managed,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let answer = answer.to_owned();
        let mut read = || Ok(answer.clone());
        let code = run_with(host, &running, options, &mut read, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("utf8"),
            String::from_utf8(err).expect("utf8"),
        )
    }

    fn drive(host: &mut Recorded, options: &Options, answer: &str) -> (i32, String, String) {
        drive_as(host, "0.1.25", Some(TARGET), options, answer)
    }

    fn json(stdout: &str) -> serde_json::Value {
        serde_json::from_str(stdout).expect("json report")
    }

    #[test]
    fn version_parsing_is_strict_and_ordering_is_numeric() {
        assert_eq!(v("0.1.25").to_string(), "0.1.25");
        for bad in [
            "",
            "0.1",
            "0.1.2.3",
            "v0.1.2",
            "0.1.2-rc1",
            "0.01.2",
            "0.1.+2",
            "0.1. 2",
            "a.b.c",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert!(v("0.1.10") > v("0.1.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert_eq!(
            decide(v("0.1.9"), v("0.1.10")),
            ReleaseDecision::UpdateAvailable
        );
        assert_eq!(decide(v("0.1.10"), v("0.1.10")), ReleaseDecision::UpToDate);
        assert_eq!(
            decide(v("0.2.0"), v("0.1.10")),
            ReleaseDecision::AheadOfLatest
        );
    }

    #[test]
    fn targets_and_archive_names_match_the_release_workflow() {
        assert_eq!(
            release_target("linux", "x86_64"),
            Some("x86_64-unknown-linux-musl")
        );
        assert_eq!(
            release_target("linux", "aarch64"),
            Some("aarch64-unknown-linux-musl")
        );
        assert_eq!(
            release_target("windows", "aarch64"),
            Some("aarch64-pc-windows-msvc")
        );
        assert_eq!(
            release_target("macos", "x86_64"),
            Some("x86_64-apple-darwin")
        );
        assert_eq!(release_target("freebsd", "x86_64"), None);
        assert_eq!(release_target("linux", "riscv64"), None);
        assert_eq!(
            archive_name(v("0.2.0"), "x86_64-pc-windows-msvc"),
            "privr-0.2.0-x86_64-pc-windows-msvc.zip"
        );
        assert_eq!(archive_name(v("0.2.0"), TARGET), ARCHIVE);
        assert_eq!(
            binary_member(v("0.2.0"), "aarch64-pc-windows-msvc"),
            "privr-0.2.0-aarch64-pc-windows-msvc/privr.exe"
        );
        assert_eq!(
            binary_member(v("0.2.0"), "aarch64-apple-darwin"),
            "privr-0.2.0-aarch64-apple-darwin/privr"
        );
    }

    #[test]
    fn parse_latest_accepts_only_this_repositorys_exact_version_page() {
        assert_eq!(parse_latest(&tag_page("v0.2.0")), Some(v("0.2.0")));
        for bad in [
            "",
            "https://github.com/blisspixel/privr/releases",
            "https://github.com/blisspixel/privr/releases/latest",
            "https://github.com/blisspixel/privr/releases/tag/",
            "https://github.com/login?return_to=%2Fblisspixel%2Fprivr%2Freleases%2Ftag%2Fv0.2.0",
            "http://github.com/blisspixel/privr/releases/tag/v0.2.0",
            "https://github.com.example.com/blisspixel/privr/releases/tag/v0.2.0",
            "https://example.com/blisspixel/privr/releases/tag/v0.2.0",
            "https://github.com/blisspixel/other/releases/tag/v0.2.0",
            "https://github.com/someone/privr/releases/tag/v0.2.0",
            "https://github.com/blisspixel/privr/releases/download/v0.2.0",
            " https://github.com/blisspixel/privr/releases/tag/v0.2.0",
        ] {
            assert_eq!(parse_latest(bad), None, "{bad}");
        }
        for tag in [
            "0.2.0",
            "latest",
            "v0.2",
            "v0.2.0-rc.1",
            "v0.2.0/",
            "v0.2.0?x=1",
            "v0.2.0#x",
            "v0.2.0%20",
            "v0.2.0/../../x",
            "v00.2.0",
            "vv0.2.0",
            "v0.2.0\n",
        ] {
            assert_eq!(parse_latest(&tag_page(tag)), None, "{tag}");
        }
    }

    /// False-pass guard: only a 404 means that a file is not published.
    #[test]
    fn curl_outcome_tells_a_missing_file_from_any_other_failure() {
        let parse =
            |output: &str, code| parse_outcome(output.as_bytes().to_vec(), code == 0, Some(code));
        let (body, address) = parse("one\ntwo\n\n200 https://example.com/a", 0).expect("success");
        assert_eq!(body, b"one\ntwo\n");
        assert_eq!(address, "https://example.com/a");

        let missing = parse("\n404 https://example.com/a", 22).expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        for (output, code, message) in [
            ("\n403 https://e.com/a", 22, "HTTP status 403, curl exit 22"),
            ("\n429 https://e.com/a", 22, "HTTP status 429, curl exit 22"),
            ("\n503 https://e.com/a", 22, "HTTP status 503, curl exit 22"),
            ("\n000 https://e.com/a", 6, "curl ended with exit 6"),
            (
                "part\n200 https://e.com/a",
                28,
                "HTTP status 200, curl exit 28",
            ),
            ("", 2, "curl ended with exit 2"),
            ("\nx\u{1b}[0m https://e.com/a", 0, "unexpected curl output"),
        ] {
            let error = parse(output, code).expect_err(output);
            assert_ne!(error.kind(), io::ErrorKind::NotFound, "{output}");
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn expected_sum_requires_one_well_formed_entry() {
        let hash = sha256_hex(ARCHIVE_BYTES);
        assert_eq!(
            expected_sum(&sums_for(ARCHIVE_BYTES), ARCHIVE),
            Ok(hash.clone())
        );
        assert_eq!(
            expected_sum(&format!("{} *{ARCHIVE}\r\n", hash.to_uppercase()), ARCHIVE),
            Ok(hash.clone())
        );
        assert_eq!(
            expected_sum(&format!("{hash}  other.tar.gz\n"), ARCHIVE),
            Err(SumsError::Missing)
        );
        assert_eq!(expected_sum("", ARCHIVE), Err(SumsError::Missing));
        assert_eq!(
            expected_sum(&format!("{hash}  {ARCHIVE}\n{hash}  {ARCHIVE}\n"), ARCHIVE),
            Err(SumsError::Duplicate)
        );
        assert_eq!(
            expected_sum(&format!("{}  {ARCHIVE}\n", &hash[1..]), ARCHIVE),
            Err(SumsError::Malformed)
        );
        assert_eq!(
            expected_sum(&format!("{hash}  {ARCHIVE}\ngarbage\n"), ARCHIVE),
            Err(SumsError::Malformed)
        );
        assert_eq!(
            expected_sum(&format!("{}  {ARCHIVE}\n", "g".repeat(64)), ARCHIVE),
            Err(SumsError::Malformed)
        );
        assert_eq!(
            expected_sum(&format!("{hash}\t{ARCHIVE}\n"), ARCHIVE),
            Err(SumsError::Malformed)
        );
    }

    #[test]
    fn sha256_matches_the_published_test_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_managed_copy_is_never_replaced_and_names_the_right_command() {
        for (manager, command) in [
            (PackageManager::Homebrew, "brew upgrade privr"),
            (PackageManager::Scoop, "scoop update privr"),
            (
                PackageManager::WinGet,
                "winget install --manifest packaging/winget (from an updated checkout",
            ),
        ] {
            let managed = || Recorded {
                managed: Some(manager),
                ..Recorded::default()
            };
            for format in [OutputFormat::Text, OutputFormat::Json] {
                let mut host = managed();
                let (code, stdout, stderr) =
                    drive(&mut host, &options(false, true, true, format), "y");
                assert_eq!(code, 5, "{stderr}");
                assert!(stdout.is_empty(), "{stdout}");
                assert!(stderr.contains(manager.name()), "{stderr}");
                assert!(stderr.contains(command), "{stderr}");
                assert!(host.calls.is_empty(), "{:?}", host.calls);
                assert!(host.replaced_with.is_none());
            }

            let mut host = managed();
            let (code, stdout, _) = drive(
                &mut host,
                &options(true, false, false, OutputFormat::Text),
                "",
            );
            assert_eq!(code, 1);
            assert!(stdout.contains(command), "{stdout}");
            assert!(!stdout.contains("Run privr update"), "{stdout}");
            assert!(!host.ran("download"));
            assert!(!host.ran("replace"));
        }
    }

    #[test]
    fn check_reports_and_exits_one_without_downloading() {
        let mut host = Recorded::default();
        let (code, stdout, stderr) = drive(
            &mut host,
            &options(true, true, true, OutputFormat::Text),
            "y",
        );
        assert_eq!(code, 1, "{stderr}");
        assert!(stdout.contains("Installed:      0.1.25 (release build"));
        assert!(stdout.contains("Latest release: 0.2.0"));
        assert!(stdout.contains("update available"));
        assert!(stdout.contains("Run privr update to install."));
        assert!(!host.ran("download"));
        assert!(!host.ran("replace"));

        let mut host = Recorded::default();
        let (code, stdout, _) = drive(
            &mut host,
            &options(true, false, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 1);
        let report = json(&stdout);
        assert_eq!(report["mode"], "release");
        assert_eq!(report["installed_version"], "0.1.25");
        assert_eq!(report["latest_version"], "0.2.0");
        assert_eq!(report["archive"], ARCHIVE);
        assert_eq!(report["archive_published"], true);
        assert_eq!(report["update_available"], true);
        assert_eq!(report["up_to_date"], false);
        assert_eq!(report["result"], "checked");
    }

    #[test]
    fn release_must_still_match_the_reviewed_offer() {
        let mut args = options(false, true, false, OutputFormat::Json);
        for expected in ["", "0.1.26", "0.2.1", "../0.2.0"] {
            let mut host = Recorded::default();
            args.expect_release = Some(expected.to_owned());
            let (code, stdout, _) = drive(&mut host, &args, "");
            assert_eq!(code, 5);
            assert_eq!(json(&stdout)["result"], "refused");
            assert!(!host.ran("download"));
            assert!(!host.ran("replace"));
        }
        args.expect_release = Some("0.2.0".to_owned());
        let mut host = Recorded::default();
        let (code, stdout, stderr) = drive(&mut host, &args, "");
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(json(&stdout)["result"], "installed");
        assert!(host.ran("replace"));
    }

    #[test]
    fn up_to_date_check_and_update_exit_zero_without_downloading() {
        for check in [true, false] {
            let mut host = Recorded::default();
            let (code, stdout, _) = drive_as(
                &mut host,
                "0.2.0",
                Some(TARGET),
                &options(check, true, false, OutputFormat::Text),
                "",
            );
            assert_eq!(code, 0);
            assert!(stdout.contains("up to date with the latest release"));
            assert_eq!(host.calls, ["fetch latest"]);
        }
    }

    #[test]
    fn json_names_the_package_manager_that_owns_the_copy() {
        let args = options(true, false, false, OutputFormat::Json);
        let mut host = Recorded {
            managed: Some(PackageManager::Scoop),
            ..Recorded::default()
        };
        let (code, stdout, _) = drive(&mut host, &args, "");
        assert_eq!(code, 1);
        assert_eq!(json(&stdout)["managed_by"], "Scoop");
        let (_, stdout, _) = drive(&mut Recorded::default(), &args, "");
        assert!(json(&stdout).get("managed_by").is_none(), "{stdout}");
    }

    #[test]
    fn json_states_what_the_release_publishes_even_when_up_to_date() {
        let args = options(true, false, false, OutputFormat::Json);
        for (mut host, published) in [
            (Recorded::default(), true),
            (Recorded::default().without_file(SUMS), false),
        ] {
            let (code, stdout, _) = drive_as(&mut host, "0.2.0", Some(TARGET), &args, "");
            assert_eq!(code, 0);
            assert_eq!(json(&stdout)["archive_published"], published);
            assert_eq!(json(&stdout)["up_to_date"], true);
        }
        let mut host = Recorded {
            sums_error: Some("HTTP status 503"),
            ..Recorded::default()
        };
        let (code, stdout, _) = drive_as(&mut host, "0.2.0", Some(TARGET), &args, "");
        assert_eq!(code, 3);
        assert!(stdout.is_empty(), "{stdout}");
    }

    /// False-pass guard: an older latest release is never applied.
    #[test]
    fn a_downgrade_is_never_applied() {
        for check in [true, false] {
            let mut host = Recorded::default();
            let (code, stdout, _) = drive_as(
                &mut host,
                "0.3.0",
                Some(TARGET),
                &options(check, true, false, OutputFormat::Json),
                "",
            );
            assert_eq!(code, 0);
            let report = json(&stdout);
            assert_eq!(report["update_available"], false);
            assert!(!host.ran("download"));
            assert!(!host.ran("replace"));
        }
    }

    #[test]
    fn confirmed_update_verifies_before_replacing() {
        let mut host = Recorded::default();
        let (code, stdout, stderr) = drive(
            &mut host,
            &options(false, false, true, OutputFormat::Text),
            "y\n",
        );
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.contains("[y/N]"));
        assert!(stdout.contains("replace ~/.local/bin/privr"));
        assert!(stdout.contains(&format!("Verified SHA-256 of {ARCHIVE}")));
        assert!(stdout.contains("Installed privr 0.2.0 to ~/.local/bin/privr"));
        assert_eq!(host.replaced_with.as_deref(), Some(&b"new privr"[..]));
        let order: Vec<_> = host
            .calls
            .iter()
            .map(|call| call.split(' ').next().unwrap_or_default())
            .collect();
        assert_eq!(
            order,
            ["fetch", "sums", "download", "extract", "binary", "replace"]
        );
        assert_eq!(
            host.calls[1],
            "sums https://github.com/blisspixel/privr/releases/download/v0.2.0/SHA256SUMS"
        );
        assert_eq!(
            host.calls[2],
            format!(
                "download https://github.com/blisspixel/privr/releases/download/v0.2.0/{ARCHIVE}"
            )
        );
    }

    #[test]
    fn json_update_reports_installed() {
        let mut host = Recorded::default();
        let (code, stdout, _) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 0);
        let report = json(&stdout);
        assert_eq!(report["result"], "installed");
        assert_eq!(report["installed_to"], "~/.local/bin/privr");
    }

    /// False-pass guard: a checksum mismatch exits 4 and replaces nothing.
    #[test]
    fn checksum_mismatch_refuses_with_exit_four_and_changes_nothing() {
        let mut host = Recorded::default().with_file(ARCHIVE, b"tampered archive bytes");
        let (code, stdout, stderr) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("SHA-256 mismatch"), "{stderr}");
        assert!(stderr.contains("Nothing was changed"));
        assert_eq!(json(&stdout)["result"], "refused");
        assert!(!host.ran("extract"));
        assert!(!host.ran("replace"));
    }

    /// False-pass guard: a checksum file without exactly one well-formed
    /// entry for the archive is never treated as verified.
    #[test]
    fn unusable_checksum_files_refuse_before_extracting() {
        let hash = sha256_hex(ARCHIVE_BYTES);
        for sums in [
            format!("{hash}  {ARCHIVE}\n{hash}  {ARCHIVE}\n"),
            format!("{hash}\n"),
            "<html>not found</html>".to_owned(),
        ] {
            let mut host = Recorded::default().with_file(SUMS, sums.as_bytes());
            let (code, _, stderr) = drive(
                &mut host,
                &options(false, true, false, OutputFormat::Text),
                "",
            );
            assert_eq!(code, 4, "{sums}");
            assert!(stderr.contains("SHA256SUMS"), "{stderr}");
            assert!(!host.ran("download"));
            assert!(!host.ran("extract"));
            assert!(!host.ran("replace"));
        }
        let mut host = Recorded::default().with_file(SUMS, &[0xff, 0xfe, 0x00]);
        let (code, _, _) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(!host.ran("replace"));
    }

    /// False-pass guard: a release without this platform's archive or the
    /// checksum file is refused before anything is downloaded.
    #[test]
    fn missing_assets_refuse_before_downloading() {
        let other = format!(
            "{}  privr-0.2.0-aarch64-apple-darwin.tar.gz\n",
            sha256_hex(ARCHIVE_BYTES)
        );
        for mut host in [
            Recorded::default().without_file(SUMS),
            Recorded::default().with_file(SUMS, other.as_bytes()),
            Recorded::default().with_file(SUMS, b""),
        ] {
            let (code, stdout, _) = drive(
                &mut host,
                &options(true, false, false, OutputFormat::Text),
                "",
            );
            assert_eq!(code, 1);
            assert!(stdout.contains("has no archive and checksum for this platform"));
            assert!(stdout.contains("will refuse"));

            let (code, stdout, stderr) = drive(
                &mut host,
                &options(false, true, false, OutputFormat::Json),
                "",
            );
            assert_eq!(code, 5);
            assert!(stderr.contains("refusing to update"));
            assert_eq!(json(&stdout)["archive_published"], false);
            assert_eq!(json(&stdout)["result"], "refused");
            assert!(!host.ran("download"));
            assert!(!host.ran("replace"));
        }
    }

    /// False-pass guard: an unreadable checksum file is not a missing one.
    #[test]
    fn unreachable_checksum_file_exits_three_before_downloading() {
        for check in [true, false] {
            for format in [OutputFormat::Text, OutputFormat::Json] {
                let mut host = Recorded {
                    sums_error: Some("HTTP status 429"),
                    ..Recorded::default()
                };
                let (code, stdout, stderr) =
                    drive(&mut host, &options(check, true, false, format), "");
                assert_eq!(code, 3);
                assert!(stdout.is_empty(), "{stdout}");
                assert!(stderr.contains("HTTP status 429. Nothing was changed"));
                assert!(!host.ran("download"));
            }
        }
    }

    #[test]
    fn unsupported_platform_refuses_to_update() {
        let mut host = Recorded::default();
        let (code, _, stderr) = drive_as(
            &mut host,
            "0.1.25",
            None,
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 5);
        assert!(stderr.contains("no release is published for this platform"));
        assert!(!host.ran("download"));
    }

    /// False-pass guard: an unreadable or unexpected address is a failed
    /// observation, never "up to date".
    #[test]
    fn unexpected_or_unreachable_latest_release_exits_three() {
        for latest in [
            None,
            Some(String::new()),
            Some("https://github.com/login".to_owned()),
            Some("https://github.com/blisspixel/privr/releases".to_owned()),
            Some(tag_page("latest")),
            Some(tag_page("v0.3.0-rc.1")),
            Some("x".repeat(TEXT_LIMIT + 1)),
        ] {
            for check in [true, false] {
                let mut host = Recorded {
                    latest: latest.clone(),
                    ..Recorded::default()
                };
                let (code, stdout, stderr) = drive(
                    &mut host,
                    &options(check, true, false, OutputFormat::Text),
                    "",
                );
                assert_eq!(code, 3);
                assert!(!stdout.contains("up to date"));
                assert!(stderr.contains("Nothing was changed"), "{stderr}");
                assert!(!host.ran("download"));
            }
        }
    }

    #[test]
    fn running_version_that_is_not_a_release_refuses() {
        let mut host = Recorded::default();
        let (code, _, stderr) = drive_as(
            &mut host,
            "0.2.0-dev",
            Some(TARGET),
            &options(true, false, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 5);
        assert!(stderr.contains("not a release version"));
        assert!(!host.ran("fetch"));
    }

    #[test]
    fn no_terminal_without_yes_exits_two_and_confirmation_defaults_to_no() {
        let mut host = Recorded::default();
        let (code, _, stderr) = drive(
            &mut host,
            &options(false, false, false, OutputFormat::Text),
            "y",
        );
        assert_eq!(code, 2);
        assert!(stderr.contains("--yes"));
        assert!(!host.ran("download"));

        let mut host = Recorded::default();
        let (code, stdout, _) = drive(
            &mut host,
            &options(false, false, true, OutputFormat::Text),
            "\n",
        );
        assert_eq!(code, 0);
        assert!(stdout.contains("cancelled"));
        assert!(!host.ran("download"));
        assert!(!host.ran("replace"));
    }

    #[test]
    fn failed_download_exits_three_and_replaces_nothing() {
        let mut host = Recorded::default().without_file(ARCHIVE);
        let (code, _, stderr) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 3);
        assert!(stderr.contains("could not download"));
        assert!(!host.ran("replace"));
    }

    /// False-pass guard: a verified archive that lacks the binary, or whose
    /// binary reports another version, is never installed.
    #[test]
    fn wrong_or_missing_binary_is_never_installed() {
        let mut host = Recorded {
            binary: None,
            ..Recorded::default()
        };
        let (code, _, stderr) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("does not contain the expected binary"));
        assert!(!host.ran("replace"));

        let mut host = Recorded {
            binary: Some(Vec::new()),
            ..Recorded::default()
        };
        let (code, _, _) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Text),
            "",
        );
        assert_eq!(code, 4);
        assert!(!host.ran("replace"));

        for output in ["privr 0.1.25\n", "", "privr 0.2.0 extra\n"] {
            let mut host = Recorded {
                version_output: output.to_owned(),
                ..Recorded::default()
            };
            let (code, _, stderr) = drive(
                &mut host,
                &options(false, true, false, OutputFormat::Text),
                "",
            );
            assert_eq!(code, 4, "{output}");
            assert!(stderr.contains("expected version"));
            assert!(!host.ran("replace"));
        }
    }

    #[test]
    fn failed_replacement_exits_four() {
        let mut host = Recorded {
            replace_fails: true,
            ..Recorded::default()
        };
        let (code, stdout, stderr) = drive(
            &mut host,
            &options(false, true, false, OutputFormat::Json),
            "",
        );
        assert_eq!(code, 4);
        assert!(stderr.contains("restored"));
        assert_eq!(json(&stdout)["result"], "failed");
    }

    /// False-pass guard: an archive that changes after its hash was
    /// verified is never handed to `tar`.
    #[test]
    fn archive_is_rehashed_and_pinned_before_extraction() {
        let dir = self_update::create_scratch_dir().expect("scratch");
        let scratch = Scratch(dir);
        let path = scratch.0.join(ARCHIVE);
        fs::write(&path, ARCHIVE_BYTES).expect("write");
        let expected = sha256_hex(ARCHIVE_BYTES);

        let (pinned, bytes) = open_pinned(&path).expect("open");
        assert_eq!(sha256_hex(&bytes), expected);
        // Readers are still allowed while the archive is pinned.
        assert!(archive_matches(&path, &expected));
        #[cfg(windows)]
        {
            // No other writer can open, replace, or delete it meanwhile.
            assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
            assert!(fs::remove_file(&path).is_err());
        }
        drop(pinned);

        fs::write(&path, b"swapped after verification").expect("swap");
        assert!(!archive_matches(&path, &expected));
        fs::remove_file(&path).expect("remove");
        assert!(!archive_matches(&path, &expected));
    }

    #[test]
    fn text_limits_apply_before_buffering_a_whole_response() {
        let mut bytes = vec![b'x'; TEXT_LIMIT];
        assert_eq!(
            bounded_bytes(bytes.as_slice()).expect("at limit").len(),
            TEXT_LIMIT
        );
        bytes.extend_from_slice(b"xx");
        let mut source = bytes.as_slice();
        assert!(bounded_bytes(&mut source).is_err());
        assert_eq!(source, b"x");
    }

    #[test]
    fn curl_silences_raw_tool_errors_and_enforces_https() {
        let cmd = curl().expect("system curl");
        let args: Vec<_> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args.first().map(String::as_str), Some("--disable"));
        assert!(args.iter().any(|arg| arg == "--silent"), "{args:?}");
        assert!(
            !args.iter().any(|arg| arg == "--show-error" || arg == "-S"),
            "curl must not emit raw error lines before privr's diagnostic: {args:?}"
        );
        assert!(args.iter().any(|arg| arg == "=https"), "{args:?}");
    }

    #[test]
    fn failed_update_check_emits_only_single_line_diagnostic_and_exits_three() {
        for format in [OutputFormat::Text, OutputFormat::Json] {
            let mut host = Recorded {
                latest: None,
                ..Recorded::default()
            };
            let (code, stdout, stderr) = drive(&mut host, &options(true, false, false, format), "");
            assert_eq!(code, 3);
            assert!(stdout.is_empty(), "expected empty stdout, got: {stdout}");
            assert_eq!(
                stderr,
                "privr: could not read the latest release from GitHub (is curl available and the network reachable?): offline. Nothing was changed.\n"
            );
            assert_eq!(stderr.lines().count(), 1);
            assert!(!stderr.contains("curl:"));
        }
    }

    #[test]
    fn bounded_copy_enforces_limit_and_removes_partial_file_on_overflow() {
        let dir = self_update::create_scratch_dir().expect("scratch");
        let scratch = Scratch(dir);

        let exact_path = scratch.0.join("exact.bin");
        let exact_data = vec![b'a'; 64];
        bounded_copy(exact_data.as_slice(), &exact_path, 64).expect("succeeds at exact limit");
        assert_eq!(fs::read(&exact_path).expect("read exact"), exact_data);

        let overflow_path = scratch.0.join("overflow.bin");
        let overflow_data = vec![b'b'; 65];
        let err = bounded_copy(overflow_data.as_slice(), &overflow_path, 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            !overflow_path.exists(),
            "partial file must be removed on size overflow"
        );
    }

    #[test]
    fn parse_version_output_rejects_nonzero_exit_status() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;

        #[cfg(unix)]
        let (ok_status, fail_status) = (
            std::process::ExitStatus::from_raw(0),
            std::process::ExitStatus::from_raw(1 << 8),
        );
        #[cfg(windows)]
        let (ok_status, fail_status) = (
            std::process::ExitStatus::from_raw(0),
            std::process::ExitStatus::from_raw(1),
        );

        let ok_output = std::process::Output {
            status: ok_status,
            stdout: b"privr 0.2.0\n".to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(
            parse_version_output(ok_output).expect("zero exit status"),
            "privr 0.2.0\n"
        );

        let fail_output = std::process::Output {
            status: fail_status,
            stdout: b"privr 0.2.0\n".to_vec(),
            stderr: Vec::new(),
        };
        assert!(parse_version_output(fail_output).is_err());
    }

    #[test]
    fn curl_enforces_https_only_and_the_platform_tls_minimum() {
        assert_eq!(CURL_BASE_ARGS.first(), Some(&"--disable"));
        // The curl that macOS ships rejects --tlsv1.3; no other platform may
        // accept less.
        let macos = cfg!(target_os = "macos");
        assert_eq!(CURL_BASE_ARGS.contains(&"--tlsv1.3"), !macos);
        assert_eq!(CURL_BASE_ARGS.contains(&"--tlsv1.2"), macos);
        assert!(
            CURL_BASE_ARGS
                .windows(2)
                .any(|w| w == ["--proto", "=https"])
        );
        assert!(
            CURL_BASE_ARGS
                .windows(2)
                .any(|w| w == ["--proto-redir", "=https"])
        );
    }
}
