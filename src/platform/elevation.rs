//! Privilege elevation utilities.
//!
//! Provides native in-place elevation for applying machine-scope changes without
//! requiring the user to switch terminals or execute manual commands.
//! On Windows, triggers Start-Process with verb "RunAs" (UAC).
//! On Unix, triggers sudo.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum bytes read back from an elevated child output file.
const MAX_ELEVATED_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

static ELEVATED_OUTPUT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Folder name prefix for the fresh directory holding one elevated output file.
const ELEVATED_OUTPUT_DIR_PREFIX: &str = "privr-elevated-";

/// Exit code the elevation host uses only when the UAC prompt was declined
/// (Win32 `ERROR_CANCELLED`).
#[cfg(any(windows, test))]
pub(crate) const ELEVATION_CANCELLED_EXIT: i32 = 1223;

/// Exit code the elevation host uses when the elevated process could not be
/// started for any reason other than a declined prompt. privr itself never
/// exits with this code.
#[cfg(any(windows, test))]
pub(crate) const ELEVATION_LAUNCH_FAILED_EXIT: i32 = 7101;

/// Result of an elevated execution attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum ElevationResult {
    /// Elevation succeeded and child completed with the given exit code.
    Success { exit_code: i32, output: String },
    /// The user explicitly declined or cancelled the elevation prompt.
    Cancelled,
    /// Elevation failed to launch or is unsupported.
    Failed(String),
}

/// What an elevation host exit code means.
#[derive(Debug, PartialEq, Eq)]
#[cfg(any(windows, test))]
pub(crate) enum HostExit {
    /// The operator declined the UAC prompt.
    Cancelled,
    /// The elevated process never started.
    LaunchFailed,
    /// The elevated process ran and exited with this code.
    Child(i32),
}

/// Maps the elevation host's exit code. Only the dedicated cancel code means
/// the operator declined; every other launch failure stays a failure.
#[cfg(any(windows, test))]
pub(crate) fn classify_host_exit(code: i32) -> HostExit {
    match code {
        ELEVATION_CANCELLED_EXIT => HostExit::Cancelled,
        ELEVATION_LAUNCH_FAILED_EXIT => HostExit::LaunchFailed,
        other => HostExit::Child(other),
    }
}

fn random_hex32() -> String {
    let seq = ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(pid);
    h1.write_u64(seq);
    h1.write_u128(nanos);
    let part1 = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u128(nanos.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    h2.write_u64(part1);
    h2.write_u32(pid);
    let part2 = h2.finish();
    format!("{part1:016x}{part2:016x}")
}

/// Whether a prefix is one privr uses for elevated output files:
/// `privr` followed by lowercase ASCII words joined with `-`.
fn is_output_prefix(prefix: &str) -> bool {
    match prefix.strip_prefix("privr") {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('-')
            .is_some_and(|words| words.split('-').all(is_lower_word)),
        None => false,
    }
}

fn is_lower_word(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())
}

/// Whether a parent directory name matches the elevated output directory
/// pattern `privr-elevated-<32 lowercase hex>`.
#[cfg(any(unix, test))]
#[cfg(unix)]
fn is_expected_parent_dir_name(name: &str) -> bool {
    let Some(hex) = name.strip_prefix(ELEVATED_OUTPUT_DIR_PREFIX) else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether a file name matches the elevated output pattern
/// `privr[-word]*-<32 lowercase hex>.tmp` that the parent generates.
fn is_expected_output_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".tmp") else {
        return false;
    };
    let Some((prefix, hex)) = stem.rsplit_once('-') else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && is_output_prefix(prefix)
}

/// Escapes a single argument according to the Windows `CommandLineToArgvW`
/// quoting rules, properly doubling backslashes before quotes and before the
/// closing delimiter.
pub fn escape_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut escaped = String::with_capacity(arg.len() + 2);
    escaped.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    escaped.push('\\');
                }
                escaped.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    escaped.push('\\');
                }
                escaped.push(c);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        escaped.push('\\');
    }
    escaped.push('"');
    escaped
}

/// Builds a single escaped command line string from a slice of argument strings.
pub fn build_command_line(args: &[&str]) -> String {
    args.iter()
        .map(|a| escape_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Verifies that an existing directory path is safe to hold an elevated output
/// file: it must be an absolute real directory with no reparse-point or symlink
/// traversal along its path (on Windows, every component from root is checked).
fn validate_existing_parent_dir(parent: &Path) -> std::io::Result<()> {
    if !parent.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output parent must be absolute",
        ));
    }

    #[cfg(windows)]
    {
        let mut current = PathBuf::new();
        for comp in parent.components() {
            match comp {
                Component::ParentDir => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "elevated output path must not contain parent traversal",
                    ));
                }
                Component::Prefix(p) => current.push(p.as_os_str()),
                Component::RootDir => current.push(comp.as_os_str()),
                Component::CurDir => continue,
                Component::Normal(seg) => {
                    current.push(seg);
                    let meta = std::fs::symlink_metadata(&current)?;
                    if is_windows_reparse_point(&meta) || !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "elevated output ancestor is a reparse point or not a directory",
                        ));
                    }
                }
            }
        }
        let parent_meta = std::fs::symlink_metadata(parent)?;
        if is_windows_reparse_point(&parent_meta) || !parent_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "elevated output parent is a reparse point or not a directory",
            ));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for comp in parent.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "elevated output path must not contain parent traversal",
                ));
            }
        }
        let dir_name = parent.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "elevated output parent has no valid directory name",
            )
        })?;
        if !is_expected_parent_dir_name(dir_name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "elevated output parent directory name does not match the privr pattern",
            ));
        }
        let grandparent = parent.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "elevated output parent has no parent directory",
            )
        })?;
        let temp_dir = std::env::temp_dir();
        let temp_canon = std::fs::canonicalize(&temp_dir)?;
        if grandparent != temp_dir.as_path() && grandparent != temp_canon.as_path() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "elevated output parent must be a direct child of the system temp directory",
            ));
        }
        let parent_meta = std::fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "elevated output parent is a symlink or not a directory",
            ));
        }
        if parent_meta.mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "elevated output parent must not be group or world accessible",
            ));
        }
    }

    #[cfg(not(any(windows, unix)))]
    {
        for comp in parent.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "elevated output path must not contain parent traversal",
                ));
            }
        }
        let parent_meta = std::fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "elevated output parent is a symlink or not a directory",
            ));
        }
    }

    Ok(())
}

/// Validates that `path` is a safe, non-existing file target inside an existing
/// validated parent directory.
fn validate_elevated_output_path(path: &Path) -> std::io::Result<&Path> {
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output path must be absolute",
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output path must not contain parent traversal",
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "elevated output path must have a valid file name",
            )
        })?;
    if file_name.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output file name contains NUL",
        ));
    }
    // The elevated child writes only to a name privr generated, never to an
    // arbitrary file a caller names.
    if !is_expected_output_name(file_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output file name does not match the privr output pattern",
        ));
    }
    #[cfg(windows)]
    if file_name.contains(':') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output file name must not contain an alternate data stream separator",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output path has no parent directory",
        )
    })?;
    validate_existing_parent_dir(parent)?;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(parent),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "elevated output target already exists",
        )),
        Err(e) => Err(e),
    }
}

/// Prepares the path the elevated child writes its output to.
///
/// The parent creates a fresh directory with an unpredictable name under its
/// temp directory (failing if anything already exists there), validates that
/// no component is a link, and returns an unpredictable file name inside it.
/// A pre-existing file at the returned path is an error. The file itself is
/// created exclusively by the elevated child via `open_elevated_output_file`.
pub fn prepare_elevated_output_path(prefix: &str) -> std::io::Result<PathBuf> {
    if !is_output_prefix(prefix) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "elevated output prefix must be privr followed by lowercase words",
        ));
    }
    let dir = std::env::temp_dir().join(format!("{ELEVATED_OUTPUT_DIR_PREFIX}{}", random_hex32()));
    // `create` fails if anything already exists at the fresh name.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dir)?;
    let path = dir.join(format!("{prefix}-{}.tmp", random_hex32()));
    if let Err(error) = validate_elevated_output_path(&path) {
        let _ = std::fs::remove_dir(&dir);
        return Err(error);
    }
    Ok(path)
}

/// Generates an elevated output path as `prepare_elevated_output_path` does.
/// When the fresh directory cannot be created, the returned path names a
/// directory that does not exist, so the elevated child refuses before it
/// changes anything.
pub fn generate_elevated_output_path(prefix: &str) -> PathBuf {
    prepare_elevated_output_path(prefix).unwrap_or_else(|_| {
        std::env::temp_dir()
            .join(format!("{ELEVATED_OUTPUT_DIR_PREFIX}{}", random_hex32()))
            .join(format!("privr-{}.tmp", random_hex32()))
    })
}

/// Removes an elevated output file and the fresh directory that held it.
/// Only a directory privr named is removed, and only when it is empty.
pub fn discard_elevated_output(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(parent) = path.parent()
        && parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(ELEVATED_OUTPUT_DIR_PREFIX))
    {
        let _ = std::fs::remove_dir(parent);
    }
}

fn apply_nofollow_flags(opts: &mut std::fs::OpenOptions) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0x8000;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(any(
            all(
                target_os = "linux",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ),
            target_os = "macos"
        ))]
        opts.custom_flags(O_NOFOLLOW);
    }
}

/// Exclusively creates and opens an elevated output file without creating
/// parent directories, opening pre-existing files, or following symlinks or
/// reparse points.
pub fn open_elevated_output_file(path: &Path) -> std::io::Result<std::fs::File> {
    let parent = validate_elevated_output_path(path)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    apply_nofollow_flags(&mut opts);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The parent directory is 0700 private to the invoking user, so 0644
        // lets the unprivileged parent read the root-owned output file while
        // other non-root users cannot traverse the parent directory.
        opts.mode(0o644);
    }

    let file = opts.open(path)?;

    // Post-open verification: confirm the opened handle is a regular file and
    // neither the leaf nor any parent component was swapped with a reparse
    // point or symlink.
    let handle_meta = file.metadata()?;
    let leaf_meta = std::fs::symlink_metadata(path)?;
    if !handle_meta.is_file()
        || is_windows_reparse_point(&handle_meta)
        || is_windows_reparse_point(&leaf_meta)
        || !leaf_meta.is_file()
        || validate_existing_parent_dir(parent).is_err()
    {
        drop(file);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "elevated output failed post-open identity verification",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Apply 0644 on the open descriptor so a restrictive root umask
        // cannot make the file unreadable by the unprivileged parent.
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }

    Ok(file)
}

/// Safely reads back the elevated child output without following symlinks or
/// reparse points and with a bounded size limit.
pub fn read_elevated_output(path: &Path) -> String {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    apply_nofollow_flags(&mut opts);
    let Ok(file) = opts.open(path) else {
        return String::new();
    };
    let Ok(handle_meta) = file.metadata() else {
        return String::new();
    };
    if !handle_meta.is_file() || is_windows_reparse_point(&handle_meta) {
        return String::new();
    }
    let mut buf = Vec::new();
    let _ = file.take(MAX_ELEVATED_OUTPUT_BYTES).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// A writer that writes to both an underlying writer and an optional secondary file.
pub struct DualWriter<'a> {
    primary: &'a mut dyn std::io::Write,
    secondary: Option<std::fs::File>,
}

impl<'a> DualWriter<'a> {
    pub fn new(primary: &'a mut dyn std::io::Write, path: Option<&Path>) -> Self {
        let secondary = path.and_then(|p| open_elevated_output_file(p).ok());
        Self { primary, secondary }
    }

    pub fn with_file(
        primary: &'a mut dyn std::io::Write,
        secondary: Option<std::fs::File>,
    ) -> Self {
        Self { primary, secondary }
    }
}

impl<'a> std::io::Write for DualWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.primary.write(buf)?;
        if let Some(ref mut sec) = self.secondary {
            let _ = sec.write_all(&buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.primary.flush();
        if let Some(ref mut sec) = self.secondary {
            let _ = sec.flush();
        }
        Ok(())
    }
}

impl<'a> Drop for DualWriter<'a> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(any(windows, test))]
mod windows_script {
    use super::*;

    pub(crate) fn base64_encode(data: &[u8]) -> String {
        const CHARSET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
            out.push(CHARSET[(b0 >> 2) as usize] as char);
            out.push(CHARSET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(CHARSET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(CHARSET[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    /// Builds a PowerShell elevation wrapper without interpolating raw paths or
    /// arguments into PowerShell string literals (which would be vulnerable to
    /// Windows PowerShell Unicode smart-quote delimiters such as U+2018/U+2019).
    pub(crate) fn build_powershell_elevation_script(exe_str: &str, cmdline: &str) -> String {
        let exe_b64 = base64_encode(exe_str.as_bytes());
        let args_b64 = base64_encode(cmdline.as_bytes());
        wrap_launch(&format!(
            "$exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{exe_b64}')); \
             $argList = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{args_b64}')); \
             $p = Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -Wait -PassThru; \
             if ($null -ne $p) {{ exit $p.ExitCode; }} else {{ exit {ELEVATION_LAUNCH_FAILED_EXIT}; }}"
        ))
    }

    /// Wraps a launch statement so that only a declined UAC prompt exits with
    /// `ERROR_CANCELLED` (1223). The cancel is recognised by a
    /// `Win32Exception` with code 1223 anywhere in the exception chain, or by
    /// the system's own (localized) message for that code, which
    /// `Start-Process` embeds when it rethrows. Any other failure exits with
    /// the distinct launch-failure code.
    pub(crate) fn wrap_launch(launch: &str) -> String {
        format!(
            "$ErrorActionPreference = 'Stop'; \
             $ProgressPreference = 'SilentlyContinue'; \
             try {{ \
                 {launch} \
             }} catch {{ \
                 $cancelText = (New-Object System.ComponentModel.Win32Exception {ELEVATION_CANCELLED_EXIT}).Message; \
                 $e = $_.Exception; \
                 $cancelled = $false; \
                 while ($null -ne $e) {{ \
                     if (($e -is [System.ComponentModel.Win32Exception]) -and ($e.NativeErrorCode -eq {ELEVATION_CANCELLED_EXIT})) {{ $cancelled = $true; break; }} \
                     if ($e.Message -and $cancelText -and $e.Message.Contains($cancelText)) {{ $cancelled = $true; break; }} \
                     $e = $e.InnerException; \
                 }} \
                 if ($cancelled) {{ exit {ELEVATION_CANCELLED_EXIT}; }} else {{ exit {ELEVATION_LAUNCH_FAILED_EXIT}; }} \
             }}"
        )
    }
}

#[cfg(windows)]
mod windows_impl {
    #[cfg(test)]
    pub(crate) use super::windows_script::wrap_launch;
    pub(crate) use super::windows_script::{base64_encode, build_powershell_elevation_script};
    use super::*;

    /// Absolute path of Windows PowerShell in `System32`; never a `PATH` lookup.
    pub(crate) fn powershell_path() -> std::io::Result<PathBuf> {
        crate::platform::self_update::system_tool("WindowsPowerShell/v1.0/powershell")
    }

    pub fn run_elevated_windows(args: &[&str], temp_file: Option<&Path>) -> ElevationResult {
        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                return ElevationResult::Failed(format!(
                    "failed to locate current executable: {e}"
                ));
            }
        };

        let exe_str = current_exe.to_string_lossy().into_owned();
        let mut full_args = args.to_vec();
        let temp_str;

        if let Some(path) = temp_file {
            temp_str = path.to_string_lossy().into_owned();
            full_args.push("--elevated-output");
            full_args.push(&temp_str);
        }

        let cmdline = build_command_line(&full_args);
        let script = build_powershell_elevation_script(&exe_str, &cmdline);

        let utf16_bytes: Vec<u8> = script
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let encoded = base64_encode(&utf16_bytes);

        let powershell = match powershell_path() {
            Ok(path) => path,
            Err(e) => {
                return ElevationResult::Failed(format!(
                    "failed to locate the elevation host: {e}"
                ));
            }
        };
        let status = std::process::Command::new(powershell)
            .env("PSModuleAnalysisCachePath", "nul")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .status();

        match status {
            Ok(s) => match classify_host_exit(s.code().unwrap_or(1)) {
                HostExit::Cancelled => ElevationResult::Cancelled,
                HostExit::LaunchFailed => {
                    ElevationResult::Failed("the elevated process could not be started".to_owned())
                }
                HostExit::Child(exit_code) => {
                    let output = temp_file.map(read_elevated_output).unwrap_or_default();
                    ElevationResult::Success { exit_code, output }
                }
            },
            Err(e) => ElevationResult::Failed(format!("failed to launch elevation host: {e}")),
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::*;

    pub(super) const SUDO_CANDIDATES: &[&str] = &["/usr/bin/sudo", "/bin/sudo"];

    /// Resolves `sudo` strictly from an absolute-path allowlist, rejecting
    /// relative names, `PATH` lookups, and symlinks.
    pub(super) fn resolve_sudo_binary_in(candidates: &[&str]) -> Option<PathBuf> {
        for candidate in candidates {
            let path = Path::new(candidate);
            if !path.is_absolute() {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                return Some(path.to_path_buf());
            }
        }
        None
    }

    pub fn run_elevated_unix(args: &[&str], temp_file: Option<&Path>) -> ElevationResult {
        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                return ElevationResult::Failed(format!(
                    "failed to locate current executable: {e}"
                ));
            }
        };

        let Some(sudo) = resolve_sudo_binary_in(SUDO_CANDIDATES) else {
            return ElevationResult::Failed(
                "sudo was not found in standard system locations".to_owned(),
            );
        };

        let mut full_args = args.to_vec();
        let temp_str;
        if let Some(path) = temp_file {
            temp_str = path.to_string_lossy().into_owned();
            full_args.push("--elevated-output");
            full_args.push(&temp_str);
        }

        match std::process::Command::new(sudo)
            .arg(current_exe)
            .args(&full_args)
            .status()
        {
            Ok(status) => {
                let code = status.code().unwrap_or(1);
                let output = temp_file.map(read_elevated_output).unwrap_or_default();
                ElevationResult::Success {
                    exit_code: code,
                    output,
                }
            }
            Err(e) => ElevationResult::Failed(format!("sudo execution failed: {e}")),
        }
    }
}

/// Request elevation for the current executable with the given arguments.
pub fn run_elevated(args: &[&str], temp_file: Option<&Path>) -> ElevationResult {
    if let Some(path) = temp_file
        && !matches!(
            std::fs::symlink_metadata(path),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    {
        // Something already sits where only the elevated child may create
        // its output. Refuse rather than read back planted content.
        return ElevationResult::Failed("elevated output path already exists".to_owned());
    }
    #[cfg(windows)]
    let result = windows_impl::run_elevated_windows(args, temp_file);
    #[cfg(unix)]
    let result = unix_impl::run_elevated_unix(args, temp_file);
    #[cfg(not(any(windows, unix)))]
    let result = {
        let _ = args;
        ElevationResult::Failed("elevation is not supported on this platform".into())
    };
    if let Some(path) = temp_file {
        discard_elevated_output(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn escape_arg_handles_simple_and_complex_strings() {
        assert_eq!(escape_arg("simple"), "simple");
        assert_eq!(escape_arg("with space"), "\"with space\"");
        assert_eq!(escape_arg("with\"quote"), "\"with\\\"quote\"");
        assert_eq!(escape_arg(""), "\"\"");
        assert_eq!(
            escape_arg(r"C:\Users\My Dir\"),
            "\"C:\\Users\\My Dir\\\\\"",
            "trailing backslashes before closing quote must be doubled"
        );
        assert_eq!(
            escape_arg(r#"a\"b"#),
            "\"a\\\\\\\"b\"",
            "backslashes preceding an inner quote must be doubled"
        );
    }

    #[test]
    fn build_command_line_joins_correctly() {
        let args = ["apply", "--yes", "--workload", "general", "path with space"];
        let cmd = build_command_line(&args);
        assert_eq!(cmd, "apply --yes --workload general \"path with space\"");
    }

    /// A file name matching the elevated output pattern.
    fn test_output_name(word: &str) -> String {
        format!("privr-test-{word}-{}.tmp", "0123456789abcdef".repeat(2))
    }

    #[test]
    fn generate_elevated_output_path_is_unique_and_non_predictable() {
        let p1 = generate_elevated_output_path("privr-elev");
        let p2 = generate_elevated_output_path("privr-elev");
        assert_ne!(p1, p2);
        let name = p1.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("privr-elev-"));
        assert!(name.ends_with(".tmp"));
        // 32 hex chars of entropy between prefix- and .tmp
        assert_eq!(name.len(), "privr-elev-".len() + 32 + ".tmp".len());
        assert!(is_expected_output_name(name));
        // Each path lives in its own fresh directory under temp.
        assert_ne!(p1.parent(), p2.parent());
        for path in [&p1, &p2] {
            let parent = path.parent().unwrap();
            assert!(parent.is_dir());
            assert_eq!(parent.parent(), Some(std::env::temp_dir().as_path()));
            assert!(!path.exists());
            discard_elevated_output(path);
            assert!(!parent.exists());
        }
    }

    #[test]
    fn prepare_rejects_unexpected_prefixes() {
        for bad in [
            "",
            "elev",
            "privr-",
            "privr--x",
            "privr-Elev",
            "privr-../x",
            "privrx",
        ] {
            assert!(prepare_elevated_output_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn output_name_pattern_accepts_only_generated_names() {
        assert!(is_expected_output_name(&test_output_name("ok")));
        assert!(is_expected_output_name(&format!(
            "privr-{}.tmp",
            "a".repeat(32)
        )));
        for bad in [
            "output.txt",
            "sentinel.tmp",
            "privr-elev-0123.tmp",
            "privr-elev-0123456789ABCDEF0123456789abcdef.tmp",
            "other-0123456789abcdef0123456789abcdef.tmp",
            "privr-elev-0123456789abcdef0123456789abcdef.tmp.exe",
            "privr-elev-0123456789abcdef0123456789abcdef.dll",
        ] {
            assert!(!is_expected_output_name(bad), "{bad}");
        }
    }

    /// Creates a valid elevated output parent directory for tests.
    fn create_test_elevated_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("{ELEVATED_OUTPUT_DIR_PREFIX}{}", random_hex32()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .expect("create test elevated dir");
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&dir).expect("create test elevated dir");
        dir
    }

    #[test]
    fn elevated_child_refuses_a_name_outside_the_pattern() {
        let dir = create_test_elevated_dir();
        let arbitrary = dir.join("victim.dll");
        assert!(open_elevated_output_file(&arbitrary).is_err());
        assert!(!arbitrary.exists());
        let valid = dir.join(test_output_name("valid"));
        assert!(open_elevated_output_file(&valid).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn run_elevated_refuses_a_preexisting_output_file() {
        let path = prepare_elevated_output_path("privr-test").expect("prepare");
        std::fs::write(&path, "planted").expect("plant");
        assert!(matches!(
            run_elevated(&["--version"], Some(&path)),
            ElevationResult::Failed(_)
        ));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "planted");
        let _ = std::fs::remove_file(&path);
        discard_elevated_output(&path);
    }

    #[test]
    fn host_exit_codes_map_cancel_and_launch_failure_separately() {
        assert_eq!(classify_host_exit(1223), HostExit::Cancelled);
        assert_eq!(
            classify_host_exit(ELEVATION_LAUNCH_FAILED_EXIT),
            HostExit::LaunchFailed
        );
        for code in [0, 1, 2, 3, 4, 5] {
            assert_eq!(classify_host_exit(code), HostExit::Child(code));
        }
    }

    #[test]
    fn dual_writer_writes_to_both_targets() {
        let dir = create_test_elevated_dir();
        let file_path = dir.join(test_output_name("dual"));
        let mut primary_buf = Vec::new();

        {
            let mut writer = DualWriter::new(&mut primary_buf, Some(&file_path));
            writer.write_all(b"hello world\n").expect("write");
            writer.flush().expect("flush");
        }

        assert_eq!(primary_buf, b"hello world\n");
        let file_content = read_elevated_output(&file_path);
        assert_eq!(file_content, "hello world\n");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dual_writer_refuses_preexisting_file_and_missing_parent() {
        let dir = create_test_elevated_dir();

        // Pre-existing sentinel must never be appended to or overwritten.
        let existing = dir.join(test_output_name("sentinel"));
        std::fs::write(&existing, "untouched").expect("write sentinel");
        let mut primary_buf = Vec::new();
        {
            let mut writer = DualWriter::new(&mut primary_buf, Some(&existing));
            writer.write_all(b"elevated marker\n").expect("write");
        }
        assert_eq!(
            std::fs::read_to_string(&existing).expect("read sentinel"),
            "untouched"
        );

        // Missing parent directory must not be created by the elevated writer.
        let missing_dir = dir.join("never-created");
        let missing_target = missing_dir.join(test_output_name("missing"));
        let mut primary_buf2 = Vec::new();
        {
            let mut writer = DualWriter::new(&mut primary_buf2, Some(&missing_target));
            writer.write_all(b"elevated marker\n").expect("write");
        }
        assert!(!missing_dir.exists());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg(windows)]
    fn dual_writer_refuses_ntfs_junction_ancestor_and_ads() {
        let base = std::env::temp_dir().join(format!(
            "privr-test-junction-{}-{}",
            std::process::id(),
            ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let real_target = base.join("protected-sentinel");
        let junction = base.join("junction-parent");
        std::fs::create_dir_all(&real_target).expect("create target dir");

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().unwrap(),
                real_target.to_str().unwrap(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J should succeed in temp dir");

        let redirected = junction.join(test_output_name("hijack"));
        let mut primary_buf = Vec::new();
        {
            let mut writer = DualWriter::new(&mut primary_buf, Some(&redirected));
            writer
                .write_all(b"should not reach sentinel\n")
                .expect("write");
        }
        assert!(
            !real_target.join(test_output_name("hijack")).exists(),
            "NTFS junction ancestor must not redirect elevated output into sentinel directory"
        );

        // Alternate Data Stream must be refused.
        let ads = real_target.join(format!("{}:hidden", test_output_name("ads")));
        assert!(open_elevated_output_file(&ads).is_err());

        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn dual_writer_refuses_symlink_parent_and_leaf() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "privr-test-symlink-{}-{}",
            std::process::id(),
            ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let real_target = base.join("sentinel");
        let link_parent = base.join("link-parent");
        std::fs::create_dir_all(&real_target).expect("create target dir");
        symlink(&real_target, &link_parent).expect("create symlink parent");

        let redirected = link_parent.join(test_output_name("hijack"));
        assert!(open_elevated_output_file(&redirected).is_err());
        assert!(!real_target.join(test_output_name("hijack")).exists());

        let leaf_link = real_target.join(test_output_name("leaf"));
        symlink(real_target.join("other.tmp"), &leaf_link).expect("create leaf symlink");
        assert!(open_elevated_output_file(&leaf_link).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dual_writer_with_no_secondary_writes_to_primary() {
        let mut primary_buf = Vec::new();
        {
            let mut writer = DualWriter::new(&mut primary_buf, None);
            writer.write_all(b"direct write").expect("write");
            writer.flush().expect("flush");
        }
        assert_eq!(primary_buf, b"direct write");
    }

    #[test]
    #[cfg(windows)]
    fn base64_encode_round_trips() {
        use windows_impl::base64_encode;
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[cfg(windows)]
    fn run_wrapped_launch(launch: &str) -> i32 {
        use windows_impl::{base64_encode, powershell_path, wrap_launch};
        let script = wrap_launch(launch);
        let utf16: Vec<u8> = script
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        std::process::Command::new(powershell_path().expect("System32 PowerShell"))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &base64_encode(&utf16),
            ])
            .output()
            .expect("exec")
            .status
            .code()
            .expect("exit code")
    }

    #[test]
    #[cfg(windows)]
    fn elevation_host_reports_cancel_only_for_a_declined_prompt() {
        // Start-Process rethrows a declined prompt as an InvalidOperationException
        // carrying the system message for ERROR_CANCELLED.
        let declined = "throw (New-Object InvalidOperationException ('This command cannot be run due to the error: ' + (New-Object System.ComponentModel.Win32Exception 1223).Message))";
        assert_eq!(run_wrapped_launch(declined), ELEVATION_CANCELLED_EXIT);
        let chained = "throw (New-Object InvalidOperationException ('wrapped', (New-Object System.ComponentModel.Win32Exception 1223)))";
        assert_eq!(run_wrapped_launch(chained), ELEVATION_CANCELLED_EXIT);

        for failure in [
            "throw 'launch failed'",
            "throw (New-Object System.ComponentModel.Win32Exception 2)",
            "Start-Process -FilePath 'C:\\privr-no-such-dir\\missing.exe' -Wait",
        ] {
            assert_eq!(
                run_wrapped_launch(failure),
                ELEVATION_LAUNCH_FAILED_EXIT,
                "{failure}"
            );
        }
        assert_eq!(run_wrapped_launch("exit 4"), 4);
    }

    #[test]
    #[cfg(windows)]
    fn test_powershell_encoded_script_execution() {
        use windows_impl::base64_encode;
        let script = "Write-Output 'OK'; exit 0;";
        let utf16_bytes: Vec<u8> = script
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let encoded = base64_encode(&utf16_bytes);
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .output()
            .expect("exec");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("OK"));
    }

    #[test]
    #[cfg(windows)]
    fn powershell_elevation_script_neutralizes_unicode_smart_quotes() {
        use windows_impl::{base64_encode, build_powershell_elevation_script};
        let hostile_exe = "C:\\Users\\O\u{2019}Brien\\privr.exe";
        let hostile_args =
            "--policy \"C:\\O\u{2018}test\u{2019}; Write-Output INJECTED; \u{201A}\u{201B}'\"";
        let script = build_powershell_elevation_script(hostile_exe, hostile_args);
        assert!(!script.contains("INJECTED"));
        assert!(!script.contains('\u{2019}'));
        // Progress records would leak to a redirected stderr as CLIXML.
        assert!(script.contains("$ProgressPreference = 'SilentlyContinue'"));

        // Verify PowerShell decodes the exact hostile arguments without executing them.
        let exe_b64 = base64_encode(hostile_exe.as_bytes());
        let args_b64 = base64_encode(hostile_args.as_bytes());
        let probe = format!(
            "[Console]::OutputEncoding = [Text.Encoding]::UTF8; \
             $exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{exe_b64}')); \
             $argList = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{args_b64}')); \
             if ($exe -eq [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{exe_b64}'))) {{ Write-Output 'MATCH_EXE' }}; \
             if ($argList.Contains('INJECTED')) {{ Write-Output 'LITERAL_ONLY' }}"
        );
        let utf16: Vec<u8> = probe.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let encoded = base64_encode(&utf16);
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .output()
            .expect("exec");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("MATCH_EXE"));
        assert!(stdout.contains("LITERAL_ONLY"));
        assert!(!stdout.lines().any(|l| l.trim() == "INJECTED"));
    }

    #[test]
    #[cfg(unix)]
    fn open_elevated_output_file_requires_private_parent_and_creates_0644_file() {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let wide_dir =
            std::env::temp_dir().join(format!("{ELEVATED_OUTPUT_DIR_PREFIX}{}", random_hex32()));
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&wide_dir)
            .expect("create wide dir");
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        let wide_target = wide_dir.join(test_output_name("wide"));
        assert!(
            open_elevated_output_file(&wide_target).is_err(),
            "0o755 parent dir must be rejected"
        );
        assert!(!wide_target.exists());
        let _ = std::fs::remove_dir_all(&wide_dir);

        let private_dir = create_test_elevated_dir();
        let private_target = private_dir.join(test_output_name("private"));
        {
            let mut file = open_elevated_output_file(&private_target)
                .expect("0o700 parent dir must be accepted");
            file.write_all(b"elevated ok").expect("write");
        }
        let meta = std::fs::symlink_metadata(&private_target).expect("metadata");
        assert_eq!(meta.mode() & 0o777, 0o644);
        assert_eq!(read_elevated_output(&private_target), "elevated ok");
        let _ = std::fs::remove_dir_all(&private_dir);
    }

    #[test]
    #[cfg(unix)]
    fn resolve_sudo_binary_never_returns_bare_name_or_symlink() {
        use std::os::unix::fs::symlink;
        use unix_impl::{SUDO_CANDIDATES, resolve_sudo_binary_in};

        assert!(SUDO_CANDIDATES.iter().all(|c| Path::new(c).is_absolute()));
        assert_eq!(resolve_sudo_binary_in(&["sudo"]), None);
        assert_eq!(resolve_sudo_binary_in(&[]), None);

        let dir = create_test_elevated_dir();
        let real_bin = dir.join("real-sudo");
        std::fs::write(&real_bin, b"#!/bin/sh\n").expect("write real");
        let link_bin = dir.join("link-sudo");
        symlink(&real_bin, &link_bin).expect("symlink");

        let link_str = link_bin.to_str().expect("utf8");
        let real_str = real_bin.to_str().expect("utf8");
        assert_eq!(resolve_sudo_binary_in(&[link_str]), None);
        assert_eq!(
            resolve_sudo_binary_in(&["sudo", link_str, real_str]),
            Some(real_bin)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn open_elevated_output_file_refuses_symlinked_ancestor_directory() {
        use std::os::unix::fs::{DirBuilderExt, symlink};

        let base = std::env::temp_dir().join(format!(
            "privr-test-ancestor-{}-{}",
            std::process::id(),
            ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let real_root = base.join("real-root");
        let real_subdir = real_root.join("real_subdir");
        let real_elev_subdir =
            real_root.join(format!("{ELEVATED_OUTPUT_DIR_PREFIX}{}", random_hex32()));
        std::fs::create_dir_all(&real_subdir).expect("create real_subdir");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&real_elev_subdir)
            .expect("create real_elev_subdir");

        let link_parent = base.join("link_parent");
        symlink(&real_root, &link_parent).expect("create ancestor symlink");

        let via_plain_subdir = link_parent
            .join("real_subdir")
            .join(test_output_name("anc"));
        assert!(open_elevated_output_file(&via_plain_subdir).is_err());
        assert!(!real_subdir.join(test_output_name("anc")).exists());

        let elev_name = real_elev_subdir.file_name().expect("dir name");
        let via_elev_subdir = link_parent
            .join(elev_name)
            .join(test_output_name("ancelev"));
        assert!(open_elevated_output_file(&via_elev_subdir).is_err());
        assert!(!real_elev_subdir.join(test_output_name("ancelev")).exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn read_elevated_output_refuses_symlink_to_regular_file() {
        use std::os::unix::fs::symlink;

        let dir = create_test_elevated_dir();
        let secret = dir.join("secret.txt");
        std::fs::write(&secret, "sensitive data").expect("write secret");
        let link = dir.join(test_output_name("readlink"));
        symlink(&secret, &link).expect("create symlink");

        assert_eq!(read_elevated_output(&link), "");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn powershell_elevation_script_exits_with_launch_failed_when_process_is_null() {
        use windows_script::build_powershell_elevation_script;
        let script = build_powershell_elevation_script(r"C:\privr.exe", "apply --yes");
        let expected_else = format!("else {{ exit {ELEVATION_LAUNCH_FAILED_EXIT}; }}");
        assert!(
            script.contains(&expected_else),
            "expected `{expected_else}` in script: {script}"
        );
        assert!(
            !script.contains("else { exit 0; }"),
            "null Start-Process handle must never exit 0: {script}"
        );
    }
}
