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

    #[cfg(not(windows))]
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

/// Generates an unpredictable temporary output path inside the validated
/// system temp directory. The file itself is created exclusively by the
/// elevated child via `open_elevated_output_file`.
pub fn generate_elevated_output_path(prefix: &str) -> PathBuf {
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

    std::env::temp_dir().join(format!("{prefix}-{part1:016x}{part2:016x}.tmp"))
}

/// Exclusively creates and opens an elevated output file without creating
/// parent directories, opening pre-existing files, or following symlinks or
/// reparse points.
pub fn open_elevated_output_file(path: &Path) -> std::io::Result<std::fs::File> {
    let parent = validate_elevated_output_path(path)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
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

    Ok(file)
}

/// Safely reads back the elevated child output without following symlinks or
/// reparse points and with a bounded size limit.
pub fn read_elevated_output(path: &Path) -> String {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return String::new();
    };
    if is_windows_reparse_point(&meta) || !meta.is_file() {
        return String::new();
    }
    let Ok(file) = std::fs::File::open(path) else {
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

#[cfg(windows)]
mod windows_impl {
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
        format!(
            "$ErrorActionPreference = 'Stop'; \
             $ProgressPreference = 'SilentlyContinue'; \
             try {{ \
                 $exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{exe_b64}')); \
                 $argList = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{args_b64}')); \
                 $p = Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -Wait -PassThru; \
                 if ($null -ne $p) {{ exit $p.ExitCode; }} else {{ exit 0; }} \
             }} catch {{ \
                 exit 1223; \
             }}"
        )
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

        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .status();

        match status {
            Ok(s) => {
                let code = s.code().unwrap_or(1);
                if code == 1223 {
                    return ElevationResult::Cancelled;
                }
                let output = temp_file.map(read_elevated_output).unwrap_or_default();
                ElevationResult::Success {
                    exit_code: code,
                    output,
                }
            }
            Err(e) => ElevationResult::Failed(format!("failed to launch elevation host: {e}")),
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::*;

    pub fn run_elevated_unix(args: &[&str], temp_file: Option<&Path>) -> ElevationResult {
        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                return ElevationResult::Failed(format!(
                    "failed to locate current executable: {e}"
                ));
            }
        };

        let mut full_args = args.to_vec();
        let temp_str;
        if let Some(path) = temp_file {
            temp_str = path.to_string_lossy().into_owned();
            full_args.push("--elevated-output");
            full_args.push(&temp_str);
        }

        match std::process::Command::new("sudo")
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
    #[cfg(windows)]
    {
        windows_impl::run_elevated_windows(args, temp_file)
    }
    #[cfg(unix)]
    {
        unix_impl::run_elevated_unix(args, temp_file)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (args, temp_file);
        ElevationResult::Failed("elevation is not supported on this platform".into())
    }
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
    }

    #[test]
    fn dual_writer_writes_to_both_targets() {
        let dir = std::env::temp_dir().join(format!(
            "privr-test-dual-{}-{}",
            std::process::id(),
            ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let file_path = dir.join("output.txt");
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
        let dir = std::env::temp_dir().join(format!(
            "privr-test-sec-{}-{}",
            std::process::id(),
            ELEVATED_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");

        // Pre-existing sentinel must never be appended to or overwritten.
        let existing = dir.join("sentinel.tmp");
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
        let missing_target = missing_dir.join("out.tmp");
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

        let redirected = junction.join("hijack.tmp");
        let mut primary_buf = Vec::new();
        {
            let mut writer = DualWriter::new(&mut primary_buf, Some(&redirected));
            writer
                .write_all(b"should not reach sentinel\n")
                .expect("write");
        }
        assert!(
            !real_target.join("hijack.tmp").exists(),
            "NTFS junction ancestor must not redirect elevated output into sentinel directory"
        );

        // Alternate Data Stream must be refused.
        let ads = real_target.join("normal.tmp:hidden");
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

        let redirected = link_parent.join("hijack.tmp");
        assert!(open_elevated_output_file(&redirected).is_err());
        assert!(!real_target.join("hijack.tmp").exists());

        let leaf_link = real_target.join("leaf.tmp");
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
}
