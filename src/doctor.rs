//! Non-identifying environment diagnostics and capability verification.
//!
//! Conforms to the requirements in `docs/CLI.md#doctor`:
//! - Operating-system version, edition, and architecture.
//! - Current privilege and supported elevation path.
//! - External management presence.
//! - Available compiled platform adapters.
//! - Transaction-root permission and reparse-point checks.
//! - Catalogue staleness summary.
//! - Catalogue, policy, report, and journal schema versions.
//!
//! Strictly forbids disclosing user identifiers, account IDs, security
//! identifiers (SIDs), tenant IDs, machine names, or arbitrary storage paths.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::host::{Architecture, ContainerKind, Fact, HostFacts, Platform};
use crate::ui::{Ui, style};

/// Diagnostic information about host operating system facts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorOsFacts {
    pub platform: String,
    pub version: String,
    pub edition: String,
    pub architecture: String,
    pub container: String,
}

/// Diagnostic facts about process privilege and elevation paths.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorPrivilegeFacts {
    pub elevated: bool,
    pub level: String,
    pub elevation_path: String,
}

/// External management state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorManagementFacts {
    pub status: String,
    pub details: String,
}

/// Verification results for transaction journal storage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorStorageFacts {
    pub root: String,
    pub exists: bool,
    pub writable: bool,
    pub reparse_point: bool,
    pub status: String,
}

/// Summary of compiled catalogue controls and source review status.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorCatalogFacts {
    pub total_controls: usize,
    pub stale_sources: usize,
    #[serde(default)]
    pub oldest_reviewed: String,
    pub last_reviewed: String,
}

/// Active schema versions for interoperability verification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorSchemas {
    pub catalog: u8,
    pub policy: u8,
    pub report: u8,
    pub journal: u8,
}

/// Complete diagnostic report emitted by `privr doctor`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema: u8,
    pub platform: String,
    pub healthy: bool,
    /// Machine-readable diagnostic status (`ok` or `incomplete`).
    #[serde(default)]
    pub status: crate::report::ReportStatus,
    /// Grounded summary sentence for the diagnostic check.
    #[serde(default)]
    pub statement: String,
    /// Concise next-step guidance.
    #[serde(default)]
    pub next: String,
    pub os: DoctorOsFacts,
    pub privilege: DoctorPrivilegeFacts,
    pub management: DoctorManagementFacts,
    pub adapters: Vec<String>,
    pub storage: DoctorStorageFacts,
    pub catalog: DoctorCatalogFacts,
    pub schemas: DoctorSchemas,
}

impl DoctorReport {
    /// Render human-readable diagnostics with semantic ANSI styling.
    pub fn to_text(&self, ui: &Ui) -> String {
        let mut out = String::new();
        let label_width = Ui::label_width(&[
            "Operating System",
            "Edition",
            "Architecture",
            "Privilege",
            "Elevation Path",
            "Management",
            "Transaction Root",
            "Directory Access",
            "Reparse Point Check",
            "Active Controls",
            "Source Staleness",
            "Schema Versions",
        ]);
        let platform = crate::ui::platform_name(&self.platform);
        let row = |out: &mut String, label: &str, value: String| {
            out.push_str("  ");
            out.push_str(&ui.field(label, label_width));
            out.push(' ');
            out.push_str(&value);
            out.push('\n');
        };

        out.push_str(&format!(
            "{}\n\n",
            ui.paint(style::HEADING, &format!("privr doctor [{platform}]"))
        ));

        out.push_str(&format!("{}\n", ui.paint(style::HEADING, "Platform")));
        row(
            &mut out,
            "Operating System",
            ui.paint(style::VALUE, &format!("{platform} {}", self.os.version)),
        );
        row(
            &mut out,
            "Edition",
            ui.paint(style::VALUE, &self.os.edition),
        );
        row(
            &mut out,
            "Architecture",
            ui.paint(style::VALUE, &self.os.architecture),
        );
        row(
            &mut out,
            "Privilege",
            ui.paint(style::VALUE, &self.privilege.level),
        );
        row(
            &mut out,
            "Elevation Path",
            ui.paint(style::VALUE, &self.privilege.elevation_path),
        );
        row(
            &mut out,
            "Management",
            ui.paint(style::VALUE, &self.management.details),
        );
        out.push('\n');

        out.push_str(&format!(
            "{}\n",
            ui.paint(style::HEADING, "Compiled Platform Adapters")
        ));
        let adapter_width = self
            .adapters
            .iter()
            .map(String::len)
            .max()
            .unwrap_or(0)
            .max(label_width);
        for adapter in &self.adapters {
            let padded = format!("{adapter:<adapter_width$}");
            out.push_str(&format!(
                "  {} {}\n",
                ui.paint(style::IDENT, &padded),
                ui.paint(style::VALUE, "compiled (live capability unverified)")
            ));
        }
        out.push('\n');

        out.push_str(&format!(
            "{}\n",
            ui.paint(style::HEADING, "Storage and State")
        ));
        row(
            &mut out,
            "Transaction Root",
            ui.paint(style::VALUE, &self.storage.root),
        );
        let write_label = if self.storage.writable {
            "accessible (writable)"
        } else if self.storage.root == "unavailable" {
            &self.storage.status
        } else {
            "unwritable (restricted)"
        };
        row(
            &mut out,
            "Directory Access",
            ui.paint(style::VALUE, write_label),
        );
        let reparse_label = if self.storage.reparse_point {
            "warning: reparse point or junction detected"
        } else if self.storage.root == "unavailable" {
            "not run (storage unavailable)"
        } else {
            "passed (no junction or symlink detected)"
        };
        row(
            &mut out,
            "Reparse Point Check",
            ui.paint(
                if self.storage.reparse_point {
                    style::CAVEAT
                } else {
                    style::VALUE
                },
                reparse_label,
            ),
        );
        out.push('\n');

        out.push_str(&format!(
            "{}\n",
            ui.paint(style::HEADING, "Catalogue and Schemas")
        ));
        row(
            &mut out,
            "Active Controls",
            format!("{} controls", self.catalog.total_controls),
        );
        let review_window = if !self.catalog.oldest_reviewed.is_empty()
            && self.catalog.oldest_reviewed != self.catalog.last_reviewed
        {
            format!(
                "reviewed {} to {}",
                self.catalog.oldest_reviewed, self.catalog.last_reviewed
            )
        } else {
            format!("reviewed {}", self.catalog.last_reviewed)
        };
        row(
            &mut out,
            "Source Staleness",
            format!(
                "{} stale sources ({review_window})",
                self.catalog.stale_sources
            ),
        );
        row(
            &mut out,
            "Schema Versions",
            format!(
                "catalogue v{}, policy v{}, report v{}, journal v{}",
                self.schemas.catalog,
                self.schemas.policy,
                self.schemas.report,
                self.schemas.journal
            ),
        );
        out.push('\n');

        if self.healthy {
            out.push_str(&format!(
                "{}\n",
                ui.paint(
                    style::outcome_style(crate::model::outcome::Outcome::Pass),
                    "Transaction storage checks passed. Other host capabilities remain unverified."
                )
            ));
        } else {
            out.push_str(&format!(
                "{}\n",
                ui.paint(
                    style::outcome_style(crate::model::outcome::Outcome::Error),
                    "System capability checks reported issues. See details above."
                )
            ));
        }

        out
    }
}

fn strip_root_prefix(path: &Path, root: &Path) -> Option<PathBuf> {
    let root_components: Vec<_> = root.components().collect();
    if root_components.is_empty() {
        return None;
    }

    #[cfg(not(windows))]
    {
        path.strip_prefix(root).ok().map(Path::to_path_buf)
    }

    #[cfg(windows)]
    {
        let path_components: Vec<_> = path.components().collect();
        if path_components.len() < root_components.len() {
            return None;
        }
        for (p_comp, r_comp) in path_components.iter().zip(root_components.iter()) {
            if !p_comp
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&r_comp.as_os_str().to_string_lossy())
            {
                return None;
            }
        }
        let mut rel = PathBuf::new();
        for comp in &path_components[root_components.len()..] {
            rel.push(comp);
        }
        Some(rel)
    }
}

pub(crate) fn sanitize_storage_path_with(path: &Path, roots: &[(&str, Option<&str>)]) -> String {
    for (label, raw_root) in roots {
        let Some(root_str) = raw_root.filter(|value| !value.is_empty()) else {
            continue;
        };
        if let Some(rel) = strip_root_prefix(path, Path::new(root_str)) {
            if rel.as_os_str().is_empty() {
                return (*label).to_owned();
            }
            return format!("{label}{}{}", std::path::MAIN_SEPARATOR, rel.display());
        }
    }
    "<custom-storage-root>".to_owned()
}

/// Redact username and user home components from paths to protect operator privacy.
pub fn sanitize_storage_path(path: &Path) -> String {
    #[cfg(windows)]
    {
        let local_appdata = std::env::var("LOCALAPPDATA").ok();
        let user_profile = std::env::var("USERPROFILE").ok();
        let program_data = std::env::var("ProgramData")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_owned());
        sanitize_storage_path_with(
            path,
            &[
                ("%LocalAppData%", local_appdata.as_deref()),
                ("%UserProfile%", user_profile.as_deref()),
                ("%ProgramData%", Some(program_data.as_str())),
            ],
        )
    }

    #[cfg(not(windows))]
    {
        let xdg_state = std::env::var("XDG_STATE_HOME").ok();
        let xdg_data = std::env::var("XDG_DATA_HOME").ok();
        let home = std::env::var("HOME").ok();
        sanitize_storage_path_with(
            path,
            &[
                ("$XDG_STATE_HOME", xdg_state.as_deref()),
                ("$XDG_DATA_HOME", xdg_data.as_deref()),
                ("~", home.as_deref()),
            ],
        )
    }
}

#[cfg(windows)]
fn is_symlink_or_reparse(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || (meta.file_attributes() & 0x0000_0400) != 0)
    {
        return true;
    }
    false
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(path: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return true;
    }
    false
}

static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn test_writable(dir: &Path) -> bool {
    let count = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".privr_doctor_probe_{}_{}_{}",
        std::process::id(),
        count,
        nanos
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Check transaction storage path for write accessibility and reparse point anomalies.
pub fn check_storage_integrity(dir: &Path) -> DoctorStorageFacts {
    let sanitized = sanitize_storage_path(dir);
    let mut is_reparse = false;
    let mut accessible = true;
    let exists = dir.exists();

    let mut current = PathBuf::new();
    for component in dir.components() {
        current.push(component);
        if is_symlink_or_reparse(&current) {
            is_reparse = true;
            break;
        }
    }

    let writable = if exists {
        test_writable(dir)
    } else {
        let mut ancestor = dir;
        while !ancestor.exists() {
            match ancestor.parent() {
                Some(p) => ancestor = p,
                None => break,
            }
        }
        if ancestor.exists() {
            test_writable(ancestor)
        } else {
            false
        }
    };

    if !writable {
        accessible = false;
    }

    let status = if is_reparse {
        "warning: reparse point or symlink detected in transaction root path".to_string()
    } else if !accessible {
        "warning: transaction root path is not writable".to_string()
    } else {
        "ok".to_string()
    };

    DoctorStorageFacts {
        root: sanitized,
        exists,
        writable,
        reparse_point: is_reparse,
        status,
    }
}

/// Run full system diagnostics and build the `DoctorReport`.
pub fn diagnose(host: &HostFacts) -> DoctorReport {
    match crate::journal::transactions_dir() {
        Ok(root) => diagnose_with_storage(host, &root),
        Err(error) => diagnose_with_unavailable_storage(host, &error),
    }
}

pub(crate) fn diagnose_with_unavailable_storage(
    host: &HostFacts,
    error: &std::io::Error,
) -> DoctorReport {
    let reparse_point = crate::journal::storage_warning(error).code == "symlink";
    diagnose_with_storage_facts(
        host,
        DoctorStorageFacts {
            root: "unavailable".to_owned(),
            exists: false,
            writable: false,
            reparse_point,
            status: error.to_string(),
        },
    )
}

pub(crate) fn diagnose_with_storage(host: &HostFacts, tx_dir: &Path) -> DoctorReport {
    diagnose_with_storage_facts(host, check_storage_integrity(tx_dir))
}

fn diagnose_with_storage_facts(
    host: &HostFacts,
    storage_facts: DoctorStorageFacts,
) -> DoctorReport {
    let version_str = host
        .version
        .known()
        .map(|v| v.display.clone())
        .unwrap_or_else(|| {
            host.distribution
                .known()
                .map(|distribution| format!("{distribution} (version unknown)"))
                .unwrap_or_else(|| "unknown".to_owned())
        });

    let edition_str = match &host.edition {
        Fact::Known(edition) => edition.clone(),
        Fact::NotPresent => "not applicable".to_owned(),
        Fact::Unknown => "unknown".to_owned(),
    };

    let arch_str = match host.architecture.known() {
        Some(Architecture::X86) => "x86",
        Some(Architecture::X86_64) => "x86_64",
        Some(Architecture::Aarch64) => "aarch64",
        Some(Architecture::Other) => "other",
        None => "unknown",
    };

    let container_str = match host.container.known() {
        Some(ContainerKind::None) => "none",
        Some(ContainerKind::Container) => "container",
        Some(ContainerKind::WindowsSubsystem) => "wsl",
        None => "unknown",
    };

    let os_facts = DoctorOsFacts {
        platform: host.platform.as_str().to_string(),
        version: version_str,
        edition: edition_str,
        architecture: arch_str.to_string(),
        container: container_str.to_string(),
    };

    let (elevated_bool, level_str) = match host.elevated.known() {
        Some(true) => (true, "elevated (administrator / root)"),
        Some(false) => (false, "standard (unprivileged)"),
        None => (false, "unknown"),
    };

    let elevation_path = match host.platform {
        Platform::Windows => "UAC via PowerShell (availability unverified)",
        Platform::Linux | Platform::Macos => "sudo (availability unverified)",
    };

    let privilege_facts = DoctorPrivilegeFacts {
        elevated: elevated_bool,
        level: level_str.to_string(),
        elevation_path: elevation_path.to_string(),
    };

    let (mgmt_status, mgmt_details) = match host.is_managed() {
        Fact::Known(true) => (
            "present",
            "an organization manages this device; privr does not change its policy settings and cannot make it private",
        ),
        Fact::Known(false) => (
            "absent",
            "no directory Group Policy or MDM enrollment detected; policy-store controls can be applied",
        ),
        Fact::Unknown => (
            "undetermined",
            "external management unverified; scan-only policy protection active by default",
        ),
        Fact::NotPresent => (
            "not_present",
            "external management not supported on this platform",
        ),
    };

    let management_facts = DoctorManagementFacts {
        status: mgmt_status.to_string(),
        details: mgmt_details.to_string(),
    };

    let adapters = match host.platform {
        Platform::Windows => vec![
            "registry_native".to_string(),
            "registry_wow6432".to_string(),
            "host_discovery".to_string(),
        ],
        Platform::Linux => vec![
            "bounded_file_reads".to_string(),
            "systemd_configuration_intent".to_string(),
            "networkmanager_dbus".to_string(),
            "avahi_reload_check".to_string(),
            "gsettings".to_string(),
            "kde_feedback".to_string(),
            "host_discovery".to_string(),
        ],
        Platform::Macos => vec![
            "property_list_file_reads".to_string(),
            "host_discovery".to_string(),
        ],
    };

    let all_controls = crate::catalog::all();
    let stale_sources = all_controls
        .iter()
        .filter(|c| match (&c.spec.verified_through, host.version.known()) {
            (Some(ceiling), Some(actual)) => actual.exceeds_ceiling(ceiling),
            // Matches the evaluator: a host of unknown version cannot establish
            // verified support against a ceilinged control.
            (Some(_), None) => true,
            (None, _) => false,
        })
        .count();

    let oldest_reviewed = all_controls
        .iter()
        .flat_map(|c| c.sources.iter().map(|s| s.reviewed))
        .min()
        .unwrap_or("2026-10-20")
        .to_string();

    let last_reviewed = all_controls
        .iter()
        .flat_map(|c| c.sources.iter().map(|s| s.reviewed))
        .max()
        .unwrap_or("2026-10-20")
        .to_string();

    let catalog_facts = DoctorCatalogFacts {
        total_controls: all_controls.len(),
        stale_sources,
        oldest_reviewed,
        last_reviewed,
    };

    let schemas = DoctorSchemas {
        catalog: crate::catalog::CATALOG_SCHEMA,
        policy: crate::policy::POLICY_SCHEMA as u8,
        report: crate::report::SCHEMA,
        journal: crate::journal::JOURNAL_SCHEMA,
    };

    let healthy = storage_facts.writable && !storage_facts.reparse_point;
    let verdict = crate::report::Verdict::for_doctor(
        healthy,
        storage_facts.writable,
        storage_facts.reparse_point,
        catalog_facts.stale_sources,
    );

    DoctorReport {
        schema: 1,
        platform: host.platform.as_str().to_string(),
        healthy,
        status: verdict.status,
        statement: verdict.statement.to_owned(),
        next: verdict.next.to_owned(),
        os: os_facts,
        privilege: privilege_facts,
        management: management_facts,
        adapters,
        storage: storage_facts,
        catalog: catalog_facts,
        schemas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diagnose_test_host(host: &HostFacts) -> DoctorReport {
        diagnose_with_storage_facts(
            host,
            DoctorStorageFacts {
                root: "<private-test-storage>".to_owned(),
                exists: true,
                writable: true,
                reparse_point: false,
                status: "ok".to_owned(),
            },
        )
    }

    #[test]
    fn storage_checks_accept_a_canonical_private_directory() {
        let directory = crate::journal::TestDirectory::new();
        let path = std::fs::canonicalize(&directory.0).expect("canonical private fixture");
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_with_storage(&host, &path);
        assert!(report.storage.exists);
        assert!(report.storage.writable);
        assert!(!report.storage.reparse_point);
        assert!(report.healthy);
        assert_eq!(report.storage.status, "ok");
        assert_eq!(report.storage.root, sanitize_storage_path(&path));
    }

    #[cfg(unix)]
    #[test]
    fn storage_checks_reject_a_symlink_in_a_private_fixture() {
        let directory = crate::journal::TestDirectory::new();
        let root = std::fs::canonicalize(&directory.0).expect("canonical private fixture");
        let link = root.join("storage-link");
        std::os::unix::fs::symlink(&root, &link).expect("private symlink fixture");
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_with_storage(&host, &link);
        assert!(report.storage.writable);
        assert!(report.storage.reparse_point);
        assert!(!report.healthy);
    }

    #[test]
    fn doctor_diagnose_produces_healthy_report() {
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_test_host(&host);

        assert_eq!(report.schema, 1);
        assert_eq!(report.platform, host.platform.as_str());
        assert_eq!(report.schemas.catalog, 1);
        assert_eq!(report.schemas.policy, 1);
        assert_eq!(report.schemas.report, crate::report::SCHEMA);
        assert_eq!(report.schemas.journal, crate::journal::JOURNAL_SCHEMA);
        assert!(report.catalog.total_controls > 0);
        let ceilinged = crate::catalog::all()
            .iter()
            .filter(|c| c.spec.verified_through.is_some())
            .count();
        assert_eq!(report.catalog.stale_sources, ceilinged);
        assert!(!report.storage.reparse_point);
        assert!(report.healthy);

        // Privacy check: ensure transaction root discloses no username or S-1-5 SID
        assert!(!report.storage.root.contains("Users\\"));
        assert!(!report.storage.root.contains("S-1-5"));
    }

    #[test]
    fn doctor_text_rendering_has_no_emojis_or_em_dashes() {
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_test_host(&host);
        let ui = Ui::plain();
        let text = report.to_text(&ui);

        assert!(!text.contains('\u{2014}')); // em-dash
        assert!(!text.contains('\u{2013}')); // en-dash
        assert!(text.contains("privr doctor"));
        assert!(text.contains("Platform Adapters"));
        assert!(text.contains("Storage and State"));
        assert!(text.contains("Catalogue and Schemas"));
        assert!(text.contains("Transaction storage checks passed"));
        assert!(text.contains("Other host capabilities remain unverified"));
    }

    #[test]
    fn sanitize_storage_path_redacts_correctly() {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
                let test_path = PathBuf::from(&appdata).join("privr").join("state");
                let sanitized = sanitize_storage_path(&test_path);
                assert!(sanitized.starts_with("%LocalAppData%"));
                assert!(!sanitized.contains("Users\\"));
            }
        }
    }

    #[test]
    fn unhealthy_report_rendering_shows_issues() {
        let host = HostFacts::unknown(Platform::current());
        let mut report = diagnose_test_host(&host);
        report.healthy = false;
        report.storage.writable = false;
        report.storage.reparse_point = true;

        let ui = Ui::plain();
        let text = report.to_text(&ui);

        assert!(text.contains("unwritable (restricted)"));
        assert!(text.contains("warning: reparse point or junction detected"));
        assert!(text.contains("System capability checks reported issues"));
    }

    #[test]
    fn diagnose_evaluates_synthetic_hosts() {
        let mut host = HostFacts::unknown(Platform::Windows);
        host.architecture = Fact::Known(Architecture::Aarch64);
        host.container = Fact::Known(ContainerKind::Container);
        host.elevated = Fact::Known(true);
        host.managed = Fact::Known(crate::model::host::Management::Managed(vec![
            crate::model::host::ManagementAuthority::Mdm,
        ]));

        let report = diagnose_test_host(&host);
        assert_eq!(report.os.architecture, "aarch64");
        assert_eq!(report.os.container, "container");
        assert!(report.privilege.elevated);
        assert_eq!(report.management.status, "present");

        host.managed = Fact::Known(crate::model::host::Management::Unmanaged);
        let report2 = diagnose_test_host(&host);
        assert_eq!(report2.management.status, "absent");
    }

    #[test]
    fn rolling_linux_display_does_not_confuse_distribution_edition_and_numeric_version() {
        let mut host = HostFacts::unknown(Platform::Linux);
        host.distribution = Fact::Known("omarchy".into());
        host.edition = Fact::NotPresent;
        host.elevated = Fact::Known(false);
        let report = diagnose_test_host(&host);
        assert_eq!(report.os.version, "omarchy (version unknown)");
        assert_eq!(report.os.edition, "not applicable");
        assert_eq!(report.privilege.level, "standard (unprivileged)");
        assert_eq!(host.version, Fact::Unknown);
        assert_eq!(host.edition, Fact::NotPresent);
        let text = report.to_text(&Ui::plain());
        assert!(text.contains("Linux omarchy (version unknown)"));
        assert_eq!(report.platform, "linux");
        for unsupported in ["systemd_dbus", "sysfs", "pkexec"] {
            assert!(!text.contains(unsupported), "{unsupported}");
        }
        assert!(text.contains("networkmanager_dbus"));
        assert!(text.contains("gsettings"));
        assert!(text.contains("compiled (live capability unverified)"));
    }

    #[test]
    fn coloured_doctor_alignment_matches_plain_text() {
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_test_host(&host);
        let plain = report.to_text(&Ui::plain());
        let coloured = report.to_text(&Ui::render(true, false, 80));
        assert_ne!(plain, coloured);
        assert_eq!(strip_sgr(&coloured), plain);
    }

    fn strip_sgr(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\u{1b}' && chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn unknown_facts_stay_distinct_from_platform_absence() {
        let host = HostFacts::unknown(Platform::Windows);
        let report = diagnose_test_host(&host);
        assert_eq!(report.os.version, "unknown");
        assert_eq!(report.os.edition, "unknown");
        assert_eq!(report.privilege.level, "unknown");
        assert!(!report.privilege.elevated);
        assert!(
            !report
                .to_text(&Ui::plain())
                .contains("All capability checks passed")
        );
    }

    #[test]
    fn macos_lists_compiled_file_reader_without_claiming_native_preference_or_tcc_interfaces() {
        let mut host = HostFacts::unknown(Platform::Macos);
        host.edition = Fact::NotPresent;
        let report = diagnose_test_host(&host);
        assert_eq!(
            report.adapters,
            ["property_list_file_reads", "host_discovery"]
        );
        assert_eq!(report.os.edition, "not applicable");
        assert!(
            !report
                .privilege
                .elevation_path
                .contains("AuthorizationExecuteWithPrivileges")
        );
    }

    #[test]
    fn unknown_host_version_counts_ceilinged_controls_as_stale_and_shows_review_range() {
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_test_host(&host);
        let expected_stale = crate::catalog::all()
            .iter()
            .filter(|c| c.spec.verified_through.is_some())
            .count();
        assert_eq!(report.catalog.stale_sources, expected_stale);
        assert!(!report.catalog.oldest_reviewed.is_empty());
        assert!(report.catalog.oldest_reviewed <= report.catalog.last_reviewed);
        let text = report.to_text(&Ui::plain());
        assert!(text.contains(&report.catalog.oldest_reviewed));
        assert!(text.contains(&report.catalog.last_reviewed));
        if report.catalog.oldest_reviewed != report.catalog.last_reviewed {
            assert!(text.contains(&format!(
                "reviewed {} to {}",
                report.catalog.oldest_reviewed, report.catalog.last_reviewed
            )));
        }
    }

    #[test]
    fn sanitize_storage_path_with_redacts_custom_roots_and_enforces_boundaries() {
        let non_home = Path::new("/var/tmp/alice/privr/transactions");
        assert_eq!(
            sanitize_storage_path_with(non_home, &[("~", Some("/home/alice"))]),
            "<custom-storage-root>"
        );

        let sibling = Path::new("/home/alice/.local/state/privr");
        let sanitized_sibling = sanitize_storage_path_with(sibling, &[("~", Some("/home/al"))]);
        assert_eq!(sanitized_sibling, "<custom-storage-root>");
        assert!(!sanitized_sibling.contains("ice"));

        assert_eq!(
            sanitize_storage_path_with(sibling, &[("~", Some(""))]),
            "<custom-storage-root>"
        );

        assert_eq!(
            sanitize_storage_path_with(
                sibling,
                &[
                    ("$XDG_STATE_HOME", Some("/home/alice/.local/state")),
                    ("~", Some("/home/alice")),
                ]
            ),
            format!("$XDG_STATE_HOME{}privr", std::path::MAIN_SEPARATOR)
        );
        assert_eq!(
            sanitize_storage_path_with(sibling, &[("~", Some("/home/alice"))]),
            format!(
                "~{}.local{}state{}privr",
                std::path::MAIN_SEPARATOR,
                std::path::MAIN_SEPARATOR,
                std::path::MAIN_SEPARATOR
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn storage_checks_detect_dangling_symlink() {
        let directory = crate::journal::TestDirectory::new();
        let root = std::fs::canonicalize(&directory.0).expect("canonical private fixture");
        let dangling = root.join("dangling-storage-link");
        std::os::unix::fs::symlink(root.join("missing-target"), &dangling)
            .expect("dangling symlink fixture");
        let host = HostFacts::unknown(Platform::current());
        let report = diagnose_with_storage(&host, &dangling);
        assert!(!report.storage.exists);
        assert!(report.storage.reparse_point);
        assert!(!report.healthy);
        let text = report.to_text(&Ui::plain());
        assert!(text.contains("warning: reparse point or junction detected"));
    }

    #[test]
    fn unavailable_storage_reports_symlink_or_not_run_instead_of_passed() {
        let host = HostFacts::unknown(Platform::current());
        let ui = Ui::plain();

        let generic_err =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let generic_report = diagnose_with_unavailable_storage(&host, &generic_err);
        assert!(!generic_report.storage.reparse_point);
        assert!(!generic_report.healthy);
        let generic_text = generic_report.to_text(&ui);
        assert!(
            generic_text.contains("not run (storage unavailable)"),
            "{generic_text}"
        );
        assert!(!generic_text.contains("passed (no junction or symlink detected)"));

        let symlink_err = crate::journal::symlink_storage_error_for_test(Path::new("/tmp/privr"));
        let symlink_report = diagnose_with_unavailable_storage(&host, &symlink_err);
        assert!(symlink_report.storage.reparse_point);
        assert!(!symlink_report.healthy);
        let symlink_text = symlink_report.to_text(&ui);
        assert!(
            symlink_text.contains("warning: reparse point or junction detected"),
            "{symlink_text}"
        );
        assert!(!symlink_text.contains("passed (no junction or symlink detected)"));
    }

    #[test]
    fn doctor_aligns_long_adapter_names() {
        let host = HostFacts::unknown(Platform::Linux);
        let report = diagnose_test_host(&host);
        let text = report.to_text(&Ui::plain());
        let adapter_columns: Vec<usize> = text
            .lines()
            .filter_map(|line| line.find("compiled (live capability unverified)"))
            .collect();
        assert_eq!(adapter_columns.len(), report.adapters.len());
        assert!(
            adapter_columns.iter().all(|&col| col == adapter_columns[0]),
            "adapter status column must align:\n{text}"
        );
    }
}
