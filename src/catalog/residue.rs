//! The catalogue of reviewed residue and purge targets.
//!
//! Each entry describes a reviewed category of disposable or rebuildable data,
//! its privacy relevance, trade-offs, and eligibility for polite retention.
//! No target path or deletion rule is accepted from outside the binary.

use crate::model::residue::{PurgeMode, ResidueCategory, ResidueRisk, ResidueSpec};

/// The compiled list of supported Windows residue targets.
pub static WINDOWS_RESIDUE_TARGETS: &[ResidueSpec] = &[ResidueSpec {
    id: String::new(), // Populated in initializer helper
    title: String::new(),
    category: ResidueCategory::TemporaryFiles,
    description: String::new(),
    trade_off: String::new(),
    polite_retained: false,
    requires_risk_ack: false,
    requires_elevation: false,
    risk: ResidueRisk::SafeCache,
    explicit_only: false,
    sync_warning: None,
    native_handoff: None,
}];

fn default_risk_for(category: ResidueCategory) -> ResidueRisk {
    match category {
        ResidueCategory::RecentActivity => ResidueRisk::LocalHistory,
        ResidueCategory::BrowserHistory => ResidueRisk::BrowserHistorySyncRisk,
        ResidueCategory::BrowserSiteData => ResidueRisk::SiteDataSignOutRisk,
        ResidueCategory::SystemMaintenance => ResidueRisk::SystemMaintenance,
        _ => ResidueRisk::SafeCache,
    }
}

fn residue_spec(
    id: &str,
    title: &str,
    category: ResidueCategory,
    description: &str,
    trade_off: &str,
    polite_retained: bool,
    requires_elevation: bool,
) -> ResidueSpec {
    ResidueSpec {
        id: id.to_owned(),
        title: title.to_owned(),
        category,
        description: description.to_owned(),
        trade_off: trade_off.to_owned(),
        polite_retained,
        requires_risk_ack: false,
        requires_elevation,
        risk: default_risk_for(category),
        explicit_only: false,
        sync_warning: None,
        native_handoff: None,
    }
}

#[derive(Clone, Copy)]
enum BrowserKind {
    Firefox,
    Chrome,
    #[cfg(not(target_os = "macos"))]
    Chromium,
    Brave,
    Edge,
    #[cfg(target_os = "macos")]
    Safari,
}

fn browser_handoff_targets(browsers: &[BrowserKind]) -> Vec<ResidueSpec> {
    let mut specs = Vec::with_capacity(browsers.len() * 2);
    for &browser in browsers {
        let (
            slug,
            history_title,
            history_desc,
            history_tradeoff,
            history_sync,
            history_handoff,
            site_title,
            site_desc,
            site_tradeoff,
            site_sync,
            site_handoff,
        ) = match browser {
            BrowserKind::Firefox => (
                "firefox",
                "Firefox browsing and download history",
                "Browsing and download history stored in Firefox profile databases (places.sqlite, which also stores bookmarks). Download history is distinct from downloaded files.",
                "Removes visited URL history and address bar suggestions. Preserves bookmarks, saved passwords, extensions, and downloaded files; privr refuses direct SQLite edits and hands off to Firefox.",
                "Firefox Sync can synchronize browsing history across signed-in devices. Verify Firefox Sync settings first if you want local-only history removal.",
                "Open Firefox > Settings > Privacy & Security > History > Clear History, choose a time range, and select only Browsing & download history (keeps bookmarks, passwords, extensions, and downloaded files).",
                "Firefox cookies and site data",
                "Cookies, active website sessions, localStorage, IndexedDB, and persistent site storage in Firefox profiles (cookies.sqlite, storage/default/).",
                "Signs you out of websites and permanently erases unsynced offline web-app data and per-site preferences. Preserves passwords, bookmarks, and extensions; privr refuses direct database or encrypted-store edits and hands off to Firefox.",
                "Clearing cookies and site data signs out active web sessions and can erase unsynced offline web-app data in this profile. Use Manage Data for per-site exceptions.",
                "Open Firefox > Settings > Privacy & Security > Cookies and Site Data > Clear Data (or Manage Data for per-site exceptions), and select Cookies and site data only when you accept signing out and clearing offline site storage.",
            ),
            BrowserKind::Chrome => (
                "chrome",
                "Chrome browsing and download history",
                "Browsing and download history stored in Chrome profile databases (History, Visited Links). Download history is distinct from downloaded files.",
                "Removes visited URL history and address bar suggestions. Preserves passwords, bookmarks, extensions, and downloaded files; privr refuses direct browser database edits and hands off to Chrome.",
                "Chrome Sync may delete browsing history from your Google Account and other signed-in devices. Pause or turn off Chrome Sync first if you want local-only removal.",
                "Open Chrome > Settings > Privacy and security > Delete browsing data, choose a time range, and select only Browsing history and Download history (keeps downloaded files, passwords, bookmarks, and extensions).",
                "Chrome cookies and site data",
                "Cookies, active sessions, localStorage, IndexedDB, and persistent site storage in Chrome profiles (Cookies, Network/Cookies, Local Storage, IndexedDB, Session Storage).",
                "Signs you out of websites and permanently erases unsynced offline web-app data. Preserves passwords, bookmarks, and extensions; privr refuses direct database or encrypted-store edits and hands off to Chrome.",
                "Verify whether you are signed into Chrome before clearing site data; clearing cookies signs out active web sessions and removes localStorage and IndexedDB in this profile.",
                "Open Chrome > Settings > Privacy and security > Delete browsing data (or Site settings > View permissions and data stored across sites for per-site exceptions), and select Cookies and other site data only when you accept signing out.",
            ),
            #[cfg(not(target_os = "macos"))]
            BrowserKind::Chromium => (
                "chromium",
                "Chromium browsing and download history",
                "Browsing and download history stored in Chromium profile databases (History, Visited Links). Download history is distinct from downloaded files.",
                "Removes visited URL history and address bar suggestions. Preserves passwords, bookmarks, extensions, and downloaded files; privr refuses direct browser database edits and hands off to Chromium.",
                "If account sync is enabled in this Chromium build, deleting history may propagate to other synced devices. Confirm local-only profile scope first.",
                "Open Chromium > Settings > Privacy and security > Delete browsing data, choose a time range, and select only Browsing history and Download history (keeps downloaded files, passwords, bookmarks, and extensions).",
                "Chromium cookies and site data",
                "Cookies, active sessions, localStorage, IndexedDB, and persistent site storage in Chromium profiles (Cookies, Network/Cookies, Local Storage, IndexedDB, Session Storage).",
                "Signs you out of websites and permanently erases unsynced offline web-app data. Preserves passwords, bookmarks, and extensions; privr refuses direct database or encrypted-store edits and hands off to Chromium.",
                "Clearing cookies and site storage signs out active web sessions and removes offline site storage in this profile. Use Site settings for per-site exceptions.",
                "Open Chromium > Settings > Privacy and security > Delete browsing data (or Site settings > View permissions and data stored across sites for per-site exceptions), and select Cookies and other site data only when you accept signing out.",
            ),
            BrowserKind::Brave => (
                "brave",
                "Brave browsing and download history",
                "Browsing and download history stored in Brave profile databases (History, Visited Links). Download history is distinct from downloaded files.",
                "Removes visited URL history and address bar suggestions. Preserves Shields settings, passwords, bookmarks, extensions, and downloaded files; privr refuses direct database edits and hands off to Brave.",
                "Brave Sync chains can synchronize browsing history across linked devices. Confirm Brave Sync settings before clearing history if you want local-only removal.",
                "Open Brave > Settings > Privacy and security > Delete browsing data, choose a time range, and select only Browsing history and Download history (keeps downloaded files, Shields settings, passwords, and bookmarks).",
                "Brave cookies and site data",
                "Cookies, active sessions, localStorage, IndexedDB, and persistent site storage in Brave profiles (Cookies, Network/Cookies, Local Storage, IndexedDB, Session Storage).",
                "Signs you out of websites and permanently erases unsynced offline web-app data. Preserves Shields settings, passwords, bookmarks, and extensions; privr refuses direct database or encrypted-store edits and hands off to Brave.",
                "Clearing cookies and site storage signs out active web sessions and erases offline web-app storage in this profile. Use Site and Shields Settings for per-site exceptions.",
                "Open Brave > Settings > Privacy and security > Delete browsing data (or Site and Shields Settings > View permissions and data stored across sites for per-site exceptions), and select Cookies and other site data only when you accept signing out.",
            ),
            BrowserKind::Edge => (
                "edge",
                "Edge browsing and download history",
                "Browsing and download history stored in Microsoft Edge profile databases (History, Visited Links). Download history is distinct from downloaded files.",
                "Removes visited URL history and address bar suggestions. Preserves passwords, favorites, extensions, and downloaded files; privr refuses direct browser database edits and hands off to Edge.",
                "Microsoft Edge Sync can propagate history deletion across signed-in devices. Turn off Edge Sync before clearing history if you want local-only removal.",
                "Open Edge > Settings > Privacy, search, and services > Clear browsing data > Choose what to clear, select only Browsing history and Download history, and turn off Edge Sync first for local-only clearing.",
                "Edge cookies and site data",
                "Cookies, active sessions, localStorage, IndexedDB, and persistent site storage in Microsoft Edge profiles (Cookies, Network/Cookies, Local Storage, IndexedDB, Session Storage).",
                "Signs you out of websites and permanently erases unsynced offline web-app data. Preserves passwords, favorites, and extensions; privr refuses direct database or encrypted-store edits and hands off to Edge.",
                "Clearing cookies and site data signs out active web sessions and can remove offline web-app state. Use Manage and delete cookies and site data for per-site exceptions.",
                "Open Edge > Settings > Privacy, search, and services > Clear browsing data > Choose what to clear (or Cookies and site permissions > Manage and delete cookies and site data for per-site exceptions), and select Cookies and other site data only when you accept signing out.",
            ),
            #[cfg(target_os = "macos")]
            BrowserKind::Safari => (
                "safari",
                "Safari browsing and download history",
                "Browsing and download history stored by Safari (~/Library/Safari/History.db). Download history is distinct from downloaded files.",
                "Removes visited URL history and top-hit suggestions. Preserves passwords, bookmarks, extensions, and downloaded files; privr refuses direct database edits and hands off to Safari.",
                "Safari history can sync through iCloud across devices signed into the same Apple Account (per Apple support documentation). Check iCloud Safari sync settings first to avoid propagating history deletion to other devices.",
                "Open Safari > History > Clear History after checking System Settings > Apple Account > iCloud > Safari so deletion does not unexpectedly propagate across synced devices.",
                "Safari cookies and site data",
                "Cookies, active website sessions, localStorage, IndexedDB, and persistent website data managed by Safari and WebKit.",
                "Signs you out of websites and permanently erases unsynced offline web-app data. Preserves Keychain passwords, bookmarks, and extensions; privr refuses direct encrypted-store or database edits and hands off to Safari.",
                "Clearing website data removes cookies, localStorage, and IndexedDB and signs you out of active sites. Use Manage Website Data for per-site exceptions.",
                "Open Safari > Settings > Privacy > Manage Website Data, and remove specific sites or all website data only when you accept signing out and clearing offline site storage.",
            ),
        };
        specs.push(ResidueSpec {
            id: format!("browser.history.{slug}"),
            title: history_title.to_owned(),
            category: ResidueCategory::BrowserHistory,
            description: history_desc.to_owned(),
            trade_off: history_tradeoff.to_owned(),
            polite_retained: true,
            requires_risk_ack: true,
            requires_elevation: false,
            risk: ResidueRisk::BrowserHistorySyncRisk,
            explicit_only: true,
            sync_warning: Some(history_sync.to_owned()),
            native_handoff: Some(history_handoff.to_owned()),
        });
        specs.push(ResidueSpec {
            id: format!("browser.site-data.{slug}"),
            title: site_title.to_owned(),
            category: ResidueCategory::BrowserSiteData,
            description: site_desc.to_owned(),
            trade_off: site_tradeoff.to_owned(),
            polite_retained: true,
            requires_risk_ack: true,
            requires_elevation: false,
            risk: ResidueRisk::SiteDataSignOutRisk,
            explicit_only: true,
            sync_warning: Some(site_sync.to_owned()),
            native_handoff: Some(site_handoff.to_owned()),
        });
    }
    specs
}

/// Returns all reviewed residue target specifications for the current platform.
pub fn compiled_residue_targets() -> Vec<ResidueSpec> {
    #[cfg(windows)]
    {
        windows_targets()
    }
    #[cfg(target_os = "linux")]
    {
        linux_targets()
    }
    #[cfg(target_os = "macos")]
    {
        macos_targets()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn windows_targets() -> Vec<ResidueSpec> {
    let mut specs = vec![
        residue_spec(
            "windows.residue.temp",
            "User temporary files",
            ResidueCategory::TemporaryFiles,
            "Writable files last modified at least seven days ago in the standard user Temp folder. Custom TEMP and TMP locations are excluded.",
            "Close applications and finish installations first. All folders stay in place, as do files modified within the last week.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.crash-dumps",
            "Application crash dumps",
            ResidueCategory::CrashDumps,
            "Memory dumps (*.dmp) of crashed applications, last modified at least seven days ago. A dump can hold whatever the application had in memory.",
            "You can no longer look into those older crashes. Dumps from the last week stay.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.thumbnail-cache",
            "File Explorer thumbnail cache",
            ResidueCategory::ThumbnailCache,
            "Cached thumbnail preview databases (thumbcache_*.db) created by Windows Explorer.",
            "Explorer will momentarily regenerate previews when browsing picture and video folders.",
            true,
            false,
        ),
        residue_spec(
            "windows.residue.directx-shader",
            "DirectX shader cache",
            ResidueCategory::ShaderCache,
            "Precompiled graphics shader cache files in D3DSCache.",
            "3D applications and games will recompile shaders on their next launch.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.edge-cache",
            "Microsoft Edge web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Microsoft Edge.",
            "Visited websites will re-download images and resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.chrome-cache",
            "Google Chrome web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Google Chrome.",
            "Visited websites will re-download images and resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "app.residue.discord",
            "Discord media cache",
            ResidueCategory::AppCache,
            "Cached avatars, embedded images, and media attachments from Discord.",
            "Media in channels will be re-downloaded when viewed; account and session state are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.claude",
            "Claude desktop and agent cache",
            ResidueCategory::AgentResidue,
            "Temporary clipboard paste caches, shell snapshots, debug traces, and Electron web cache.",
            "Cached UI assets will reload; credentials, active sessions, and conversation history are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.codex",
            "Codex temporary files and debug logs",
            ResidueCategory::AgentResidue,
            "Scratch temporary files in .tmp, web cache, and dated sandbox execution logs.",
            "Temporary sandbox scratchpads are removed; chat history and credentials are preserved.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.recent-files",
            "Windows recent items and Jump Lists",
            ResidueCategory::RecentActivity,
            "Recent document shortcut links (.lnk) and taskbar Jump List tracking databases (AutomaticDestinations).",
            "Clears recent menus and Jump Lists, which can also lose pinned entries. Underlying documents stay in place.",
            true,
            false,
        ),
        residue_spec(
            "windows.residue.inetcache",
            "Windows temporary internet files",
            ResidueCategory::BrowserCache,
            "Temporary internet files and cached web assets in INetCache.",
            "Cached web page assets from legacy Windows components and Office will reload.",
            false,
            false,
        ),
        residue_spec(
            "editor.residue.vscode",
            "Visual Studio Code editor cache",
            ResidueCategory::AppCache,
            "Web cache and compiled bytecode in Code. Service worker storage stays in place.",
            "Extension web views and bytecode recompile on next use; user settings and projects are preserved.",
            false,
            false,
        ),
        residue_spec(
            "dev.residue.pip-cache",
            "Python pip package cache",
            ResidueCategory::PackageCache,
            "Downloaded wheel archives and HTTP index cache for Python pip.",
            "Packages re-download from PyPI on next install; active virtualenvs are untouched.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.npm-cache",
            "Node.js npm package cache",
            ResidueCategory::PackageCache,
            "Downloaded tarballs and index entries under npm-cache/_cacache.",
            "Packages re-download from npm registry on next install; node_modules directories are untouched.",
            true,
            false,
        ),
        residue_spec(
            "windows.residue.cryptnet-cache",
            "CryptoAPI certificate URL cache",
            ResidueCategory::RecentActivity,
            "Cached certificate revocation (CRL/OCSP) queries that reveal domains and HTTPS endpoints contacted by the OS and background apps.",
            "Windows will re-query certificate revocation status on subsequent secure TLS connections.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.wer-reports",
            "Windows Error Reporting archives and queues",
            ResidueCategory::CrashDumps,
            "Your Windows Error Reporting files last modified at least seven days ago. They record which applications crashed and where.",
            "Queued reports that old are no longer sent to Microsoft. Reports from the last week stay.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.firefox-cache",
            "Mozilla Firefox web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets, images, and script bytecode for Mozilla Firefox.",
            "Visited websites will re-download images; logins, history, cookies, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.brave-cache",
            "Brave Browser web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode for Brave Browser.",
            "Visited websites will re-download resources; logins, shields settings, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.delivery-optimization",
            "Windows Delivery Optimization peer cache",
            ResidueCategory::TemporaryFiles,
            "Cached peer-to-peer Windows update and application delivery chunks.",
            "Updates will re-download directly from Microsoft servers rather than local network peers.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.powershell-history",
            "PowerShell console command history",
            ResidueCategory::RecentActivity,
            "Plaintext command history recorded by PSReadLine (ConsoleHost_history.txt), which frequently captures sensitive parameters and paths.",
            "Permanently removes saved ConsoleHost command recall. Close PowerShell first; open shells can rewrite history. Custom history paths and other hosts are not covered.",
            true,
            false,
        ),
        residue_spec(
            "windows.residue.activity-history",
            "Windows Activity History database (Connected Devices Platform)",
            ResidueCategory::RecentActivity,
            "SQLite database logging chronological app launches, document access timestamps, and cross-device clipboard history payloads.",
            "Clears historical activity timeline and cross-device clipboard cache; system recreates an empty database.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.cargo-cache",
            "Rust Cargo crate package cache",
            ResidueCategory::PackageCache,
            "Downloaded .crate archive packages cached by Cargo in the user profile.",
            "Cargo will re-download crates from the registry on next build if not already extracted in the project.",
            true,
            false,
        ),
        residue_spec(
            "browser.residue.chromium-cache",
            "Chromium web cache (open-source)",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode for open-source Chromium builds.",
            "Visited websites will re-download assets; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "windows.residue.icon-cache",
            "Windows Explorer icon cache",
            ResidueCategory::ThumbnailCache,
            "Cached desktop and application icon preview databases (iconcache_*.db) created by File Explorer.",
            "Explorer will rebuild icon caches on demand as applications and shortcuts are viewed.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.nuget-cache",
            "NuGet package and HTTP cache",
            ResidueCategory::PackageCache,
            "Cached .nupkg packages and HTTP response metadata in %LOCALAPPDATA%\\NuGet\\v3-cache.",
            "NuGet will re-download package metadata and packages on subsequent dotnet restore or build.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.go-cache",
            "Go compiler build cache",
            ResidueCategory::PackageCache,
            "Cached compilation artifacts and test results in %LOCALAPPDATA%\\go-build.",
            "Go will recompile packages on subsequent go build or go test execution.",
            true,
            false,
        ),
        residue_spec(
            "windows.system.temp",
            "Windows system temporary files",
            ResidueCategory::SystemMaintenance,
            "Machine-wide scratch files in %SystemRoot%\\Temp, of any age. Disk Cleanup removes only files older than seven days.",
            "Installers and services running now may re-create scratch files; files in use are skipped.",
            false,
            true,
        ),
        residue_spec(
            "windows.system.update-download",
            "Windows Update download cache",
            ResidueCategory::SystemMaintenance,
            "Downloaded update payloads in %SystemRoot%\\SoftwareDistribution\\Download.",
            "An update that is downloaded but not yet installed downloads again. Installed updates are unaffected.",
            false,
            true,
        ),
        residue_spec(
            "windows.system.crash-dumps",
            "System memory dumps and kernel reports",
            ResidueCategory::SystemMaintenance,
            "System crash dumps: %SystemRoot%\\MEMORY.DMP, %SystemRoot%\\Minidump, and %SystemRoot%\\LiveKernelReports.",
            "Removes the evidence needed to diagnose past blue screens and kernel hangs.",
            false,
            true,
        ),
        residue_spec(
            "windows.system.error-reports",
            "System Windows Error Reporting files",
            ResidueCategory::SystemMaintenance,
            "Machine-wide error report archives and queues in %ProgramData%\\Microsoft\\Windows\\WER.",
            "Removes queued and archived crash reports for all users and services.",
            false,
            true,
        ),
        residue_spec(
            "windows.system.disk-cleanup",
            "Windows Disk Cleanup (every system handler)",
            ResidueCategory::SystemMaintenance,
            "Runs the built-in Disk Cleanup (cleanmgr /sagerun) with every registered handler selected: Windows Update Cleanup, previous Windows installations (Windows.old), temporary setup and upgrade files, Recycle Bin, old device driver packages, Delivery Optimization files, Defender, error reports, memory dumps, setup and upgrade logs, language resources, ESD installation files, RetailDemo content, and more. Excludes the Downloads folder and File History backups, which are user files.",
            "Permanently empties the Recycle Bin. Removes Windows.old, so you cannot go back to the previous Windows version, and superseded update backups, so installed updates can no longer be uninstalled. Can take several minutes.",
            true,
            true,
        ),
    ];
    specs.extend(browser_handoff_targets(&[
        BrowserKind::Edge,
        BrowserKind::Chrome,
        BrowserKind::Firefox,
        BrowserKind::Brave,
        BrowserKind::Chromium,
    ]));
    specs
}

#[cfg(target_os = "linux")]
fn linux_targets() -> Vec<ResidueSpec> {
    let mut specs = vec![
        residue_spec(
            "linux.residue.thumbnails",
            "FreeDesktop thumbnail cache",
            ResidueCategory::ThumbnailCache,
            "Cached thumbnail preview images ($XDG_CACHE_HOME/thumbnails) generated by desktop file managers.",
            "File managers will momentarily regenerate previews when browsing picture and video folders.",
            true,
            false,
        ),
        residue_spec(
            "linux.residue.mesa-shader",
            "Mesa 3D graphics shader cache",
            ResidueCategory::ShaderCache,
            "Precompiled OpenGL and Vulkan pipeline shaders in $XDG_CACHE_HOME/mesa_shader_cache.",
            "3D applications and games will recompile shaders on their next launch.",
            false,
            false,
        ),
        residue_spec(
            "linux.residue.recent-files",
            "GTK recently used files database",
            ResidueCategory::RecentActivity,
            "XML database logging opened file paths and applications in $XDG_DATA_HOME/recently-used.xbel.",
            "Clears GTK and desktop recent file lists; underlying files are untouched.",
            true,
            false,
        ),
        residue_spec(
            "linux.residue.powershell-history",
            "PowerShell console command history",
            ResidueCategory::RecentActivity,
            "Plaintext command history recorded by PSReadLine in $XDG_DATA_HOME/powershell.",
            "Permanently removes saved ConsoleHost command recall. Close PowerShell first; open shells can rewrite history. Custom history paths and other hosts are not covered.",
            true,
            false,
        ),
        residue_spec(
            "browser.residue.firefox-cache",
            "Mozilla Firefox web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets, images, and script bytecode for Mozilla Firefox in $XDG_CACHE_HOME.",
            "Visited websites will re-download assets; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.chrome-cache",
            "Google Chrome web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Google Chrome.",
            "Visited websites will re-download resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.chromium-cache",
            "Chromium web cache (open-source)",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode for open-source Chromium builds.",
            "Visited websites will re-download assets; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.brave-cache",
            "Brave Browser web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode for Brave Browser.",
            "Visited websites will re-download resources; logins, shields settings, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.edge-cache",
            "Microsoft Edge web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Microsoft Edge on Linux.",
            "Visited websites will re-download images and resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.claude",
            "Claude desktop and agent cache",
            ResidueCategory::AgentResidue,
            "Temporary clipboard paste caches, shell snapshots, and Electron web cache in ~/.claude and $XDG_CONFIG_HOME.",
            "Cached UI assets will reload; credentials, active sessions, and conversation history are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.codex",
            "Codex temporary files and debug logs",
            ResidueCategory::AgentResidue,
            "Scratch temporary files in .tmp, web cache, and dated sandbox execution logs in ~/.codex and $XDG_CACHE_HOME/Codex.",
            "Temporary sandbox scratchpads and web caches are removed; chat history and credentials are preserved.",
            false,
            false,
        ),
        residue_spec(
            "editor.residue.vscode",
            "Visual Studio Code editor cache",
            ResidueCategory::AppCache,
            "Compiled V8 bytecode, web view caches, and service worker storage in $XDG_CONFIG_HOME/Code.",
            "Extension web views and bytecode recompile on next use; user settings and projects are preserved.",
            false,
            false,
        ),
        residue_spec(
            "app.residue.discord",
            "Discord media cache",
            ResidueCategory::AppCache,
            "Cached avatars, embedded images, and media attachments from Discord in $XDG_CONFIG_HOME/discord.",
            "Media in channels will be re-downloaded when viewed; account and session state are preserved.",
            false,
            false,
        ),
        residue_spec(
            "dev.residue.cargo-cache",
            "Rust Cargo crate package cache",
            ResidueCategory::PackageCache,
            "Downloaded .crate archive packages cached by Cargo in ~/.cargo/registry/cache.",
            "Cargo will re-download crates from the registry on next build if not already extracted in the project.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.npm-cache",
            "Node.js npm package cache",
            ResidueCategory::PackageCache,
            "Downloaded tarballs and index cache in ~/.npm/_cacache.",
            "Packages re-download from npm registry on next install; node_modules directories are untouched.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.pip-cache",
            "Python pip package cache",
            ResidueCategory::PackageCache,
            "Downloaded wheel archives and HTTP index cache for Python pip in $XDG_CACHE_HOME/pip.",
            "Packages re-download from PyPI on next install; active virtualenvs are untouched.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.go-cache",
            "Go compiler build cache",
            ResidueCategory::PackageCache,
            "Cached compilation artifacts and test results in $XDG_CACHE_HOME/go-build.",
            "Go will recompile packages on subsequent go build or go test execution.",
            true,
            false,
        ),
    ];
    specs.extend(browser_handoff_targets(&[
        BrowserKind::Firefox,
        BrowserKind::Chrome,
        BrowserKind::Chromium,
        BrowserKind::Brave,
        BrowserKind::Edge,
    ]));
    specs
}

#[cfg(target_os = "macos")]
fn macos_targets() -> Vec<ResidueSpec> {
    let mut specs = vec![
        residue_spec(
            "browser.residue.safari-cache",
            "Apple Safari web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode in ~/Library/Caches/com.apple.Safari.",
            "Visited websites will re-download assets; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.chrome-cache",
            "Google Chrome web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Google Chrome in ~/Library/Caches.",
            "Visited websites will re-download resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.firefox-cache",
            "Mozilla Firefox web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets, images, and script bytecode for Mozilla Firefox in ~/Library/Caches.",
            "Visited websites will re-download assets; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.brave-cache",
            "Brave Browser web cache",
            ResidueCategory::BrowserCache,
            "Cached web page assets and script bytecode for Brave Browser in ~/Library/Caches.",
            "Visited websites will re-download resources; logins, shields settings, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "browser.residue.edge-cache",
            "Microsoft Edge web cache",
            ResidueCategory::BrowserCache,
            "Cached web page resources, images, and script bytecode for Microsoft Edge on macOS.",
            "Visited websites will re-download images and resources; logins, cookies, browsing history, and persistent site data are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.claude",
            "Claude desktop and agent cache",
            ResidueCategory::AgentResidue,
            "Temporary clipboard paste caches, shell snapshots, and Electron web cache in ~/.claude and ~/Library/Caches.",
            "Cached UI assets will reload; credentials, active sessions, and conversation history are preserved.",
            false,
            false,
        ),
        residue_spec(
            "ai.residue.codex",
            "Codex temporary files and debug logs",
            ResidueCategory::AgentResidue,
            "Scratch temporary files in .tmp, web cache, and dated sandbox execution logs in ~/.codex.",
            "Temporary sandbox scratchpads are removed; chat history and credentials are preserved.",
            false,
            false,
        ),
        residue_spec(
            "editor.residue.vscode",
            "Visual Studio Code editor cache",
            ResidueCategory::AppCache,
            "Compiled V8 bytecode, web view caches, and service worker storage in ~/Library/Caches/com.microsoft.VSCode.",
            "Extension web views and bytecode recompile on next use; user settings and projects are preserved.",
            false,
            false,
        ),
        residue_spec(
            "app.residue.discord",
            "Discord media cache",
            ResidueCategory::AppCache,
            "Cached avatars, embedded images, and media attachments from Discord in ~/Library/Caches.",
            "Media in channels will be re-downloaded when viewed; account and session state are preserved.",
            false,
            false,
        ),
        residue_spec(
            "dev.residue.cargo-cache",
            "Rust Cargo crate package cache",
            ResidueCategory::PackageCache,
            "Downloaded .crate archive packages cached by Cargo in ~/.cargo/registry/cache.",
            "Cargo will re-download crates from the registry on next build if not already extracted in the project.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.npm-cache",
            "Node.js npm package cache",
            ResidueCategory::PackageCache,
            "Downloaded tarballs and index cache in ~/.npm/_cacache.",
            "Packages re-download from npm registry on next install; node_modules directories are untouched.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.pip-cache",
            "Python pip package cache",
            ResidueCategory::PackageCache,
            "Downloaded wheel archives and HTTP index cache for Python pip in ~/Library/Caches/pip.",
            "Packages re-download from PyPI on next install; active virtualenvs are untouched.",
            true,
            false,
        ),
        residue_spec(
            "dev.residue.go-cache",
            "Go compiler build cache",
            ResidueCategory::PackageCache,
            "Cached compilation artifacts and test results in ~/Library/Caches/go-build.",
            "Go will recompile packages on subsequent go build or go test execution.",
            true,
            false,
        ),
        residue_spec(
            "macos.residue.powershell-history",
            "PowerShell console command history",
            ResidueCategory::RecentActivity,
            "Plaintext command history recorded by PSReadLine under XDG_DATA_HOME/powershell or ~/.local/share/powershell.",
            "Permanently removes saved ConsoleHost command recall. Close PowerShell first; open shells can rewrite history. Custom history paths and other hosts are not covered.",
            true,
            false,
        ),
        residue_spec(
            "macos.residue.diagnostic-reports",
            "Diagnostic crash and error reports",
            ResidueCategory::CrashDumps,
            "Application crash logs and diagnostic reports in ~/Library/Logs/DiagnosticReports, last modified at least seven days ago.",
            "You can no longer look into those older crashes. Reports from the last week stay.",
            false,
            false,
        ),
        residue_spec(
            "macos.residue.quicklook",
            "Quick Look thumbnail preview cache",
            ResidueCategory::ThumbnailCache,
            "Cached thumbnail previews generated by Quick Look in ~/Library/Caches/com.apple.QuickLook.thumbnailcache.",
            "Finder momentarily regenerates previews when browsing folders with Quick Look.",
            true,
            false,
        ),
    ];
    specs.extend(browser_handoff_targets(&[
        BrowserKind::Safari,
        BrowserKind::Chrome,
        BrowserKind::Firefox,
        BrowserKind::Brave,
        BrowserKind::Edge,
    ]));
    specs
}

pub(crate) struct CategoryFilter {
    pub names: &'static [&'static str],
    /// `None` selects every compiled category.
    pub categories: Option<&'static [ResidueCategory]>,
}

impl CategoryFilter {
    pub fn matches(&self, category: ResidueCategory) -> bool {
        self.categories
            .is_none_or(|categories| categories.contains(&category))
    }
}

const CATEGORY_FILTERS: &[CategoryFilter] = {
    use ResidueCategory::*;
    &[
        CategoryFilter {
            names: &["quick"],
            categories: Some(&[
                TemporaryFiles,
                CrashDumps,
                ThumbnailCache,
                ShaderCache,
                BrowserCache,
                AppCache,
                PackageCache,
            ]),
        },
        CategoryFilter {
            names: &["cache", "caches"],
            categories: Some(&[
                ThumbnailCache,
                ShaderCache,
                BrowserCache,
                AppCache,
                PackageCache,
            ]),
        },
        CategoryFilter {
            names: &["system"],
            categories: Some(&[
                TemporaryFiles,
                CrashDumps,
                ThumbnailCache,
                ShaderCache,
                SystemMaintenance,
            ]),
        },
        CategoryFilter {
            names: &["maintenance", "disk-cleanup"],
            categories: Some(&[SystemMaintenance]),
        },
        CategoryFilter {
            names: &["temp", "temporary"],
            categories: Some(&[TemporaryFiles]),
        },
        CategoryFilter {
            names: &["crash", "dumps"],
            categories: Some(&[CrashDumps]),
        },
        CategoryFilter {
            names: &["thumbnail", "thumbnails"],
            categories: Some(&[ThumbnailCache]),
        },
        CategoryFilter {
            names: &["shader", "shaders"],
            categories: Some(&[ShaderCache]),
        },
        CategoryFilter {
            names: &["browser", "browsers", "browser-cache"],
            categories: Some(&[BrowserCache]),
        },
        CategoryFilter {
            names: &["browser-history"],
            categories: Some(&[BrowserHistory]),
        },
        CategoryFilter {
            names: &["browser-site-data", "cookies", "site-data"],
            categories: Some(&[BrowserSiteData]),
        },
        CategoryFilter {
            names: &["app", "apps"],
            categories: Some(&[AppCache]),
        },
        CategoryFilter {
            names: &["ai", "agent", "agents"],
            categories: Some(&[AgentResidue]),
        },
        CategoryFilter {
            names: &["recent", "activity"],
            categories: Some(&[RecentActivity]),
        },
        CategoryFilter {
            names: &["dev", "developer", "package", "packages"],
            categories: Some(&[PackageCache]),
        },
        CategoryFilter {
            names: &["all"],
            categories: None,
        },
    ]
};

fn category_filter(filter: &str) -> Option<&'static CategoryFilter> {
    let filter = filter.trim();
    CATEGORY_FILTERS.iter().find(|entry| {
        entry
            .names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(filter))
    })
}

pub fn matches_category_filter(category: ResidueCategory, filter: &str) -> bool {
    category_filter(filter).is_some_and(|entry| entry.matches(category))
}

pub fn is_known_category_filter(filter: &str) -> bool {
    category_filter(filter).is_some()
}

pub(crate) fn available_category_filters(
    targets: &[ResidueSpec],
) -> impl Iterator<Item = &'static CategoryFilter> {
    CATEGORY_FILTERS
        .iter()
        .filter(|filter| targets.iter().any(|target| filter.matches(target.category)))
}

pub(crate) fn available_category_names(targets: &[ResidueSpec]) -> String {
    available_category_filters(targets)
        .flat_map(|filter| filter.names.iter().copied())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Validate `--control` and `--category` selectors against compiled residue targets.
pub fn validate_residue_selectors(
    control_filters: &[String],
    category_filters: &[String],
) -> Result<(), String> {
    let targets = compiled_residue_targets();
    for cat in category_filters {
        let Some(filter) = category_filter(cat) else {
            return Err(format!(
                "unknown residue category '{cat}'. Valid categories: {}.",
                available_category_names(&targets)
            ));
        };
        if !targets.iter().any(|spec| filter.matches(spec.category)) {
            return Err(format!(
                "no residue targets on this platform match category '{cat}'. Valid categories: {}.",
                available_category_names(&targets)
            ));
        }
    }
    for sel in control_filters {
        if !targets
            .iter()
            .any(|spec| crate::model::id_selector_matches(&spec.id, sel))
        {
            return Err(format!(
                "no residue target matching '{sel}'. Run privr explain residue to list every cleanup target ID."
            ));
        }
    }
    Ok(())
}

/// Filter target specs by selection criteria and purge mode.
pub fn select_residue_targets(
    mode: PurgeMode,
    control_filters: &[String],
    category_filters: &[String],
) -> Vec<(ResidueSpec, bool, Option<String>)> {
    let targets = compiled_residue_targets();
    targets
        .into_iter()
        .map(|spec| {
            let matches_ctrl = if control_filters.is_empty() {
                true
            } else {
                control_filters.iter().any(|filter| {
                    // Explicit-only targets (browser history and site data) never
                    // match a broad single-segment prefix such as "browser".
                    (!spec.explicit_only || filter.contains('.'))
                        && crate::model::id_selector_matches(&spec.id, filter)
                })
            };

            let matches_cat = if category_filters.is_empty() {
                true
            } else {
                category_filters.iter().any(|cat| {
                    category_filter(cat).is_some_and(|entry| {
                        (!spec.explicit_only || entry.categories.is_some())
                            && entry.matches(spec.category)
                    })
                })
            };

            if spec.explicit_only && control_filters.is_empty() && category_filters.is_empty() {
                return (
                    spec,
                    false,
                    Some(
                        "explicit opt-in required (excluded from default and cache-only cleanup)"
                            .to_owned(),
                    ),
                );
            }

            if !matches_ctrl || !matches_cat {
                return (spec, false, Some("not selected by filters".to_owned()));
            }

            if mode == PurgeMode::Polite && spec.polite_retained {
                (
                    spec,
                    false,
                    Some("retained in polite mode (convenience/workflow cache)".to_owned()),
                )
            } else {
                (spec, true, None)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_residue_targets_have_unique_ids() {
        let targets = compiled_residue_targets();
        let mut ids = std::collections::HashSet::new();
        for target in targets {
            assert!(ids.insert(target.id.clone()), "Duplicate ID: {}", target.id);
            assert!(!target.id.is_empty());
            assert!(!target.title.is_empty());
            assert!(!target.description.is_empty());
        }
    }

    #[test]
    fn test_polite_mode_filters_thumbnail_cache() {
        let aggressive = select_residue_targets(PurgeMode::Aggressive, &[], &[]);
        let polite = select_residue_targets(PurgeMode::Polite, &[], &[]);

        #[cfg(windows)]
        {
            let thumb_agg = aggressive
                .iter()
                .find(|(s, _, _)| s.id == "windows.residue.thumbnail-cache");
            let thumb_pol = polite
                .iter()
                .find(|(s, _, _)| s.id == "windows.residue.thumbnail-cache");
            assert!(
                thumb_agg.unwrap().1,
                "Thumbnail cache should be selected in aggressive mode"
            );
            assert!(
                !thumb_pol.unwrap().1,
                "Thumbnail cache should be retained in polite mode"
            );
        }
        #[cfg(target_os = "linux")]
        {
            let thumb_agg = aggressive
                .iter()
                .find(|(s, _, _)| s.id == "linux.residue.thumbnails");
            let thumb_pol = polite
                .iter()
                .find(|(s, _, _)| s.id == "linux.residue.thumbnails");
            assert!(
                thumb_agg.unwrap().1,
                "Thumbnail cache should be selected in aggressive mode"
            );
            assert!(
                !thumb_pol.unwrap().1,
                "Thumbnail cache should be retained in polite mode"
            );
        }
        #[cfg(target_os = "macos")]
        {
            let thumb_agg = aggressive
                .iter()
                .find(|(s, _, _)| s.id == "macos.residue.quicklook");
            let thumb_pol = polite
                .iter()
                .find(|(s, _, _)| s.id == "macos.residue.quicklook");
            assert!(
                thumb_agg.unwrap().1,
                "QuickLook cache should be selected in aggressive mode"
            );
            assert!(
                !thumb_pol.unwrap().1,
                "QuickLook cache should be retained in polite mode"
            );
        }
    }

    #[test]
    fn thorough_default_includes_activity_without_additional_acknowledgement() {
        let targets = select_residue_targets(PurgeMode::Aggressive, &[], &[]);
        let activity: Vec<_> = targets
            .iter()
            .filter(|(spec, _, _)| spec.category == ResidueCategory::RecentActivity)
            .collect();
        assert!(
            !activity.is_empty(),
            "the compiled platform must expose its activity targets"
        );
        for (spec, selected, reason) in activity {
            assert!(*selected, "{} must be selected by default", spec.id);
            assert!(reason.is_none());
            assert!(
                !spec.requires_risk_ack,
                "routine history cleanup uses whole-plan confirmation"
            );
            assert!(!spec.trade_off.is_empty());
        }
    }

    #[test]
    fn cache_and_quick_filters_are_limited_to_disposable_user_categories() {
        use ResidueCategory::*;
        for name in ["cache", "caches", "quick"] {
            let targets = select_residue_targets(PurgeMode::Aggressive, &[], &[name.to_owned()]);
            for (spec, selected, _) in targets {
                let cache = matches!(
                    spec.category,
                    ThumbnailCache | ShaderCache | BrowserCache | AppCache | PackageCache
                );
                assert_eq!(
                    selected,
                    cache
                        || (name == "quick"
                            && matches!(spec.category, TemporaryFiles | CrashDumps))
                );
                assert!(!selected || !spec.requires_elevation);
            }
        }
    }

    #[test]
    fn test_category_filter_selects_expected_targets() {
        let ai_targets = select_residue_targets(PurgeMode::Aggressive, &[], &["ai".to_owned()]);
        for (spec, selected, _) in ai_targets {
            if spec.category == ResidueCategory::AgentResidue {
                assert!(selected);
            } else {
                assert!(!selected);
            }
        }
    }

    #[test]
    fn test_validate_residue_selectors_rejects_unknown_categories_and_targets() {
        assert!(validate_residue_selectors(&[], &["all".to_owned()]).is_ok());
        assert!(validate_residue_selectors(&[], &["browsers".to_owned()]).is_ok());
        assert!(validate_residue_selectors(&[], &["bogus".to_owned()]).is_err());
        assert!(validate_residue_selectors(&["nonexistent.target".to_owned()], &[]).is_err());
        assert!(validate_residue_selectors(&["browser.residue".to_owned()], &[]).is_ok());
    }

    #[test]
    fn control_selector_never_widens_on_a_partial_segment() {
        let targets = compiled_residue_targets();
        let Some(first) = targets.first() else {
            return;
        };
        let platform = first.id.split('.').next().unwrap_or_default().to_owned();
        let one_letter = platform[..1].to_owned();
        let partial = format!("{platform}.resid");

        for selector in [&one_letter, &partial] {
            assert!(
                validate_residue_selectors(std::slice::from_ref(selector), &[]).is_err(),
                "{selector} must not be accepted as a selector"
            );
            let selected =
                select_residue_targets(PurgeMode::Aggressive, std::slice::from_ref(selector), &[]);
            assert!(
                selected.iter().all(|(_, is_selected, _)| !is_selected),
                "{selector} must select no cleanup target"
            );
        }

        let segment = format!("{platform}.residue");
        let selected =
            select_residue_targets(PurgeMode::Aggressive, std::slice::from_ref(&segment), &[]);
        assert!(selected.iter().any(|(_, is_selected, _)| *is_selected));
        for (spec, is_selected, _) in &selected {
            assert_eq!(
                *is_selected,
                spec.id.starts_with(&format!("{segment}.")),
                "{}",
                spec.id
            );
        }

        let exact =
            select_residue_targets(PurgeMode::Aggressive, std::slice::from_ref(&first.id), &[]);
        assert_eq!(exact.iter().filter(|(_, s, _)| *s).count(), 1);
    }

    #[test]
    fn browser_cache_history_and_site_data_are_strictly_separated() {
        use ResidueCategory::*;

        // Default, quick, caches, browser, browser-cache, all, and broad "browser" /
        // "browser.residue" target selectors must NEVER select history or site data.
        let safe_invocations: &[(&[&str], &[&str])] = &[
            (&[], &[]),
            (&[], &["quick"]),
            (&[], &["cache"]),
            (&[], &["caches"]),
            (&[], &["browser"]),
            (&[], &["browsers"]),
            (&[], &["browser-cache"]),
            (&[], &["all"]),
            (&["browser"], &[]),
            (&["browser.residue"], &[]),
        ];
        for (controls, categories) in safe_invocations {
            let ctrls: Vec<String> = controls.iter().map(|s| (*s).to_owned()).collect();
            let cats: Vec<String> = categories.iter().map(|s| (*s).to_owned()).collect();
            for (spec, selected, _) in select_residue_targets(PurgeMode::Aggressive, &ctrls, &cats)
            {
                if matches!(spec.category, BrowserHistory | BrowserSiteData) {
                    assert!(
                        !selected,
                        "safe selector controls={controls:?} categories={categories:?} must never select {}",
                        spec.id
                    );
                }
            }
        }

        // Explicit browser-history selects ONLY BrowserHistory targets, with sync warnings and native handoff.
        let history =
            select_residue_targets(PurgeMode::Aggressive, &[], &["browser-history".to_owned()]);
        let selected_history: Vec<_> = history.iter().filter(|(_, s, _)| *s).collect();
        assert!(!selected_history.is_empty());
        for (spec, _, _) in &selected_history {
            assert_eq!(spec.category, BrowserHistory);
            assert_eq!(spec.risk, ResidueRisk::BrowserHistorySyncRisk);
            assert!(spec.explicit_only);
            assert!(spec.requires_risk_ack);
            assert!(spec.sync_warning.is_some());
            assert!(spec.native_handoff.is_some());
        }

        // Explicit browser-site-data / cookies / site-data selects ONLY BrowserSiteData targets.
        for alias in ["browser-site-data", "cookies", "site-data"] {
            let site_data = select_residue_targets(PurgeMode::Aggressive, &[], &[alias.to_owned()]);
            let selected_site: Vec<_> = site_data.iter().filter(|(_, s, _)| *s).collect();
            assert!(!selected_site.is_empty(), "alias {alias} selects targets");
            for (spec, _, _) in &selected_site {
                assert_eq!(spec.category, BrowserSiteData);
                assert_eq!(spec.risk, ResidueRisk::SiteDataSignOutRisk);
                assert!(spec.explicit_only);
                assert!(spec.requires_risk_ack);
                assert!(spec.sync_warning.is_some());
                assert!(spec.native_handoff.is_some());
            }
        }

        // Dotted prefixes browser.history and browser.site-data select only their class.
        let hist_prefix =
            select_residue_targets(PurgeMode::Aggressive, &["browser.history".to_owned()], &[]);
        assert!(
            hist_prefix
                .iter()
                .filter(|(_, s, _)| *s)
                .all(|(spec, _, _)| spec.category == BrowserHistory)
        );
        let site_prefix = select_residue_targets(
            PurgeMode::Aggressive,
            &["browser.site-data".to_owned()],
            &[],
        );
        assert!(
            site_prefix
                .iter()
                .filter(|(_, s, _)| *s)
                .all(|(spec, _, _)| spec.category == BrowserSiteData)
        );

        #[cfg(target_os = "macos")]
        {
            let safari_history = compiled_residue_targets()
                .into_iter()
                .find(|s| s.id == "browser.history.safari")
                .expect("safari history target on macOS");
            assert!(
                safari_history
                    .sync_warning
                    .as_deref()
                    .unwrap_or("")
                    .contains("iCloud")
            );
        }
    }
}
