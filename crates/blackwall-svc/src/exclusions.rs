//! Never-freeze exclusions: the operating system, the anti-virus, cloud sync, and BlackWall
//! itself.
//!
//! ## Why this exists
//!
//! A canary event is proof that *something* touched a decoy file; it is not proof that the
//! toucher is ransomware. Three kinds of legitimate process touch decoys every day and none
//! of them may ever be suspended:
//!
//! | who | what it does to a decoy |
//! | :--- | :--- |
//! | `MsMpEng.exe` (Defender) | opens, hashes and quarantines a file that matches a signature |
//! | `OneDrive.exe` / `FileCoAuth.exe` | reads, replaces and re-uploads synced files |
//! | `svchost.exe`, `SearchIndexer.exe`, `explorer.exe` | index, thumbnail, delete on the user's behalf |
//! | `blackwall-svc.exe` / `blackwall-tray.exe` | re-deploy a decoy after a cleanup tool removed it |
//!
//! The service already refuses to suspend its own PID and Windows images under
//! `\Windows\System32`, and the Authenticode fast path skips signed binaries. Two gaps
//! survive that combination:
//!
//! * **Catalog-signed binaries look unsigned.** `WinVerifyTrust` with `WTD_CHOICE_FILE`
//!   only checks an embedded signature; `MsMpEng.exe` and parts of the Windows platform are
//!   signed through a catalog, so the fast path sees "unsigned" and the process is freeze
//!   eligible (KH-077).
//! * **BlackWall's own tray is not a protected PID.** Only the service protects itself, so a
//!   misattributed canary write (for example the decoy self-heal below) could freeze the
//!   tray the user needs to answer the balloon.
//!
//! ## Why a name is not enough
//!
//! Excluding `svchost.exe` by name alone hands every attacker a free pass: copy yourself to
//! `%TEMP%\svchost.exe` and canary writes are ignored. So the table matches **the name and
//! the directory it is running from** — the system roots, Defender's platform folder, the
//! OneDrive install folder, or BlackWall's own install folder. `C:\Users\Public\svchost.exe`
//! is not excluded, and a unit test pins that.

use std::path::{Component, Path, PathBuf};

/// Why a process is never frozen automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// An operating-system component (`svchost.exe` under `\Windows\`).
    OperatingSystem,
    /// An anti-virus / anti-malware engine or its service.
    SecurityProduct,
    /// A cloud-sync client whose whole job is reading and replacing files.
    CloudSync,
    /// BlackWall's own service or tray.
    SelfImage,
    /// A game anti-cheat service. Suspending one in the middle of a match reads as tampering
    /// to the game (a kick, possibly a flagged account), which no decoy touch is worth.
    AntiCheat,
    /// `msiexec.exe` in the middle of *our own* upgrade.
    ///
    /// Not part of [`ExclusionTable::classify`]: this one is true only while an upgrade
    /// hand-off is in force (`blackwall_core::upgrade`), which the table cannot know. The
    /// runtime asks for it separately, so a build without an upgrade in flight behaves
    /// exactly as before.
    UpgradeInstaller,
}

impl Exclusion {
    /// Stable reason recorded in the log and in `EventVerdict::Ignored`.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::OperatingSystem => "excluded_os_image",
            Self::SecurityProduct => "excluded_security_product",
            Self::CloudSync => "excluded_cloud_sync",
            Self::SelfImage => "excluded_blackwall_image",
            Self::AntiCheat => "excluded_anti_cheat",
            Self::UpgradeInstaller => "excluded_upgrade_installer",
        }
    }
}

/// Names of operating-system components that legitimately touch files in a protected folder.
const OS_IMAGES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "explorer.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "wmiprvse.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "ctfmon.exe",
    "sihost.exe",
    "dllhost.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "backgroundtaskhost.exe",
    "textinputhost.exe",
    "systemsettings.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "usoclient.exe",
    "mousocoreworker.exe",
    "wuauclt.exe",
    "sppsvc.exe",
    "vssvc.exe",
    "compattelrunner.exe",
    "searchapp.exe",
    "searchhost.exe",
    "applicationframehost.exe",
    "prevhost.exe",
    "consent.exe",
    "werfault.exe",
    "wermgr.exe",
    "cleanmgr.exe",
    "defrag.exe",
    "dism.exe",
    "dismhost.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
];

/// Anti-virus engines and their helpers. Freezing these is worse than the ransomware: the
/// machine loses the second opinion exactly when it is needed.
const SECURITY_IMAGES: &[&str] = &[
    "msmpeng.exe",
    "mpcmdrun.exe",
    "mpsigstub.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "mpdefendercoreservice.exe",
    "avp.exe",
    "avastui.exe",
    "avgnt.exe",
    "ekrn.exe",
    "mcshield.exe",
    "bdagent.exe",
    "ccsvchst.exe",
    "sophoshealth.exe",
    "v3svc.exe",
    "asdsvc.exe",
    "aysvc.exe",
    "ayagent.exe",
];

/// Cloud-sync clients: reading, renaming and rewriting the user's files *is* their protocol.
const CLOUD_SYNC_IMAGES: &[&str] = &[
    "onedrive.exe",
    "filecoauth.exe",
    "onedrivesetup.exe",
    "dropbox.exe",
    "googledrivefs.exe",
    "backup and sync.exe",
    "icloud.exe",
    "icloudservices.exe",
    "nextcloud.exe",
    "pcloud.exe",
    "mybox.exe",
    "ndrive.exe",
    "synologydrive.exe",
    "cloud-drive-daemon.exe",
    "megasync.exe",
    "box.exe",
];

/// Riot Vanguard's user-mode half. Only this vendor is listed because only its install
/// folder is fixed and admin-writable; Nexon Game Security runs from each game's own folder
/// (and a user-writable ProgramData one), so it is left to the Authenticode fast path — its
/// modules carry a valid NEXON Korea signature (checked on a host, 2026-12-19).
const ANTI_CHEAT_IMAGES: &[&str] = &["vgc.exe", "vgtray.exe"];

/// BlackWall's own executables.
const SELF_IMAGES: &[&str] = &["blackwall-svc.exe", "blackwall-tray.exe"];

/// The lookup table.
///
/// Cheap on purpose: every canary event asks it, so it is a lowercase name comparison plus,
/// for a hit, a path-root check. Nothing here touches the disk.
#[derive(Debug, Clone, Default)]
pub struct ExclusionTable {
    /// Directory this service runs from (`current_exe().parent()`), used to recognise our own
    /// binaries even when they are a debug build outside Program Files.
    own_dir: Option<PathBuf>,
}

impl ExclusionTable {
    /// A table that recognises BlackWall's own install folder from `current_exe`.
    pub fn for_this_process() -> Self {
        let own_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        Self { own_dir }
    }

    /// A table with an explicit own directory (tests).
    pub fn with_own_dir(own_dir: impl Into<PathBuf>) -> Self {
        Self {
            own_dir: Some(own_dir.into()),
        }
    }

    /// Classifies `image`; `None` means "the process may be frozen".
    pub fn classify(&self, image: &Path) -> Option<Exclusion> {
        let translated = crate::runtime::dos_path(image);
        let normalized = normalize(&translated);
        // The file name is taken from the *normalised text*, not from `Path::file_name`:
        // this table is unit-tested on Linux, where `C:\Windows\System32\svchost.exe` is a
        // single path component and `file_name()` returns the whole string (KH-030).
        let name = normalized.rsplit('/').next()?.to_string();
        if name.is_empty() {
            return None;
        }

        if SELF_IMAGES.contains(&name.as_str()) && self.is_own_directory(&normalized) {
            return Some(Exclusion::SelfImage);
        }
        if CLOUD_SYNC_IMAGES.contains(&name.as_str()) && is_cloud_sync_root(&normalized) {
            return Some(Exclusion::CloudSync);
        }
        if ANTI_CHEAT_IMAGES.contains(&name.as_str()) && is_anti_cheat_root(&normalized) {
            return Some(Exclusion::AntiCheat);
        }
        if SECURITY_IMAGES.contains(&name.as_str()) && is_security_root(&normalized) {
            return Some(Exclusion::SecurityProduct);
        }
        if OS_IMAGES.contains(&name.as_str()) && is_system_root(&normalized) {
            return Some(Exclusion::OperatingSystem);
        }
        None
    }

    /// `true` when `image` is one of BlackWall's own binaries.
    pub fn is_self_image(&self, image: &Path) -> bool {
        matches!(self.classify(image), Some(Exclusion::SelfImage))
    }

    fn is_own_directory(&self, normalized: &str) -> bool {
        // Only the folder of the running executable is ours (the MSI install, a CI run, a
        // developer build). No folder name is: anyone can create a folder called BlackWall.
        match &self.own_dir {
            Some(dir) => {
                let dir = normalize(dir);
                let parent = normalized
                    .rsplit_once('/')
                    .map(|(parent, _)| parent)
                    .unwrap_or(normalized);
                !dir.is_empty() && parent == dir
            }
            None => false,
        }
    }
}

/// Lowercase, forward-slash copy of a path, for matching only.
fn normalize(path: &Path) -> String {
    // A verbatim prefix (`\\?\C:\…`) is a spelling of the same file, not another file
    // (KH-050). Dropping it keeps one rule for both spellings, and collapsing repeated
    // separators does the same for a path that was pasted or built by hand.
    let text = path.to_string_lossy().replace('\\', "/");
    let text = text.strip_prefix("//?/").unwrap_or(&text).to_string();
    let mut out = String::with_capacity(text.len());
    let mut previous_separator = false;
    for character in text.chars() {
        if character == '/' {
            if previous_separator {
                continue;
            }
            previous_separator = true;
        } else {
            previous_separator = false;
        }
        out.push(character);
    }
    out.to_ascii_lowercase()
}

/// `true` when `drive` (a path's first component, `c:`) is the drive Windows runs from.
///
/// Install roots count only there: the root of any other drive is usually writable by every
/// user, so anyone can make a `D:\Program Files\…` or a `D:\Windows\…`.
fn is_system_drive(drive: Option<&str>) -> bool {
    // Tests name `C:` whatever drive the machine that runs them boots from.
    #[cfg(test)]
    let system = "c:";
    #[cfg(not(test))]
    let system = {
        static DRIVE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        DRIVE
            .get_or_init(|| {
                let root = normalize(&crate::freezer::platform_system_root());
                root.split('/').next().unwrap_or_default().to_string()
            })
            .as_str()
    };
    drive == Some(system)
}

/// `true` when the path sits under a Windows installation folder.
fn is_system_root(normalized: &str) -> bool {
    // `c:/windows/...` on the system drive: the `windows` folder is the second component. A
    // user folder that merely *contains* the word (`c:/users/windows-me/explorer.exe`) is not
    // the system root, which is why the check is per component and not a substring.
    let mut parts = normalized.split('/');
    let first = parts.next();
    let second = parts.next();
    let below = if second == Some("windows") && (first == Some("") || is_system_drive(first)) {
        parts.next()
    } else if first == Some("windows") && second.is_some() {
        second
    } else {
        return false;
    };
    // The Windows temp folder is writable by every user, so a payload dropped there under a
    // system name is not a system component (the same rule as the catalog-trust check).
    !matches!(below, Some("temp" | "tmp"))
}

/// Names of the Windows Installer's front end.
///
/// `msiexec.exe` is how BlackWall installs its own new version, and the MSI stops the service
/// it is replacing. That makes the installer the one legitimate process that appears exactly
/// when BlackWall is dying — the shape of an attack — so it is handled by the upgrade hand-off
/// rather than by a permanent exclusion.
const INSTALLER_IMAGES: &[&str] = &["msiexec.exe"];

/// `true` when `image` is the Windows Installer running from a system root.
///
/// The directory check is the same anti-spoof rule as everywhere else in this table:
/// `C:\Users\Public\msiexec.exe` is not the installer.
pub fn is_installer_image(image: &Path) -> bool {
    let translated = crate::runtime::dos_path(image);
    let normalized = normalize(&translated);
    let Some(name) = normalized.rsplit('/').next() else {
        return false;
    };
    INSTALLER_IMAGES.contains(&name) && is_system_root(&normalized)
}

/// `true` when the image sits directly in `<drive>:\Program Files\Riot Vanguard`.
fn is_anti_cheat_root(normalized: &str) -> bool {
    let parts: Vec<&str> = normalized.split('/').collect();
    parts.len() == 4
        && is_system_drive(parts.first().copied())
        && parts[1] == "program files"
        && parts[2] == "riot vanguard"
}

/// `true` when the path is inside Defender's or another AV vendor's install folder.
fn is_security_root(normalized: &str) -> bool {
    // The install root is the folder directly under the drive, as for the anti-cheat rule: a
    // `Windows Defender` or `Program Files` folder a user creates elsewhere is not an install.
    let mut roots = normalized.split('/');
    let under_install_root = is_system_drive(roots.next())
        && matches!(
            roots.next(),
            Some("program files" | "program files (x86)" | "programdata")
        );
    if !under_install_root {
        return false;
    }
    if normalized.contains("/windows defender/")
        || normalized.contains("/microsoft security client/")
        || normalized.contains("/program files/windows defender")
    {
        return true;
    }
    let mut parts: Vec<&str> = normalized.split('/').collect();
    parts.pop();
    parts.iter().any(|part| {
        matches!(
            *part,
            "kaspersky"
                | "avast"
                | "avira"
                | "eset"
                | "mcafee"
                | "bitdefender"
                | "norton"
                | "symantec"
                | "sophos"
                | "ahnlab"
                | "estsoft"
        ) || part.contains("kaspersky")
            || part.contains("bitdefender")
            || part.contains("ahnlab")
            || part.contains("estsoft")
    })
}

/// `true` when the path is a cloud-sync client's install folder.
///
/// Matched per directory component: OneDrive ships as both `…\Microsoft\OneDrive\` and
/// `…\Microsoft OneDrive\`, and a substring test would miss the second.
fn is_cloud_sync_root(normalized: &str) -> bool {
    let mut parts: Vec<&str> = normalized.split('/').collect();
    // Only the install roots a standard user cannot write, directly under the system drive. A
    // client installed per user (`AppData\Local\Microsoft\OneDrive`) sits in a folder that
    // anything running as that user can fill, so there a name and a folder prove nothing.
    // Those clients are signed, and a valid signature takes them out of scoring before this
    // table is asked (`FastPathFilter`).
    if !is_system_drive(parts.first().copied())
        || !matches!(
            parts.get(1).copied(),
            Some("program files" | "program files (x86)")
        )
    {
        return false;
    }
    // The executable's own name is not a directory: `Downloads\OneDrive.exe` is a download,
    // not the sync client.
    parts.pop();
    parts.iter().any(|part| {
        // OneDrive ships as `…\Microsoft\OneDrive\` and as `…\Microsoft OneDrive\`.
        part.contains("onedrive")
            || matches!(
                *part,
                "dropbox"
                    | "icloud"
                    | "nextcloud"
                    | "pcloud"
                    | "google drive"
                    | "mybox"
                    | "naver"
                    | "synology"
                    | "synologydrive"
                    | "megasync"
                    | "box"
            )
    })
}

/// The first two components of a path, for the log (never the whole path: it is the user's).
pub fn image_label(image: &Path) -> String {
    image
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "<unknown>".to_string())
}

/// `true` when the path is absolute and has no `.`/`..` games (a cheap sanity check for the
/// tests that build Windows-shaped paths on Linux).
pub fn looks_normalized(path: &Path) -> bool {
    path.components()
        .all(|component| !matches!(component, Component::ParentDir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installer_is_recognised_only_from_a_system_root() {
        assert!(is_installer_image(Path::new(
            r"C:\Windows\System32\msiexec.exe"
        )));
        assert!(!is_installer_image(Path::new("msiexec.exe")));
        // A payload that borrows the name outside the system root is not the installer.
        assert!(!is_installer_image(Path::new(
            r"C:\Users\Public\msiexec.exe"
        )));
        assert!(!is_installer_image(Path::new(
            r"C:\Windows\System32\cmd.exe"
        )));
        assert_eq!(
            Exclusion::UpgradeInstaller.reason(),
            "excluded_upgrade_installer"
        );
    }

    fn table() -> ExclusionTable {
        ExclusionTable::with_own_dir(PathBuf::from(r"C:\Program Files\BlackWall"))
    }

    #[test]
    fn windows_system_components_are_excluded() {
        for path in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\WinSxS\amd64_foo\SearchIndexer.exe",
            r"C:\Windows\System32\wbem\WmiPrvSE.exe",
        ] {
            assert_eq!(
                table().classify(Path::new(path)),
                Some(Exclusion::OperatingSystem),
                "{path}"
            );
        }
    }

    #[test]
    fn vanguard_is_excluded_only_from_its_own_program_files_folder() {
        let table = ExclusionTable::default();
        for image in [
            r"C:\Program Files\Riot Vanguard\vgc.exe",
            r"C:\Program Files\Riot Vanguard\vgtray.exe",
        ] {
            assert_eq!(
                table.classify(Path::new(image)),
                Some(Exclusion::AntiCheat),
                "{image}"
            );
        }
        for image in [
            r"C:\Users\Public\vgc.exe",
            r"C:\Users\me\Program Files\Riot Vanguard\vgc.exe",
            r"C:\Program Files\Riot Vanguard\sub\vgc.exe",
            r"C:\Program Files\Riot Vanguard\other.exe",
        ] {
            assert_eq!(table.classify(Path::new(image)), None, "{image}");
        }
    }

    #[test]
    fn the_defender_engine_is_excluded_even_though_a_catalog_signature_hides_it() {
        let path = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24010.7-0\MsMpEng.exe";
        assert_eq!(
            table().classify(Path::new(path)),
            Some(Exclusion::SecurityProduct)
        );
        // `AmSi`-adjacent helper in the same folder.
        let helper =
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24010.7-0\MpCmdRun.exe";
        assert_eq!(
            table().classify(Path::new(helper)),
            Some(Exclusion::SecurityProduct)
        );
    }

    #[test]
    fn onedrive_is_excluded_because_replacing_files_is_its_protocol() {
        let path = r"C:\Program Files\Microsoft OneDrive\OneDrive.exe";
        assert_eq!(
            table().classify(Path::new(path)),
            Some(Exclusion::CloudSync)
        );
        // The per-user install sits in a folder its user can write, so the table says nothing
        // there: the client's signature does, and it is asked first.
        let per_user = r"C:\Users\lje\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        assert_eq!(table().classify(Path::new(per_user)), None);
        let helper = r"C:\Program Files\Microsoft OneDrive\FileCoAuth.exe";
        assert_eq!(
            table().classify(Path::new(helper)),
            Some(Exclusion::CloudSync)
        );
    }

    #[test]
    fn blackwalls_own_binaries_are_never_frozen() {
        assert_eq!(
            table().classify(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
            Some(Exclusion::SelfImage)
        );
        assert_eq!(
            table().classify(Path::new(r"C:\Program Files\BlackWall\blackwall-tray.exe")),
            Some(Exclusion::SelfImage)
        );
        // A debug build inside the repository is ours too: it is the running executable's
        // folder, not a folder that happens to be called BlackWall.
        let debug = r"D:\dev\BlackWall\target\debug\blackwall-svc.exe";
        let debug_table = ExclusionTable::with_own_dir(r"D:\dev\BlackWall\target\debug");
        assert_eq!(
            debug_table.classify(Path::new(debug)),
            Some(Exclusion::SelfImage)
        );
    }

    #[test]
    fn a_blackwall_folder_elsewhere_is_not_blackwalls_own() {
        for path in [
            r"C:\Users\Public\BlackWall\blackwall-svc.exe",
            r"D:\dev\BlackWall\target\debug\blackwall-svc.exe",
            r"D:\ProgramData\BlackWall\Quarantine\watchdogs\blackwall-svc.exe",
            r"C:\ProgramData\BlackWall\Quarantine\watchdogs\blackwall-svc.exe",
        ] {
            assert_eq!(table().classify(Path::new(path)), None, "{path}");
        }
        // The install folder itself still is.
        for path in [
            r"C:\Program Files\BlackWall\blackwall-svc.exe",
            r"C:\Program Files\BlackWall\blackwall-tray.exe",
        ] {
            assert_eq!(
                table().classify(Path::new(path)),
                Some(Exclusion::SelfImage),
                "{path}"
            );
        }
    }

    #[test]
    fn the_windows_temp_folder_is_not_a_system_root() {
        for path in [
            r"C:\Windows\Temp\svchost.exe",
            r"C:\Windows\tmp\explorer.exe",
            r"C:\Windows\Temp\System32\svchost.exe",
        ] {
            assert_eq!(table().classify(Path::new(path)), None, "{path}");
        }
        assert!(!is_installer_image(Path::new(
            r"C:\Windows\Temp\msiexec.exe"
        )));
    }

    #[test]
    fn a_copy_of_a_system_name_outside_the_system_folders_is_still_freeze_eligible() {
        // The evasion this table exists not to hand out: a payload dressed as svchost.
        for path in [
            r"C:\Users\Public\svchost.exe",
            r"C:\Users\lje\AppData\Local\Temp\MsMpEng.exe",
            r"C:\Users\lje\Downloads\OneDrive.exe",
            r"C:\Program Files\BlackWallish\blackwall-svc.exe",
        ] {
            assert_eq!(table().classify(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn an_empty_or_foreign_path_is_not_excluded() {
        assert_eq!(table().classify(Path::new("")), None);
        assert_eq!(table().classify(Path::new("/usr/bin/bash")), None);
        assert_eq!(table().classify(Path::new("sim.exe")), None);
    }

    #[test]
    fn reasons_are_stable_for_the_log() {
        assert_eq!(Exclusion::OperatingSystem.reason(), "excluded_os_image");
        assert_eq!(
            Exclusion::SecurityProduct.reason(),
            "excluded_security_product"
        );
        assert_eq!(Exclusion::CloudSync.reason(), "excluded_cloud_sync");
        assert_eq!(Exclusion::SelfImage.reason(), "excluded_blackwall_image");
    }

    #[test]
    fn a_verbatim_path_is_the_same_file() {
        let verbatim = r"\\?\C:\Windows\System32\svchost.exe";
        assert_eq!(
            table().classify(Path::new(verbatim)),
            Some(Exclusion::OperatingSystem)
        );
    }

    #[test]
    fn the_default_table_uses_this_process_as_the_own_directory() {
        let table = ExclusionTable::for_this_process();
        assert!(table.own_dir.is_some() || cfg!(not(windows)));
    }

    #[test]
    fn extra_os_third_party_av_and_korean_cloud_sync_exclusions_respect_install_roots() {
        let table = table();
        for path in [
            r"C:\Windows\System32\smartscreen.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
            r"C:\Windows\System32\prevhost.exe",
        ] {
            assert_eq!(
                table.classify(Path::new(path)),
                Some(Exclusion::OperatingSystem),
                "{path}"
            );
        }
        for path in [
            r"C:\Program Files\ESET\ESET Security\ekrn.exe",
            r"C:\Program Files\AhnLab\V3Lite\V3Svc.exe",
            r"C:\Program Files (x86)\ESTsoft\ALYac\AYAgent.exe",
            r"C:\Program Files (x86)\Kaspersky Lab\Kaspersky 21.18\avp.exe",
        ] {
            assert_eq!(
                table.classify(Path::new(path)),
                Some(Exclusion::SecurityProduct),
                "{path}"
            );
        }
        for path in [
            r"C:\Program Files\Naver\MYBOX\MyBox.exe",
            r"C:\Program Files (x86)\Dropbox\Client\Dropbox.exe",
            r"C:\Program Files\Box\Box\Box.exe",
            r"C:\Program Files\Synology\SynologyDrive\SynologyDrive.exe",
        ] {
            assert_eq!(
                table.classify(Path::new(path)),
                Some(Exclusion::CloudSync),
                "{path}"
            );
        }
        for spoofed in [
            r"C:\Users\Public\ekrn.exe",
            // Folders a standard user can make: the per-user install roots, a `Program Files`
            // that is not the one under the system drive, another drive's root.
            r"C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            r"C:\Users\me\AppData\Roaming\Dropbox\bin\Dropbox.exe",
            r"C:\ProgramData\x\Program Files\OneDrive\OneDrive.exe",
            r"D:\Program Files\Microsoft OneDrive\OneDrive.exe",
            r"D:\Program Files\Windows Defender\MsMpEng.exe",
            r"D:\Windows\explorer.exe",
            r"C:\Users\me\Downloads\mybox.exe",
            r"C:\Users\me\Downloads\box\payload.exe",
            r"C:\Users\me\AppData\Local\Temp\onedrive\enc.exe",
            r"C:\Users\Public\dropbox\drop.exe",
            r"C:\Temp\naver\mybox.exe",
            r"C:\Temp\V3Svc.exe",
            r"C:\Temp\smartscreen.exe",
        ] {
            assert_eq!(table.classify(Path::new(spoofed)), None, "{spoofed}");
        }
    }

    #[test]
    fn a_security_product_folder_outside_the_install_roots_is_not_excluded() {
        for spoofed in [
            r"C:\Users\Public\Windows Defender\MsMpEng.exe",
            r"C:\Users\me\Downloads\Program Files\Avast\AvastUI.exe",
        ] {
            assert_eq!(table().classify(Path::new(spoofed)), None, "{spoofed}");
        }
        let platform = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe";
        assert_eq!(
            table().classify(Path::new(platform)),
            Some(Exclusion::SecurityProduct)
        );
    }
}
