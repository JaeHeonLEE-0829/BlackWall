//! The installed layout and its ACL, and the tests that keep `installer/BlackWall.wxs` honest.
//!
//! Windows draws the privilege boundary of this product with a folder. `%ProgramData%\BlackWall`
//! holds the decisions that make protection what it is — the allowlist (which programs may
//! never be frozen), the rule bundles, the threat-intelligence database, the quarantine with
//! its memory dumps — so it must be writable by `SYSTEM` and `Administrators` **only**. The
//! tray, an ordinary unelevated process in the user's session, still has to *read* two things
//! there (`incident.json` and `key_candidates.json`, for the recovery wizard) and therefore
//! gets read access and nothing else.
//!
//! That contract has two halves that live in different languages:
//!
//! * the WiX source declares the ACL (`util:PermissionEx` on each data folder), and
//! * `crates/blackwall-tray/src/paths.rs` keeps every path the tray *creates* under
//!   `%LOCALAPPDATA%`.
//!
//! Neither half can be exercised by `cargo test` on a machine without Windows, and the half
//! that matters most — "can a standard user tamper with the allowlist?" — fails silently: the
//! install succeeds, the service starts, and protection is quietly editable by the user. So the
//! source of the installer is read here as text and asserted against [`DATA_ACL`], which is the
//! same statement written down twice on purpose. The Windows smoke test additionally reads the
//! `MsiLockPermissionsEx` table out of the built MSI (`scripts/ci-smoke-windows.ps1`), so the
//! compiled package is checked as well as its source.
//!
//! As of issue #8 those two halves turned out **not** to be enough: the VM measured the DACL of
//! every data folder after an install and found the explicit entries in place *beside* the ones
//! inherited from `C:\ProgramData` — `(A;CIID;DCLCRPCR;;;BU)` (create files and folders for
//! `Users`) and `(A;OICIIOID;GA;;;CO)` (whatever the creator writes is theirs) — because
//! `util:PermissionEx` replaces the entries without *protecting* the DACL, so the parent's
//! inheritable ACEs keep arriving. A standard user could create files in the data root.
//!
//! So the ACL is now **applied by this module** ([`harden_data_folders`]) instead of only being
//! described: the installer runs `blackwall-svc --harden-data-acl` as a deferred custom action
//! and a service start re-applies it (old installs, a pre-created folder, a DACL someone edited).
//! One implementation, in Rust, with the SDDL in [`DATA_FOLDER_SDDL`] — `D:PAI` is the part the
//! installer alone could not express. The Windows CI runner is a real Windows file system, so the
//! `#[cfg(all(test, windows))]` tests below create a folder that inherits a `Users`-writes entry,
//! harden it, and read the DACL back: the `ACCESS_DENIED` a standard user meets is measured on the
//! same mechanism the installer uses, not inferred from a text search.

/// Folder the MSI creates under `%ProgramData%` (and the tray's sibling under `%LOCALAPPDATA%`).
pub const DATA_DIR_NAME: &str = "BlackWall";

/// Every data folder the package owns, by WiX component id.
///
/// The root holds `allowlist.json`, `config.json` and `intel.db`; the five sub-folders hold the
/// quarantine, the intelligence store, the protected originals, the update staging area and the
/// active rule bundles. The order is the order they appear in the installer, which the test
/// relies on to report a missing folder by name.
pub const DATA_FOLDER_COMPONENTS: [(&str, &str); 6] = [
    ("DataRootComponent", "ProgramDataBlackWall"),
    ("QuarantineComponent", "QuarantineFolder"),
    ("IntelComponent", "IntelFolder"),
    ("ProtectedComponent", "ProtectedFolder"),
    ("StagingComponent", "StagingFolder"),
    ("RulesComponent", "RulesFolder"),
];

/// One account's rights on the data folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclGrant {
    /// Account name as written in the WiX source.
    pub account: &'static str,
    /// `true` = full control, `false` = read + execute only.
    pub full: bool,
}

/// The ACL every data folder must carry: two owners, one reader.
pub const DATA_ACL: [AclGrant; 3] = [
    AclGrant {
        account: "SYSTEM",
        full: true,
    },
    AclGrant {
        account: "Administrators",
        full: true,
    },
    AclGrant {
        account: "Users",
        full: false,
    },
];

/// Attribute names that would grant a standard user the ability to change what protection does.
///
/// `Append` is in the list because it allows writing *inside* an existing file (the allowlist is
/// a file), and `TakeOwnership` because taking ownership is how a write-protected file becomes
/// writable. `Traverse`/`Read*`/`Synchronize`/`Execute` are absent: those are the rights the
/// reader is supposed to have.
pub const WRITE_RIGHTS: [&str; 11] = [
    "Append",
    "ChangePermission",
    "CreateChild",
    "CreateFile",
    "CreateLink",
    "CreateSubkeys",
    "Delete",
    "DeleteChild",
    "GenericAll",
    "GenericWrite",
    "TakeOwnership",
];

/// Right names the reader (`Users`) must have to open the quarantine's JSON artifacts.
pub const READ_RIGHTS: [&str; 2] = ["Read", "Traverse"];

/// The five sub-folders below the data root, in the order the installer creates them.
///
/// The root itself is part of the same policy: it holds `allowlist.json`, `config.json` and the
/// crash/IPC state files, which decide what protection does.
pub const DATA_SUBFOLDERS: [&str; 5] = ["Quarantine", "Intel", "Protected", "Staging", "Rules"];

/// The security descriptor every data folder must end up with (issue #8).
///
/// ```text
/// O:SY                                     owner: NT AUTHORITY\SYSTEM
/// G:SY                                     group: NT AUTHORITY\SYSTEM
/// D:PAI                                    DACL, AUTO-INHERITED, **PROTECTED**
///   (A;OICI;FA;;;SY)                       SYSTEM              full control
///   (A;OICI;FA;;;BA)                       BUILTIN\Administrators full control
///   (A;OICI;0x1200a9;;;BU)                 BUILTIN\Users        read + execute only
/// ```
///
/// `P` is the whole point: without it the DACL still receives the parent's inheritable ACEs, and
/// `C:\ProgramData` grants `Users` create-files/create-folders plus creator-owner full control on
/// what they create. `0x1200a9` is the access mask `util:PermissionEx` produces for
/// `Read="yes" Traverse="yes" …` (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE), written as a number so
/// the SDDL is one string a reviewer can compare against the installed DACL the VM printed in
/// issue #8.
///
/// The owner is part of the policy for a reason the VM's comment raised: an object's owner can
/// always rewrite its DACL, so a `C:\ProgramData\BlackWall` that a standard user pre-created would
/// stay theirs no matter what entries the package adds. Applying this descriptor takes ownership
/// back to `SYSTEM`.
pub const DATA_FOLDER_SDDL: &str =
    "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Rights that let a standard user change what BlackWall protects, as an access mask.
///
/// FILE_WRITE_DATA(0x2) | FILE_APPEND_DATA(0x4) | FILE_WRITE_EA(0x10) | FILE_WRITE_ATTRIBUTES(0x100)
/// | DELETE(0x10000) | WRITE_DAC(0x40000) | WRITE_OWNER(0x80000) | GENERIC_WRITE(0x40000000) |
/// GENERIC_ALL(0x10000000). The same mask `scripts/vm-test/run-e2e.ps1` and the MSI ACL check use.
pub const WRITE_MASK: u32 = 0x1000_0000
    | 0x4000_0000
    | 0x0008_0000
    | 0x0004_0000
    | 0x0001_0000
    | 0x0000_0100
    | 0x0000_0010
    | 0x0000_0004
    | 0x0000_0002;

/// `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`: the two accounts allowed to own a data folder.
pub const TRUSTED_OWNER_SIDS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Accounts that must never hold a write right on a data folder (`0x1200a9` is read + execute).
///
/// `S-1-3-0` is CREATOR OWNER: the inherited `(A;OICIIOID;GA;;;CO)` the VM found is what gives a
/// standard user full control of a file they managed to create there.
pub const UNTRUSTED_WRITER_SIDS: [&str; 3] = ["S-1-5-32-545", "S-1-1-0", "S-1-3-0"];

/// One access-control entry, read back from a real DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntry {
    /// SID in its string form (`S-1-5-18`), so the report is language-independent.
    pub sid: String,
    /// `ACCESS_MASK` of the entry.
    pub mask: u32,
    /// `INHERITED_ACE`: the entry came from the parent, which is what must stop happening.
    pub inherited: bool,
    /// `true` for a deny entry (none are authored; a deny would be reported, not ignored).
    pub deny: bool,
    /// `ACE_HEADER::AceFlags` bits `CONTAINER_INHERIT_ACE` / `OBJECT_INHERIT_ACE`.
    pub container_inherit: bool,
    pub object_inherit: bool,
}

impl AclEntry {
    /// `S-1-5-32-545 0x1200a9 inherited=no (OI)(CI)` — one line per entry, log/CLI shaped.
    pub fn describe(&self) -> String {
        let kind = if self.deny { "deny" } else { "allow" };
        format!(
            "{kind} {} 0x{:08x} inherited={} inherit={}{}",
            self.sid,
            self.mask,
            if self.inherited { "yes" } else { "no" },
            if self.container_inherit { "CI" } else { "--" },
            if self.object_inherit { "OI" } else { "--" },
        )
    }
}

/// What the file system says about one data folder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataAcl {
    /// `AreAccessRulesProtected`: the DACL no longer inherits from its parent.
    pub protected: bool,
    /// Owner SID (empty when it could not be read).
    pub owner: String,
    /// Every entry of the DACL, in file order.
    pub entries: Vec<AclEntry>,
}

impl DataAcl {
    /// One line a log, the installer or the E2E report can quote as it stands.
    pub fn describe(&self) -> String {
        let users = self
            .entries
            .iter()
            .find(|entry| entry.sid == "S-1-5-32-545");
        let users_mask = users.map(|entry| entry.mask).unwrap_or(0);
        format!(
            "protected={} owner={} entries={} inherited={} users=0x{:08x}",
            if self.protected { "yes" } else { "no" },
            if self.owner.is_empty() {
                "unknown"
            } else {
                self.owner.as_str()
            },
            self.entries.len(),
            self.entries.iter().filter(|entry| entry.inherited).count(),
            users_mask,
        )
    }

    /// Everything about this DACL that lets a standard user change what protection does.
    ///
    /// Empty means the folder carries what the product promises. The strings are the diagnosis,
    /// not a boolean: an inherited `Users` create right and an owner that is not SYSTEM are
    /// different repairs, and the next VM run should not have to guess which one it hit.
    pub fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for entry in &self.entries {
            if entry.deny {
                continue;
            }
            if entry.inherited {
                problems.push(format!("inherited entry survived: {}", entry.describe()));
            }
            if UNTRUSTED_WRITER_SIDS.contains(&entry.sid.as_str()) && (entry.mask & WRITE_MASK) != 0
            {
                problems.push(format!(
                    "a standard user can write here: {}",
                    entry.describe()
                ));
            }
        }
        let users_read = self
            .entries
            .iter()
            .any(|entry| entry.sid == "S-1-5-32-545" && (entry.mask & 0x0012_00a9) != 0);
        if !users_read {
            problems.push(
                "BUILTIN\\Users lost read access: the unelevated tray and the doctor could not \
                 read incident.json"
                    .to_string(),
            );
        }
        let system_full = self
            .entries
            .iter()
            .any(|entry| entry.sid == "S-1-5-18" && (entry.mask & 0x001f_01ff) == 0x001f_01ff);
        if !system_full {
            problems.push("SYSTEM lost full control of its own data folder".to_string());
        }
        if !self.owner.is_empty() && !TRUSTED_OWNER_SIDS.contains(&self.owner.as_str()) {
            problems.push(format!(
                "the owner ({}) can rewrite this DACL; it must be SYSTEM or Administrators",
                self.owner
            ));
        }
        problems
    }

    /// True when [`Self::violations`] is empty (and the DACL is protected).
    pub fn is_hardened(&self) -> bool {
        self.protected && self.violations().is_empty()
    }
}

/// What happened to one folder: the DACL read back after applying, or why it could not be.
#[derive(Debug, Clone)]
pub struct FolderAclOutcome {
    pub path: std::path::PathBuf,
    pub acl: Option<DataAcl>,
    pub error: Option<String>,
}

impl FolderAclOutcome {
    /// `protected=yes owner=S-1-5-18 …` or the error, for a log line.
    pub fn detail(&self) -> String {
        match (&self.acl, &self.error) {
            (_, Some(error)) => format!("failed: {error}"),
            (Some(acl), None) => acl.describe(),
            (None, None) => "no answer".to_string(),
        }
    }

    /// True when the folder now carries [`DATA_FOLDER_SDDL`].
    pub fn is_hardened(&self) -> bool {
        self.acl.as_ref().is_some_and(DataAcl::is_hardened)
    }
}

/// Applies [`DATA_FOLDER_SDDL`] to `root` and its five data sub-folders (issue #8).
///
/// Missing folders are created first: the installer's custom action runs after `CreateFolders`, but
/// the service's own start-up call has to work on a data folder that an older install left behind
/// (or that a user pre-created, which is the case the VM asked about).
///
/// Windows propagates the changed inheritable entries to the existing children, so a quarantine
/// folder that already holds incidents loses the inherited `Users`/CREATOR OWNER entries as well;
/// the tests below measure that rather than assume it.
///
/// On a non-Windows build the folders are created and the ACL is reported as unsupported: this is
/// the layout half, which is still what `--console` runs need, and the Windows half is what CI's
/// Windows job exercises.
pub fn harden_data_folders(root: &std::path::Path) -> Vec<FolderAclOutcome> {
    let mut paths = Vec::with_capacity(DATA_SUBFOLDERS.len() + 1);
    paths.push(root.to_path_buf());
    for name in DATA_SUBFOLDERS {
        paths.push(root.join(name));
    }

    let mut outcomes = Vec::with_capacity(paths.len());
    for path in paths {
        if let Err(error) = std::fs::create_dir_all(&path) {
            outcomes.push(FolderAclOutcome {
                path,
                acl: None,
                error: Some(format!("cannot create the folder: {error}")),
            });
            continue;
        }
        outcomes.push(harden_data_folder(&path));
    }
    outcomes
}

/// Applies [`DATA_FOLDER_SDDL`] to one folder and reads the DACL back.
pub fn harden_data_folder(path: &std::path::Path) -> FolderAclOutcome {
    let applied = imp::apply(path);
    match applied {
        Ok(()) => match read_data_folder_acl(path) {
            Ok(acl) => FolderAclOutcome {
                path: path.to_path_buf(),
                acl: Some(acl),
                error: None,
            },
            Err(error) => FolderAclOutcome {
                path: path.to_path_buf(),
                acl: None,
                error: Some(error),
            },
        },
        Err(error) => FolderAclOutcome {
            path: path.to_path_buf(),
            acl: None,
            error: Some(error),
        },
    }
}

/// Reads one folder's DACL: protection flag, owner and every entry.
pub fn read_data_folder_acl(path: &std::path::Path) -> Result<DataAcl, String> {
    imp::read(path)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, BOOL, ERROR_SUCCESS, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACCESS_ALLOWED_ACE, ACL,
        ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERITED_ACE,
        LUID_AND_ATTRIBUTES, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::Security::{AdjustTokenPrivileges, LookupPrivilegeValueW};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{AclEntry, DataAcl, DATA_FOLDER_SDDL};

    /// SDDL revision 1: the only revision Windows accepts for a string descriptor.
    const SDDL_REVISION_1: u32 = 1;
    /// `ACCESS_ALLOWED_ACE_TYPE` / `ACCESS_DENIED_ACE_TYPE` from `winnt.h`.
    ///
    /// Written out instead of imported: the constants live in the `Win32_System_SystemServices`
    /// feature, which this crate does not enable and one ACE type constant does not justify.
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    /// A security descriptor allocated by the SDDL converter or by `GetNamedSecurityInfoW` and
    /// released exactly once, on drop.
    struct OwnedDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for OwnedDescriptor {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let pointer = self.0;
                // SAFETY: both producers allocate with LocalAlloc, and this is the only free.
                unsafe {
                    let _ = LocalFree(HLOCAL(pointer.0));
                }
            }
        }
    }

    fn wide(path: &Path) -> Result<Vec<u16>, String> {
        use std::os::windows::ffi::OsStrExt;
        let text: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if text.len() <= 1 {
            return Err("the path is empty".to_string());
        }
        Ok(text)
    }

    fn error_text(code: windows::Win32::Foundation::WIN32_ERROR) -> String {
        format!("Win32 error {}", code.0)
    }

    /// Enables `SeRestorePrivilege` and `SeTakeOwnershipPrivilege`.
    ///
    /// Setting an object's owner to *another* account needs one of them, and an elevated token
    /// holds both **disabled** by default — a Windows CI runner that is perfectly able to take
    /// ownership would otherwise be answered 1314 (`ERROR_PRIVILEGE_NOT_HELD`). A service running
    /// as SYSTEM already has them; a failure here is not fatal (the DACL is applied regardless).
    fn enable_take_ownership() {
        // SAFETY: the token handle is closed below; every value the calls point at is a local that
        // outlives its single call.
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
            .is_err()
            {
                return;
            }
            for name in ["SeRestorePrivilege", "SeTakeOwnershipPrivilege"] {
                let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let mut luid = Default::default();
                if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide_name.as_ptr()), &mut luid)
                    .is_err()
                {
                    continue;
                }
                let privileges = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                let _ = AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None);
            }
            let _ = CloseHandle(token);
        }
    }

    pub fn apply(path: &Path) -> Result<(), String> {
        apply_sddl(path, DATA_FOLDER_SDDL)
    }

    /// Applies one SDDL to one object. `pub(super)` so the tests can build the *loose* folder the
    /// VM measured (an inherited `Users` create right) and then prove that hardening removes it.
    pub(super) fn apply_sddl(path: &Path, sddl: &str) -> Result<(), String> {
        let name = wide(path)?;
        let sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: both strings are NUL-terminated; the descriptor is released by the guard.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .map_err(|error| format!("the data folder SDDL was rejected: {error}"))?;
        }
        let descriptor = OwnedDescriptor(descriptor);

        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        // SAFETY: the descriptor is alive for the whole function.
        unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
                .map_err(|error| format!("the SDDL carries no DACL: {error}"))?;
        }
        if !present.as_bool() || dacl.is_null() {
            return Err("the SDDL carries no DACL".to_string());
        }

        // 1. The DACL, **protected**. This is the step `util:PermissionEx` does not take, and the
        //    reason a standard user could still create files in `%ProgramData%\BlackWall` (issue
        //    #8): without `PROTECTED_DACL_SECURITY_INFORMATION` the parent's inheritable ACEs keep
        //    arriving next to the explicit ones.
        let dacl_result = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(name.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                Some(dacl),
                None,
            )
        };
        if dacl_result != ERROR_SUCCESS {
            return Err(format!(
                "the DACL could not be protected: {}",
                error_text(dacl_result)
            ));
        }

        // 2. The owner, in its own call so a machine that denies taking ownership still ends up
        //    with a closed DACL; the report then names the owner as the remaining problem.
        let mut owner = PSID::default();
        let mut owner_defaulted = BOOL::default();
        // SAFETY: same descriptor lifetime.
        let has_owner = unsafe {
            GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut owner_defaulted).is_ok()
                && !owner.is_invalid()
        };
        if has_owner {
            enable_take_ownership();
            let owner_result = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(name.as_ptr()),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    owner,
                    PSID::default(),
                    None,
                    None,
                )
            };
            if owner_result != ERROR_SUCCESS {
                return Err(format!(
                    "the DACL is protected but the owner could not be set: {}",
                    error_text(owner_result)
                ));
            }
        }
        Ok(())
    }

    /// `S-1-5-18` for a SID pointer, or an empty string when it cannot be converted.
    fn sid_string(sid: PSID) -> String {
        if sid.is_invalid() {
            return String::new();
        }
        let mut text = PWSTR::null();
        // SAFETY: `sid` points into a descriptor that is alive in the caller; the string is freed
        // with LocalFree below.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut text).is_err() || text.is_null() {
                return String::new();
            }
            let mut len = 0usize;
            while *text.0.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(text.0, len);
            let value = String::from_utf16_lossy(slice);
            let _ = LocalFree(HLOCAL(text.0 as *mut c_void));
            value
        }
    }

    pub fn read(path: &Path) -> Result<DataAcl, String> {
        let name = wide(path)?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner = PSID::default();
        // SAFETY: the descriptor is filled by the API and released by the guard; the DACL and
        // owner pointers point into it and are only used while it is alive.
        let result = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(name.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                &mut descriptor,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(format!(
                "the DACL could not be read: {}",
                error_text(result)
            ));
        }
        let descriptor = OwnedDescriptor(descriptor);

        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: the descriptor is alive for the whole function.
        let protected = unsafe {
            GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision).is_ok()
                && (control & SE_DACL_PROTECTED.0) != 0
        };

        let mut entries = Vec::new();
        if !dacl.is_null() {
            let mut info = ACL_SIZE_INFORMATION::default();
            // SAFETY: `dacl` points into the descriptor.
            let sized = unsafe {
                GetAclInformation(
                    dacl,
                    &mut info as *mut _ as *mut c_void,
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
                .is_ok()
            };
            if sized {
                for index in 0..info.AceCount {
                    let mut ace: *mut c_void = std::ptr::null_mut();
                    // SAFETY: index is below AceCount; the pointer points into `dacl`.
                    if unsafe { GetAce(dacl, index, &mut ace) }.is_err() || ace.is_null() {
                        continue;
                    }
                    // SAFETY: every ACE starts with `ACE_HEADER`; allowed and denied ACEs share
                    // the (Header, Mask, SidStart) layout, and other types are skipped.
                    let parsed = unsafe {
                        let header = *(ace as *const windows::Win32::Security::ACE_HEADER);
                        match header.AceType {
                            t if t == ACCESS_ALLOWED_ACE_TYPE || t == ACCESS_DENIED_ACE_TYPE => {
                                let body = &*(ace as *const ACCESS_ALLOWED_ACE);
                                let sid = PSID(std::ptr::addr_of!(body.SidStart) as *mut c_void);
                                Some((t, header.AceFlags, body.Mask, sid))
                            }
                            _ => None,
                        }
                    };
                    let Some((ace_type, flags, mask, sid)) = parsed else {
                        continue;
                    };
                    entries.push(AclEntry {
                        sid: sid_string(sid),
                        mask,
                        inherited: (flags & INHERITED_ACE.0 as u8) != 0,
                        deny: ace_type == ACCESS_DENIED_ACE_TYPE,
                        container_inherit: (flags & CONTAINER_INHERIT_ACE.0 as u8) != 0,
                        object_inherit: (flags & OBJECT_INHERIT_ACE.0 as u8) != 0,
                    });
                }
            }
        }
        Ok(DataAcl {
            protected,
            owner: sid_string(owner),
            entries,
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::DataAcl;

    pub fn apply(_path: &Path) -> Result<(), String> {
        Err(
            "the data folder ACL is a Windows security descriptor; nothing was applied on this \
             build"
                .to_string(),
        )
    }

    pub fn read(_path: &Path) -> Result<DataAcl, String> {
        Err("the data folder ACL can only be read on Windows".to_string())
    }
}

/// WiX component that owns the Start-menu entry (hardening wave 14).
pub const START_MENU_COMPONENT: &str = "StartMenuShortcut";
/// Directory the entry lives in (`ProgramMenuFolder` → `BlackWall`).
pub const START_MENU_DIRECTORY: &str = "ProgramMenuBlackWall";
/// What the entry must point at: the tray, never the service.
pub const START_MENU_TARGET: &str = "[INSTALLFOLDER]blackwall-tray.exe";

#[cfg(test)]
mod tests {
    use super::*;

    /// The WiX source, with the comment blocks removed.
    ///
    /// Comments are stripped first and for the same reason the smoke test strips them: this
    /// file documents the rules it follows, so a comment that mentions `Users` or
    /// `util:PermissionEx` would otherwise be read as an authored element.
    fn wxs_code() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("installer")
            .join("BlackWall.wxs");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        strip_xml_comments(&text)
    }

    fn strip_xml_comments(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find("<!--") {
            out.push_str(&rest[..start]);
            match rest[start + 4..].find("-->") {
                Some(end) => rest = &rest[start + 4 + end + 3..],
                None => return out, // unterminated comment: nothing after it is code either
            }
        }
        out.push_str(rest);
        out
    }

    /// The `<Component …>…</Component>` block whose `Id` is `id`.
    fn component<'a>(code: &'a str, id: &str) -> &'a str {
        let marker = format!("Id=\"{id}\"");
        let start = code
            .find(&marker)
            .unwrap_or_else(|| panic!("the installer no longer declares {id}"));
        let end = code[start..]
            .find("</Component>")
            .unwrap_or_else(|| panic!("{id} has no closing tag"));
        &code[start..start + end]
    }

    /// `(attribute, value)` pairs of every `util:PermissionEx` element in `block`.
    fn permission_entries(block: &str) -> Vec<Vec<(String, String)>> {
        let mut entries = Vec::new();
        let mut rest = block;
        while let Some(start) = rest.find("<util:PermissionEx") {
            let end = rest[start..]
                .find("/>")
                .unwrap_or_else(|| panic!("unterminated PermissionEx: {rest}"));
            let tag = &rest[start + "<util:PermissionEx".len()..start + end];
            let mut attributes = Vec::new();
            let mut cursor = 0usize;
            while let Some(equals) = tag[cursor..].find('=') {
                let equals = cursor + equals;
                let name_start = tag[..equals]
                    .rfind(char::is_whitespace)
                    .map(|index| index + 1)
                    .unwrap_or(0);
                let name = tag[name_start..equals].trim().to_string();
                let value_start = tag[equals..]
                    .find('"')
                    .map(|index| equals + index + 1)
                    .unwrap_or(equals);
                let value_end = tag[value_start..]
                    .find('"')
                    .map(|index| value_start + index)
                    .unwrap_or(tag.len());
                attributes.push((name, tag[value_start..value_end].to_string()));
                cursor = value_end + 1;
            }
            entries.push(attributes);
            rest = &rest[start + end + 2..];
        }
        entries
    }

    fn attribute<'a>(entry: &'a [(String, String)], name: &str) -> Option<&'a str> {
        entry
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn every_data_folder_carries_the_documented_acl() {
        let code = wxs_code();
        for (component_id, _) in DATA_FOLDER_COMPONENTS {
            let block = component(&code, component_id);
            assert!(
                block.contains("<CreateFolder"),
                "{component_id} no longer creates its folder"
            );
            let entries = permission_entries(block);
            assert_eq!(
                entries.len(),
                DATA_ACL.len(),
                "{component_id} carries {} PermissionEx entries, expected {}",
                entries.len(),
                DATA_ACL.len()
            );
            for grant in DATA_ACL {
                let entry = entries
                    .iter()
                    .find(|entry| attribute(entry, "User") == Some(grant.account))
                    .unwrap_or_else(|| {
                        panic!(
                            "{component_id} has no ACL entry for {} — every folder carries its \
                             own copy, not an inherited one",
                            grant.account
                        )
                    });
                assert_eq!(
                    attribute(entry, "Inheritable").or(Some("yes")),
                    Some("yes"),
                    "{component_id}: {}'s rights must be inheritable, or the incident folders \
                     the service creates later are unprotected",
                    grant.account
                );
                if grant.full {
                    assert_eq!(
                        attribute(entry, "GenericAll"),
                        Some("yes"),
                        "{component_id}: {} needs full control",
                        grant.account
                    );
                } else {
                    for right in READ_RIGHTS {
                        assert_eq!(
                            attribute(entry, right),
                            Some("yes"),
                            "{component_id}: {} must keep {right} (the tray reads the \
                             quarantine's JSON artifacts)",
                            grant.account
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_standard_user_never_gets_a_write_right_on_the_data_folders() {
        // The whole point of the boundary: `Users` has to read, and must not be able to change
        // what BlackWall protects (or refuses to protect).
        let code = wxs_code();
        for (component_id, _) in DATA_FOLDER_COMPONENTS {
            for entry in permission_entries(component(&code, component_id)) {
                if attribute(&entry, "User") != Some("Users") {
                    continue;
                }
                for right in WRITE_RIGHTS {
                    assert!(
                        attribute(&entry, right).is_none_or(|value| value != "yes"),
                        "{component_id}: Users is granted {right} — a standard user could \
                         tamper with the allowlist, the rules or the intelligence database"
                    );
                }
            }
        }
    }

    #[test]
    fn the_start_menu_entry_launches_the_tray_and_is_removed_on_uninstall() {
        // Hardening wave 14. After an upgrade the tray is closed by the package and does not
        // come back until the next logon (an elevated MSI cannot start an unelevated Session 1
        // process), so the user needs a visible way to bring the icon back *now*. The entry
        // must start the tray with the user's own token — pointing it at the service would
        // start a second console process, and an advertised shortcut would launch the
        // installer's repair logic instead of the tray.
        let code = wxs_code();
        let block = component(&code, START_MENU_COMPONENT);

        let shortcut_start = block
            .find("<Shortcut")
            .unwrap_or_else(|| panic!("{START_MENU_COMPONENT} no longer declares a Shortcut"));
        let shortcut_end = block[shortcut_start..]
            .find("/>")
            .unwrap_or_else(|| panic!("unterminated Shortcut: {block}"));
        let shortcut = &block[shortcut_start..shortcut_start + shortcut_end];

        assert!(
            shortcut.contains(&format!("Target=\"{START_MENU_TARGET}\"")),
            "the Start-menu entry must target the tray: {shortcut}"
        );
        assert!(
            shortcut.contains("Name=\"BlackWall\""),
            "the entry is called BlackWall: {shortcut}"
        );
        assert!(
            !shortcut.contains("blackwall-svc"),
            "the Start menu must never launch the service binary: {shortcut}"
        );
        assert!(
            !shortcut.to_lowercase().contains("advertise=\"yes\""),
            "an advertised shortcut would run the MSI's repair instead of the tray: {shortcut}"
        );
        assert!(
            shortcut.contains("WorkingDirectory=\"INSTALLFOLDER\""),
            "the tray must start in its install folder: {shortcut}"
        );

        // The folder is authored under ProgramMenuFolder and cleaned up on uninstall.
        assert!(
            code.contains(&format!(
                "<Directory Id=\"{START_MENU_DIRECTORY}\" Name=\"BlackWall\""
            )),
            "the Start-menu folder is no longer declared under ProgramMenuFolder"
        );
        assert!(
            code.contains("<StandardDirectory Id=\"ProgramMenuFolder\">"),
            "the Start-menu folder must hang off the standard ProgramMenuFolder"
        );
        assert!(
            block.contains(&format!(
                "RemoveFolder Id=\"RemoveProgramMenuBlackWall\" Directory=\"{START_MENU_DIRECTORY}\" On=\"uninstall\""
            )) || (block.contains("<RemoveFolder") && block.contains("On=\"uninstall\"")),
            "the Start-menu folder must be removed on uninstall: {block}"
        );
        // A shortcut cannot be a component's key path unless it is advertised, so the
        // component carries a marker value instead (the documented WiX pattern).
        assert!(
            block.contains("KeyPath=\"yes\"") && block.contains("<RegistryValue"),
            "{START_MENU_COMPONENT} needs a key path of its own: {block}"
        );
    }

    #[test]
    fn the_start_menu_component_is_part_of_the_installed_feature() {
        // A component in a fragment that no feature references is compiled and never installed:
        // the MSI would build, the smoke test's table query would find the shortcut, and the
        // user would still have no Start-menu entry.
        let code = wxs_code();
        assert!(
            code.contains("<ComponentGroup Id=\"StartMenuComponents\""),
            "the Start-menu component group is gone"
        );
        assert!(
            code.contains("<ComponentGroupRef Id=\"StartMenuComponents\" />"),
            "no feature installs the Start-menu component group"
        );
    }

    #[test]
    fn the_installer_owns_no_per_user_folder() {
        // `%LOCALAPPDATA%` is the tray's, and the MSI must not claim it: an uninstall that
        // removed it would delete the user's recovered files, and a component that created it
        // would make the tray's write path look like an install artefact.
        let code = wxs_code();
        let lower = code.to_lowercase();
        assert!(
            !lower.contains("localappdata"),
            "the installer mentions LOCALAPPDATA — the per-user folder belongs to the tray \
             (crates/blackwall-tray/src/paths.rs), not to the package"
        );
        assert!(
            !lower.contains("recovered"),
            "the installer mentions the Recovered folder — that is user data"
        );
    }

    #[test]
    fn the_strip_keeps_code_and_drops_only_comments() {
        // A guard on the test harness itself: if `strip_xml_comments` ate code, every test
        // above would pass on an empty string.
        let code = wxs_code();
        assert!(code.contains("<Component Id=\"DataRootComponent\""));
        assert!(!code.contains("-->")); // no comment survived
        assert!(
            code.len() > 4_000,
            "the installer source is {} bytes",
            code.len()
        );
    }

    #[test]
    fn every_authored_installer_string_fits_the_package_code_page() {
        // WIX0311 (found in wave 14's first Windows run): a string in an authored element must be
        // representable in the MSI database's code page — 1252 unless `Package/@Codepage` says
        // otherwise — and a Korean `Description` on the Start-menu shortcut failed the build
        // with 311 instead of producing a package. Comments may say anything; attributes may not.
        let code = wxs_code();
        if let Some(line) = code.lines().find(|line| !line.is_ascii()) {
            panic!(
                "an authored element carries non-ASCII text, which the package's code page \
                 cannot hold (WIX0311): {}",
                line.trim()
            );
        }
    }

    #[test]
    fn the_installer_runs_the_acl_after_the_folders_exist_and_never_on_uninstall() {
        // Issue #8: the entries alone were not the fix; the package has to *protect* the DACL, and
        // the only place that can express `PROTECTED_DACL_SECURITY_INFORMATION` is the service
        // binary. So the package must start it once, as SYSTEM, after `CreateFolders` and not
        // while uninstalling (the executable it launches may already be gone by then).
        let code = wxs_code();
        let start = code
            .find("Id=\"HardenDataFolderAcl\"")
            .expect("the installer no longer runs the data folder ACL");
        let element = &code[start..(start + 500).min(code.len())];
        assert!(
            element.contains("FileRef=\"BlackWallSvcExe\""),
            "the action must start the installed service binary: {element}"
        );
        assert!(
            element.contains("ExeCommand=\"--harden-data-acl\""),
            "the action must call the one implementation: {element}"
        );
        assert!(
            element.contains("Execute=\"deferred\"") && element.contains("Impersonate=\"no\""),
            "protecting a DACL and taking ownership needs SYSTEM in the execute sequence: {element}"
        );
        assert!(
            element.contains("Return=\"check\""),
            "a data folder a standard user can write to must fail the install: {element}"
        );
        let scheduled = code
            .find("Action=\"HardenDataFolderAcl\"")
            .expect("the action is never scheduled, so it would never run");
        let row = &code[scheduled..(scheduled + 200).min(code.len())];
        assert!(row.contains("After=\"InstallFiles\""), "{row}");
        assert!(
            row.contains("NOT REMOVE"),
            "the action must not run on uninstall: {row}"
        );
    }

    #[test]
    fn violations_name_the_entry_that_lets_a_standard_user_write() {
        // Issue #8: the VM's DACL had the explicit entries *plus* `(A;CIID;DCLCRPCR;;;BU)`. A
        // boolean "is it protected?" would say no; the diagnosis has to say *which* entry and
        // *why*, because that is what the next VM run is read for.
        let inherited = AclEntry {
            sid: "S-1-5-32-545".to_string(),
            mask: 0x0000_0006,
            inherited: true,
            deny: false,
            container_inherit: true,
            object_inherit: false,
        };
        let acl = DataAcl {
            protected: false,
            owner: "S-1-5-18".to_string(),
            entries: vec![
                AclEntry {
                    sid: "S-1-5-18".to_string(),
                    mask: 0x001f_01ff,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
                AclEntry {
                    sid: "S-1-5-32-545".to_string(),
                    mask: 0x0012_00a9,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
                inherited,
            ],
        };
        let problems = acl.violations();
        let text = problems.join(" | ");
        assert!(!acl.is_hardened(), "this DACL is not hardened");
        assert!(
            text.contains("inherited entry survived"),
            "the inherited entry is named: {text}"
        );
        assert!(
            text.contains("S-1-5-32-545 0x00000006"),
            "the report carries the mask and the SID: {text}"
        );
        assert!(
            text.contains("a standard user can write here"),
            "a write right for Users is called what it is: {text}"
        );

        // And the descriptor the product applies must pass its own test: the report and the
        // applied policy cannot drift apart.
        let hardened = DataAcl {
            protected: true,
            owner: "S-1-5-18".to_string(),
            entries: vec![
                AclEntry {
                    sid: "S-1-5-18".to_string(),
                    mask: 0x001f_01ff,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
                AclEntry {
                    sid: "S-1-5-32-544".to_string(),
                    mask: 0x001f_01ff,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
                AclEntry {
                    sid: "S-1-5-32-545".to_string(),
                    mask: 0x0012_00a9,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
            ],
        };
        assert_eq!(hardened.violations(), Vec::<String>::new());
        assert!(hardened.is_hardened());
        assert!(hardened.describe().contains("users=0x001200a9"));
    }

    #[test]
    fn a_foreign_owner_is_reported_even_when_the_entries_are_right() {
        // The VM asked about a folder a standard user created before the install: the owner of an
        // object can always rewrite its DACL, so a correct entry list is not enough on its own.
        let acl = DataAcl {
            protected: true,
            owner: "S-1-5-21-1-2-3-1001".to_string(),
            entries: vec![
                AclEntry {
                    sid: "S-1-5-18".to_string(),
                    mask: 0x001f_01ff,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
                AclEntry {
                    sid: "S-1-5-32-545".to_string(),
                    mask: 0x0012_00a9,
                    inherited: false,
                    deny: false,
                    container_inherit: true,
                    object_inherit: true,
                },
            ],
        };
        let text = acl.violations().join(" | ");
        assert!(text.contains("the owner"), "{text}");
        assert!(!acl.is_hardened(), "{text}");
    }

    #[test]
    fn the_sddl_names_the_accounts_by_sid_and_protects_the_dacl() {
        // The descriptor is the contract with the installer and with the VM measurement, so it is
        // asserted as text: owner SYSTEM, `P` (protected), then exactly three entries.
        assert!(DATA_FOLDER_SDDL.starts_with("O:SYG:SY"));
        assert!(DATA_FOLDER_SDDL.contains("D:PAI("), "{}", DATA_FOLDER_SDDL);
        assert!(DATA_FOLDER_SDDL.contains("(A;OICI;FA;;;SY)"));
        assert!(DATA_FOLDER_SDDL.contains("(A;OICI;FA;;;BA)"));
        assert!(DATA_FOLDER_SDDL.contains("(A;OICI;0x1200a9;;;BU)"));
        assert_eq!(DATA_FOLDER_SDDL.matches("(A;").count(), 3);
        // Every folder the package creates is in the list the service hardens.
        assert_eq!(DATA_SUBFOLDERS.len(), 5);
        for name in DATA_SUBFOLDERS {
            assert_eq!(
                DATA_FOLDER_COMPONENTS
                    .iter()
                    .filter(|(_, folder)| folder.to_lowercase().contains(&name.to_lowercase()))
                    .count(),
                1,
                "{name} must be one of the component folders the installer declares"
            );
        }
    }
}

/// Issue #8, measured instead of described.
///
/// The runner is a real Windows file system and the job runs elevated, so these tests apply the
/// same descriptor the installer applies and read the DACL back — including the folder the VM
/// actually complained about: one that inherits `Users` create rights from its parent.
#[cfg(all(test, windows))]
mod acl_tests {
    use std::path::{Path, PathBuf};

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_acl_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn find(acl: &DataAcl, sid: &str) -> Vec<AclEntry> {
        acl.entries
            .iter()
            .filter(|entry| entry.sid == sid)
            .cloned()
            .collect()
    }

    /// A folder that looks like `C:\ProgramData\BlackWall` after a default install: the parent
    /// grants `BUILTIN\Users` create-files/create-folders, inheritable, and the child inherits it.
    fn loose_parent(dir: &Path) {
        const LOOSE_SDDL: &str =
            "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x6;;;BU)";
        imp::apply_sddl(dir, LOOSE_SDDL).expect("the loose parent ACL");
    }

    #[test]
    fn hardening_removes_the_inherited_users_write_right() {
        let dir = scratch("inherited");
        loose_parent(&dir);
        let child = dir.join("BlackWall");
        std::fs::create_dir_all(&child).expect("child dir");
        let probe = child.join("probe.txt");
        std::fs::write(&probe, b"x").expect("probe file");

        // Precondition — the defect from issue #8 is really present, otherwise this test proves
        // nothing: an inherited entry for BUILTIN\Users that carries create-files (0x2).
        let before = read_data_folder_acl(&child).expect("read before");
        assert!(
            !before.protected,
            "the child must inherit before: {before:?}"
        );
        let inherited = find(&before, "S-1-5-32-545")
            .into_iter()
            .filter(|entry| entry.inherited)
            .collect::<Vec<_>>();
        assert!(
            inherited.iter().any(|entry| entry.mask & 0x6 != 0),
            "the precondition is a Users entry that may write: {before:?}"
        );

        let outcome = harden_data_folder(&child);
        assert!(
            outcome.is_hardened(),
            "the hardened folder reports a violation: {}",
            outcome.detail()
        );
        let after = outcome.acl.expect("acl");
        assert!(after.protected, "AreAccessRulesProtected: {after:?}");
        assert!(
            after.entries.iter().all(|entry| !entry.inherited),
            "no inherited entry may survive: {after:?}"
        );
        let users = find(&after, "S-1-5-32-545");
        assert!(
            users.iter().all(|entry| entry.mask & WRITE_MASK == 0),
            "Users kept a write right: {users:?}"
        );
        assert!(
            users.iter().any(|entry| entry.mask & 0x0012_00a9 != 0),
            "the tray keeps read access: {users:?}"
        );
        let system = find(&after, "S-1-5-18");
        assert!(
            system
                .iter()
                .any(|entry| entry.mask & 0x001f_01ff == 0x001f_01ff),
            "SYSTEM keeps full control: {system:?}"
        );
        assert_eq!(after.owner, "S-1-5-18", "the owner is SYSTEM: {after:?}");
        assert!(after.describe().contains("protected=yes"));

        // Windows propagates the changed inheritable entries into existing children, so the file
        // that was created while the folder was loose loses the entry too. The allowlist is a
        // *file* in the data root; a user who could still append to it would own the decision.
        let file = read_data_folder_acl(&probe).expect("read the probe file");
        assert!(
            file.entries
                .iter()
                .filter(|entry| entry.sid == "S-1-5-32-545")
                .all(|entry| entry.mask & WRITE_MASK == 0),
            "the existing file lost the inherited write right: {file:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_data_folder_is_created_and_protected() {
        let root = scratch("layout").join("BlackWall");
        let outcomes = harden_data_folders(&root);
        assert_eq!(outcomes.len(), DATA_SUBFOLDERS.len() + 1);
        for outcome in &outcomes {
            assert!(
                outcome.is_hardened(),
                "{} is not hardened: {}",
                outcome.path.display(),
                outcome.detail()
            );
            assert!(outcome.path.is_dir(), "{} exists", outcome.path.display());
        }
        for name in DATA_SUBFOLDERS {
            assert!(root.join(name).is_dir(), "{name} was created");
        }
        let _ = std::fs::remove_dir_all(root.parent().expect("parent"));
    }

    #[test]
    fn a_folder_that_is_already_hardened_is_left_alone() {
        // The service applies this on every start; a second pass must not fail or change the
        // answer (an ACL that "needs the installer" would rot the first time it was re-applied).
        let dir = scratch("idempotent");
        let first = harden_data_folder(&dir);
        assert!(first.is_hardened(), "{}", first.detail());
        let second = harden_data_folder(&dir);
        assert!(second.is_hardened(), "{}", second.detail());
        assert_eq!(first.acl, second.acl);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
