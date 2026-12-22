//! Fast-path whitelist: Authenticode verification + SHA-256 cache.
//!
//! The scorer must not freeze a legitimate, validly signed program that happens to touch
//! a decoy (a backup agent, an archive tool). Two checks are cached here, keyed by
//! `(PID, start time)` so a process is verified once and never again (TDD 3.1.C):
//!
//! * **Authenticode** through `WinVerifyTrust` with the generic verify action. Only
//!   `ERROR_SUCCESS` counts as signed: every other result (untrusted root, no signature,
//!   catalogue miss, API error) is treated as unsigned, so a failure can never whitelist
//!   ransomware.
//! * **SHA-256** of the image, which is also what `incident.json` reports.
//!
//! Windows system images are skipped before the expensive call because they are handled
//! by the never-suspend list in [`crate::freezer`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use blackwall_core::traits::ProcessId;

use crate::allowlist::{AllowlistMatch, AllowlistStore};
use crate::runtime::FastPathFilter;

/// Signature state of one image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Image has a valid Authenticode signature (never frozen automatically).
    Signed,
    /// Image is unsigned or its signature could not be validated (freeze eligible).
    Unsigned,
    /// Verification was not attempted (not on Windows, or the path is gone).
    Unknown,
}

impl Verdict {
    /// Short reason string used in the service log.
    pub const fn reason(self) -> &'static str {
        match self {
            Verdict::Signed => "authenticode_signed",
            Verdict::Unsigned => "unsigned",
            Verdict::Unknown => "signature_unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    pid: u32,
    image: String,
}

/// Signature + hash cache used by the runtime fast path.
#[derive(Debug, Default)]
pub struct WhitelistCache {
    verdicts: Mutex<HashMap<CacheKey, Verdict>>,
    hashes: Mutex<HashMap<String, Option<String>>>,
}

impl WhitelistCache {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Authenticode verdict for `image`, cached per `(pid, image)`.
    pub fn verdict(&self, pid: ProcessId, image: &Path) -> Verdict {
        let image = crate::runtime::dos_path(image);
        if image.as_os_str().is_empty() {
            return Verdict::Unknown;
        }

        let key = CacheKey {
            pid: pid.as_u32(),
            image: image.display().to_string(),
        };

        if let Ok(cache) = self.verdicts.lock() {
            if let Some(verdict) = cache.get(&key) {
                return *verdict;
            }
        }

        let verdict = verify_authenticode(&image);

        if let Ok(mut cache) = self.verdicts.lock() {
            // Bound the cache: a runaway process table must not grow the service.
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(key, verdict);
        }

        verdict
    }

    /// SHA-256 of `image`, cached by path.
    pub fn sha256(&self, image: &Path) -> Option<String> {
        let image = crate::runtime::dos_path(image);
        let key = image.display().to_string();
        if let Ok(cache) = self.hashes.lock() {
            if let Some(cached) = cache.get(&key) {
                return cached.clone();
            }
        }

        let digest = crate::runtime::sha256_file(&image);
        if let Ok(mut cache) = self.hashes.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(key, digest.clone());
        }
        digest
    }
}

impl FastPathFilter for WhitelistCache {
    fn skip_reason(&self, pid: ProcessId, image: &Path) -> Option<&'static str> {
        let image = crate::runtime::dos_path(image);
        // Dual-use LOLBins (including embedded-signed `pwsh.exe`), recovery tools, and
        // `msiexec.exe` must never bypass the behavioral scorer via signature fast-path.
        if is_catalog_bypass_denied(&image) {
            return None;
        }
        match self.verdict(pid, &image) {
            Verdict::Signed => Some(Verdict::Signed.reason()),
            Verdict::Unsigned | Verdict::Unknown => None,
        }
    }
}

/// Fast path used by the service: the user's own "false positive" allowlist first, then
/// the Authenticode cache.
///
/// The allowlist is checked before anything expensive, and it is the user's explicit
/// decision — a signed program that touches a decoy is still frozen unless a signature
/// check happens to vouch for it, but a program the user personally cleared is never
/// frozen again. The entry is bound to the file's SHA-256 when it was recorded, so a
/// *different* binary at the same path does not inherit that decision (KH-083); it falls
/// through to the ordinary scoring path and is frozen like anything else.
pub struct ServiceFastPathFilter {
    signatures: WhitelistCache,
    allowlist: Arc<AllowlistStore>,
}

impl ServiceFastPathFilter {
    /// Filter over `allowlist` plus a fresh signature cache.
    pub fn new(allowlist: Arc<AllowlistStore>) -> Self {
        Self {
            signatures: WhitelistCache::new(),
            allowlist,
        }
    }

    /// The allowlist decision for `image` (`Verified`, `Allowed`, `HashMismatch`, …).
    pub fn allowlist_match(&self, image: &Path) -> AllowlistMatch {
        let image = crate::runtime::dos_path(image);
        self.allowlist.check(&image)
    }

    /// `true` when the user allowlisted this image **and** the file is still the one they
    /// cleared.
    pub fn is_allowlisted(&self, image: &Path) -> bool {
        let image = crate::runtime::dos_path(image);
        self.allowlist.check(&image).bypasses()
    }
}

impl FastPathFilter for ServiceFastPathFilter {
    fn skip_reason(&self, pid: ProcessId, image: &Path) -> Option<&'static str> {
        let image = crate::runtime::dos_path(image);
        if self.allowlist.check(&image).bypasses() {
            return Some(Self::ALLOWLISTED_REASON);
        }
        self.signatures.skip_reason(pid, &image)
    }
}

impl ServiceFastPathFilter {
    /// Reason recorded when the user allowlisted the image.
    pub const ALLOWLISTED_REASON: &'static str = "user_allowlisted";
}

/// `true` when `image` is a dual-use LOLBin, recovery utility, or installer that must **never**
/// be skipped via the Windows catalog signature fallback.
///
/// Embedded signatures are still checked via `WTD_CHOICE_FILE`; denying the catalog fallback
/// here guarantees system LOLBins (`cmd.exe`, `powershell.exe`, `curl.exe`, ...) and recovery
/// tools (`vssadmin.exe`, `bcdedit.exe`, ...) remain evaluable inside an attack tree.
pub fn is_catalog_bypass_denied(image: &Path) -> bool {
    let name = blackwall_core::lineage::image_basename(image);
    blackwall_core::lineage::LOLBINS.contains(&name.as_str())
        || matches!(
            name.as_str(),
            "vssadmin.exe"
                | "wmic.exe"
                | "wbadmin.exe"
                | "bcdedit.exe"
                | "diskshadow.exe"
                | "cipher.exe"
                | "msiexec.exe"
        )
}

/// `true` when `image` resides in an OS-protected directory where catalog signatures are
/// legitimately valid (`%SystemRoot%` or the Windows Defender platform/program roots).
///
/// Restricting the hash-based catalog fallback to these roots prevents an attacker from copying
/// a catalog-signed OS binary or LOLBin into a user-writable folder (`C:\Temp\helper.exe`,
/// `C:\Temp\svchost.exe`) to bypass detection via hash match or DLL sideloading.
pub fn is_trusted_catalog_location(image: &Path) -> bool {
    let image = crate::runtime::dos_path(image);
    if image.as_os_str().is_empty() {
        return false;
    }
    let normalized = image
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if normalized.contains(r"\temp\") || normalized.contains(r"\tmp\") {
        return false;
    }
    if blackwall_core::lineage::is_under_system_root(
        &image,
        &crate::freezer::platform_system_root(),
    ) {
        return true;
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let rest = &normalized[2..];
        return rest.starts_with(r"\programdata\microsoft\windows defender\")
            || rest.starts_with(r"\program files\windows defender\");
    }
    false
}

/// Verifies the Authenticode signature of an executable (embedded, with catalog fallback for
/// non-LOLBin OS/platform binaries inside trusted system roots).
pub fn verify_authenticode(image: &Path) -> Verdict {
    let image = crate::runtime::dos_path(image);
    #[cfg(windows)]
    {
        imp::verify(&image)
    }

    #[cfg(not(windows))]
    {
        let _ = image;
        Verdict::Unknown
    }
}

/// `true` when this platform can evaluate Authenticode signatures.
pub const fn available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrustEx, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_SAFER_FLAG,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    use super::Verdict;

    /// `WINTRUST_ACTION_GENERIC_VERIFY_V1`.
    const GENERIC_VERIFY_V1: GUID = GUID::from_u128(0x00aa_c56b_cd44_11d0_8cc2_00c0_4fc2_95ee);
    /// `DRIVER_ACTION_VERIFY` (standard catalog subsystem GUID).
    const DRIVER_ACTION_VERIFY: GUID = GUID::from_u128(0xf750_e6c3_38ee_11d1_85e5_00c0_4fc2_95ee);

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct CatAdmin(isize);
    impl Drop for CatAdmin {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: context acquired from CryptCATAdminAcquireContext2.
                unsafe {
                    let _ = CryptCATAdminReleaseContext(self.0, 0);
                }
            }
        }
    }

    struct CatInfo {
        admin: isize,
        info: isize,
    }
    impl Drop for CatInfo {
        fn drop(&mut self) {
            if self.info != 0 {
                // SAFETY: catalog context returned by CryptCATAdminEnumCatalogFromHash.
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(self.admin, self.info, 0);
                }
            }
        }
    }

    pub fn verify(image: &Path) -> Verdict {
        if !image.is_file() {
            return Verdict::Unknown;
        }

        let mut wide: Vec<u16> = image.as_os_str().encode_wide().collect();
        wide.push(0);

        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: windows::core::PWSTR::null(),
            dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(
                WTD_CACHE_ONLY_URL_RETRIEVAL.0 | WTD_SAFER_FLAG.0,
            ),
            dwUIContext: Default::default(),
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action = GENERIC_VERIFY_V1;
        // SAFETY: both structures are live and correctly sized for the duration of the
        // call; no window handle is required for a silent verification.
        let status = unsafe { WinVerifyTrustEx(HWND::default(), &mut action, &mut data) };

        // Release the state data allocated by the verification, whatever the result.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: same live structures, second state transition.
        unsafe {
            let _ = WinVerifyTrustEx(HWND::default(), &mut action, &mut data);
        }

        let _ = status;
        if status == 0 {
            return Verdict::Signed;
        }
        if super::is_catalog_bypass_denied(image) || !super::is_trusted_catalog_location(image) {
            return Verdict::Unsigned;
        }
        verify_catalog(image, &wide)
    }

    fn verify_catalog(image: &Path, image_wide: &[u16]) -> Verdict {
        let _ = image;
        // SAFETY: read-only open with full sharing so live binaries are never locked.
        let Ok(file_handle) = (unsafe {
            CreateFileW(
                PCWSTR(image_wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        }) else {
            return Verdict::Unsigned;
        };
        let file = OwnedHandle(file_handle);

        for alg in ["SHA256", "SHA1"] {
            if verify_catalog_with_alg(&file.0, image_wide, alg) {
                return Verdict::Signed;
            }
        }
        Verdict::Unsigned
    }

    fn verify_catalog_with_alg(file: &HANDLE, image_wide: &[u16], alg: &str) -> bool {
        let mut alg_wide: Vec<u16> = alg.encode_utf16().collect();
        alg_wide.push(0);

        let mut admin_raw: isize = 0;
        // SAFETY: valid out-pointer and NUL-terminated algorithm name.
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &mut admin_raw,
                Some(&DRIVER_ACTION_VERIFY),
                PCWSTR(alg_wide.as_ptr()),
                None,
                0,
            )
        };
        if acquired.is_err() || admin_raw == 0 {
            return false;
        }
        let admin = CatAdmin(admin_raw);

        let mut hash_len: u32 = 0;
        // Sizing call: populates `hash_len`.
        // SAFETY: valid admin context and file handle.
        let _ =
            unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, *file, &mut hash_len, None, 0) };
        if hash_len == 0 || hash_len > 128 {
            return false;
        }
        let mut hash = vec![0u8; hash_len as usize];
        // SAFETY: `hash` buffer is exactly `hash_len` bytes.
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin.0,
                *file,
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                0,
            )
        };
        if hashed.is_err() {
            return false;
        }
        hash.truncate(hash_len as usize);

        // SAFETY: `hash` is valid for its full slice length.
        let info_raw = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, &hash, 0, None) };
        if info_raw == 0 {
            return false;
        }
        let info = CatInfo {
            admin: admin.0,
            info: info_raw,
        };

        let mut cat_info = CATALOG_INFO {
            cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        // SAFETY: valid catalog info handle and correctly sized out-struct.
        if unsafe { CryptCATCatalogInfoFromContext(info.info, &mut cat_info, 0) }.is_err() {
            return false;
        }

        let mut member_tag = String::with_capacity(hash.len() * 2);
        for byte in &hash {
            member_tag.push_str(&format!("{byte:02X}"));
        }
        let mut member_wide: Vec<u16> = member_tag.encode_utf16().collect();
        member_wide.push(0);

        let mut catalog_data = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(member_wide.as_ptr()),
            pcwszMemberFilePath: PCWSTR(image_wide.as_ptr()),
            hMemberFile: *file,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: admin.0,
        };

        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &mut catalog_data,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: windows::core::PWSTR::null(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: Default::default(),
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action = GENERIC_VERIFY_V1;
        // SAFETY: all referenced structs and buffers remain live across verify & close.
        let status = unsafe { WinVerifyTrustEx(HWND::default(), &mut action, &mut data) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: same live structures for cleanup state transition.
        unsafe {
            let _ = WinVerifyTrustEx(HWND::default(), &mut action, &mut data);
        }
        status == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_wl_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("image.exe");
        std::fs::write(&path, bytes).expect("write");
        path
    }

    #[test]
    fn missing_image_is_unknown_not_signed() {
        assert_eq!(
            verify_authenticode(Path::new("Z:\\nope\\sim.exe")),
            Verdict::Unknown
        );
    }

    #[test]
    fn unsigned_or_unverifiable_image_is_freeze_eligible() {
        let path = temp_file("unsigned", b"MZ-not-a-real-signature");
        let verdict = verify_authenticode(&path);
        assert_ne!(verdict, Verdict::Signed);
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn cache_is_keyed_by_pid_and_path_and_never_whitelists_unknowns() {
        let cache = WhitelistCache::new();
        let path = temp_file("cache", b"not signed");
        let pid = ProcessId(4242);

        let verdict = cache.verdict(pid, &path);
        assert_ne!(verdict, Verdict::Signed);
        assert_eq!(cache.skip_reason(pid, &path), None);

        let empty = cache.verdict(pid, Path::new(""));
        assert_eq!(empty, Verdict::Unknown);
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn sha256_cache_returns_the_standard_digest() {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_wl_sha_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("abc.bin");
        std::fs::write(&path, b"abc").expect("write");

        let cache = WhitelistCache::new();
        assert_eq!(
            cache.sha256(&path).expect("digest"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Second call comes from the cache and must be identical.
        assert_eq!(cache.sha256(&path), cache.sha256(&path));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reason_strings_are_stable() {
        assert_eq!(Verdict::Signed.reason(), "authenticode_signed");
        assert_eq!(Verdict::Unsigned.reason(), "unsigned");
        assert_eq!(Verdict::Unknown.reason(), "signature_unknown");
        assert_eq!(
            ServiceFastPathFilter::ALLOWLISTED_REASON,
            "user_allowlisted"
        );
    }

    #[test]
    fn the_service_filter_skips_allowlisted_images_before_hashing() {
        let path = temp_file("allowlisted", b"unsigned but cleared by the user");
        let allowlist = Arc::new(AllowlistStore::in_memory());
        let filter = ServiceFastPathFilter::new(allowlist.clone());

        assert_eq!(filter.skip_reason(ProcessId(7), &path), None);
        allowlist
            .add(crate::allowlist::AllowlistEntry::new(
                path.display().to_string(),
                None,
                Some("user confirmed".to_string()),
                1,
            ))
            .expect("allowlist");

        assert_eq!(
            filter.skip_reason(ProcessId(7), &path),
            Some("user_allowlisted")
        );
        assert!(filter.is_allowlisted(&path));
        // Another image is still freeze eligible.
        assert_eq!(
            filter.skip_reason(ProcessId(8), Path::new("C:\\x\\other.exe")),
            None
        );
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_swapped_binary_loses_the_allowlist_bypass() {
        // The Wave 6 attack: the user cleared this path, the file at it is now different.
        // The filter must fall through to the signature check (and then to scoring), not
        // answer `user_allowlisted`.
        let path = temp_file("swap", b"the program the user cleared");
        let allowlist = Arc::new(AllowlistStore::in_memory());
        let filter = ServiceFastPathFilter::new(allowlist.clone());
        let digest = crate::runtime::sha256_file(&path);
        allowlist
            .add(crate::allowlist::AllowlistEntry::new(
                path.display().to_string(),
                digest,
                Some("user confirmed".to_string()),
                1,
            ))
            .expect("allowlist");

        assert_eq!(
            filter.skip_reason(ProcessId(7), &path),
            Some("user_allowlisted")
        );

        std::fs::write(&path, b"a different binary, same path").expect("swap");
        assert_eq!(filter.skip_reason(ProcessId(7), &path), None);
        assert!(!filter.is_allowlisted(&path));
        assert!(filter.allowlist_match(&path).is_mismatch());
        // Every check of a swapped path is counted, and the notice is taken once for the log.
        assert!(allowlist.mismatch_count() >= 1);
        assert!(allowlist.take_mismatch_notice().is_some());
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn catalog_bypass_denies_all_lolbins_recovery_tools_and_msiexec() {
        for name in blackwall_core::lineage::LOLBINS {
            let path = Path::new(r"C:\Windows\System32").join(name);
            assert!(is_catalog_bypass_denied(&path), "{name}");
        }
        for name in [
            "vssadmin.exe",
            "wmic.exe",
            "wbadmin.exe",
            "bcdedit.exe",
            "diskshadow.exe",
            "cipher.exe",
            "msiexec.exe",
        ] {
            let path = Path::new(r"C:\Windows\System32").join(name);
            assert!(is_catalog_bypass_denied(&path), "{name}");
        }
        assert!(!is_catalog_bypass_denied(Path::new(
            r"C:\Windows\System32\svchost.exe"
        )));
        assert!(!is_catalog_bypass_denied(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"
        )));
    }

    #[test]
    fn catalog_locations_require_system_or_defender_roots() {
        assert!(is_trusted_catalog_location(Path::new(
            r"C:\Windows\System32\svchost.exe"
        )));
        assert!(is_trusted_catalog_location(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"
        )));
        assert!(is_trusted_catalog_location(Path::new(
            r"C:\Program Files\Windows Defender\MsMpEng.exe"
        )));
        assert!(!is_trusted_catalog_location(Path::new(
            r"C:\Users\me\AppData\Local\Temp\svchost.exe"
        )));
        assert!(!is_trusted_catalog_location(Path::new(
            r"C:\Temp\helper.exe"
        )));
        assert!(!is_trusted_catalog_location(Path::new(
            r"C:\Users\Public\cmd.exe"
        )));
        assert!(!is_trusted_catalog_location(Path::new(
            r"C:\Temp\programdata\microsoft\windows defender\fake.exe"
        )));
        assert!(!is_trusted_catalog_location(Path::new(
            r"C:\Windows\Temp\evil.exe"
        )));
    }

    #[test]
    fn embedded_signed_lolbin_never_skips_via_whitelist_cache() {
        let cache = WhitelistCache::new();
        let pwsh = Path::new(r"C:\Program Files\PowerShell\7\pwsh.exe");
        let pid = ProcessId(7777);
        cache.verdicts.lock().expect("lock").insert(
            CacheKey {
                pid: pid.as_u32(),
                image: pwsh.display().to_string(),
            },
            Verdict::Signed,
        );
        assert_eq!(cache.skip_reason(pid, pwsh), None);
    }

    #[cfg(windows)]
    #[test]
    fn catalog_signed_os_binary_is_signed_while_lolbin_and_copies_are_not_bypassed() {
        let svchost = Path::new(r"C:\Windows\System32\svchost.exe");
        if svchost.is_file() {
            assert_eq!(verify_authenticode(svchost), Verdict::Signed);
        }
        // `notepad.exe` is pure catalog-signed (no embedded PE signature) and not in LOLBINS:
        // valid inside `%SystemRoot%`, rejected once copied outside trusted roots.
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.is_file() {
            assert_eq!(verify_authenticode(notepad), Verdict::Signed);

            let copy_path = std::env::temp_dir().join(format!(
                "bw_copied_catalog_notepad_{}.exe",
                std::process::id()
            ));
            assert!(!is_trusted_catalog_location(&copy_path));
            std::fs::copy(notepad, &copy_path).expect("copy notepad");
            let verdict = verify_authenticode(&copy_path);
            let _ = std::fs::remove_file(&copy_path);
            assert_ne!(
                verdict,
                Verdict::Signed,
                "copied catalog-only binary outside SystemRoot must not bypass via catalog"
            );
        }
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd.is_file() {
            assert_ne!(verify_authenticode(cmd), Verdict::Signed);

            let copy_path = std::env::temp_dir().join(format!(
                "bw_copied_catalog_helper_{}.exe",
                std::process::id()
            ));
            assert!(!is_trusted_catalog_location(&copy_path));
            std::fs::copy(cmd, &copy_path).expect("copy cmd");
            let verdict = verify_authenticode(&copy_path);
            let _ = std::fs::remove_file(&copy_path);
            assert_ne!(
                verdict,
                Verdict::Signed,
                "renamed LOLBin copy outside SystemRoot must not bypass via catalog"
            );
        }
    }
}
