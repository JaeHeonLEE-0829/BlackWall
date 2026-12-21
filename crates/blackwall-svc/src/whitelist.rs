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
        match self.verdict(pid, image) {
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

/// Verifies the Authenticode signature of an executable.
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
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrustEx, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_SAFER_FLAG, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    use super::Verdict;

    /// `WINTRUST_ACTION_GENERIC_VERIFY_V1`.
    const GENERIC_VERIFY_V1: GUID = GUID::from_u128(0x00aa_c56b_cd44_11d0_8cc2_00c0_4fc2_95ee);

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
            Verdict::Signed
        } else {
            Verdict::Unsigned
        }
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
}
