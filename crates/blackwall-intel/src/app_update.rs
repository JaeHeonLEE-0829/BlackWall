//! Signed **program** (MSI) auto-update: manifest → Ed25519 → size → SHA-256 → version,
//! then a staged package the installer can be pointed at (issue #5, TDD 3.3.C target 3).
//!
//! [`crate::Updater`] replaces a rule folder while the service keeps running. This module
//! replaces the service itself, so it shares the machinery that already works — the
//! [`HttpTransport`] seam, [`TrustStore`]'s `verify_strict`, the bounded-read discipline —
//! and differs in exactly three places:
//!
//! | | rule set | program |
//! | :--- | :--- | :--- |
//! | trust anchor | rule-set key | **its own** key ([`app_trust_key`], owner decision 2026-12-14) |
//! | what is downloaded | a rule bundle | an MSI, up to [`MAX_APP_MSI_BYTES`] |
//! | what "apply" means | swap a directory | hand the staged package to `msiexec` ([`StagedPackage`]) |
//!
//! ## The order, and why it is that order
//!
//! 1. **Manifest size cap** — before parsing, so a hostile mirror cannot make the JSON parser
//!    chew a multi-gigabyte body.
//! 2. **Ed25519 over the manifest bytes as served** — before *trusting a single field*,
//!    including the digest and size of the MSI. Everything below is attacker-controlled until
//!    this passes.
//! 3. **MSI size cap** (pinned size in the manifest, and again the body actually read) —
//!    a signed manifest is not a licence to fill the disk.
//! 4. **SHA-256 over the MSI** — the digest the signed manifest pinned.
//! 5. **Version strictly greater than the installed one** — a signed but *older* manifest is a
//!    rollback, not an update (the same rule as the rule-set updater).
//!
//! ## The staged package and the gap between "verified" and "installed"
//!
//! Verification that ends before `msiexec` is called is verification of a file somebody could
//! have replaced in between. [`AppUpdater::fetch_and_stage`] therefore writes the MSI into the
//! staging folder the installer ACLs to SYSTEM + Administrators, and [`StagedPackage`] keeps
//! the file open for the whole life of the update:
//!
//! * on Windows the handle is opened with `FILE_SHARE_READ` only, so **no other process can
//!   write, rename or delete** the package while the service holds it — the replacement the
//!   TOCTOU window would otherwise allow is refused by the filesystem, not by our good
//!   intentions;
//! * [`StagedPackage::verify`] re-hashes the path immediately before the installer is started,
//!   so a package that changed anyway (a different volume, a filesystem that ignores the share
//!   mode) is caught and the attempt is abandoned with the old version untouched.
//!
//! The MSI is never unpacked, executed or parsed here: the only thing this module does with it
//! is count and hash its bytes.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::transport::{HttpRequest, HttpTransport};
use crate::updater::{safe_version, RuleVersion, TrustStore};
use crate::{hex_decode, hex_encode, IntelError};

/// Manifest asset name inside a GitHub release.
pub const APP_MANIFEST_NAME: &str = "blackwall-app-manifest.json";
/// Detached signature asset name (hex Ed25519 signature over the manifest bytes).
pub const APP_SIGNATURE_NAME: &str = "blackwall-app-manifest.json.sig";
/// Upper bound on the program manifest.
pub const MAX_APP_MANIFEST_BYTES: u64 = 64 * 1024;
/// Upper bound on the detached signature document.
pub const MAX_APP_SIGNATURE_BYTES: usize = 4 * 1024;
/// Upper bound on a program package.
///
/// It is the transport's own body cap, so the two cannot disagree: a manifest pinning a
/// package the transport could never deliver is refused at validation, with the size named,
/// instead of failing its download on every cycle. The MSI is ~5 MB today (two executables
/// and the rule bundle); a release that outgrows the cap needs the cap raised first,
/// in the version that has to download it.
pub const MAX_APP_MSI_BYTES: u64 = crate::transport::MAX_TLS_BODY_BYTES as u64;
/// Lower bound: an MSI smaller than this is not a package.
pub const MIN_APP_MSI_BYTES: u64 = 64 * 1024;
/// Directory (below the update staging root) the program packages are written into.
pub const APP_STAGING_SUBDIR: &str = "app";
/// ETag of the manifest whose release the caller last dealt with ([`AppUpdater::remember`]).
pub const APP_ETAG_FILE: &str = "app-manifest.etag";
/// The public key file compiled into every build (`include_str!`).
pub const PUBKEY_FILE_TEXT: &str = include_str!("../app_update_pubkey.txt");
/// What a placeholder (unset) key looks like: 32 zero bytes as hex.
const PLACEHOLDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The signed program release manifest.
///
/// Every field is required. `driver_changed` in particular has **no default**: a manifest that
/// forgets it must fail to parse rather than be read as "no driver change" and be installed
/// automatically — the one mistake in this file that would put an unverified kernel component
/// on the owner's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppManifest {
    /// Manifest format version.
    pub schema: u32,
    /// Version the MSI installs, e.g. `0.2.0`.
    pub version: String,
    /// File name of the MSI inside the release.
    pub msi_filename: String,
    /// Lowercase hex SHA-256 of the MSI.
    pub msi_sha256: String,
    /// Size of the MSI in bytes.
    pub msi_size: u64,
    /// `true` when the release changes `blackwall_flt.sys` (or another kernel component).
    ///
    /// Required on purpose: see the type's documentation.
    pub driver_changed: bool,
    /// Unix epoch seconds the release was published.
    pub published_at: i64,
    /// Optional release note; the tray shows its first line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl AppManifest {
    /// Rejects anything that must never reach the staging folder.
    pub fn validate(&self) -> Result<(), IntelError> {
        if self.schema != 1 {
            return Err(IntelError::InvalidManifest(format!(
                "app manifest schema {} is not 1",
                self.schema
            )));
        }
        let version = safe_version(&self.version)?;
        if version.segments.is_empty() {
            return Err(IntelError::InvalidManifest("empty version".to_string()));
        }
        safe_msi_name(&self.msi_filename)?;
        if crate::parse_sha256_hex(&self.msi_sha256).is_none() {
            return Err(IntelError::InvalidManifest(format!(
                "msi_sha256 `{}` is not a 32-byte hex digest",
                self.msi_sha256
            )));
        }
        if self.msi_size < MIN_APP_MSI_BYTES || self.msi_size > MAX_APP_MSI_BYTES {
            return Err(IntelError::InvalidManifest(format!(
                "msi_size {} outside {MIN_APP_MSI_BYTES}..={MAX_APP_MSI_BYTES}",
                self.msi_size
            )));
        }
        if self.published_at <= 0 {
            return Err(IntelError::InvalidManifest(format!(
                "published_at {} is not a timestamp",
                self.published_at
            )));
        }
        if let Some(notes) = &self.notes {
            if notes.len() > 2_048 {
                return Err(IntelError::InvalidManifest(
                    "release note is over 2048 bytes".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// The parsed version.
    pub fn app_version(&self) -> Result<RuleVersion, IntelError> {
        safe_version(&self.version)
    }
}

/// Accepts only a plain `.msi` file name.
///
/// The path-traversal guard for a file the installer will be pointed at: `..\evil.msi`,
/// `C:\evil.msi`, `a/b.msi` and `c:evil.msi` (an NTFS alternate data stream) are rejected
/// before anything is written.
pub fn safe_msi_name(name: &str) -> Result<(), IntelError> {
    if name.is_empty() || name.len() > 128 {
        return Err(IntelError::InvalidManifest(
            "msi file name has an implausible length".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err(IntelError::InvalidManifest(format!(
            "msi file name `{name}` contains a path separator"
        )));
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(IntelError::InvalidManifest(format!(
            "msi file name `{name}` is a hidden/relative entry"
        )));
    }
    if !name.to_ascii_lowercase().ends_with(".msi") {
        return Err(IntelError::InvalidManifest(format!(
            "msi file name `{name}` is not an .msi"
        )));
    }
    Ok(())
}

/// Parses the public-key text (`#` comments and whitespace allowed).
///
/// Returns `None` when the text holds no key at all (the checked-in placeholder), which is a
/// *different* condition from an invalid key: the first means "the owner has not set this up
/// yet", the second means "the file is broken". Both refuse to update; the log line differs.
pub fn pubkey_from_text(text: &str) -> Option<&str> {
    let token = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(|line| line.split_whitespace())
        .find(|token| token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()))?;
    if token.eq_ignore_ascii_case(PLACEHOLDER_KEY) {
        None
    } else {
        Some(token)
    }
}

/// The trust anchor compiled into this build.
///
/// A build in which the owner has not yet replaced the placeholder refuses every program
/// update with [`IntelError::MissingTrustKey`] — never a "check that can never succeed".
pub fn app_trust_key() -> Result<TrustStore, IntelError> {
    let text = pubkey_from_text(PUBKEY_FILE_TEXT).ok_or(IntelError::MissingTrustKey)?;
    TrustStore::from_hex(text)
}

/// The trust anchor compiled into this build, or `None` when it is the placeholder.
pub fn app_trust_key_optional() -> Option<TrustStore> {
    app_trust_key().ok()
}

/// A signed release, with the exact bytes that were signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRelease {
    /// Parsed manifest.
    pub manifest: AppManifest,
    /// Manifest bytes as served (the signed message).
    pub manifest_bytes: Vec<u8>,
    /// Absolute URL of the MSI.
    pub msi_url: String,
    /// Absolute URL of the detached signature (kept for the audit log).
    pub signature_url: String,
    /// ETag the release URL reported, when it sent one.
    pub etag: Option<String>,
}

/// Result of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppCheckOutcome {
    /// `304 Not Modified`: nothing changed since the last check.
    NotModified {
        /// The ETag that is still current.
        etag: Option<String>,
    },
    /// The latest release is not newer than what is installed (including a signed
    /// *downgrade*, which is refused).
    UpToDate {
        /// Installed version.
        running: String,
        /// Version the release offers.
        latest: String,
    },
    /// A newer, correctly signed release exists.
    Available(Box<AppRelease>),
}

impl AppCheckOutcome {
    /// One-line summary for the log.
    pub fn summary(&self) -> String {
        match self {
            AppCheckOutcome::NotModified { .. } => "not_modified".to_string(),
            AppCheckOutcome::UpToDate { running, latest } => {
                format!("up_to_date running={running} latest={latest}")
            }
            AppCheckOutcome::Available(release) => format!(
                "available version={} msi_size={} driver_changed={}",
                release.manifest.version,
                release.manifest.msi_size,
                release.manifest.driver_changed
            ),
        }
    }
}

/// A verified package on disk, held open for as long as the update lives.
#[derive(Debug)]
pub struct StagedPackage {
    path: PathBuf,
    sha256: String,
    size: u64,
    version: String,
    /// The open handle. On Windows it denies write/delete sharing to everyone else.
    handle: File,
}

impl StagedPackage {
    /// Path the installer must be given.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Verified digest (lowercase hex).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Package size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Version the package installs.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// `true` while the exclusive handle is held (always, until the package is dropped).
    pub fn locked(&self) -> bool {
        // A handle exists as long as `self` does; the accessor keeps the field meaningful to
        // the caller instead of an unused-field warning.
        self.handle.metadata().is_ok()
    }

    /// Re-hashes the package as it is **on disk now** and compares it with the verified digest.
    ///
    /// Called immediately before the installer is started. Reading the path (not the handle)
    /// is deliberate: the installer opens the path, so the path is what decides what gets
    /// installed, and on any filesystem that let the file be swapped under our handle this is
    /// what notices.
    pub fn verify(&self) -> Result<(), IntelError> {
        let mut file = File::open(&self.path)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            total += read as u64;
            hasher.update(&buffer[..read]);
        }
        let digest = hex_encode(&hasher.finalize());
        if total != self.size || digest != self.sha256 {
            return Err(IntelError::HashMismatch {
                expected: self.sha256.clone(),
                actual: format!("{digest} ({total} bytes)"),
            });
        }
        Ok(())
    }

    /// Hashes the bytes reachable through the handle (diagnostics for a locked-package test).
    pub fn sha256_through_handle(&self) -> Result<String, IntelError> {
        let mut file = self.handle.try_clone()?;
        file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hex_encode(&hasher.finalize()))
    }

    /// Drops the exclusive hold. The file stays; the next check prunes it.
    ///
    /// The caller uses this after the installer has been started, so the MSI can still read
    /// the package while our own handle is gone.
    pub fn release_lock(self) -> PathBuf {
        self.path
    }
}

/// The program updater.
pub struct AppUpdater<T: HttpTransport> {
    transport: T,
    trust: TrustStore,
    release_base: String,
    staging_root: PathBuf,
    current_version: String,
}

impl<T: HttpTransport> AppUpdater<T> {
    /// Builds an updater against one release base URL and one staging root.
    pub fn new(
        transport: T,
        trust: TrustStore,
        release_base: impl Into<String>,
        staging_root: impl Into<PathBuf>,
        current_version: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            trust,
            release_base: release_base.into(),
            staging_root: staging_root.into(),
            current_version: current_version.into(),
        }
    }

    /// The transport (tests inspect the requests it saw).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Installed version this updater compares against.
    pub fn current_version(&self) -> &str {
        &self.current_version
    }

    /// Version of the running binary (`CARGO_PKG_VERSION`).
    pub fn running_version() -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn app_root(&self) -> PathBuf {
        self.staging_root.join(APP_STAGING_SUBDIR)
    }

    fn etag_path(&self) -> PathBuf {
        self.app_root().join(APP_ETAG_FILE)
    }

    fn stage_dir(&self, version: &str) -> Result<PathBuf, IntelError> {
        // The version comes from a signed manifest, but it is still a path component: parse
        // it with the same parser that validated it and render it back from the parsed form,
        // so nothing but digits, dots and an optional `-tag` can reach the filesystem.
        let parsed = safe_version(version)?;
        Ok(self.app_root().join(version_component(&parsed)))
    }

    /// Step 1: fetch and verify the manifest, and compare versions (conditional).
    pub fn check(&self) -> Result<AppCheckOutcome, IntelError> {
        self.check_with(true)
    }

    /// Same, with or without the cached ETag.
    ///
    /// A periodic check is conditional: `304` is the cheap "nothing new". A check that is about
    /// to *act* on the answer (the user pressed install, or a one-shot `--app-update-check`)
    /// must not be answered `304` and leave the caller with nothing to act on, so it asks
    /// unconditionally.
    ///
    /// A check never saves the ETag itself. Finding a newer release is not the same as having
    /// dealt with it: the caller calls [`Self::remember`] once it has (announced it, or started
    /// its installer), and until then every conditional check fetches the manifest again.
    pub fn check_with(&self, conditional: bool) -> Result<AppCheckOutcome, IntelError> {
        let base = self.release_base.trim_end_matches('/');
        let cached = std::fs::read_to_string(self.etag_path()).ok();
        let etag = if conditional { cached.as_deref() } else { None };
        let request = HttpRequest::get(format!("{base}/{APP_MANIFEST_NAME}")).with_etag(etag);
        let response = self.transport.get(&request)?;

        if response.is_not_modified() {
            return Ok(AppCheckOutcome::NotModified {
                etag: response.etag.or(cached),
            });
        }
        if !response.is_success() {
            return Err(IntelError::Transport(format!(
                "app manifest answered HTTP {}",
                response.status
            )));
        }
        // 1. Size cap BEFORE parsing (a hostile body never reaches serde).
        if response.body.len() as u64 > MAX_APP_MANIFEST_BYTES {
            return Err(IntelError::InvalidManifest(format!(
                "app manifest is {} bytes (limit {MAX_APP_MANIFEST_BYTES})",
                response.body.len()
            )));
        }

        // 2. Signature over the bytes as served, before any field is trusted.
        let signature_url = format!("{base}/{APP_SIGNATURE_NAME}");
        let signature = self
            .transport
            .get(&HttpRequest::get(signature_url.clone()))?;
        if !signature.is_success() {
            return Err(IntelError::Transport(format!(
                "app signature answered HTTP {}",
                signature.status
            )));
        }
        if signature.body.len() > MAX_APP_SIGNATURE_BYTES {
            return Err(IntelError::InvalidSignature);
        }
        self.trust.verify(&response.body, &signature.text())?;

        // 3. Only now is the document worth parsing, and its own caps apply.
        let manifest: AppManifest = response.json()?;
        manifest.validate()?;

        // 4. Version monotonicity: a signed older manifest is a rollback.
        let running = safe_version(&self.current_version)?;
        let offered = manifest.app_version()?;
        if offered <= running {
            return Ok(AppCheckOutcome::UpToDate {
                running: self.current_version.clone(),
                latest: manifest.version.clone(),
            });
        }

        // The ETag is not cached here. An answer we refused must be looked at again next time
        // (the rule-set updater learned this the hard way, wave 9), and so must a release that
        // was found but not dealt with yet: a download that failed, or a policy that changed
        // before the next check. `remember` is the caller's "nothing left to do for this one".
        Ok(AppCheckOutcome::Available(Box::new(AppRelease {
            msi_url: format!("{base}/{}", manifest.msi_filename),
            signature_url,
            manifest_bytes: response.body,
            manifest,
            etag: response.etag,
        })))
    }

    /// Records that `release` needs nothing more from a periodic check: the next conditional
    /// check is answered `304` until the release host publishes a different manifest.
    ///
    /// Call it only after the release was dealt with (announced to the user, or its installer
    /// started). A release whose host sent no ETag is simply checked in full every time.
    pub fn remember(&self, release: &AppRelease) -> Result<(), IntelError> {
        let Some(etag) = &release.etag else {
            return Ok(());
        };
        if let Some(parent) = self.etag_path().parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(self.etag_path(), etag)?;
        Ok(())
    }

    /// Drops the remembered ETag, so the next conditional check fetches the manifest in full.
    ///
    /// For a caller whose earlier decision about the release no longer holds (the policy it
    /// was announced under changed).
    pub fn forget(&self) -> Result<(), IntelError> {
        match std::fs::remove_file(self.etag_path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Steps 3–4 plus staging: download the MSI into a SYSTEM-only folder and hand back a
    /// package that is verified, on disk, and held open.
    ///
    /// On any failure the staging directory for that version is removed, so a half-written
    /// package cannot be mistaken for a staged one by a later run.
    pub fn fetch_and_stage(&self, release: &AppRelease) -> Result<StagedPackage, IntelError> {
        release.manifest.validate()?;
        let response = self
            .transport
            .get(&HttpRequest::get(release.msi_url.clone()))?;
        if !response.is_success() {
            return Err(IntelError::Transport(format!(
                "msi answered HTTP {}",
                response.status
            )));
        }
        // 3. Size cap, applied to what was actually read.
        let body = response.body;
        body_within_cap(body.len())?;
        // A truncated (or padded) download is refused by the pinned size, before the digest:
        // the message then says "short" instead of just "wrong digest".
        if body.len() as u64 != release.manifest.msi_size {
            return Err(IntelError::InvalidManifest(format!(
                "msi is {} bytes, the signed manifest pins {}",
                body.len(),
                release.manifest.msi_size
            )));
        }
        // 4. SHA-256 of the signed digest.
        let digest = {
            let mut hasher = Sha256::new();
            hasher.update(&body);
            hex_encode(&hasher.finalize())
        };
        let expected = release.manifest.msi_sha256.to_ascii_lowercase();
        if digest != expected {
            return Err(IntelError::HashMismatch {
                expected,
                actual: digest,
            });
        }

        let dir = self.stage_dir(&release.manifest.version)?;
        let result = self.write_package(&dir, release, &body, &digest);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    fn write_package(
        &self,
        dir: &Path,
        release: &AppRelease,
        body: &[u8],
        digest: &str,
    ) -> Result<StagedPackage, IntelError> {
        std::fs::create_dir_all(dir)?;
        restrict_directory(dir)?;
        let path = dir.join(&release.manifest.msi_filename);
        // A package left by a previous attempt must not survive next to the new one.
        let _ = std::fs::remove_file(&path);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            restrict_file(&path)?;
            std::io::Write::write_all(&mut file, body)?;
            file.sync_all()?;
        }
        let handle = open_locked(&path)?;
        let package = StagedPackage {
            path,
            sha256: digest.to_string(),
            size: body.len() as u64,
            version: release.manifest.version.clone(),
            handle,
        };
        package.verify()?;
        Ok(package)
    }

    /// Removes every staged package except `keep_version`.
    ///
    /// Called after a successful install (or at start-up) so the staging folder holds at most
    /// one package — 30 MB each, and the folder is on the system volume.
    pub fn prune_staging(&self, keep_version: Option<&str>) -> Result<usize, IntelError> {
        let root = self.app_root();
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let keep = keep_version
            .and_then(|version| safe_version(version).ok())
            .map(|version| version_component(&version));
        let mut removed = 0;
        for entry in entries {
            let entry = entry?;
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if keep.as_deref() == Some(name.as_str()) {
                continue;
            }
            std::fs::remove_dir_all(entry.path())?;
            removed += 1;
        }
        Ok(removed)
    }
}

/// Renders a parsed version back into the string form it was parsed from.
///
/// `RuleVersion` deliberately has no `Display` (the rule-set updater keeps the manifest's own
/// string for the staging path); this is the program updater's equivalent, and because the
/// input was parsed, the output can only contain digits, dots, `-` and alphanumerics.
fn version_component(version: &RuleVersion) -> String {
    let mut text = version
        .segments
        .iter()
        .map(|segment| segment.to_string())
        .collect::<Vec<_>>()
        .join(".");
    if let Some(tag) = &version.prerelease {
        text.push('-');
        text.push_str(tag);
    }
    text
}

/// The cap applied to the body that was actually read.
///
/// Separate from the manifest's own `msi_size` check because the two catch different
/// attacks: the pinned size stops a *truncated* or swapped package, this one stops a
/// package the signed manifest already promised is small — a hostile mirror that answers the
/// MSI URL with an endless stream. It is a function so the boundary is testable without
/// materialising a body of that size.
fn body_within_cap(len: usize) -> Result<(), IntelError> {
    if len as u64 > MAX_APP_MSI_BYTES {
        return Err(IntelError::InvalidManifest(format!(
            "msi is {len} bytes (limit {MAX_APP_MSI_BYTES})"
        )));
    }
    Ok(())
}

/// Opens a staged package with the strictest sharing Windows offers.
///
/// `FILE_SHARE_READ` means: other processes may read it (the installer must), and nobody may
/// write, rename or delete it until this handle is closed. On other platforms the flag does
/// not exist and the handle is a plain read handle; [`StagedPackage::verify`] covers that gap.
fn open_locked(path: &Path) -> Result<File, IntelError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_SHARE_READ` (&H1). Write and delete sharing are deliberately absent.
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        options.share_mode(FILE_SHARE_READ);
    }
    Ok(options.open(path)?)
}

#[cfg(unix)]
fn restrict_directory(dir: &Path) -> Result<(), IntelError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_directory(_dir: &Path) -> Result<(), IntelError> {
    // On Windows the ACL comes from `%ProgramData%\BlackWall\Staging` itself: the installer
    // gives SYSTEM and Administrators full control and Users read-only, and a child folder
    // inherits it (`install_layout::DATA_ACL`). Nothing here can strengthen that inheritance,
    // and nothing here weakens it.
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), IntelError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), IntelError> {
    Ok(())
}

/// Signs manifest bytes the way the release workflow does (hex Ed25519 over the raw bytes).
///
/// Lives here, not in a test module, because the release helper (`blackwall-svc
/// --app-update-sign`) and the tests must sign exactly the same message; a second
/// implementation in a script is where "the signature does not verify" comes from.
pub fn sign_manifest(seed: &[u8; 32], manifest_bytes: &[u8]) -> String {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(seed);
    hex_encode(&key.sign(manifest_bytes).to_bytes())
}

/// Hex form of the public key belonging to `seed` (what the owner puts in the pubkey file).
pub fn public_key_for(seed: &[u8; 32]) -> String {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(seed);
    hex_encode(key.verifying_key().as_bytes())
}

/// Decodes a 32-byte hex seed, for the helpers above.
pub fn seed_from_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(text.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Some(seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{FsTransport, HttpResponse, MockTransport};
    use crate::updater::RuleVersion;

    const BASE: &str = "https://github.com/JaeHeonLEE-0829/BlackWall/releases/latest/download";
    const SEED: [u8; 32] = [7u8; 32];
    const OTHER_SEED: [u8; 32] = [9u8; 32];

    fn scratch(name: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bw_appupdate_{name}_{}_{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn trust(seed: &[u8; 32]) -> TrustStore {
        TrustStore::from_hex(&public_key_for(seed)).expect("trust key")
    }

    /// A plausible package: `MIN_APP_MSI_BYTES` of deterministic bytes.
    fn msi_bytes(fill: u8) -> Vec<u8> {
        vec![fill; MIN_APP_MSI_BYTES as usize]
    }

    fn sha256(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex_encode(&hasher.finalize())
    }

    fn manifest(version: &str, driver_changed: bool, msi: &[u8]) -> AppManifest {
        AppManifest {
            schema: 1,
            version: version.to_string(),
            msi_filename: "BlackWall-Setup-x64.msi".to_string(),
            msi_sha256: sha256(msi),
            msi_size: msi.len() as u64,
            driver_changed,
            published_at: 1_799_000_000,
            notes: None,
        }
    }

    fn manifest_bytes(manifest: &AppManifest) -> Vec<u8> {
        serde_json::to_vec_pretty(manifest).expect("manifest json")
    }

    /// Publishes a release into an [`FsTransport`] "release server" and records every request.
    struct Release {
        dir: PathBuf,
        server: PathBuf,
    }

    /// An [`FsTransport`] that remembers what it was asked for.
    ///
    /// `FsTransport` itself is stateless (it answers from a folder), and the check's whole
    /// argument rests on *which* requests happen and in which order — "the MSI was never
    /// fetched because the manifest failed first" is only provable from the request log.
    #[derive(Clone)]
    struct Recorder {
        inner: FsTransport,
        seen: std::sync::Arc<std::sync::Mutex<Vec<HttpRequest>>>,
    }

    impl Recorder {
        fn new(root: impl Into<PathBuf>) -> Self {
            Self {
                inner: FsTransport::new(root),
                seen: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.seen.lock().expect("recorder poisoned").clone()
        }

        fn publish(&self, url: &str, etag: Option<&str>, body: impl AsRef<[u8]>) {
            self.inner.publish(url, etag, body).expect("publish");
        }
    }

    impl HttpTransport for Recorder {
        fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
            self.seen
                .lock()
                .expect("recorder poisoned")
                .push(request.clone());
            self.inner.get(request)
        }
    }

    impl Release {
        fn new(name: &str) -> Self {
            let dir = scratch(name);
            let server = dir.join("server");
            std::fs::create_dir_all(&server).expect("server dir");
            Self { dir, server }
        }

        fn publish(&self, manifest: &AppManifest, msi: &[u8], seed: &[u8; 32]) -> Recorder {
            let transport = Recorder::new(&self.server);
            let bytes = manifest_bytes(manifest);
            let signature = sign_manifest(seed, &bytes);
            transport.publish(
                &format!("{BASE}/{APP_MANIFEST_NAME}"),
                Some("\"v1\""),
                &bytes,
            );
            transport.publish(
                &format!("{BASE}/{APP_SIGNATURE_NAME}"),
                None,
                signature.as_bytes(),
            );
            transport.publish(&format!("{BASE}/{}", manifest.msi_filename), None, msi);
            transport
        }

        fn updater(&self, transport: Recorder, version: &str) -> AppUpdater<Recorder> {
            AppUpdater::new(
                transport,
                trust(&SEED),
                BASE,
                self.dir.join("staging"),
                version,
            )
        }
    }

    #[test]
    fn a_signed_newer_release_is_found_staged_and_verified() {
        let release = Release::new("happy");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");

        let outcome = updater.check().expect("check");
        let release_found = match outcome {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected an available release, got {other:?}"),
        };
        assert_eq!(release_found.manifest.version, "0.2.0");
        assert!(!release_found.manifest.driver_changed);
        assert!(release_found.msi_url.ends_with("/BlackWall-Setup-x64.msi"));

        let package = updater.fetch_and_stage(&release_found).expect("stage");
        assert_eq!(package.version(), "0.2.0");
        assert_eq!(package.sha256(), sha256(&msi));
        assert_eq!(package.size(), msi.len() as u64);
        assert!(package.path().is_file());
        let staged = std::fs::read(package.path()).expect("read staged");
        assert_eq!(staged, msi);
        // The path is under <staging>/app/<version>/ and nothing escapes it.
        assert!(package
            .path()
            .to_string_lossy()
            .replace('\\', "/")
            .contains("/staging/app/0.2.0/"));
        package.verify().expect("verify");
        assert_eq!(
            package.sha256_through_handle().expect("handle"),
            sha256(&msi)
        );
        assert!(package.locked());
        assert_eq!(
            package.release_lock().file_name().unwrap(),
            "BlackWall-Setup-x64.msi"
        );
    }

    #[test]
    fn a_tampered_package_is_refused_and_nothing_is_left_behind() {
        let release = Release::new("tampered");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");

        // Same length, one different byte: only the digest can catch this.
        let mut tampered = msi.clone();
        tampered[100] = 0x42;
        updater.transport().publish(
            &format!("{BASE}/{}", manifest.msi_filename),
            None,
            &tampered,
        );

        let outcome = updater
            .check()
            .expect("check still passes: the manifest is signed");
        let found = match outcome {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        let error = updater.fetch_and_stage(&found).expect_err("must refuse");
        assert!(
            matches!(error, IntelError::HashMismatch { .. }),
            "{error:?}"
        );
        assert!(!release.dir.join("staging/app/0.2.0").exists());
    }

    #[test]
    fn a_manifest_signed_by_the_wrong_key_is_refused() {
        let release = Release::new("wrong_key");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &OTHER_SEED);
        let updater = release.updater(transport, "0.1.0");
        let error = updater.check().expect_err("must refuse");
        assert_eq!(error, IntelError::InvalidSignature);
    }

    #[test]
    fn a_manifest_whose_bytes_changed_after_signing_is_refused() {
        let release = Release::new("swapped");
        let msi = msi_bytes(0x41);
        let honest = manifest("0.2.0", false, &msi);
        let mut swapped = honest.clone();
        // The attacker keeps the signature and edits the version it covers.
        swapped.version = "0.3.0".to_string();
        let transport = Recorder::new(&release.server);
        let signature = sign_manifest(&SEED, &manifest_bytes(&honest));
        transport.publish(
            &format!("{BASE}/{APP_MANIFEST_NAME}"),
            None,
            manifest_bytes(&swapped),
        );
        transport.publish(
            &format!("{BASE}/{APP_SIGNATURE_NAME}"),
            None,
            signature.as_bytes(),
        );
        let updater = release.updater(transport, "0.1.0");
        assert_eq!(
            updater.check().expect_err("must refuse"),
            IntelError::InvalidSignature
        );
    }

    #[test]
    fn a_missing_signature_is_a_refusal_not_an_update() {
        let release = Release::new("no_sig");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = Recorder::new(&release.server);
        transport.publish(
            &format!("{BASE}/{APP_MANIFEST_NAME}"),
            None,
            manifest_bytes(&manifest),
        );
        let updater = release.updater(transport, "0.1.0");
        assert!(matches!(
            updater.check().expect_err("must refuse"),
            IntelError::Transport(_)
        ));
    }

    #[test]
    fn the_same_or_an_older_version_is_not_an_update() {
        let release = Release::new("versions");
        let msi = msi_bytes(0x41);
        for (offered, running) in [("0.1.0", "0.1.0"), ("0.0.9", "0.1.0"), ("1.19", "1.20")] {
            let manifest = manifest(offered, false, &msi);
            let transport = release.publish(&manifest, &msi, &SEED);
            let updater = release.updater(transport, running);
            match updater.check().expect("check") {
                AppCheckOutcome::UpToDate { running: r, latest } => {
                    assert_eq!(r, running);
                    assert_eq!(latest, offered);
                }
                other => panic!("{offered} over {running} must not update: {other:?}"),
            }
            // ...and it never asks for the MSI.
            assert!(updater
                .transport()
                .requests()
                .iter()
                .all(|request| !request.url.ends_with(".msi")));
        }
    }

    #[test]
    fn a_signed_downgrade_is_refused_even_though_it_verifies() {
        let release = Release::new("downgrade");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.1.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.9.0");
        assert!(matches!(
            updater.check().expect("check"),
            AppCheckOutcome::UpToDate { .. }
        ));
    }

    #[test]
    fn an_oversized_manifest_is_refused_before_it_is_parsed() {
        let release = Release::new("big_manifest");
        let transport = Recorder::new(&release.server);
        let mut body = manifest_bytes(&manifest("0.2.0", false, &msi_bytes(1)));
        body.extend(std::iter::repeat_n(
            b' ',
            MAX_APP_MANIFEST_BYTES as usize + 1,
        ));
        transport.publish(&format!("{BASE}/{APP_MANIFEST_NAME}"), None, &body);
        let updater = release.updater(transport, "0.1.0");
        let error = updater.check().expect_err("must refuse");
        assert!(
            matches!(&error, IntelError::InvalidManifest(text) if text.contains("limit")),
            "{error:?}"
        );
        // The signature was never fetched: the cap comes first.
        assert_eq!(updater.transport().requests().len(), 1);
    }

    #[test]
    fn a_manifest_pinning_an_oversized_msi_is_refused_before_the_download() {
        let release = Release::new("big_msi_pinned");
        let msi = msi_bytes(0x41);
        let mut manifest = manifest("0.2.0", false, &msi);
        manifest.msi_size = MAX_APP_MSI_BYTES + 1;
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");
        let error = updater.check().expect_err("must refuse");
        assert!(
            matches!(&error, IntelError::InvalidManifest(text) if text.contains("msi_size")),
            "{error:?}"
        );
        assert!(updater
            .transport()
            .requests()
            .iter()
            .all(|request| !request.url.ends_with(".msi")));
    }

    #[test]
    fn an_msi_bigger_than_the_cap_is_refused_even_when_signed() {
        let release = Release::new("big_msi");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let honest = release.publish(&manifest, &msi, &SEED);
        // Re-sign a manifest that allows a big body, then serve a big body.
        let mut big_manifest = manifest.clone();
        big_manifest.msi_size = MAX_APP_MSI_BYTES;
        let bytes = manifest_bytes(&big_manifest);
        honest.publish(&format!("{BASE}/{APP_MANIFEST_NAME}"), None, &bytes);
        honest.publish(
            &format!("{BASE}/{APP_SIGNATURE_NAME}"),
            None,
            sign_manifest(&SEED, &bytes).as_bytes(),
        );
        // The signed manifest is *valid*; the body is not what it promised in size.
        let updater = release.updater(honest, "0.1.0");
        let found = match updater.check().expect("check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        let error = updater.fetch_and_stage(&found).expect_err("must refuse");
        assert!(
            matches!(&error, IntelError::InvalidManifest(text) if text.contains("pins")),
            "{error:?}"
        );

        // ...and the cap itself, at its boundary.
        assert!(body_within_cap(MAX_APP_MSI_BYTES as usize).is_ok());
        assert!(matches!(
            body_within_cap(MAX_APP_MSI_BYTES as usize + 1),
            Err(IntelError::InvalidManifest(text)) if text.contains("limit")
        ));
    }

    #[test]
    fn a_truncated_download_is_refused_and_named_as_a_size_mismatch() {
        let release = Release::new("truncated");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = Recorder::new(&release.server);
        let bytes = manifest_bytes(&manifest);
        transport.publish(&format!("{BASE}/{APP_MANIFEST_NAME}"), None, &bytes);
        transport.publish(
            &format!("{BASE}/{APP_SIGNATURE_NAME}"),
            None,
            sign_manifest(&SEED, &bytes).as_bytes(),
        );
        // The connection dies at 60% of the package.
        transport.publish(
            &format!("{BASE}/{}", manifest.msi_filename),
            None,
            &msi[..msi.len() * 6 / 10],
        );
        let updater = release.updater(transport, "0.1.0");
        let found = match updater.check().expect("check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        let error = updater.fetch_and_stage(&found).expect_err("must refuse");
        assert!(
            matches!(&error, IntelError::InvalidManifest(text) if text.contains("pins")),
            "{error:?}"
        );
        assert!(!release.dir.join("staging/app/0.2.0").exists());
    }

    #[test]
    fn unsafe_package_names_are_refused() {
        for name in [
            "../evil.msi",
            r"..\evil.msi",
            r"C:\evil.msi",
            "sub/evil.msi",
            "c:evil.msi",
            ".hidden.msi",
            "BlackWall-Setup-x64.exe",
            "",
        ] {
            assert!(
                safe_msi_name(name).is_err(),
                "`{name}` must be refused as a package name"
            );
        }
        assert!(safe_msi_name("BlackWall-Setup-x64.msi").is_ok());
        assert!(safe_msi_name("BlackWall-Setup-X64.MSI").is_ok());

        let release = Release::new("unsafe_name");
        let msi = msi_bytes(0x41);
        let mut manifest = manifest("0.2.0", false, &msi);
        manifest.msi_filename = "../evil.msi".to_string();
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");
        assert!(matches!(
            updater.check().expect_err("must refuse"),
            IntelError::InvalidManifest(_)
        ));
    }

    #[test]
    fn a_manifest_without_driver_changed_is_refused() {
        // The field is required precisely so this cannot be read as "false".
        let text = r#"{
            "schema": 1,
            "version": "0.2.0",
            "msi_filename": "BlackWall-Setup-x64.msi",
            "msi_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "msi_size": 65536,
            "published_at": 1799000000
        }"#;
        assert!(serde_json::from_str::<AppManifest>(text).is_err());
    }

    #[test]
    fn a_driver_change_is_carried_through_check_and_stage() {
        let release = Release::new("driver");
        let msi = msi_bytes(0x42);
        let manifest = manifest("1.0.0", true, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.9.0");
        let found = match updater.check().expect("check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        assert!(found.manifest.driver_changed);
        assert!(AppCheckOutcome::Available(found)
            .summary()
            .contains("driver_changed=true"));
    }

    #[test]
    fn a_304_ends_the_check_without_fetching_anything_else() {
        let release = Release::new("etag");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");
        let found = match updater.check().expect("first check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        // The caller dealt with the release; the next check is a 304.
        updater.remember(&found).expect("remember");
        let outcome = updater.check().expect("second check");
        assert!(
            matches!(outcome, AppCheckOutcome::NotModified { .. }),
            "{outcome:?}"
        );
        let requests = updater.transport().requests();
        let last = requests.last().expect("a request");
        assert_eq!(last.if_none_match.as_deref(), Some("\"v1\""));
    }

    #[test]
    fn a_release_that_was_only_found_is_found_again() {
        // Finding a release is not dealing with it. Until the caller says so, a conditional
        // check must come back with the release, not with a 304 that hides it.
        let release = Release::new("found_twice");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");
        assert!(matches!(
            updater.check().expect("first check"),
            AppCheckOutcome::Available(_)
        ));
        assert!(!release.dir.join("staging/app/app-manifest.etag").exists());
        let found = match updater.check().expect("second check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available again, got {other:?}"),
        };

        // Remembered, then forgotten: the release is back.
        updater.remember(&found).expect("remember");
        assert!(matches!(
            updater.check().expect("third check"),
            AppCheckOutcome::NotModified { .. }
        ));
        updater.forget().expect("forget");
        updater.forget().expect("forgetting twice is not an error");
        assert!(matches!(
            updater.check().expect("fourth check"),
            AppCheckOutcome::Available(_)
        ));
    }

    #[test]
    fn a_refused_answer_does_not_cache_its_etag() {
        // Otherwise one bad body would be "seen" forever: the next check would get 304 and
        // report "up to date" without ever looking again (the rule-set updater's wave-9 bug).
        let release = Release::new("no_cache_on_refusal");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &OTHER_SEED);
        let updater = release.updater(transport, "0.1.0");
        assert!(updater.check().is_err());
        assert!(!release.dir.join("staging/app/app-manifest.etag").exists());
    }

    #[test]
    fn the_placeholder_key_is_read_as_no_key_at_all() {
        // The placeholder alone, and the way the checked-in file carries it: comments, blank
        // lines and surrounding whitespace.
        assert!(pubkey_from_text(PLACEHOLDER_KEY).is_none());
        let commented = format!("# a comment line\n\n  {PLACEHOLDER_KEY}  \n");
        assert!(pubkey_from_text(&commented).is_none());
    }

    #[test]
    fn the_compiled_in_key_file_is_the_placeholder_or_a_usable_key() {
        // Until the owner runs the setup helper the file holds the placeholder and every
        // update is refused. Afterwards it holds their public key, and that key must build a
        // trust store. This test passes in both states so that committing the key does not
        // turn the suite red; what it refuses is a file that is neither.
        match pubkey_from_text(PUBKEY_FILE_TEXT) {
            None => {
                assert!(matches!(app_trust_key(), Err(IntelError::MissingTrustKey)));
                assert!(app_trust_key_optional().is_none());
            }
            Some(hex) => {
                let trust = app_trust_key().expect("the compiled-in key builds a trust store");
                assert_eq!(trust.public_key_hex(), hex.to_ascii_lowercase());
                assert!(app_trust_key_optional().is_some());
            }
        }
    }

    #[test]
    fn a_key_file_with_comments_is_parsed() {
        let key = public_key_for(&SEED);
        let text = format!("# 주석\n\n  {key}  \n");
        assert_eq!(pubkey_from_text(&text), Some(key.as_str()));
        assert!(pubkey_from_text("# only a comment\n").is_none());
        assert!(pubkey_from_text("nothex").is_none());
    }

    #[test]
    fn signing_helper_matches_the_verifier() {
        let message = b"{\"schema\":1}";
        let signature = sign_manifest(&SEED, message);
        trust(&SEED).verify(message, &signature).expect("verify");
        assert!(trust(&OTHER_SEED).verify(message, &signature).is_err());
        assert_eq!(seed_from_hex(&hex_encode(&SEED)), Some(SEED));
        assert!(seed_from_hex("00").is_none());
    }

    #[test]
    fn a_package_replaced_after_staging_is_caught_by_verify() {
        let release = Release::new("swapped_on_disk");
        let msi = msi_bytes(0x41);
        let manifest = manifest("0.2.0", false, &msi);
        let transport = release.publish(&manifest, &msi, &SEED);
        let updater = release.updater(transport, "0.1.0");
        let found = match updater.check().expect("check") {
            AppCheckOutcome::Available(found) => found,
            other => panic!("expected available, got {other:?}"),
        };
        let package = updater.fetch_and_stage(&found).expect("stage");
        package.verify().expect("still intact");
        let path = package.path().to_path_buf();
        let overwrite = std::fs::write(&path, vec![0u8; msi.len()]);

        // Two layers, and each host proves the one it has:
        //
        // * Windows refuses the second writer outright, because the package is held with
        //   `FILE_SHARE_READ` only — that is the guarantee the installer relies on, and a
        //   test that could overwrite here would mean the lock is not in place;
        // * elsewhere (no share modes on this filesystem) the swap succeeds, which is exactly
        //   why `verify()` re-hashes the path immediately before the installer is started.
        #[cfg(windows)]
        {
            assert!(
                overwrite.is_err(),
                "the held package must not be writable by another writer"
            );
            package
                .verify()
                .expect("the held package is still the verified one");
        }
        #[cfg(not(windows))]
        {
            overwrite.expect("overwrite");
            assert!(matches!(
                package.verify().expect_err("must notice"),
                IntelError::HashMismatch { .. }
            ));
        }
    }

    #[test]
    fn pruning_keeps_only_the_named_version() {
        let release = Release::new("prune");
        let msi = msi_bytes(0x41);
        let transport = Recorder::new(&release.server);
        for version in ["0.2.0", "0.2.1"] {
            let manifest = manifest(version, false, &msi);
            let bytes = manifest_bytes(&manifest);
            transport.publish(&format!("{BASE}/{APP_MANIFEST_NAME}"), None, &bytes);
            transport.publish(
                &format!("{BASE}/{APP_SIGNATURE_NAME}"),
                None,
                sign_manifest(&SEED, &bytes).as_bytes(),
            );
            transport.publish(&format!("{BASE}/{}", manifest.msi_filename), None, &msi);
            let updater = release.updater(transport.clone(), "0.1.0");
            let found = match updater.check().expect("check") {
                AppCheckOutcome::Available(found) => found,
                other => panic!("expected available, got {other:?}"),
            };
            updater.fetch_and_stage(&found).expect("stage");
        }
        let updater = release.updater(transport, "0.1.0");
        assert_eq!(updater.prune_staging(Some("0.2.1")).expect("prune"), 1);
        assert!(release.dir.join("staging/app/0.2.1").is_dir());
        assert!(!release.dir.join("staging/app/0.2.0").exists());
        assert_eq!(updater.prune_staging(None).expect("prune all"), 1);
    }

    #[test]
    fn a_network_failure_surfaces_as_a_transport_error() {
        let dir = scratch("offline");
        let transport = MockTransport::failing(IntelError::Transport("offline".to_string()));
        let updater = AppUpdater::new(transport, trust(&SEED), BASE, &dir, "0.1.0");
        assert!(matches!(
            updater.check().expect_err("must fail"),
            IntelError::Transport(_)
        ));
    }

    #[test]
    fn a_non_success_status_is_a_transport_error() {
        let dir = scratch("http404");
        let mut responses = Vec::new();
        let mut not_found = HttpResponse::ok(Vec::new());
        not_found.status = 404;
        responses.push(not_found);
        let transport = MockTransport::new(responses);
        let updater = AppUpdater::new(transport, trust(&SEED), BASE, &dir, "0.1.0");
        assert!(matches!(
            updater.check().expect_err("must fail"),
            IntelError::Transport(_)
        ));
    }

    #[test]
    fn the_current_version_parses_like_any_other() {
        let parsed = RuleVersion::parse("0.1.0").expect("version");
        assert_eq!(version_component(&parsed), "0.1.0");
        let pre = RuleVersion::parse("1.2.3-rc1").expect("version");
        assert_eq!(version_component(&pre), "1.2.3-rc1");
        // The running version is whatever Cargo.toml says, so this must not pin a number:
        // it has to parse and round-trip, whichever release this is.
        let running = AppUpdater::<MockTransport>::running_version();
        let parsed = RuleVersion::parse(running).expect("the running version parses");
        assert_eq!(version_component(&parsed), running);
    }
}
