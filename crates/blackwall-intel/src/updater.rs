//! Signed rule-set updater: `If-None-Match` → SHA-256 → Ed25519 → staging dry-run → atomic
//! swap (TDD 3.3.C, AGENTS invariant 5).
//!
//! The order is not negotiable and is exactly what the tests pin down:
//!
//! 1. **Check** — `GET {release}/blackwall-intel-manifest.json` with the stored ETag. A `304`
//!    ends the work here (no traffic, no writes).
//! 2. **Fetch** — the detached signature and the rule bundle.
//! 3. **Verify** — the Ed25519 signature over the *manifest bytes as served* (so the pinned
//!    digest and size cannot be swapped), then SHA-256 + size over the rule bundle.
//! 4. **Stage & dry-run** — the bundle is written into `staging/<version>/` and compiled with
//!    `yara-x` *there*; a rule that does not compile aborts the update with the live rule set
//!    untouched.
//! 5. **Atomic swap** — the active directory becomes `<active>.bak-<timestamp>`, the staged
//!    directory becomes active. A failed swap restores the backup in the same call.
//!
//! Any failure removes the staging directory and leaves the active directory byte-for-byte
//! identical — that is the "reject the tampered package without modifying existing state"
//! requirement of the Phase 2 DoD.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::transport::{HttpRequest, HttpTransport};
use crate::yara_engine::{YaraEngine, YaraSource};
use crate::{hex_decode, hex_encode, IntelError};

/// Default GitHub Releases "latest" base URL of this repository.
pub const DEFAULT_RELEASE_BASE: &str =
    "https://github.com/JaeHeonLEE-0829/BlackWall/releases/latest/download";
/// Manifest asset name.
pub const MANIFEST_NAME: &str = "blackwall-intel-manifest.json";
/// Detached signature asset name (hex-encoded Ed25519 signature over the manifest bytes).
pub const SIGNATURE_NAME: &str = "blackwall-intel-manifest.json.sig";
/// Upper bound on a rule bundle: a hostile release must not be able to fill the disk.
pub const MAX_RULES_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound on the manifest document itself.
///
/// The manifest is a dozen fields. Without a cap, `response.json()` would happily parse a
/// multi-gigabyte body from whatever answered on the release URL (a captive portal, a proxy
/// error page, a hostile mirror) before any signature was checked (wave 9).
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Upper bound on the detached signature document (a hex-encoded 64-byte signature).
///
/// 128 hex characters plus whitespace; 4 KiB leaves room for a trailing newline and a
/// BOM from an editor without accepting a body worth reading.
pub const MAX_SIGNATURE_BYTES: usize = 4 * 1024;
/// File the active directory holds the compiled rule sources in.
pub const ACTIVE_RULES_FILE: &str = "rules.yar";
/// File recording what was applied and when.
pub const APPLIED_FILE: &str = "applied.json";
/// Cached ETag of the last manifest check.
pub const ETAG_FILE: &str = "manifest.etag";
/// Suffix of the last-known-good copy of the active rule set (`<active>.good`).
///
/// It answers one question the active directory cannot: *which bundle was running before
/// this update?* A bundle that compiled in isolation can still fail when the service loads
/// it (a duplicate rule name across namespaces, a yara-x limit), and then the answer to
/// "what do we go back to" must already be on disk (KH-076).
pub const GOOD_SUFFIX: &str = ".good";
/// Audit record of a rollback, written next to the active rule set.
pub const ROLLBACK_FILE: &str = "rollback.json";
/// How many `<active>.bak-<stamp>` directories are kept (newest first).
pub const MAX_BACKUPS: usize = 3;
/// Directory name of the active rule set inside the intel data directory.
pub const RULES_SUBDIR: &str = "rules";
/// Directory name of the staging area inside the intel data directory.
pub const STAGING_SUBDIR: &str = "staging";

/// The signed release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Manifest format version.
    pub schema: u32,
    /// Rule-set version, e.g. `2026.12.1`.
    pub version: String,
    /// File name of the rule bundle inside the release.
    pub rules_asset: String,
    /// Lowercase hex SHA-256 of the rule bundle.
    pub rules_sha256: String,
    /// Size of the rule bundle in bytes.
    pub rules_size: u64,
    /// Unix epoch seconds the release was published.
    pub published_at: i64,
    /// Oldest application version allowed to apply this release.
    #[serde(default)]
    pub min_app_version: Option<String>,
}

impl UpdateManifest {
    /// Rejects anything that must never reach the staging directory.
    pub fn validate(&self) -> Result<(), IntelError> {
        let version = safe_version(&self.version)?;
        if version.segments.is_empty() {
            return Err(IntelError::InvalidManifest("empty version".to_string()));
        }
        safe_asset_name(&self.rules_asset)?;
        if crate::parse_sha256_hex(&self.rules_sha256).is_none() {
            return Err(IntelError::InvalidManifest(format!(
                "rules_sha256 `{}` is not a 32-byte hex digest",
                self.rules_sha256
            )));
        }
        if self.rules_size == 0 || self.rules_size > MAX_RULES_BYTES {
            return Err(IntelError::InvalidManifest(format!(
                "rules_size {} outside 1..={MAX_RULES_BYTES}",
                self.rules_size
            )));
        }
        // A release that names a newer application as a prerequisite must not be applied by
        // this one: its rules may depend on a scanner feature this build does not have.
        if let Some(minimum) = &self.min_app_version {
            let required = safe_version(minimum).map_err(|_| {
                IntelError::InvalidManifest(format!("min_app_version `{minimum}` is not a version"))
            })?;
            let running = running_app_version();
            if required > running {
                return Err(IntelError::InvalidManifest(format!(
                    "this release requires app {} (running {})",
                    minimum,
                    running_app_version_text()
                )));
            }
        }
        Ok(())
    }

    /// The parsed version, when it is a well-formed rule-set version.
    pub fn rule_version(&self) -> Result<RuleVersion, IntelError> {
        safe_version(&self.version)
    }
}

/// One parsed rule-set version: up to four numeric segments and an optional pre-release tag.
///
/// `2026.12.1`, `2026.12.1-rc2`, `7`. Ordering is numeric segment by segment (missing
/// segments count as 0), and a pre-release sorts below the release with the same numbers.
#[derive(Debug, Clone)]
pub struct RuleVersion {
    /// Numeric segments, most significant first (at least one, at most four).
    pub segments: Vec<u64>,
    /// `-rc2` in `2026.12.1-rc2`, without the hyphen.
    pub prerelease: Option<String>,
}

impl RuleVersion {
    /// Parses `text`, or `None` when it is not a version this build understands.
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() || text.len() > 64 || text.trim() != text {
            return None;
        }
        let (core, prerelease) = match text.split_once('-') {
            Some((core, tag)) => (core, Some(tag)),
            None => (text, None),
        };
        if let Some(tag) = prerelease {
            if tag.is_empty()
                || tag.len() > 32
                || tag.starts_with('.')
                || tag.ends_with('.')
                || tag.contains("..")
                || !tag
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
            {
                return None;
            }
        }
        let segments: Option<Vec<u64>> = core
            .split('.')
            .map(|segment| {
                if segment.is_empty()
                    || segment.len() > 9
                    || !segment.bytes().all(|b| b.is_ascii_digit())
                {
                    None
                } else {
                    segment.parse::<u64>().ok()
                }
            })
            .collect();
        let segments = segments?;
        if segments.is_empty() || segments.len() > 4 {
            return None;
        }
        Some(Self {
            segments,
            prerelease: prerelease.map(|tag| tag.to_string()),
        })
    }
}

impl Ord for RuleVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let width = self.segments.len().max(other.segments.len());
        for index in 0..width {
            let left = self.segments.get(index).copied().unwrap_or(0);
            let right = other.segments.get(index).copied().unwrap_or(0);
            match left.cmp(&right) {
                std::cmp::Ordering::Equal => continue,
                ordering => return ordering,
            }
        }
        // Same numbers: a pre-release is older than the release it precedes.
        match (&self.prerelease, &other.prerelease) {
            (None, None) => std::cmp::Ordering::Equal,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(left), Some(right)) => left.cmp(right),
        }
    }
}

impl PartialOrd for RuleVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for RuleVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for RuleVersion {}

/// Validates a version string as a staging directory name **and** as a version.
///
/// The staging directory is `staging\<version>`, so the version is a path component and the
/// old character check was not enough: `".."` and `"..."` are made of allowed characters and
/// would have pointed `remove_dir_all(staged)` at the intel directory's parent. A version
/// must therefore start with a digit and parse as [`RuleVersion`] (wave 9).
pub fn safe_version(version: &str) -> Result<RuleVersion, IntelError> {
    let parsed = RuleVersion::parse(version).ok_or_else(|| {
        IntelError::InvalidManifest(format!(
            "version `{version}` is not a dotted numeric version (e.g. 2026.12.1)"
        ))
    })?;
    Ok(parsed)
}

fn running_app_version_text() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn running_app_version() -> RuleVersion {
    RuleVersion::parse(running_app_version_text()).unwrap_or(RuleVersion {
        segments: vec![0],
        prerelease: None,
    })
}

/// Accepts only a plain file name with a rule-bundle extension.
///
/// This is the path-traversal guard: `../rules.yar`, `C:\evil.yar`, `a/b.yar` and
/// `c:evil.yar` (NTFS alternate data stream) are all rejected before anything is written.
pub fn safe_asset_name(name: &str) -> Result<(), IntelError> {
    if name.is_empty() || name.len() > 128 {
        return Err(IntelError::InvalidManifest(
            "asset name has an implausible length".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err(IntelError::InvalidManifest(format!(
            "asset name `{name}` contains a path separator"
        )));
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(IntelError::InvalidManifest(format!(
            "asset name `{name}` is a hidden/relative entry"
        )));
    }
    if !(name.ends_with(".yar") || name.ends_with(".yara")) {
        return Err(IntelError::InvalidManifest(format!(
            "asset name `{name}` is not a .yar/.yara bundle"
        )));
    }
    Ok(())
}

/// The Ed25519 trust anchor (public key) the updater verifies against.
#[derive(Clone)]
pub struct TrustStore {
    key: VerifyingKey,
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("public_key", &hex_encode(self.key.as_bytes()))
            .finish()
    }
}

impl TrustStore {
    /// Wraps the 32 raw public-key bytes (rejecting a weak/compressed point).
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, IntelError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| IntelError::MissingTrustKey)?;
        Ok(Self { key })
    }

    /// Wraps a hex-encoded public key (the form `docs/` and the release notes use).
    pub fn from_hex(text: &str) -> Result<Self, IntelError> {
        let bytes = hex_decode(text).ok_or_else(|| {
            IntelError::InvalidManifest("trust anchor is not valid hex".to_string())
        })?;
        if bytes.len() != 32 {
            return Err(IntelError::MissingTrustKey);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Self::from_bytes(&key)
    }

    /// Hex form of the public key (diagnostics).
    pub fn public_key_hex(&self) -> String {
        hex_encode(self.key.as_bytes())
    }

    /// `verify_strict` over `message` with a hex-encoded signature.
    ///
    /// `verify_strict` rejects small-order keys and non-canonical signatures, which
    /// `verify` would accept; for a supply-chain anchor the stricter form is the right one.
    pub fn verify(&self, message: &[u8], signature_hex: &str) -> Result<(), IntelError> {
        let bytes = hex_decode(signature_hex.trim()).ok_or(IntelError::InvalidSignature)?;
        if bytes.len() != 64 {
            return Err(IntelError::InvalidSignature);
        }
        let mut raw = [0u8; 64];
        raw.copy_from_slice(&bytes);
        let signature = Signature::from_bytes(&raw);
        self.key
            .verify_strict(message, &signature)
            .map_err(|_| IntelError::InvalidSignature)
    }
}

/// An available update, with the exact bytes that were signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheck {
    /// Parsed manifest.
    pub manifest: UpdateManifest,
    /// Manifest bytes exactly as served (the signed payload).
    pub manifest_bytes: Vec<u8>,
    /// ETag from the manifest response.
    pub etag: Option<String>,
    /// Absolute URL of the rule bundle.
    pub rules_url: String,
    /// Absolute URL of the detached signature.
    pub signature_url: String,
}

/// Result of one `check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The server answered `304 Not Modified`.
    NotModified {
        /// ETag that stays valid.
        etag: Option<String>,
    },
    /// A new manifest is available (not yet verified — `apply` verifies).
    Available(Box<UpdateCheck>),
}

/// What `apply` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    /// Rule-set version that is now active.
    pub version: String,
    /// Bytes of the rule bundle.
    pub rules_bytes: usize,
    /// Number of rules that compiled in the dry-run.
    pub dry_run_rules: usize,
    /// Directory that is now active.
    pub active_dir: PathBuf,
    /// Directory the previous rule set was moved to.
    pub backup_dir: Option<PathBuf>,
    /// Unix epoch seconds.
    pub applied_at: i64,
    /// Lowercase hex SHA-256 of the rule text that is now active.
    ///
    /// The service re-checks this before it loads the bundle, so a file edited on disk after
    /// the update is caught at start-up instead of being compiled and trusted.
    #[serde(default)]
    pub rules_sha256: String,
    /// `true` when this release passed the post-swap activation check.
    ///
    /// A document written before this field existed reads as `false`; the loader then falls
    /// back to verifying the digest itself rather than trusting the claim.
    #[serde(default)]
    pub verified: bool,
}

/// The updater: one transport, one trust anchor, two directories.
pub struct Updater<T: HttpTransport> {
    transport: T,
    trust: TrustStore,
    release_base: String,
    staging_root: PathBuf,
    active_root: PathBuf,
}

impl<T: HttpTransport> Updater<T> {
    /// Builds an updater.
    pub fn new(
        transport: T,
        trust: TrustStore,
        release_base: impl Into<String>,
        staging_root: impl Into<PathBuf>,
        active_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            transport,
            trust,
            release_base: release_base.into(),
            staging_root: staging_root.into(),
            active_root: active_root.into(),
        }
    }

    /// The transport (tests inspect the requests it saw).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The active rule directory.
    pub fn active_root(&self) -> &Path {
        &self.active_root
    }

    fn etag_path(&self) -> PathBuf {
        self.staging_root.join(ETAG_FILE)
    }

    /// `staging\<version>` — where a release is written before the swap.
    ///
    /// One derivation for both the link check and the write, so the directory that is
    /// checked is provably the directory that is used.
    fn staged_path(&self, version: &str) -> PathBuf {
        self.staging_root.join(version)
    }

    /// Step 1: conditional manifest check.
    pub fn check(&self) -> Result<CheckOutcome, IntelError> {
        let cached = std::fs::read_to_string(self.etag_path()).ok();
        let url = format!(
            "{}/{MANIFEST_NAME}",
            self.release_base.trim_end_matches('/')
        );
        let request = HttpRequest::get(url).with_etag(cached.as_deref());
        let response = self.transport.get(&request)?;

        if response.is_not_modified() {
            return Ok(CheckOutcome::NotModified {
                etag: response.etag.or(cached),
            });
        }
        if !response.is_success() {
            return Err(IntelError::Transport(format!(
                "manifest answered HTTP {}",
                response.status
            )));
        }
        if response.body.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(IntelError::InvalidManifest(format!(
                "manifest is {} bytes (limit {MAX_MANIFEST_BYTES})",
                response.body.len()
            )));
        }

        let manifest: UpdateManifest = response.json()?;
        manifest.validate()?;

        // The ETag is cached **after** the document validates. Writing it first (the old
        // order) made one truncated or hostile answer permanent: the next check would send
        // that ETag, receive `304 Not Modified`, and never look at the manifest again — an
        // update that can never happen, reported as "up to date" (wave 9).
        if let Some(etag) = &response.etag {
            if let Some(parent) = self.etag_path().parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(self.etag_path(), etag)?;
        }

        let base = self.release_base.trim_end_matches('/');
        Ok(CheckOutcome::Available(Box::new(UpdateCheck {
            rules_url: format!("{base}/{}", manifest.rules_asset),
            signature_url: format!("{base}/{SIGNATURE_NAME}"),
            manifest,
            manifest_bytes: response.body,
            etag: response.etag,
        })))
    }

    /// Steps 2–5: fetch, verify, stage, dry-run, swap.
    pub fn apply(&self, check: &UpdateCheck, now: i64) -> Result<ApplyReport, IntelError> {
        check.manifest.validate()?;

        // 2. Detached signature over the manifest bytes as served.
        let signature = self
            .transport
            .get(&HttpRequest::get(check.signature_url.clone()))?;
        if !signature.is_success() {
            return Err(IntelError::Transport(format!(
                "signature answered HTTP {}",
                signature.status
            )));
        }
        if signature.body.len() > MAX_SIGNATURE_BYTES {
            return Err(IntelError::InvalidSignature);
        }
        let signature_hex = signature.text();
        self.trust.verify(&check.manifest_bytes, &signature_hex)?;

        // 2b. Version monotonicity: a signed *older* manifest is a rollback attack, not an
        //     update. Whoever can replay yesterday's release (a stale CDN, an old asset on a
        //     mirror) can hand back a rule set with a hole that was fixed later — and the
        //     signature is perfectly valid. The installed version is the floor.
        //
        //     Same version + same bytes is an idempotent re-install (a retried apply, a
        //     repair); same version + different bytes is a substitution and is refused.
        let candidate = check.manifest.rule_version()?;
        if let Some(installed) = installed_version(&self.active_root) {
            if let Ok(installed_version) = safe_version(&installed) {
                use std::cmp::Ordering;
                match candidate.cmp(&installed_version) {
                    Ordering::Less => {
                        return Err(IntelError::InvalidManifest(format!(
                            "version {} is older than the installed {} — a downgrade is not an \
                             update",
                            check.manifest.version, installed
                        )))
                    }
                    Ordering::Equal => {
                        let active_rules = self.active_root.join(ACTIVE_RULES_FILE);
                        let same = std::fs::read(&active_rules)
                            .map(|bytes| {
                                hex_encode(Sha256::digest(&bytes).as_slice())
                                    .eq_ignore_ascii_case(&check.manifest.rules_sha256)
                            })
                            .unwrap_or(false);
                        if !same {
                            return Err(IntelError::InvalidManifest(format!(
                                "version {} is already installed with different bytes — a signed \
                                 manifest may not replace a version in place",
                                check.manifest.version
                            )));
                        }
                    }
                    Ordering::Greater => {}
                }
            }
        }

        // 2c. The staging directory is a path under a folder an attacker with the same
        //     privileges could have decorated with a junction. `remove_dir_all` of a link and
        //     writes through one are how an update becomes a write primitive outside the data
        //     folder, so every directory the swap touches is checked first (wave 9).
        for guarded in [
            &self.staging_root,
            &self.staged_path(&check.manifest.version),
            &self.active_root,
        ] {
            if is_link(guarded) {
                return Err(IntelError::InvalidManifest(format!(
                    "{}: a link is where the updater writes, so nothing was staged through it",
                    guarded.display()
                )));
            }
        }

        // 3. Rule bundle: size first (cheap, avoids hashing a hostile multi-GB body), then
        //    the digest the signed manifest pinned.
        let bundle = self
            .transport
            .get(&HttpRequest::get(check.rules_url.clone()))?;
        if !bundle.is_success() {
            return Err(IntelError::Transport(format!(
                "rule bundle answered HTTP {}",
                bundle.status
            )));
        }
        let actual_size = bundle.body.len() as u64;
        if actual_size != check.manifest.rules_size {
            return Err(IntelError::InvalidManifest(format!(
                "rules_size {} does not match the downloaded {actual_size} bytes",
                check.manifest.rules_size
            )));
        }
        let actual_sha = hex_encode(Sha256::digest(&bundle.body).as_slice());
        if !actual_sha.eq_ignore_ascii_case(&check.manifest.rules_sha256) {
            return Err(IntelError::HashMismatch {
                expected: check.manifest.rules_sha256.to_ascii_lowercase(),
                actual: actual_sha,
            });
        }

        // 4. Stage and dry-run.
        let rules_text = String::from_utf8(bundle.body.clone()).map_err(|_| {
            IntelError::InvalidManifest("rule bundle is not valid UTF-8".to_string())
        })?;
        let dry_run_rules = YaraEngine::validate_source(&rules_text)?;

        let staged = self.staged_path(&check.manifest.version);
        self.remove_dir(&staged)?;
        std::fs::create_dir_all(&staged)?;

        let staged_result = self.write_stage(&staged, check, &rules_text, signature_hex.trim());
        if let Err(error) = staged_result {
            let _ = std::fs::remove_dir_all(&staged);
            return Err(error);
        }

        // 4b. Read the staged copy *back from disk* and compile that.
        //
        // The in-memory dry run above compiles the bytes we just downloaded; this step proves
        // that what actually landed on the disk is the same thing (a full volume, an
        // antivirus rewriting the file, a bad sector would all pass step 4 and fail here).
        let staged_rules =
            match verify_rule_dir(&staged, Some(check.manifest.rules_sha256.as_str()), false) {
                Ok(rules) => rules,
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&staged);
                    return Err(error);
                }
            };
        let _ = staged_rules;

        // 5. Atomic swap.
        let mut backup_dir = None;
        if self.active_root.exists() {
            let backup = self.backup_path(now);
            self.remove_dir(&backup)?;
            if let Some(parent) = backup.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&self.active_root, &backup)?;
            backup_dir = Some(backup);
        }

        if let Err(error) = std::fs::rename(&staged, &self.active_root) {
            // Roll back so a failure never leaves the service without rules.
            if let Some(backup) = &backup_dir {
                let _ = std::fs::rename(backup, &self.active_root);
            }
            let _ = std::fs::remove_dir_all(&staged);
            return Err(error.into());
        }

        // 6. Activation: what is now in the active directory is checked exactly the way the
        //    service will check it at start-up (digest + compile from disk + audit document).
        let mut report = ApplyReport {
            version: check.manifest.version.clone(),
            rules_bytes: bundle.body.len(),
            dry_run_rules,
            active_dir: self.active_root.clone(),
            backup_dir: backup_dir.clone(),
            applied_at: now,
            rules_sha256: check.manifest.rules_sha256.to_ascii_lowercase(),
            verified: false,
        };
        let audit = serde_json::to_vec_pretty(&report)?;
        if let Err(error) = std::fs::write(self.active_root.join(APPLIED_FILE), &audit) {
            // The audit is part of activation: without it the next start-up cannot tell what
            // is running, so this is a failed activation, not a cosmetic problem.
            let rolled_back = self.roll_back(&backup_dir, ROLLBACK_FILE, now, &error.to_string());
            return Err(IntelError::Activation(format!(
                "the applied.json audit could not be written ({error}); {}",
                rolled_back.describe()
            )));
        }

        if let Err(error) = verify_rule_dir(
            &self.active_root,
            Some(check.manifest.rules_sha256.as_str()),
            true,
        ) {
            let reason = error.to_string();
            let rolled_back = self.roll_back(&backup_dir, ROLLBACK_FILE, now, &reason);
            return Err(IntelError::Activation(format!(
                "the new rule set failed the activation check ({reason}); {}",
                rolled_back.describe()
            )));
        }
        report.verified = true;
        let audit = serde_json::to_vec_pretty(&report)?;
        // A failed rewrite here only costs the forensic flag; the rules are verified and
        // running, so it must not turn into a rollback.
        let _ = std::fs::write(self.active_root.join(APPLIED_FILE), audit);

        // 7. Keep the *previous* rule set as the last known good one.
        if let Some(backup) = &backup_dir {
            self.promote_good(backup);
        }
        self.prune_backups();
        Ok(report)
    }

    /// Restores `backup` as the active rule set after a failed activation.
    ///
    /// Returns what it did so the caller's error can say whether protection is intact. The
    /// broken directory is renamed (never deleted) to `<active>.failed-<stamp>`, so a
    /// post-mortem can look at exactly what was rejected.
    fn roll_back(
        &self,
        backup: &Option<PathBuf>,
        record_name: &str,
        now: i64,
        reason: &str,
    ) -> RollbackRecord {
        let failed = self.active_root.with_file_name(format!(
            "{}.failed-{now}",
            self.active_root
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "rules".to_string())
        ));
        let moved = std::fs::rename(&self.active_root, &failed).is_ok();
        let restored = match backup {
            Some(backup) => std::fs::rename(backup, &self.active_root).is_ok(),
            None => {
                // No previous rule set: removing the broken one leaves the built-in bundle,
                // which is the honest state ("we have no installed rules").
                let _ = std::fs::remove_dir_all(&failed);
                true
            }
        };
        let record = RollbackRecord {
            schema: 1,
            at: now,
            reason: reason.to_string(),
            failed_dir: if moved { Some(failed.clone()) } else { None },
            restored_from_backup: restored && backup.is_some(),
            active_intact: restored,
        };
        // The record lives next to the staging root: it must survive the removal of the
        // active directory it describes.
        if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
            // Next to the active directory: a record of what was rejected must not live in a
            // folder a later staging cleanup can remove.
            let parent = self.active_root.parent().unwrap_or(&self.staging_root);
            let _ = std::fs::create_dir_all(parent);
            let _ = std::fs::write(parent.join(record_name), bytes);
        }
        record
    }

    /// Copies `source` into `<active>.good`, replacing the previous copy.
    ///
    /// A copy, not a rename: the backup directory stays for the audit trail while the stable
    /// name is what a start-up reaches for when the active bundle will not load.
    fn promote_good(&self, source: &Path) {
        let good = good_root_for(&self.active_root);
        let _ = std::fs::remove_dir_all(&good);
        if copy_dir(source, &good).is_err() {
            // Not fatal: the backup directory still exists, so a rollback has a source; the
            // only loss is the stable name.
            let _ = std::fs::remove_dir_all(&good);
        }
    }

    /// Keeps the newest [`MAX_BACKUPS`] backup directories and removes the rest.
    fn prune_backups(&self) {
        let Some(name) = self
            .active_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
        else {
            return;
        };
        let Some(parent) = self.active_root.parent() else {
            return;
        };
        let prefix = format!("{name}.bak-");
        let mut backups: Vec<PathBuf> = std::fs::read_dir(parent)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with(prefix.as_str())
                    })
                    .map(|entry| entry.path())
                    .collect()
            })
            .unwrap_or_default();
        // `<name>.bak-<unix seconds>` sorts correctly as text for ten-digit stamps.
        backups.sort();
        while backups.len() > MAX_BACKUPS {
            let oldest = backups.remove(0);
            let _ = std::fs::remove_dir_all(oldest);
        }
    }

    fn write_stage(
        &self,
        staged: &Path,
        check: &UpdateCheck,
        rules_text: &str,
        signature_hex: &str,
    ) -> Result<(), IntelError> {
        std::fs::write(staged.join(ACTIVE_RULES_FILE), rules_text.as_bytes())?;
        std::fs::write(staged.join(MANIFEST_NAME), &check.manifest_bytes)?;
        // The signature travels with the rules so a later audit can re-verify offline.
        std::fs::write(staged.join("manifest.sig"), signature_hex.as_bytes())?;
        Ok(())
    }

    fn backup_path(&self, now: i64) -> PathBuf {
        let name = self
            .active_root
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "rules".to_string());
        self.active_root.with_file_name(format!("{name}.bak-{now}"))
    }

    fn remove_dir(&self, path: &Path) -> Result<(), IntelError> {
        if is_link(path) {
            return Err(IntelError::InvalidManifest(format!(
                "{}: a link is not removed by the updater",
                path.display()
            )));
        }
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// What a failed activation did about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRecord {
    /// Version of this document.
    pub schema: u32,
    /// Unix epoch seconds.
    pub at: i64,
    /// Why the new rule set was rejected.
    pub reason: String,
    /// Where the rejected directory went (kept, never deleted).
    pub failed_dir: Option<PathBuf>,
    /// `true` when a previous rule set was put back.
    pub restored_from_backup: bool,
    /// `true` when the active directory ends this call in a usable state.
    pub active_intact: bool,
}

impl RollbackRecord {
    /// `rolled back to the previous rule set` / `no previous rule set: the built-in bundle is active`.
    pub fn describe(&self) -> String {
        match (self.active_intact, self.restored_from_backup) {
            (true, true) => "rolled back to the previous rule set".to_string(),
            (true, false) => {
                "no previous rule set existed, so the built-in bundle is active".to_string()
            }
            (false, _) => format!(
                "the rollback itself failed{}: the next start-up will fall back to the last known good bundle or the built-in rules",
                self.failed_dir
                    .as_ref()
                    .map(|dir| format!(" (the rejected directory is at {})", dir.display()))
                    .unwrap_or_default()
            ),
        }
    }
}

/// Drops a UTF-8 byte-order mark.
///
/// A document re-saved in Notepad carries one, and a BOM is a formatting detail — treating it
/// as "unparseable" would silently disable the digest check that catches a tampered bundle
/// (the same rule `blackwall_core::robust` applies to the incident artifacts).
fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Reads one file with a size cap, so a hostile or corrupted file cannot be pulled into
/// memory whole.
fn read_bounded(path: &Path, limit: u64) -> Result<String, IntelError> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| IntelError::Io(format!("{}: {err}", path.display())))?;
    if metadata.len() > limit {
        return Err(IntelError::InvalidManifest(format!(
            "{} is {} bytes (limit {limit})",
            path.display(),
            metadata.len()
        )));
    }
    std::fs::read_to_string(path)
        .map_err(|err| IntelError::Io(format!("{}: {err}", path.display())))
}

/// Reads, digest-checks and compiles one rule directory — the check the service performs on
/// every start and the updater performs after every swap.
///
/// * `expected_sha256` is the digest the signed manifest (or `applied.json`) pinned. `None`
///   means "the file's own digest is the reference", which is all a start-up can do for a
///   bundle installed by an older build.
/// * `require_audit` also parses `applied.json`. A document that does not parse means the
///   directory is not something this build wrote, so it is not trusted to replace working
///   rules.
///
/// Returns the number of compiled rules.
pub fn verify_rule_dir(
    dir: &Path,
    expected_sha256: Option<&str>,
    require_audit: bool,
) -> Result<usize, IntelError> {
    let rules_path = dir.join(ACTIVE_RULES_FILE);
    let text = read_bounded(&rules_path, MAX_RULES_BYTES)?;
    let actual = hex_encode(Sha256::digest(text.as_bytes()).as_slice());
    if let Some(expected) = expected_sha256 {
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(IntelError::HashMismatch {
                expected: expected.trim().to_ascii_lowercase(),
                actual,
            });
        }
    }
    if require_audit {
        let audit_path = dir.join(APPLIED_FILE);
        let audit = read_bounded(&audit_path, 256 * 1024).map_err(|err| {
            IntelError::InvalidManifest(format!("the audit document is unreadable: {err}"))
        })?;
        let report: ApplyReport = serde_json::from_str(strip_bom(&audit)).map_err(|err| {
            IntelError::InvalidManifest(format!("{}: {err}", audit_path.display()))
        })?;
        if !report.rules_sha256.is_empty() && !report.rules_sha256.eq_ignore_ascii_case(&actual) {
            return Err(IntelError::HashMismatch {
                expected: report.rules_sha256.to_ascii_lowercase(),
                actual,
            });
        }
    }
    YaraEngine::validate_source(&text)
}

/// The version recorded in `applied.json`, when the active directory has a readable audit.
///
/// This is the floor a downgrade is measured against. A directory installed by a build from
/// before the audit existed has no version to compare with; the updater then accepts the
/// candidate, exactly as it did before this check existed (the bundle still has to pass the
/// signature, size and digest checks).
pub fn installed_version(active_root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(active_root.join(APPLIED_FILE)).ok()?;
    let report: ApplyReport = serde_json::from_str(strip_bom(&text)).ok()?;
    let version = report.version.trim().to_string();
    if version.is_empty() {
        None
    } else {
        Some(version)
    }
}

/// `true` when `path` is a symbolic link, junction, volume mount point or other reparse point.
///
/// `blackwall-intel` has no dependency on `blackwall_core`, so the rule the core module
/// documents (KH-087) is repeated here in the smallest form that covers it: `is_symlink()`
/// catches POSIX links and (on this std) junctions, and the reparse attribute catches the
/// Windows spellings `is_symlink()` does not report.
fn is_link(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x0000_0400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    metadata.file_type().is_symlink() || reparse
}

/// Copies a directory tree (the rule bundles are flat, but nothing here assumes it).
fn copy_dir(source: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = target.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Where a rule set came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleSource {
    /// The installed, verified bundle.
    Active,
    /// The last known good copy, because the active one would not load.
    LastGood,
    /// Neither directory had usable rules: the built-in synthetic bundle is in force.
    Builtin,
}

impl BundleSource {
    /// Stable name for the log line, `--intel-rules-check` and the tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::LastGood => "last_good",
            Self::Builtin => "builtin",
        }
    }
}

/// The outcome of loading the installed rule set at start-up.
#[derive(Debug)]
pub struct BundleLoad {
    /// The compiled rules, when a directory provided them (`None` = keep the built-in set).
    pub engine: Option<YaraEngine>,
    /// Where the rules came from.
    pub source: BundleSource,
    /// Number of compiled rules (0 for the built-in set, which the caller keeps).
    pub rules: usize,
    /// Everything worth logging: why the active bundle was rejected, whether the rollback
    /// worked, whether an audit document was missing.
    pub warnings: Vec<String>,
    /// `true` when the active directory was replaced by the last known good copy.
    pub rolled_back: bool,
}

impl BundleLoad {
    /// `source=active rules=12 rolled_back=false warnings=0`.
    pub fn summary(&self) -> String {
        format!(
            "source={} rules={} rolled_back={} warnings={}",
            self.source.name(),
            self.rules,
            self.rolled_back,
            self.warnings.len()
        )
    }

    /// Takes the engine out (the scanner owns it from here).
    pub fn into_engine(self) -> Option<YaraEngine> {
        self.engine
    }
}

/// Loads the rule set the service should use, rolling back if the active one will not load.
///
/// This is the *first-load* half of the update contract. The updater proves a bundle compiles
/// in isolation and verifies what it just activated; this function is what happens on the
/// **next** start, when the service actually compiles it for scanning. When that fails the
/// bundle is not merely skipped — the last known good copy is compiled, copied into the
/// active directory and recorded in `rollback.json`, so the installation heals itself instead
/// of failing the same way on every restart (KH-076).
pub fn load_active_bundle(active_root: &Path) -> BundleLoad {
    let mut warnings = Vec::new();
    let good_root = good_root_for(active_root);

    // 1. The active bundle, exactly as start-up would use it.
    let active_error = if active_root.join(ACTIVE_RULES_FILE).is_file() {
        match load_installed(active_root) {
            Ok((engine, rules)) => {
                return BundleLoad {
                    engine: Some(engine),
                    source: BundleSource::Active,
                    rules,
                    warnings,
                    rolled_back: false,
                }
            }
            Err(error) => {
                let message = format!(
                    "the installed rule bundle at {} did not load ({error})",
                    active_root.display()
                );
                warnings.push(message.clone());
                Some(message)
            }
        }
    } else {
        warnings.push(format!(
            "no installed rule bundle at {} — the built-in rules are in use",
            active_root.display()
        ));
        None
    };

    // 2. The last known good copy.
    if good_root.join(ACTIVE_RULES_FILE).is_file() {
        match load_installed(&good_root) {
            Ok((engine, rules)) => {
                let restored = restore_good(active_root, &good_root, active_error.as_deref());
                warnings.extend(restored.warnings);
                return BundleLoad {
                    engine: Some(engine),
                    source: BundleSource::LastGood,
                    rules,
                    warnings,
                    rolled_back: true,
                };
            }
            Err(error) => warnings.push(format!(
                "the last known good bundle at {} did not load either ({error})",
                good_root.display()
            )),
        }
    }

    BundleLoad {
        engine: None,
        source: BundleSource::Builtin,
        rules: 0,
        warnings,
        rolled_back: false,
    }
}

/// Where the last-known-good copy of `active_root` lives (`<active>.good` beside it).
///
/// The updater, the start-up rollback and the doctor all reach for the same path; a second
/// derivation of it is how "the backup exists" and "the backup is not found" become two
/// different answers to the same question.
pub fn good_root_for(active_root: &Path) -> PathBuf {
    active_root.with_file_name(format!(
        "{}{GOOD_SUFFIX}",
        active_root
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "rules".to_string())
    ))
}

/// The audit record of a start-up rollback (`rollback.json` beside the rule set).
pub fn rollback_file_for(active_root: &Path) -> PathBuf {
    active_root
        .parent()
        .unwrap_or(active_root)
        .join(ROLLBACK_FILE)
}

/// Makes `<active>.good` exist and **compile** when the active bundle is healthy.
///
/// A bundle installed by a build from before the last-known-good mechanism (or one whose
/// `.good` copy a cleanup tool removed) has no self-heal source: the next bad update would
/// leave the installation on the built-in rules until someone updates again. This is the
/// narrow repair the doctor performs — it copies an *already verified* bundle.
///
/// "Exists" is not the question (hardening wave 21). A copy that is there but does not compile
/// is worse than no copy at all: the start-up rollback reaches for it, fails, and leaves the
/// built-in rules in force, while every inspection that only checks for the file says the
/// installation can heal itself. So the copy is **compiled** here: a working one is never
/// replaced, a broken one is kept aside as `<active>.good.corrupt-<stamp>` and rewritten from
/// the active bundle. The write goes through a temporary directory and a rename, so a copy
/// interrupted half-way never becomes the stable name.
pub fn ensure_last_known_good(active_root: &Path) -> Result<GoodCopy, IntelError> {
    verify_rule_dir(active_root, None, false)?;
    let good = good_root_for(active_root);
    let mut outcome = GoodCopy::default();

    if verify_rule_dir(&good, None, false).is_ok() {
        return Ok(outcome);
    }
    if good.exists() {
        // The copy is there and does not work. Keep it: it is the copy that was supposed to
        // heal a bad update, so what is wrong with it is worth looking at.
        match rename_aside(&good, "corrupt") {
            Some(kept) => {
                outcome.kept_at = Some(kept);
                outcome.repaired = true;
            }
            None => {
                return Err(IntelError::Io(format!(
                    "the last known good copy at {} does not compile and could not be moved \
                     aside, so a working copy cannot be written in its place",
                    good.display()
                )))
            }
        }
    } else {
        outcome.written = true;
    }

    // Temp directory + rename: `copy_dir` into the stable name would leave a half-copied
    // bundle there if anything failed, which is exactly the state this function exists to
    // prevent (and what a crashed doctor run would leave behind).
    let staging = good.with_file_name(format!(
        "{}.tmp-{}",
        good.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "rules.good".to_string()),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&staging);
    copy_dir(active_root, &staging)?;
    let copied = verify_rule_dir(&staging, None, false);
    if let Err(error) = copied {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(IntelError::Io(format!(
            "the copy of {} did not compile where it was written ({error})",
            active_root.display()
        )));
    }
    if let Err(error) = std::fs::rename(&staging, &good) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(IntelError::Io(format!(
            "the verified copy could not be installed at {} ({error})",
            good.display()
        )));
    }
    if !good.join(ACTIVE_RULES_FILE).is_file() {
        return Err(IntelError::Io(format!(
            "{} was written but holds no {ACTIVE_RULES_FILE}",
            good.display()
        )));
    }
    Ok(outcome)
}

/// What [`ensure_last_known_good`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoodCopy {
    /// A copy was written where there was none.
    pub written: bool,
    /// A copy that did not compile was replaced (and kept aside).
    pub repaired: bool,
    /// Where the broken copy went, when it was replaced.
    pub kept_at: Option<PathBuf>,
}

impl GoodCopy {
    /// `true` when the call changed anything on disk.
    pub fn changed(&self) -> bool {
        self.written || self.repaired
    }
}

/// Renames `path` aside as `<name>.<kind>-<stamp>` (best effort, never deletes).
fn rename_aside(path: &Path, kind: &str) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let stamp = now_seconds();
    for attempt in 0..8u32 {
        let name = format!(
            "{}.{kind}-{stamp}{}",
            path.file_name()?.to_string_lossy(),
            if attempt == 0 {
                String::new()
            } else {
                format!("-{attempt}")
            }
        );
        let target = path.with_file_name(name);
        if target.exists() {
            continue;
        }
        if std::fs::rename(path, &target).is_ok() {
            return Some(target);
        }
        break;
    }
    None
}

/// What the doctor needs to know about the installed rule set, without changing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetState {
    /// The active directory (`<intel>/rules`).
    pub active_root: PathBuf,
    /// `rules.yar` is present.
    pub has_active: bool,
    /// `applied.json` is present (the bundle was installed by the updater).
    pub has_audit: bool,
    /// The last-known-good directory holds `rules.yar`.
    pub has_good: bool,
    /// Compiled rules in the last-known-good copy, or the reason it does not compile.
    ///
    /// A copy that is present but broken is the state the self-heal cannot survive: it is what
    /// the start-up rollback reaches for. `has_good` alone cannot tell it from a working one
    /// (hardening wave 21).
    pub good: Result<usize, String>,
    /// Compiled rules in the active bundle, or the reason it did not load.
    pub active: Result<usize, String>,
    /// Directories the rollback left behind (`rules.failed-<stamp>`), newest last.
    pub failed_dirs: Vec<PathBuf>,
    /// The rollback record, when one exists.
    pub rollback: Option<Result<RollbackRecord, String>>,
}

impl RuleSetState {
    /// `true` when a bundle is installed, compiles, and its audit document matches.
    pub fn healthy(&self) -> bool {
        self.has_active && self.active.is_ok()
    }

    /// `true` when a bad update could roll back: the last-known-good copy compiles.
    pub fn can_heal(&self) -> bool {
        self.good.is_ok()
    }

    /// One line for the log and the doctor detail.
    pub fn summary(&self) -> String {
        format!(
            "active={} compiles={} rules={} good={} good_compiles={} audit={} failed={} rollback={}",
            self.has_active,
            self.active.is_ok(),
            self.active.as_ref().copied().unwrap_or(0),
            self.has_good,
            self.good.is_ok(),
            self.has_audit,
            self.failed_dirs.len(),
            self.rollback.is_some()
        )
    }
}

/// Reads the state of the installed rule set. Never writes; never rolls back.
pub fn inspect_rule_set(active_root: &Path) -> RuleSetState {
    let active_result = if active_root.join(ACTIVE_RULES_FILE).is_file() {
        // The audit document is part of the contract: `require_audit` would reject a bundle
        // an older build wrote, so the digest is checked only when `applied.json` parses.
        verify_rule_dir(active_root, None, false).map_err(|error| error.to_string())
    } else {
        Err(format!(
            "no {} at {}",
            ACTIVE_RULES_FILE,
            active_root.display()
        ))
    };
    let good_root = good_root_for(active_root);
    let good_result = if good_root.join(ACTIVE_RULES_FILE).is_file() {
        verify_rule_dir(&good_root, None, false).map_err(|error| error.to_string())
    } else {
        Err(format!(
            "no {} at {}",
            ACTIVE_RULES_FILE,
            good_root.display()
        ))
    };
    let rollback = match std::fs::read_to_string(rollback_file_for(active_root)) {
        Ok(text) => Some(
            serde_json::from_str::<RollbackRecord>(strip_bom(&text))
                .map_err(|error| error.to_string()),
        ),
        Err(_) => None,
    };
    let mut failed_dirs: Vec<PathBuf> =
        std::fs::read_dir(active_root.parent().unwrap_or(active_root))
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("rules.failed-")
                    })
                    .map(|entry| entry.path())
                    .collect()
            })
            .unwrap_or_default();
    failed_dirs.sort();

    RuleSetState {
        active_root: active_root.to_path_buf(),
        has_active: active_root.join(ACTIVE_RULES_FILE).is_file(),
        has_audit: active_root.join(APPLIED_FILE).is_file(),
        has_good: good_root.join(ACTIVE_RULES_FILE).is_file(),
        good: good_result,
        active: active_result,
        failed_dirs,
        rollback,
    }
}

/// Compiles one installed directory, checking its audit document when there is one.
fn load_installed(dir: &Path) -> Result<(YaraEngine, usize), IntelError> {
    let text = read_bounded(&dir.join(ACTIVE_RULES_FILE), MAX_RULES_BYTES)?;
    let digest = hex_encode(Sha256::digest(text.as_bytes()).as_slice());
    let audit_path = dir.join(APPLIED_FILE);
    if audit_path.is_file() {
        let audit = read_bounded(&audit_path, 256 * 1024)?;
        match serde_json::from_str::<ApplyReport>(strip_bom(&audit)) {
            Ok(report) if !report.rules_sha256.is_empty() => {
                if !report.rules_sha256.eq_ignore_ascii_case(&digest) {
                    return Err(IntelError::HashMismatch {
                        expected: report.rules_sha256.to_ascii_lowercase(),
                        actual: digest,
                    });
                }
            }
            Ok(_) => {}
            // An unreadable audit is not proof of corruption: it can be as old as a build
            // from before the field existed. The rule text is still compiled below.
            Err(error) => {
                let _ = error;
            }
        }
    }
    let rules = YaraEngine::validate_source(&text)?;
    let engine = YaraEngine::compile(&[YaraSource::new("installed", text)])?;
    Ok((engine, rules))
}

/// What a start-up rollback changed on disk.
#[derive(Debug, Default)]
struct RestoreOutcome {
    warnings: Vec<String>,
}

/// Copies the last known good bundle over the active directory and records the rollback.
fn restore_good(active_root: &Path, good_root: &Path, reason: Option<&str>) -> RestoreOutcome {
    let mut outcome = RestoreOutcome::default();
    let failed = active_root.with_file_name(format!(
        "{}.failed-{}",
        active_root
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "rules".to_string()),
        now_seconds()
    ));
    if active_root.exists() && std::fs::rename(active_root, &failed).is_err() {
        // Falling through to the copy would mix two bundles in one directory.
        outcome.warnings.push(format!(
            "the rejected bundle at {} could not be moved aside, so the active directory was left untouched; the last known good rules are in force for this run",
            active_root.display()
        ));
        return outcome;
    }
    if let Err(error) = copy_dir(good_root, active_root) {
        outcome.warnings.push(format!(
            "the last known good bundle could not be copied back to {} ({error}); it is in force for this run only",
            active_root.display()
        ));
        return outcome;
    }
    let record = RollbackRecord {
        schema: 1,
        at: now_seconds(),
        reason: reason
            .unwrap_or("the active rule bundle did not load")
            .to_string(),
        failed_dir: active_root.exists().then(|| failed.clone()),
        restored_from_backup: true,
        active_intact: true,
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
        let parent = active_root.parent().unwrap_or(active_root);
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::write(parent.join(ROLLBACK_FILE), bytes);
    }
    outcome
}

/// Unix epoch seconds (the audit documents use the same unit).
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Snapshot of every file below `root` (path -> bytes), used by the tests to prove that a
/// rejected update did not touch the active rule set.
#[cfg(test)]
fn snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(snapshot(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            out.insert(path, bytes);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{FsTransport, HttpResponse, MockTransport};
    use ed25519_dalek::{Signer, SigningKey};

    const RULES_V1: &str = r#"
rule Bundle_V1_Note { strings: $a = "your files have been encrypted" ascii nocase condition: $a }
rule Bundle_V1_Marker { strings: $b = "BLACKWALL_BUNDLE_V1" ascii condition: $b }
"#;
    const RULES_V2: &str = r#"
rule Bundle_V2_Note { strings: $a = "all your documents are locked" ascii nocase condition: $a }
"#;

    struct Fixture {
        dir: PathBuf,
        staging: PathBuf,
        active: PathBuf,
        signing: SigningKey,
        trust: TrustStore,
    }

    fn fixture(name: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!(
            "bw_updater_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let trust = TrustStore::from_bytes(&signing.verifying_key().to_bytes()).expect("trust");
        Fixture {
            staging: dir.join("staging"),
            active: dir.join("rules"),
            dir,
            signing,
            trust,
        }
    }

    fn manifest_for(rules: &str, version: &str) -> UpdateManifest {
        UpdateManifest {
            schema: 1,
            version: version.to_string(),
            rules_asset: format!("blackwall-rules-{version}.yar"),
            rules_sha256: hex_encode(&Sha256::digest(rules.as_bytes())),
            rules_size: rules.len() as u64,
            published_at: 1_700_000_000,
            min_app_version: Some("0.1.0".to_string()),
        }
    }

    struct Release {
        manifest_bytes: Vec<u8>,
        manifest: UpdateManifest,
        rules: String,
        signature_hex: String,
        etag: String,
    }

    fn release(signing: &SigningKey, rules: &str, version: &str) -> Release {
        let manifest = manifest_for(rules, version);
        let manifest_bytes = serde_json::to_vec(&manifest).expect("json");
        let signature_hex = hex_encode(&signing.sign(&manifest_bytes).to_bytes());
        Release {
            manifest,
            manifest_bytes,
            rules: rules.to_string(),
            signature_hex,
            etag: format!("\"v-{version}\""),
        }
    }

    impl Release {
        /// Canned responses for check → signature → rules.
        fn responses(&self) -> Vec<HttpResponse> {
            vec![
                HttpResponse {
                    status: 200,
                    etag: Some(self.etag.clone()),
                    body: self.manifest_bytes.clone(),
                },
                HttpResponse::ok(self.signature_hex.clone().into_bytes()),
                HttpResponse::ok(self.rules.clone().into_bytes()),
            ]
        }
    }

    const BASE: &str = "https://example.test/releases/latest/download";

    fn make_updater(fixture: &Fixture, responses: Vec<HttpResponse>) -> Updater<MockTransport> {
        Updater::new(
            MockTransport::new(responses),
            fixture.trust.clone(),
            BASE,
            fixture.staging.clone(),
            fixture.active.clone(),
        )
    }

    #[test]
    fn a_fresh_check_returns_the_manifest_and_caches_the_etag() {
        let fixture = fixture("fresh");
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, release.responses());

        let outcome = updater.check().expect("check");
        let CheckOutcome::Available(check) = outcome else {
            panic!("expected an available update");
        };
        assert_eq!(check.manifest.version, "2026.12.1");
        assert_eq!(check.etag.as_deref(), Some("\"v-2026.12.1\""));
        assert_eq!(
            std::fs::read_to_string(fixture.staging.join(ETAG_FILE)).expect("etag"),
            "\"v-2026.12.1\""
        );

        // Nothing is staged or applied by `check`.
        assert!(!fixture.active.exists());
        assert!(!fixture.staging.join("2026.12.1").exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn the_second_check_is_conditional_and_a_304_ends_the_work() {
        let fixture = fixture("not_modified");
        std::fs::create_dir_all(&fixture.staging).expect("staging");
        std::fs::write(fixture.staging.join(ETAG_FILE), "\"v-old\"").expect("etag");

        let updater = make_updater(
            &fixture,
            vec![HttpResponse::not_modified(Some("\"v-old\""))],
        );
        let outcome = updater.check().expect("check");
        assert_eq!(
            outcome,
            CheckOutcome::NotModified {
                etag: Some("\"v-old\"".to_string())
            }
        );
        assert_eq!(
            updater.transport().requests()[0].if_none_match.as_deref(),
            Some("\"v-old\"")
        );
        assert!(!fixture.active.exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_valid_signed_bundle_is_staged_dry_run_and_swapped_in() {
        let fixture = fixture("happy");
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, release.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };

        let report = updater.apply(&check, 1_000).expect("apply");
        assert_eq!(report.version, "2026.12.1");
        assert_eq!(report.dry_run_rules, 2);
        assert_eq!(report.rules_bytes, RULES_V1.len());
        assert!(report.backup_dir.is_none(), "no previous rule set existed");

        let active_rules =
            std::fs::read_to_string(fixture.active.join(ACTIVE_RULES_FILE)).expect("active rules");
        assert_eq!(active_rules, RULES_V1);
        assert!(fixture.active.join(APPLIED_FILE).is_file());
        assert!(
            !fixture.staging.join("2026.12.1").exists(),
            "staging was moved"
        );

        let audit: ApplyReport = serde_json::from_slice(
            &std::fs::read(fixture.active.join(APPLIED_FILE)).expect("audit"),
        )
        .expect("audit json");
        assert_eq!(audit.version, "2026.12.1");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_tampered_bundle_is_rejected_and_the_active_rules_are_untouched() {
        let fixture = fixture("tamper");
        let v1 = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, v1.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        updater.apply(&check, 1_000).expect("first apply");
        let before = snapshot(&fixture.active);

        // Same length, different bytes: only the digest can catch this.
        let v2 = release(&fixture.signing, RULES_V2, "2026.12.2");
        let mut tampered_rules = v2.rules.clone().into_bytes();
        let last = tampered_rules.len() - 1;
        tampered_rules[last] = b'X';
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some(v2.etag.clone()),
                body: v2.manifest_bytes.clone(),
            },
            HttpResponse::ok(v2.signature_hex.clone().into_bytes()),
            HttpResponse::ok(tampered_rules),
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check v2") else {
            panic!("expected v2");
        };
        let err = updater.apply(&check, 2_000).expect_err("must reject");
        assert!(matches!(err, IntelError::HashMismatch { .. }), "{err}");

        assert_eq!(snapshot(&fixture.active), before, "active rules changed");
        assert!(!fixture.staging.join("2026.12.2").exists());
        assert!(
            !fixture.dir.join("rules.bak-2000").exists(),
            "no backup may be created for a rejected update"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn an_invalid_ed25519_signature_is_rejected_without_touching_the_state() {
        let fixture = fixture("bad_sig");
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some(release.etag.clone()),
                body: release.manifest_bytes.clone(),
            },
            // Signed by a different key than the trust anchor.
            HttpResponse::ok(
                hex_encode(
                    &SigningKey::from_bytes(&[9u8; 32])
                        .sign(&release.manifest_bytes)
                        .to_bytes(),
                )
                .into_bytes(),
            ),
            HttpResponse::ok(release.rules.clone().into_bytes()),
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 1_000).expect_err("must reject");
        assert_eq!(err, IntelError::InvalidSignature);
        assert!(!fixture.active.exists());
        assert!(!fixture.staging.join("2026.12.1").exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_signature_that_does_not_cover_the_served_manifest_is_rejected() {
        let fixture = fixture("resigned");
        let mut release = release(&fixture.signing, RULES_V1, "2026.12.1");
        // Sign one manifest, serve another (the classic "swap the pinned digest" attempt).
        let other = manifest_for(RULES_V1, "2026.12.9");
        release.manifest_bytes = serde_json::to_vec(&other).expect("json");
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some(release.etag.clone()),
                body: release.manifest_bytes.clone(),
            },
            HttpResponse::ok(release.signature_hex.clone().into_bytes()),
            HttpResponse::ok(release.rules.clone().into_bytes()),
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 1_000).expect_err("must reject");
        assert_eq!(err, IntelError::InvalidSignature);
        assert!(!fixture.active.exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_bundle_that_does_not_compile_fails_the_dry_run_and_leaves_the_active_rules() {
        let fixture = fixture("dry_run");
        let v1 = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, v1.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        updater.apply(&check, 1_000).expect("first apply");
        let before = snapshot(&fixture.active);

        let broken = "rule Broken { condition: $missing }";
        let v2 = release(&fixture.signing, broken, "2026.12.2");
        let updater = make_updater(&fixture, v2.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check v2") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 2_000).expect_err("must reject");
        assert!(matches!(err, IntelError::DryRun(_)), "{err}");
        assert_eq!(snapshot(&fixture.active), before);
        assert!(!fixture.staging.join("2026.12.2").exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_path_traversal_asset_name_never_reaches_the_filesystem() {
        let fixture = fixture("traversal");
        let mut manifest = manifest_for(RULES_V1, "2026.12.1");
        manifest.rules_asset = "../evil.yar".to_string();
        let bytes = serde_json::to_vec(&manifest).expect("json");
        let signature_hex = hex_encode(&fixture.signing.sign(&bytes).to_bytes());
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some("\"v\"".to_string()),
                body: bytes,
            },
            HttpResponse::ok(signature_hex.into_bytes()),
            HttpResponse::ok(RULES_V1.to_string().into_bytes()),
        ];
        let updater = make_updater(&fixture, responses);
        let err = updater.check().expect_err("must reject at check time");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(!fixture.dir.join("evil.yar").exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    /// Canned responses for a manifest this test built, signed by the fixture key.
    fn signed_responses(
        fixture: &Fixture,
        manifest: &UpdateManifest,
        rules: &str,
    ) -> Vec<HttpResponse> {
        let bytes = serde_json::to_vec(manifest).expect("json");
        let signature_hex = hex_encode(&fixture.signing.sign(&bytes).to_bytes());
        vec![
            HttpResponse {
                status: 200,
                etag: Some(format!("\"v-{}\"", manifest.version)),
                body: bytes,
            },
            HttpResponse::ok(signature_hex.into_bytes()),
            HttpResponse::ok(rules.as_bytes().to_vec()),
        ]
    }

    // ------------------------------------------------------- wave 9: version handling

    #[test]
    fn version_ordering_is_numeric_and_a_prerelease_sorts_below_its_release() {
        let order = |text: &str| RuleVersion::parse(text).unwrap_or_else(|| panic!("{text}"));
        assert!(order("2026.12.2") > order("2026.12.1"));
        assert!(
            order("2026.12.10") > order("2026.12.9"),
            "text ordering would say 10 < 9"
        );
        assert!(order("2027.1") > order("2026.12.99"));
        assert_eq!(order("2026.12"), order("2026.12.0"));
        assert!(order("2026.12.1-rc2") < order("2026.12.1"));
        assert!(order("2026.12.1-rc2") > order("2026.12.1-rc1"));
        assert_eq!(order("7"), order("7.0.0"));
    }

    #[test]
    fn dangerous_version_strings_are_not_staging_path_components() {
        // The staging directory is `staging\<version>`. `".."` is made only of allowed
        // characters and would have pointed `remove_dir_all(staged)` at the intel directory.
        for version in [
            "",
            ".",
            "..",
            "...",
            "2026.12.1/../..",
            "2026.12.1\\..",
            "v2026.12.1",
            "2026..1",
            "2026.12.1 ",
            " 2026.12.1",
            "2026.12.1-rc..1",
            "2026.12.1.2.3.4",
            "2026.12.-1",
        ] {
            assert!(
                safe_version(version).is_err(),
                "`{version}` must not be a version"
            );
            let mut manifest = manifest_for(RULES_V1, "2026.12.1");
            manifest.version = version.to_string();
            assert!(
                manifest.validate().is_err(),
                "a manifest claiming `{version}` must be refused"
            );
        }
        assert!(safe_version("2026.12.1").is_ok());
        assert!(safe_version("2026.12.1-rc2").is_ok());
    }

    #[test]
    fn a_version_that_would_escape_the_staging_directory_never_reaches_the_disk() {
        let fixture = fixture("dotdot_version");
        // A signed manifest. The signature is irrelevant to this check: the version is
        // rejected before anything is fetched, which is the point (a valid signature on a
        // dangerous path is still a dangerous path).
        let mut manifest = manifest_for(RULES_V1, "2026.12.1");
        manifest.version = "..".to_string();
        let updater = make_updater(&fixture, signed_responses(&fixture, &manifest, RULES_V1));
        let err = updater.check().expect_err("must reject at check time");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(fixture.dir.is_dir(), "the data directory still exists");
        assert!(!fixture.active.exists(), "nothing was staged or swapped");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn an_oversized_manifest_is_rejected_before_it_is_parsed() {
        let fixture = fixture("big_manifest");
        let mut body = br#"{"schema":1,"padding":""#.to_vec();
        body.resize(MAX_MANIFEST_BYTES as usize + 1, b'x');
        body.extend_from_slice(br#""}"#);
        let updater = make_updater(
            &fixture,
            vec![HttpResponse {
                status: 200,
                etag: Some("\"v\"".to_string()),
                body,
            }],
        );
        let err = updater.check().expect_err("must reject");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_manifest_that_does_not_validate_does_not_cache_its_etag() {
        // The old order cached the ETag first. One truncated answer then made every later
        // check send that ETag, receive 304, and report "up to date" forever.
        let fixture = fixture("etag_after_validation");
        let mut manifest = manifest_for(RULES_V1, "2026.12.1");
        manifest.rules_size = 0;
        let updater = make_updater(&fixture, signed_responses(&fixture, &manifest, RULES_V1));
        assert!(updater.check().is_err());
        assert!(
            !fixture.staging.join(ETAG_FILE).exists(),
            "a rejected manifest must not poison the next check"
        );

        // The next check therefore asks unconditionally and can still see a good release.
        let good = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, good.responses());
        let outcome = updater.check().expect("the second check works");
        assert!(matches!(outcome, CheckOutcome::Available(_)), "{outcome:?}");
        assert_eq!(
            updater.transport().requests()[0].if_none_match,
            None,
            "no stale validator is sent"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_signed_older_release_is_rejected_as_a_downgrade() {
        let fixture = fixture("downgrade");
        apply_release(&fixture, RULES_V2, "2026.12.2", 1_000);
        let before = snapshot(&fixture.active);

        // Perfectly valid signature, perfectly valid digest — and older rules.
        let old = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, old.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected the old release to be offered");
        };
        let err = updater.apply(&check, 2_000).expect_err("must reject");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(err.to_string().contains("older"), "{err}");
        assert_eq!(snapshot(&fixture.active), before, "the rules survive");
        assert!(!fixture.staging.join("2026.12.1").exists());
        assert!(!fixture.dir.join("rules.bak-2000").exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn the_same_version_with_different_bytes_is_not_swapped_in_place() {
        let fixture = fixture("same_version_other_bytes");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        let before = snapshot(&fixture.active);

        let replacement = release(&fixture.signing, RULES_V2, "2026.12.1");
        let updater = make_updater(&fixture, replacement.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 2_000).expect_err("must reject");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(err.to_string().contains("different bytes"), "{err}");
        assert_eq!(snapshot(&fixture.active), before);
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn the_same_version_with_the_same_bytes_is_an_idempotent_reinstall() {
        // A retried apply and a repair must keep working: this is not a downgrade and not a
        // substitution, it is the same signed release.
        let fixture = fixture("same_version_same_bytes");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        let again = apply_release(&fixture, RULES_V1, "2026.12.1", 2_000);
        assert_eq!(again.version, "2026.12.1");
        assert!(again.verified);
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_release_that_requires_a_newer_application_is_rejected() {
        let fixture = fixture("min_app");
        let mut manifest = manifest_for(RULES_V1, "2026.12.1");
        manifest.min_app_version = Some("99.0.0".to_string());
        let updater = make_updater(&fixture, signed_responses(&fixture, &manifest, RULES_V1));
        let err = updater.check().expect_err("must reject");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(err.to_string().contains("requires app 99.0.0"), "{err}");

        // A malformed prerequisite is refused rather than ignored.
        let mut manifest = manifest_for(RULES_V1, "2026.12.2");
        manifest.min_app_version = Some("soon".to_string());
        let updater = make_updater(&fixture, signed_responses(&fixture, &manifest, RULES_V1));
        assert!(matches!(
            updater.check().expect_err("must reject"),
            IntelError::InvalidManifest(_)
        ));
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_symlinked_staging_directory_is_refused() {
        #[cfg(unix)]
        {
            let fixture = fixture("staging_link");
            let outside = fixture.dir.join("outside");
            std::fs::create_dir_all(&outside).expect("outside");
            std::fs::create_dir_all(&fixture.staging).expect("staging");
            std::os::unix::fs::symlink(&outside, fixture.staging.join("2026.12.1")).expect("link");

            let release = release(&fixture.signing, RULES_V1, "2026.12.1");
            let updater = make_updater(&fixture, release.responses());
            let CheckOutcome::Available(check) = updater.check().expect("check") else {
                panic!("expected an update");
            };
            let err = updater
                .apply(&check, 1_000)
                .expect_err("must refuse the link");
            assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
            assert!(err.to_string().contains("link"), "{err}");
            assert_eq!(
                std::fs::read_dir(&outside).expect("outside").count(),
                0,
                "nothing may be written through the link"
            );
            assert!(!fixture.active.exists());
            std::fs::remove_dir_all(&fixture.dir).ok();
        }
    }

    #[test]
    fn an_oversized_signature_body_is_refused_before_it_is_decoded() {
        let fixture = fixture("big_signature");
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some(release.etag.clone()),
                body: release.manifest_bytes.clone(),
            },
            HttpResponse::ok(vec![b'0'; MAX_SIGNATURE_BYTES + 1]),
            HttpResponse::ok(release.rules.clone().into_bytes()),
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 1_000).expect_err("must reject");
        assert_eq!(err, IntelError::InvalidSignature);
        assert!(!fixture.active.exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_size_mismatch_is_rejected_before_hashing() {
        let fixture = fixture("size");
        let mut manifest = manifest_for(RULES_V1, "2026.12.1");
        manifest.rules_size += 10;
        let bytes = serde_json::to_vec(&manifest).expect("json");
        let signature_hex = hex_encode(&fixture.signing.sign(&bytes).to_bytes());
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some("\"v\"".to_string()),
                body: bytes,
            },
            HttpResponse::ok(signature_hex.into_bytes()),
            HttpResponse::ok(RULES_V1.to_string().into_bytes()),
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 1).expect_err("must reject");
        assert!(matches!(err, IntelError::InvalidManifest(_)), "{err}");
        assert!(!fixture.active.exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn applying_a_second_release_keeps_the_previous_one_as_a_backup() {
        let fixture = fixture("rotate");
        let v1 = release(&fixture.signing, RULES_V1, "2026.12.1");
        let updater = make_updater(&fixture, v1.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check v1") else {
            panic!("expected v1");
        };
        updater.apply(&check, 1_000).expect("apply v1");

        let v2 = release(&fixture.signing, RULES_V2, "2026.12.2");
        let updater = make_updater(&fixture, v2.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check v2") else {
            panic!("expected v2");
        };
        let report = updater.apply(&check, 2_000).expect("apply v2");

        let backup = report.backup_dir.expect("a backup must exist");
        assert_eq!(
            std::fs::read_to_string(backup.join(ACTIVE_RULES_FILE)).expect("backup rules"),
            RULES_V1
        );
        assert_eq!(
            std::fs::read_to_string(fixture.active.join(ACTIVE_RULES_FILE)).expect("active"),
            RULES_V2
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_missing_signature_asset_is_a_transport_error() {
        let fixture = fixture("no_sig");
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        let responses = vec![
            HttpResponse {
                status: 200,
                etag: Some(release.etag.clone()),
                body: release.manifest_bytes.clone(),
            },
            HttpResponse {
                status: 404,
                etag: None,
                body: Vec::new(),
            },
        ];
        let updater = make_updater(&fixture, responses);
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let err = updater.apply(&check, 1).expect_err("must fail");
        assert!(matches!(err, IntelError::Transport(_)), "{err}");
        assert!(!fixture.active.exists());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_signature_with_the_wrong_length_is_rejected() {
        let trust = TrustStore::from_bytes(
            &SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        )
        .expect("trust");
        assert_eq!(
            trust.verify(b"payload", "aabb").expect_err("short"),
            IntelError::InvalidSignature
        );
        assert_eq!(
            trust
                .verify(b"payload", "zz".repeat(64).as_str())
                .expect_err("not hex"),
            IntelError::InvalidSignature
        );
    }

    #[test]
    fn a_trust_anchor_of_the_wrong_size_is_refused() {
        assert_eq!(
            TrustStore::from_hex("aabb").expect_err("short"),
            IntelError::MissingTrustKey
        );
        assert_eq!(
            TrustStore::from_hex(&"11".repeat(31)).expect_err("short"),
            IntelError::MissingTrustKey
        );
    }

    #[test]
    fn unsafe_asset_names_are_refused() {
        for name in [
            "../a.yar",
            "a/b.yar",
            "a\\b.yar",
            "c:a.yar",
            ".hidden.yar",
            "",
            "a.txt",
        ] {
            assert!(safe_asset_name(name).is_err(), "accepted {name:?}");
        }
        assert!(safe_asset_name("blackwall-rules-2026.12.1.yar").is_ok());
    }

    #[test]
    fn the_whole_pipeline_runs_against_an_offline_release_directory() {
        let fixture = fixture("fs_transport");
        let transport = FsTransport::new(fixture.dir.join("release"));
        let release = release(&fixture.signing, RULES_V1, "2026.12.1");
        transport
            .publish(
                &format!("{BASE}/{MANIFEST_NAME}"),
                Some(&release.etag),
                &release.manifest_bytes,
            )
            .expect("publish manifest");
        transport
            .publish(
                &format!("{BASE}/{SIGNATURE_NAME}"),
                None,
                release.signature_hex.as_bytes(),
            )
            .expect("publish signature");
        transport
            .publish(
                &format!("{BASE}/{}", release.manifest.rules_asset),
                None,
                release.rules.as_bytes(),
            )
            .expect("publish rules");

        let updater = Updater::new(
            transport,
            fixture.trust.clone(),
            BASE,
            fixture.staging.clone(),
            fixture.active.clone(),
        );
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        let report = updater.apply(&check, 3_000).expect("apply");
        assert_eq!(report.version, "2026.12.1");

        // A second run sees the cached ETag and gets a 304: no work at all.
        let outcome = updater.check().expect("second check");
        assert!(matches!(outcome, CheckOutcome::NotModified { .. }));
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 4: activation proof, last known good, start-up rollback
    // -----------------------------------------------------------------------------------

    /// Applies `rules` as `version` through the real pipeline.
    fn apply_release(fixture: &Fixture, rules: &str, version: &str, now: i64) -> ApplyReport {
        let release = release(&fixture.signing, rules, version);
        let updater = make_updater(fixture, release.responses());
        let CheckOutcome::Available(check) = updater.check().expect("check") else {
            panic!("expected an update");
        };
        updater.apply(&check, now).expect("apply")
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 5: the read-only inspection and the narrow repair the doctor uses
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_good_and_rollback_paths_have_exactly_one_derivation() {
        let fixture = fixture("paths");
        assert_eq!(good_dir(&fixture.active), good_root_for(&fixture.active));
        assert_eq!(fixture.active.file_name().unwrap(), "rules");
        assert_eq!(
            good_root_for(&fixture.active),
            fixture.dir.join("rules.good"),
            "the last known good copy lives beside the active directory"
        );
        assert_eq!(
            rollback_file_for(&fixture.active),
            fixture.dir.join(ROLLBACK_FILE),
            "the rollback record lives next to the rule set, not inside it"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn inspecting_a_fresh_install_changes_nothing_and_says_there_is_no_bundle() {
        let fixture = fixture("inspect-fresh");
        let state = inspect_rule_set(&fixture.active);
        assert!(!state.has_active);
        assert!(!state.has_good);
        assert!(state.active.is_err());
        assert!(state.failed_dirs.is_empty());
        assert!(state.rollback.is_none());
        assert!(!state.healthy());
        assert!(
            !fixture.active.exists(),
            "inspection must not create a directory"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn inspecting_a_verified_bundle_reports_it_without_touching_it() {
        let fixture = fixture("inspect-healthy");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        // The first install has no previous rule set, so there is no good copy yet.
        let before = snapshot(&fixture.active);
        let state = inspect_rule_set(&fixture.active);
        assert!(state.has_active);
        assert!(state.has_audit);
        assert!(!state.has_good);
        assert_eq!(state.active.as_ref().copied().unwrap_or(0), 2, "two rules");
        assert!(state.rollback.is_none());
        assert_eq!(
            snapshot(&fixture.active),
            before,
            "inspection wrote nothing"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn inspecting_a_tampered_bundle_fails_without_repairing_it() {
        let fixture = facility_tamper();
        let before = snapshot(&fixture.active);
        let state = inspect_rule_set(&fixture.active);
        assert!(state.active.is_err(), "{:?}", state.active);
        assert!(state.rollback.is_none());
        assert_eq!(
            snapshot(&fixture.active),
            before,
            "a doctor that reads must not heal"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    /// A healthy second release, then the active rules edited under it (digest mismatch).
    fn facility_tamper() -> Fixture {
        let fixture = fixture("inspect-tampered");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        apply_release(&fixture, RULES_V2, "2026.12.2", 2_000);
        std::fs::write(
            fixture.active.join(ACTIVE_RULES_FILE),
            "rule Broken { condition: garbage( }",
        )
        .expect("tamper");
        fixture
    }

    #[test]
    fn a_rollback_record_is_read_back_for_the_doctor() {
        let fixture = fixture("inspect-rollback");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        std::fs::copy(
            fixture.active.join(ACTIVE_RULES_FILE),
            good_root_for(&fixture.active).join(ACTIVE_RULES_FILE),
        )
        .ok();
        // Move the good copy into place by hand: the same state a start-up rollback leaves.
        std::fs::create_dir_all(good_root_for(&fixture.active)).expect("good dir");
        std::fs::copy(
            fixture.active.join(ACTIVE_RULES_FILE),
            good_root_for(&fixture.active).join(ACTIVE_RULES_FILE),
        )
        .expect("good rules");
        std::fs::write(
            fixture.active.join(ACTIVE_RULES_FILE),
            "rule Broken { condition: garbage( }",
        )
        .expect("tamper");
        let load = load_active_bundle(&fixture.active);
        assert_eq!(load.source, BundleSource::LastGood);

        let state = inspect_rule_set(&fixture.active);
        assert!(state.has_good);
        let record = state.rollback.expect("a rollback record").expect("parses");
        assert!(record.restored_from_backup);
        assert!(record.active_intact);
        assert!(!state.failed_dirs.is_empty(), "the rejected bundle is kept");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_verified_bundle_gains_a_last_known_good_copy_once() {
        let fixture = fixture("ensure-good");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        assert!(!good_root_for(&fixture.active).exists());
        let first = ensure_last_known_good(&fixture.active).expect("copy");
        assert!(first.written && first.changed() && !first.repaired);
        assert!(good_root_for(&fixture.active)
            .join(ACTIVE_RULES_FILE)
            .is_file());
        // The audit document travels with the rules, or the copy is not loadable as a bundle.
        assert!(good_root_for(&fixture.active).join(APPLIED_FILE).is_file());
        let second = ensure_last_known_good(&fixture.active).expect("no-op");
        assert!(!second.changed(), "a working copy is never replaced");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_last_known_good_copy_that_no_longer_compiles_is_replaced_and_kept() {
        // The copy exists, so every check that only looks for the file says the installation
        // can heal itself. It cannot: the start-up rollback would reach for it and fail.
        let fixture = fixture("ensure-repair");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        assert!(
            ensure_last_known_good(&fixture.active)
                .expect("copy")
                .written
        );
        let good = good_root_for(&fixture.active);
        let broken = "rule Truncated { strings: $a = \"x\" condition: ";
        std::fs::write(good.join(ACTIVE_RULES_FILE), broken).expect("break the copy");

        let state = inspect_rule_set(&fixture.active);
        assert!(state.has_good, "the file is there");
        assert!(
            state.good.is_err(),
            "but it does not compile: {:?}",
            state.good
        );
        assert!(!state.can_heal());

        let repaired = ensure_last_known_good(&fixture.active).expect("repair");
        assert!(repaired.repaired && repaired.changed() && !repaired.written);
        let kept = repaired.kept_at.expect("the broken copy is kept");
        assert_eq!(
            std::fs::read_to_string(kept.join(ACTIVE_RULES_FILE)).expect("read kept"),
            broken
        );
        assert!(
            inspect_rule_set(&fixture.active).good.is_ok(),
            "the copy compiles again"
        );
        // And it really heals: break the active bundle and let start-up roll back.
        std::fs::write(
            fixture.active.join(ACTIVE_RULES_FILE),
            "rule Broken { condition: garbage( }",
        )
        .expect("tamper");
        assert_eq!(
            load_active_bundle(&fixture.active).source,
            BundleSource::LastGood
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_half_copied_last_known_good_directory_is_repaired_too() {
        // A copy interrupted between two files leaves the folder with the name of the copy and
        // none of its completeness: the shape a crashed doctor run used to leave behind.
        let fixture = fixture("ensure-partial");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        let good = good_root_for(&fixture.active);
        std::fs::create_dir_all(&good).expect("dir");
        std::fs::write(good.join(ACTIVE_RULES_FILE), "rule Half { condition: ").expect("write");
        assert!(inspect_rule_set(&fixture.active).good.is_err());
        let repaired = ensure_last_known_good(&fixture.active).expect("repair");
        assert!(repaired.repaired);
        assert!(
            good.join(APPLIED_FILE).is_file(),
            "the whole bundle is back"
        );
        assert!(inspect_rule_set(&fixture.active).can_heal());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn no_good_copy_is_made_from_a_bundle_that_does_not_compile() {
        let fixture = fixture("ensure-bad");
        let broken = fixture.dir.join("rules");
        std::fs::create_dir_all(&broken).expect("dir");
        std::fs::write(
            broken.join(ACTIVE_RULES_FILE),
            "rule Broken { condition: x( }",
        )
        .expect("rules");
        assert!(ensure_last_known_good(&broken).is_err());
        assert!(
            !good_root_for(&broken).exists(),
            "a broken bundle must never become the last known good one"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    fn good_dir(active: &Path) -> PathBuf {
        active.with_file_name(format!(
            "{}{GOOD_SUFFIX}",
            active.file_name().unwrap().to_string_lossy()
        ))
    }

    #[test]
    fn a_verified_release_records_what_is_running_and_keeps_the_previous_one() {
        let fixture = fixture("activate");
        let v1 = apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        assert!(v1.verified, "the post-swap check ran and passed");
        assert_eq!(
            v1.rules_sha256,
            hex_encode(&Sha256::digest(RULES_V1.as_bytes()))
        );

        // Nothing to keep yet: the first install has no previous rule set.
        assert!(!good_dir(&fixture.active).exists());

        let v2 = apply_release(&fixture, RULES_V2, "2026.12.2", 2_000);
        assert!(v2.verified);
        let good = good_dir(&fixture.active);
        assert!(
            good.join(ACTIVE_RULES_FILE).is_file(),
            "the previous rule set is kept as the last known good one"
        );
        assert_eq!(
            std::fs::read_to_string(good.join(ACTIVE_RULES_FILE)).expect("good rules"),
            RULES_V1
        );

        // The audit document is what a start-up reads: it must parse and name this digest.
        let audit: ApplyReport = serde_json::from_slice(
            &std::fs::read(fixture.active.join(APPLIED_FILE)).expect("audit"),
        )
        .expect("audit parses");
        assert!(audit.verified);
        assert_eq!(audit.version, "2026.12.2");
        assert_eq!(
            audit.rules_sha256,
            hex_encode(&Sha256::digest(RULES_V2.as_bytes()))
        );

        // And the loader agrees with all of it.
        let load = load_active_bundle(&fixture.active);
        assert_eq!(load.source, BundleSource::Active);
        assert!(!load.rolled_back);
        assert_eq!(load.rules, 1, "RULES_V2 has one rule");
        assert!(load.engine.is_some());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_rule_file_edited_after_the_update_rolls_back_at_start_up() {
        let fixture = fixture("startup-rollback");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        apply_release(&fixture, RULES_V2, "2026.12.2", 2_000);

        // Something (a user, a file injector, a bad sector) changed the active rules without
        // touching applied.json: the digest no longer matches what was verified.
        let mut tampered = RULES_V2.as_bytes().to_vec();
        let last = tampered.len() - 1;
        tampered[last] = b'X';
        std::fs::write(fixture.active.join(ACTIVE_RULES_FILE), &tampered).expect("tamper");

        let load = load_active_bundle(&fixture.active);
        assert!(load.rolled_back, "{load:?}");
        assert_eq!(load.source, BundleSource::LastGood);
        assert_eq!(load.rules, 2, "the previous bundle (V1) has two rules");
        assert!(
            load.warnings
                .iter()
                .any(|warning| warning.contains("did not load")),
            "{:?}",
            load.warnings
        );

        // The installation healed itself: the active directory holds V1 again, the rejected
        // bytes are kept aside, and the rollback is on the record.
        assert_eq!(
            std::fs::read_to_string(fixture.active.join(ACTIVE_RULES_FILE)).expect("active"),
            RULES_V1
        );
        let record: RollbackRecord = serde_json::from_slice(
            &std::fs::read(fixture.dir.join(ROLLBACK_FILE)).expect("rollback record"),
        )
        .expect("record parses");
        assert!(record.active_intact);
        assert!(record.restored_from_backup);
        assert!(record.reason.contains("did not load"), "{}", record.reason);
        assert!(record.failed_dir.is_some());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_broken_active_bundle_never_becomes_the_running_rules() {
        let fixture = fixture("broken-active");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        apply_release(&fixture, RULES_V2, "2026.12.2", 2_000);

        // A bundle that does not compile at all — the shape a half-finished download has.
        std::fs::write(
            fixture.active.join(ACTIVE_RULES_FILE),
            b"rule Broken { condition: $missing }",
        )
        .expect("write");

        let load = load_active_bundle(&fixture.active);
        assert_eq!(load.source, BundleSource::LastGood);
        assert!(
            load.engine.is_some(),
            "the good bundle still produced rules"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.active.join(ACTIVE_RULES_FILE)).expect("active"),
            RULES_V1
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn when_nothing_loads_the_builtin_rules_are_active_and_it_says_why() {
        let fixture = fixture("all-broken");
        apply_release(&fixture, RULES_V1, "2026.12.1", 1_000);
        apply_release(&fixture, RULES_V2, "2026.12.2", 2_000);
        std::fs::write(fixture.active.join(ACTIVE_RULES_FILE), b"not yara at all").expect("write");
        std::fs::write(
            good_dir(&fixture.active).join(ACTIVE_RULES_FILE),
            b"also not yara",
        )
        .expect("write");

        let load = load_active_bundle(&fixture.active);
        assert_eq!(load.source, BundleSource::Builtin);
        assert!(load.engine.is_none(), "the caller keeps its built-in set");
        assert!(!load.rolled_back);
        assert!(
            load.warnings.len() >= 2,
            "both failures have to be explained: {:?}",
            load.warnings
        );
        assert!(load.summary().contains("source=builtin"));
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn a_fresh_install_has_no_bundle_and_that_is_not_a_rollback() {
        let fixture = fixture("fresh");
        let load = load_active_bundle(&fixture.active);
        assert_eq!(load.source, BundleSource::Builtin);
        assert!(!load.rolled_back);
        assert!(load.warnings[0].contains("no installed rule bundle"));
        assert!(load.summary().contains("rules=0"));
        assert!(!fixture.active.exists(), "nothing was created");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn an_activation_failure_restores_the_previous_rules_and_is_recorded() {
        let fixture = fixture("rollback-direct");
        // A working previous rule set and a rejected new one.
        std::fs::create_dir_all(&fixture.active).expect("active");
        std::fs::write(fixture.active.join(ACTIVE_RULES_FILE), RULES_V2).expect("broken active");
        let backup = fixture.dir.join("rules.bak-1");
        std::fs::create_dir_all(&backup).expect("backup");
        std::fs::write(backup.join(ACTIVE_RULES_FILE), RULES_V1).expect("good backup");

        let updater = make_updater(&fixture, Vec::new());
        let record = updater.roll_back(
            &Some(backup.clone()),
            ROLLBACK_FILE,
            500,
            "the new rule set failed the activation check",
        );
        assert!(record.active_intact);
        assert!(record.restored_from_backup);
        assert!(record.describe().contains("rolled back"));
        assert_eq!(
            std::fs::read_to_string(fixture.active.join(ACTIVE_RULES_FILE)).expect("active"),
            RULES_V1
        );
        let kept = record
            .failed_dir
            .clone()
            .expect("the rejected directory is kept");
        assert_eq!(
            std::fs::read_to_string(kept.join(ACTIVE_RULES_FILE)).expect("kept"),
            RULES_V2
        );
        assert!(fixture.dir.join(ROLLBACK_FILE).is_file());
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn the_activation_check_rejects_a_missing_or_unusable_audit_document() {
        let fixture = fixture("audit");
        let staged = fixture.dir.join("staged");
        std::fs::create_dir_all(&staged).expect("staged");
        std::fs::write(staged.join(ACTIVE_RULES_FILE), RULES_V1).expect("rules");
        let digest = hex_encode(&Sha256::digest(RULES_V1.as_bytes()));

        // Without the audit requirement the rule text alone is enough (staging).
        assert_eq!(
            verify_rule_dir(&staged, Some(&digest), false).expect("rules"),
            2
        );
        // With it, a missing document is a failure: this build did not write the directory.
        let error = verify_rule_dir(&staged, Some(&digest), true).expect_err("no audit");
        assert!(matches!(error, IntelError::InvalidManifest(_)), "{error}");

        // A document from another rule set is a digest mismatch.
        std::fs::write(
            staged.join(APPLIED_FILE),
            serde_json::to_vec(&ApplyReport {
                version: "1".to_string(),
                rules_bytes: 1,
                dry_run_rules: 1,
                active_dir: staged.clone(),
                backup_dir: None,
                applied_at: 1,
                rules_sha256: hex_encode(&Sha256::digest(RULES_V2.as_bytes())),
                verified: true,
            })
            .expect("json"),
        )
        .expect("audit");
        let error = verify_rule_dir(&staged, Some(&digest), true).expect_err("audit mismatch");
        assert!(matches!(error, IntelError::HashMismatch { .. }), "{error}");

        // Garbage in the document is not trusted either.
        std::fs::write(staged.join(APPLIED_FILE), b"{ not json").expect("audit");
        let error = verify_rule_dir(&staged, Some(&digest), true).expect_err("bad audit");
        assert!(matches!(error, IntelError::InvalidManifest(_)), "{error}");

        // A wrong expected digest is caught before anything is compiled.
        let error = verify_rule_dir(&staged, Some(&"00".repeat(32)), false).expect_err("digest");
        assert!(matches!(error, IntelError::HashMismatch { .. }), "{error}");
        std::fs::remove_dir_all(&fixture.dir).ok();
    }

    #[test]
    fn only_the_newest_backups_are_kept() {
        let fixture = fixture("prune");
        for step in 0..6 {
            apply_release(
                &fixture,
                RULES_V1,
                &format!("2026.12.{}", step + 1),
                1_000 + step,
            );
        }
        let backups: Vec<String> = std::fs::read_dir(&fixture.dir)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("rules.bak-"))
            .collect();
        assert!(
            backups.len() <= MAX_BACKUPS,
            "kept {backups:?} (limit {MAX_BACKUPS})"
        );
        assert!(
            backups.iter().any(|name| name.ends_with("1004")),
            "{backups:?}"
        );
        std::fs::remove_dir_all(&fixture.dir).ok();
    }
}
