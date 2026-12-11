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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::transport::{HttpRequest, HttpTransport};
use crate::yara_engine::YaraEngine;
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
/// File the active directory holds the compiled rule sources in.
pub const ACTIVE_RULES_FILE: &str = "rules.yar";
/// File recording what was applied and when.
pub const APPLIED_FILE: &str = "applied.json";
/// Cached ETag of the last manifest check.
pub const ETAG_FILE: &str = "manifest.etag";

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
        if self.version.trim().is_empty() {
            return Err(IntelError::InvalidManifest("empty version".to_string()));
        }
        if self.version.len() > 64
            || !self
                .version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(IntelError::InvalidManifest(format!(
                "version `{}` contains unsafe characters",
                self.version
            )));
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
        Ok(())
    }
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

        if let Some(etag) = &response.etag {
            if let Some(parent) = self.etag_path().parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(self.etag_path(), etag)?;
        }

        let manifest: UpdateManifest = response.json()?;
        manifest.validate()?;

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
        let signature_hex = signature.text();
        self.trust.verify(&check.manifest_bytes, &signature_hex)?;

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

        let staged = self.staging_root.join(&check.manifest.version);
        self.remove_dir(&staged)?;
        std::fs::create_dir_all(&staged)?;

        let staged_result = self.write_stage(&staged, check, &rules_text, signature_hex.trim());
        if let Err(error) = staged_result {
            let _ = std::fs::remove_dir_all(&staged);
            return Err(error);
        }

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

        let report = ApplyReport {
            version: check.manifest.version.clone(),
            rules_bytes: bundle.body.len(),
            dry_run_rules,
            active_dir: self.active_root.clone(),
            backup_dir,
            applied_at: now,
        };
        let audit = serde_json::to_vec_pretty(&report)?;
        std::fs::write(self.active_root.join(APPLIED_FILE), audit)?;
        Ok(report)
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
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// Snapshot of every file below `root` (path -> bytes), used by the tests to prove that a
/// rejected update did not touch the active rule set.
#[cfg(test)]
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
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

        fn check(&self, base: &str) -> UpdateCheck {
            UpdateCheck {
                manifest: self.manifest.clone(),
                manifest_bytes: self.manifest_bytes.clone(),
                etag: Some(self.etag.clone()),
                rules_url: format!("{base}/{}", self.manifest.rules_asset),
                signature_url: format!("{base}/{SIGNATURE_NAME}"),
            }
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
}
