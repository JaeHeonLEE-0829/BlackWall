//! Abuse.ch 2-Tier synchronisation (KH-001).
//!
//! **Tier 1 — zero config.** A public, keyless IOC snapshot published as a GitHub Release
//! asset is pulled with a conditional request. The stored ETag goes out as `If-None-Match`;
//! a `304 Not Modified` costs no traffic and no writes, a `200` is parsed into
//! `ioc_hashes` / `ioc_network` and the new ETag is remembered in `sync_meta`.
//!
//! **Tier 2 — optional `Auth-Key`.** The user may paste their free abuse.ch key; it is
//! encrypted with DPAPI (`CryptProtectData`, user scope) and only ever attached to requests
//! whose URL is an abuse.ch endpoint. Suspicious processes (`Score >= 60`) are then checked
//! against MalwareBazaar `get_info` in real time.
//!
//! Nothing here hardcodes a key, and [`AuthKey`]'s `Debug` prints `***redacted***` so a key
//! can never reach a log line, a panic message or an incident report.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::db::{HashIoc, NetworkIoc, SyncMeta, ThreatDb};
use crate::transport::{HttpRequest, HttpTransport};
use crate::{hex_encode, IntelError};

/// Public Tier 1 feed (GitHub Releases "latest" asset of this repository).
pub const TIER1_FEED_URL: &str =
    "https://github.com/JaeHeonLEE-0829/BlackWall/releases/latest/download/blackwall-intel-feed.json";

/// MalwareBazaar community API root.
pub const MALWAREBAZAAR_API: &str = "https://mb-api.abuse.ch/api/v1/";
/// ThreatFox community API root.
pub const THREATFOX_API: &str = "https://threatfox-api.abuse.ch/api/v1/";
/// `feed_key` used in `sync_meta` for the Tier 1 snapshot.
pub const TIER1_FEED_KEY: &str = "tier1_feed";
/// ThreatFox drops IOCs that have not been seen for six months (TDD 3.3.B).
pub const SIX_MONTHS_SECS: i64 = 180 * 24 * 60 * 60;
/// Minimum plausible length of an abuse.ch key; shorter values are rejected before storage.
pub const MIN_AUTH_KEY_LEN: usize = 16;
/// Maximum accepted key length (abuse.ch keys are 32–64 hex/base64 characters).
pub const MAX_AUTH_KEY_LEN: usize = 256;

/// A validated abuse.ch `Auth-Key`.
///
/// The value is deliberately not `Display` and its `Debug` is redacted; [`AuthKey::expose`]
/// exists only for the request builder.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthKey(String);

impl AuthKey {
    /// Validates and wraps a key. Rejects empty, too short/long or whitespace-containing
    /// values, which catches a paste with a trailing newline before it reaches a header.
    pub fn new(raw: impl Into<String>) -> Result<Self, IntelError> {
        let raw = raw.into();
        let trimmed = raw.trim();
        if trimmed.len() < MIN_AUTH_KEY_LEN || trimmed.len() > MAX_AUTH_KEY_LEN {
            return Err(IntelError::InvalidAuthKey(format!(
                "length {} outside {MIN_AUTH_KEY_LEN}..={MAX_AUTH_KEY_LEN}",
                trimmed.len()
            )));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(IntelError::InvalidAuthKey(
                "key contains whitespace or control characters".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// The raw header value. Only the transport may call this.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthKey(***redacted***)")
    }
}

/// Where a Tier 2 key is kept.
pub trait SecretStore: Send + Sync {
    /// Encrypts and persists `key`.
    fn store(&self, key: &AuthKey) -> Result<(), IntelError>;
    /// Loads and decrypts the stored key, if any.
    fn load(&self) -> Result<Option<AuthKey>, IntelError>;
    /// Removes the stored key.
    fn clear(&self) -> Result<(), IntelError>;
}

/// In-memory store for tests and for `--console` runs without a data directory.
#[derive(Default)]
pub struct MemorySecretStore {
    slot: Mutex<Option<AuthKey>>,
}

impl MemorySecretStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn store(&self, key: &AuthKey) -> Result<(), IntelError> {
        *self.slot.lock().expect("secret store poisoned") = Some(key.clone());
        Ok(())
    }

    fn load(&self) -> Result<Option<AuthKey>, IntelError> {
        Ok(self.slot.lock().expect("secret store poisoned").clone())
    }

    fn clear(&self) -> Result<(), IntelError> {
        *self.slot.lock().expect("secret store poisoned") = None;
        Ok(())
    }
}

/// One hash entry of the public Tier 1 snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedHashEntry {
    /// 64-character hex SHA-256.
    pub sha256: String,
    /// Malware family.
    pub family: String,
    /// Overrides the default `feed_snapshot` source.
    #[serde(default)]
    pub source: Option<String>,
    /// Feed confidence, 0..=100.
    #[serde(default)]
    pub confidence: Option<u8>,
    /// Unix epoch seconds.
    #[serde(default)]
    pub first_seen: Option<i64>,
    /// Unix epoch seconds; absent means "permanent".
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// One network entry of the public Tier 1 snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedNetworkEntry {
    /// Indicator value.
    pub indicator: String,
    /// `ip_port` | `domain` | `url_host`.
    pub ioc_type: String,
    /// Malware family.
    pub family: String,
    /// Feed confidence, 0..=100.
    #[serde(default)]
    pub confidence: Option<u8>,
    /// Unix epoch seconds.
    #[serde(default)]
    pub last_seen: Option<i64>,
}

/// The whole public snapshot (`blackwall-intel-feed.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSnapshot {
    /// Format version; unknown values are accepted for forward compatibility.
    #[serde(default)]
    pub schema: u32,
    /// Unix epoch seconds the snapshot was built.
    #[serde(default)]
    pub generated_at: i64,
    /// Binary indicators.
    #[serde(default)]
    pub hashes: Vec<FeedHashEntry>,
    /// Network indicators.
    #[serde(default)]
    pub network: Vec<FeedNetworkEntry>,
}

/// What a Tier 1 sync changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tier1Report {
    /// `true` when the server answered `304`.
    pub not_modified: bool,
    /// ETag to store for the next conditional request.
    pub etag: Option<String>,
    /// Newly inserted hashes.
    pub hashes_inserted: u64,
    /// Hashes that were already known and got refreshed.
    pub hashes_updated: u64,
    /// Entries skipped because the digest was malformed.
    pub hashes_skipped: u64,
    /// Network indicators inserted or refreshed.
    pub network_upserted: u64,
    /// Expired hashes removed by this sync.
    pub expired_removed: usize,
    /// Network indicators older than six months removed by this sync.
    pub stale_network_removed: usize,
    /// Digests that must also be inserted into the Bloom filter.
    pub new_hashes: Vec<[u8; 32]>,
}

/// abuse.ch sync client (works for both tiers; Tier 2 is simply disabled without a key).
pub struct AbuseChClient<T: HttpTransport> {
    transport: T,
    tier1_url: String,
    tier2_key: Option<AuthKey>,
    malwaresbazaar_url: String,
    threatfox_url: String,
}

impl<T: HttpTransport> AbuseChClient<T> {
    /// Tier 1 only, against the public feed.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            tier1_url: TIER1_FEED_URL.to_string(),
            tier2_key: None,
            malwaresbazaar_url: MALWAREBAZAAR_API.to_string(),
            threatfox_url: THREATFOX_API.to_string(),
        }
    }

    /// Enables Tier 2 with a validated key.
    pub fn with_auth_key(mut self, key: AuthKey) -> Self {
        self.tier2_key = Some(key);
        self
    }

    /// Points Tier 1 at another snapshot (tests, mirrors, offline bundles).
    pub fn with_tier1_url(mut self, url: impl Into<String>) -> Self {
        self.tier1_url = url.into();
        self
    }

    /// `true` when a Tier 2 key is configured.
    pub fn tier2_enabled(&self) -> bool {
        self.tier2_key.is_some()
    }

    /// The transport this client was built with (retry counters, recorded requests).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// One Tier 1 sync: conditional `GET`, parse, upsert, prune, remember the ETag.
    ///
    /// The whole function is idempotent: running it twice against an unchanged feed performs
    /// no writes the second time (the server answers `304`, or the upserts are no-ops).
    pub fn sync_tier1(&self, db: &ThreatDb, now: i64) -> Result<Tier1Report, IntelError> {
        let previous = db.get_sync_meta(TIER1_FEED_KEY)?;
        let request = HttpRequest::get(self.tier1_url.clone())
            .with_etag(previous.as_ref().and_then(|meta| meta.etag.as_deref()));
        let response = self.transport.get(&request)?;

        if response.is_not_modified() {
            let etag = response
                .etag
                .clone()
                .or_else(|| previous.as_ref().and_then(|meta| meta.etag.clone()));
            db.put_sync_meta(&SyncMeta {
                feed_key: TIER1_FEED_KEY.to_string(),
                etag: etag.clone(),
                last_sync_at: now,
                status: "not_modified".to_string(),
            })?;
            return Ok(Tier1Report {
                not_modified: true,
                etag,
                ..Tier1Report::default()
            });
        }

        if !response.is_success() {
            db.put_sync_meta(&SyncMeta {
                feed_key: TIER1_FEED_KEY.to_string(),
                etag: previous.as_ref().and_then(|meta| meta.etag.clone()),
                last_sync_at: now,
                status: format!("error:http {}", response.status),
            })?;
            return Err(IntelError::Transport(format!(
                "tier 1 feed answered HTTP {}",
                response.status
            )));
        }

        let snapshot: FeedSnapshot = response.json()?;
        let mut report = Tier1Report {
            etag: response.etag.clone(),
            ..Tier1Report::default()
        };

        for entry in &snapshot.hashes {
            let Some(sha256) = crate::parse_sha256_hex(&entry.sha256) else {
                report.hashes_skipped += 1;
                continue;
            };
            let ioc = HashIoc {
                sha256,
                family: entry.family.clone(),
                source: entry
                    .source
                    .clone()
                    .unwrap_or_else(|| "feed_snapshot".to_string()),
                confidence: entry.confidence.unwrap_or(90),
                first_seen: entry.first_seen.unwrap_or(now),
                expires_at: entry.expires_at,
            };
            if db.upsert_hash(&ioc)? {
                report.hashes_inserted += 1;
                report.new_hashes.push(sha256);
            } else {
                report.hashes_updated += 1;
            }
        }

        for entry in &snapshot.network {
            if entry.indicator.trim().is_empty() || entry.ioc_type.trim().is_empty() {
                continue;
            }
            let ioc = NetworkIoc {
                indicator: entry.indicator.clone(),
                ioc_type: entry.ioc_type.clone(),
                family: entry.family.clone(),
                source: "feed_snapshot".to_string(),
                confidence: entry.confidence.unwrap_or(80),
                last_seen: entry.last_seen.unwrap_or(now),
            };
            db.upsert_network(&ioc)?;
            report.network_upserted += 1;
        }

        report.expired_removed = db.purge_expired_hashes(now)?;
        report.stale_network_removed = db.purge_network_before(now - SIX_MONTHS_SECS)?;

        db.put_sync_meta(&SyncMeta {
            feed_key: TIER1_FEED_KEY.to_string(),
            etag: report.etag.clone(),
            last_sync_at: now,
            status: "ok".to_string(),
        })?;
        Ok(report)
    }

    /// Tier 2 real-time hash lookup (MalwareBazaar `get_info`).
    ///
    /// Returns `Ok(None)` when abuse.ch knows nothing about the digest, and
    /// [`IntelError::Tier2Disabled`] when no key is configured — the caller then simply keeps
    /// its local answer.
    pub fn lookup_hash(&self, sha256: &[u8; 32], now: i64) -> Result<Option<HashIoc>, IntelError> {
        let key = self.tier2_key.as_ref().ok_or(IntelError::Tier2Disabled)?;
        let form = format!("query=get_info&hash={}", hex_encode(sha256));
        let request = HttpRequest::post_form(self.malwaresbazaar_url.clone(), form)
            .with_auth_key(Some(key.expose()));
        let response = self.transport.get(&request)?;
        if !response.is_success() {
            return Err(IntelError::Transport(format!(
                "malwarebazaar answered HTTP {}",
                response.status
            )));
        }
        let parsed: MalwareBazaarResponse = response.json()?;
        if parsed.query_status != "ok" {
            return Ok(None);
        }
        let Some(entry) = parsed.data.into_iter().next() else {
            return Ok(None);
        };
        let Some(digest) = crate::parse_sha256_hex(&entry.sha256_hash) else {
            return Ok(None);
        };
        Ok(Some(HashIoc {
            sha256: digest,
            family: entry
                .signature
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "unknown".to_string()),
            source: "malwarebazaar".to_string(),
            confidence: 95,
            first_seen: now,
            expires_at: None,
        }))
    }

    /// Tier 2 real-time network indicator lookup (ThreatFox `search_ioc`).
    pub fn lookup_network(
        &self,
        indicator: &str,
        ioc_type: &str,
        now: i64,
    ) -> Result<Option<NetworkIoc>, IntelError> {
        let key = self.tier2_key.as_ref().ok_or(IntelError::Tier2Disabled)?;
        let form = format!("query=search_ioc&search_term={}", url_encode(indicator));
        let request = HttpRequest::post_form(self.threatfox_url.clone(), form)
            .with_auth_key(Some(key.expose()));
        let response = self.transport.get(&request)?;
        if !response.is_success() {
            return Err(IntelError::Transport(format!(
                "threatfox answered HTTP {}",
                response.status
            )));
        }
        let parsed: ThreatFoxResponse = response.json()?;
        if parsed.query_status != "ok" {
            return Ok(None);
        }
        let Some(entry) = parsed
            .data
            .into_iter()
            .find(|entry| entry.ioc.trim() == indicator.trim())
        else {
            return Ok(None);
        };
        Ok(Some(NetworkIoc {
            indicator: entry.ioc,
            ioc_type: ioc_type.to_string(),
            family: entry.malware.unwrap_or_else(|| "unknown".to_string()),
            source: "threatfox".to_string(),
            confidence: entry.confidence_level.unwrap_or(80),
            last_seen: now,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct MalwareBazaarResponse {
    query_status: String,
    #[serde(default)]
    data: Vec<MalwareBazaarEntry>,
}

#[derive(Debug, Deserialize)]
struct MalwareBazaarEntry {
    sha256_hash: String,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ThreatFoxResponse {
    query_status: String,
    #[serde(default)]
    data: Vec<ThreatFoxEntry>,
}

#[derive(Debug, Deserialize)]
struct ThreatFoxEntry {
    ioc: String,
    #[serde(default)]
    malware: Option<String>,
    #[serde(default)]
    confidence_level: Option<u8>,
}

/// Percent-encodes a query value (only what a form body needs: `&`, `=`, `+`, space, `%`).
fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// DPAPI-backed key store (Windows only).
#[cfg(windows)]
pub use dpapi::DpapiSecretStore;

#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi {
    use std::path::{Path, PathBuf};

    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    use super::{AuthKey, SecretStore};
    use crate::IntelError;

    /// File name used below `%ProgramData%\BlackWall\`.
    pub const AUTH_KEY_FILE: &str = "abusech_auth_key.bin";

    /// Stores the abuse.ch key encrypted with the current user's DPAPI master key.
    ///
    /// A file copied to another machine or another Windows account cannot be decrypted,
    /// which is exactly the property the TDD asks for ("DPAPI-encrypted, never in the clear").
    #[derive(Debug, Clone)]
    pub struct DpapiSecretStore {
        path: PathBuf,
    }

    impl DpapiSecretStore {
        /// Store that keeps the ciphertext at `path`.
        pub fn new(path: impl Into<PathBuf>) -> Self {
            Self { path: path.into() }
        }

        /// Default location below `ProgramData`.
        pub fn default_path(program_data: &Path) -> PathBuf {
            program_data
                .join("BlackWall")
                .join("Secrets")
                .join(AUTH_KEY_FILE)
        }

        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, IntelError> {
            let input = CRYPT_INTEGER_BLOB {
                cbData: plaintext.len() as u32,
                pbData: plaintext.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            unsafe {
                CryptProtectData(
                    &input,
                    windows::core::PCWSTR::null(),
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
                .map_err(|error| IntelError::Io(format!("CryptProtectData: {error}")))?;
                let cipher =
                    std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
                LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
                Ok(cipher)
            }
        }

        fn unprotect(&self, cipher: &[u8]) -> Result<Vec<u8>, IntelError> {
            let input = CRYPT_INTEGER_BLOB {
                cbData: cipher.len() as u32,
                pbData: cipher.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            unsafe {
                CryptUnprotectData(
                    &input,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
                .map_err(|error| IntelError::Io(format!("CryptUnprotectData: {error}")))?;
                let plain =
                    std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
                LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
                Ok(plain)
            }
        }
    }

    impl SecretStore for DpapiSecretStore {
        fn store(&self, key: &AuthKey) -> Result<(), IntelError> {
            let cipher = self.protect(key.expose().as_bytes())?;
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&self.path, cipher)?;
            Ok(())
        }

        fn load(&self) -> Result<Option<AuthKey>, IntelError> {
            match std::fs::read(&self.path) {
                Ok(cipher) => {
                    let plain = self.unprotect(&cipher)?;
                    let text = String::from_utf8(plain)
                        .map_err(|_| IntelError::Io("stored key is not UTF-8".to_string()))?;
                    Ok(Some(AuthKey::new(text)?))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        }

        fn clear(&self) -> Result<(), IntelError> {
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{HttpResponse, MockTransport};
    use crate::IntelIndex;

    fn snapshot_json() -> String {
        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);
        format!(
            r#"{{
              "schema": 1,
              "generated_at": 1700000000,
              "hashes": [
                {{"sha256": "{hash_a}", "family": "LockBit", "confidence": 95, "first_seen": 1000}},
                {{"sha256": "{hash_b}", "family": "BlackCat", "source": "local"}},
                {{"sha256": "not-a-digest", "family": "Broken"}}
              ],
              "network": [
                {{"indicator": "203.0.113.9:443", "ioc_type": "ip_port", "family": "LockBit", "confidence": 80, "last_seen": 1700000000}}
              ]
            }}"#
        )
    }

    #[test]
    fn a_valid_key_is_accepted_and_redacted() {
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        assert_eq!(format!("{key:?}"), "AuthKey(***redacted***)");
        assert_eq!(key.expose().len(), 32);
    }

    #[test]
    fn implausible_keys_are_rejected_before_they_reach_a_header() {
        for bad in [
            "",
            "short",
            " leading space 0123456789abcdef",
            "0123456789abcde f0123456789",
        ] {
            assert!(
                AuthKey::new(bad).is_err(),
                "accepted an implausible key: {bad:?}"
            );
        }
        assert!(AuthKey::new("x".repeat(MAX_AUTH_KEY_LEN + 1)).is_err());
    }

    #[test]
    fn the_memory_store_round_trips_and_clears() {
        let store = MemorySecretStore::new();
        assert!(store.load().expect("empty").is_none());
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        store.store(&key).expect("store");
        assert_eq!(store.load().expect("load"), Some(key));
        store.clear().expect("clear");
        assert!(store.load().expect("cleared").is_none());
    }

    #[test]
    fn a_304_keeps_the_etag_and_writes_nothing() {
        let db = ThreatDb::open_in_memory().expect("db");
        db.put_sync_meta(&SyncMeta {
            feed_key: TIER1_FEED_KEY.to_string(),
            etag: Some("\"v1\"".to_string()),
            last_sync_at: 10,
            status: "ok".to_string(),
        })
        .expect("meta");

        let transport = MockTransport::new(vec![HttpResponse::not_modified(Some("\"v1\""))]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let report = client.sync_tier1(&db, 100).expect("sync");

        assert!(report.not_modified);
        assert_eq!(report.etag.as_deref(), Some("\"v1\""));
        assert_eq!(report.hashes_inserted, 0);
        assert_eq!(db.hash_count().expect("count"), 0);

        let meta = db
            .get_sync_meta(TIER1_FEED_KEY)
            .expect("meta")
            .expect("row");
        assert_eq!(meta.status, "not_modified");
        assert_eq!(meta.last_sync_at, 100);
        assert_eq!(meta.etag.as_deref(), Some("\"v1\""));
    }

    #[test]
    fn the_conditional_header_is_sent_on_the_next_sync() {
        let db = ThreatDb::open_in_memory().expect("db");
        db.put_sync_meta(&SyncMeta {
            feed_key: TIER1_FEED_KEY.to_string(),
            etag: Some("\"v7\"".to_string()),
            last_sync_at: 1,
            status: "ok".to_string(),
        })
        .expect("meta");

        let transport = MockTransport::new(vec![HttpResponse::not_modified(Some("\"v7\""))]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        client.sync_tier1(&db, 100).expect("sync");
        let requests = client.transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].if_none_match.as_deref(), Some("\"v7\""));
        assert_eq!(requests[0].url, "https://example.test/feed");
    }

    #[test]
    fn a_200_upserts_hashes_networks_and_stores_the_new_etag() {
        let db = ThreatDb::open_in_memory().expect("db");
        let transport = MockTransport::new(vec![HttpResponse {
            status: 200,
            etag: Some("\"v2\"".to_string()),
            body: snapshot_json().into_bytes(),
        }]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let report = client.sync_tier1(&db, 5_000).expect("sync");

        assert!(!report.not_modified);
        assert_eq!(report.etag.as_deref(), Some("\"v2\""));
        assert_eq!(report.hashes_inserted, 2);
        assert_eq!(report.hashes_skipped, 1, "the malformed digest is skipped");
        assert_eq!(report.new_hashes.len(), 2);
        assert_eq!(report.network_upserted, 1);
        assert_eq!(db.hash_count().expect("count"), 2);
        assert_eq!(db.network_count().expect("count"), 1);

        let sha = crate::parse_sha256_hex(&"aa".repeat(32)).expect("sha");
        let hit = db.lookup_hash(&sha, 5_001).expect("lookup").expect("row");
        assert_eq!(hit.family, "LockBit");
        assert_eq!(hit.confidence, 95);
        assert_eq!(hit.source, "feed_snapshot");

        let sha_b = crate::parse_sha256_hex(&"bb".repeat(32)).expect("sha");
        let hit = db.lookup_hash(&sha_b, 5_001).expect("lookup").expect("row");
        assert_eq!(
            hit.source, "local",
            "an entry may override the default source"
        );
        assert_eq!(hit.confidence, 90, "default confidence");
        assert_eq!(hit.first_seen, 5_000, "missing first_seen defaults to now");

        let meta = db
            .get_sync_meta(TIER1_FEED_KEY)
            .expect("meta")
            .expect("row");
        assert_eq!(meta.status, "ok");
        assert_eq!(meta.etag.as_deref(), Some("\"v2\""));
    }

    #[test]
    fn a_second_sync_of_the_same_feed_updates_instead_of_inserting() {
        let db = ThreatDb::open_in_memory().expect("db");
        let body = snapshot_json().into_bytes();
        let transport = MockTransport::new(vec![
            HttpResponse {
                status: 200,
                etag: Some("\"v2\"".to_string()),
                body: body.clone(),
            },
            HttpResponse {
                status: 200,
                etag: Some("\"v2\"".to_string()),
                body,
            },
        ]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let first = client.sync_tier1(&db, 10).expect("first");
        let second = client.sync_tier1(&db, 20).expect("second");

        assert_eq!(first.hashes_inserted, 2);
        assert_eq!(second.hashes_inserted, 0);
        assert_eq!(second.hashes_updated, 2);
        assert!(second.new_hashes.is_empty());
        assert_eq!(db.hash_count().expect("count"), 2);
    }

    #[test]
    fn an_expired_entry_in_the_feed_is_pruned_during_the_sync() {
        let db = ThreatDb::open_in_memory().expect("db");
        db.upsert_hash(&HashIoc {
            sha256: crate::parse_sha256_hex(&"cc".repeat(32)).expect("sha"),
            family: "Old".to_string(),
            source: "feed_snapshot".to_string(),
            confidence: 90,
            first_seen: 1,
            expires_at: Some(50),
        })
        .expect("insert");

        let transport = MockTransport::new(vec![HttpResponse::ok(b"{}".to_vec())]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let report = client.sync_tier1(&db, 100).expect("sync");
        assert_eq!(report.expired_removed, 1);
        assert_eq!(db.hash_count().expect("count"), 0);
    }

    #[test]
    fn a_server_error_is_reported_and_recorded_without_touching_the_data() {
        let db = ThreatDb::open_in_memory().expect("db");
        let transport = MockTransport::new(vec![HttpResponse {
            status: 503,
            etag: None,
            body: b"busy".to_vec(),
        }]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let err = client.sync_tier1(&db, 100).expect_err("must fail");
        assert!(matches!(err, IntelError::Transport(_)), "{err}");
        let meta = db
            .get_sync_meta(TIER1_FEED_KEY)
            .expect("meta")
            .expect("row");
        assert_eq!(meta.status, "error:http 503");
        assert_eq!(db.hash_count().expect("count"), 0);
    }

    #[test]
    fn malformed_json_is_a_json_error() {
        let db = ThreatDb::open_in_memory().expect("db");
        let transport = MockTransport::new(vec![HttpResponse::ok(b"{not json".to_vec())]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let err = client.sync_tier1(&db, 100).expect_err("must fail");
        assert!(matches!(err, IntelError::Json(_)), "{err}");
    }

    #[test]
    fn tier2_is_disabled_without_a_key_and_makes_no_request() {
        let transport = MockTransport::new(vec![]);
        let client = AbuseChClient::new(transport);
        assert!(!client.tier2_enabled());
        let err = client
            .lookup_hash(&[0x11; 32], 1)
            .expect_err("tier 2 must be disabled");
        assert_eq!(err, IntelError::Tier2Disabled);
        assert!(client.transport.requests().is_empty());
    }

    #[test]
    fn tier2_sends_the_auth_key_only_to_the_abusech_endpoint() {
        let transport = MockTransport::new(vec![HttpResponse::ok(
            br#"{"query_status":"hash_not_found"}"#.to_vec(),
        )]);
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        let client = AbuseChClient::new(transport).with_auth_key(key);
        assert!(client.tier2_enabled());

        let answer = client.lookup_hash(&[0x22; 32], 10).expect("lookup");
        assert!(answer.is_none());

        let requests = client.transport.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].url_starts_with(MALWAREBAZAAR_API));
        assert_eq!(requests[0].method, crate::transport::HttpMethod::Post);
        assert_eq!(
            requests[0].auth_key.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(requests[0].body.starts_with(b"query=get_info&hash="));
        assert!(!format!("{:?}", requests[0]).contains("0123456789abcdef"));
    }

    #[test]
    fn tier2_parses_a_known_sample_into_an_ioc() {
        let body = format!(
            r#"{{"query_status":"ok","data":[{{"sha256_hash":"{}","signature":"LockBit"}}]}}"#,
            "dd".repeat(32)
        );
        let transport = MockTransport::new(vec![HttpResponse::ok(body.into_bytes())]);
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        let client = AbuseChClient::new(transport).with_auth_key(key);

        let hit = client
            .lookup_hash(&[0xdd; 32], 42)
            .expect("lookup")
            .expect("known");
        assert_eq!(hit.family, "LockBit");
        assert_eq!(hit.source, "malwarebazaar");
        assert_eq!(hit.first_seen, 42);
    }

    #[test]
    fn tier2_network_lookup_matches_the_exact_indicator() {
        let body = br#"{"query_status":"ok","data":[
            {"ioc":"198.51.100.4:8443","malware":"win.blackcat","confidence_level":75},
            {"ioc":"203.0.113.9:443","malware":"win.lockbit","confidence_level":90}
        ]}"#;
        let transport = MockTransport::new(vec![HttpResponse::ok(body.to_vec())]);
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        let client = AbuseChClient::new(transport).with_auth_key(key);

        let hit = client
            .lookup_network("203.0.113.9:443", "ip_port", 7)
            .expect("lookup")
            .expect("known");
        assert_eq!(hit.family, "win.lockbit");
        assert_eq!(hit.confidence, 90);
        assert_eq!(hit.source, "threatfox");
        assert_eq!(hit.last_seen, 7);
    }

    #[test]
    fn tier2_http_failure_is_reported() {
        let transport = MockTransport::new(vec![HttpResponse {
            status: 401,
            etag: None,
            body: Vec::new(),
        }]);
        let key = AuthKey::new("0123456789abcdef0123456789abcdef").expect("valid");
        let client = AbuseChClient::new(transport).with_auth_key(key);
        let err = client.lookup_hash(&[0x33; 32], 1).expect_err("must fail");
        assert!(matches!(err, IntelError::Transport(_)), "{err}");
    }

    #[test]
    fn the_sync_result_feeds_the_bloom_filter() {
        let mut index = IntelIndex::open_in_memory(0).expect("index");
        let transport = MockTransport::new(vec![HttpResponse::ok(snapshot_json().into_bytes())]);
        let client = AbuseChClient::new(transport).with_tier1_url("https://example.test/feed");
        let report = client.sync_tier1(index.db(), 5_000).expect("sync");
        for sha in &report.new_hashes {
            // Simulating what the service does after a sync.
            let ioc = HashIoc {
                sha256: *sha,
                family: "synced".to_string(),
                source: "feed_snapshot".to_string(),
                confidence: 90,
                first_seen: 5_000,
                expires_at: None,
            };
            index.insert_hash(&ioc).expect("insert");
        }
        let sha = crate::parse_sha256_hex(&"aa".repeat(32)).expect("sha");
        let (hit, bloom_negative) = index.check_hash(&sha, 5_001).expect("check");
        assert!(!bloom_negative);
        assert!(hit.is_some());
    }

    #[test]
    fn url_encoding_escapes_form_delimiters() {
        assert_eq!(url_encode("203.0.113.9:443"), "203.0.113.9:443");
        assert_eq!(url_encode("a&b=c d"), "a%26b%3Dc%20d");
    }

    #[test]
    fn hex_parsing_of_a_feed_digest_agrees_with_the_crate() {
        assert_eq!(
            crate::parse_sha256_hex(&"00".repeat(32)).expect("digest"),
            [0u8; 32]
        );
    }
}
