//! # BlackWall threat intelligence
//!
//! The Phase 2 intelligence layer of **BlackWall**, a lightweight one-click ransomware
//! defence and response system:
//!
//! | Module | Responsibility |
//! | :--- | :--- |
//! | [`bloom`] | In-memory Bloom filter: O(1) pre-check, negative is final |
//! | [`db`] | SQLite (WAL, 2 MB page cache) IOC store: hashes, network IOCs, incidents, sync state |
//! | [`yara_engine`] | `yara-x` rule compiler / scanner wrapper |
//! | [`abusech`] | Abuse.ch 2-Tier sync (keyless snapshot + optional DPAPI-protected `Auth-Key`) |
//! | [`transport`] | The tiny HTTP abstraction the sync and updater run on (mockable, no TLS) |
//! | [`updater`] | GitHub Releases ETag + SHA-256 + Ed25519 verification, staging dry-run, atomic swap |
//! | [`app_update`] | Signed program (MSI) update: manifest → Ed25519 → size → SHA-256 → version, staged and held open |
//!
//! Everything except the DPAPI key store builds and is exercised on Linux *and* Windows:
//! that is why the crate keeps its C dependency to the bundled SQLite amalgamation and
//! stays free of any other native code.
//!
//! # Layout of one decision
//!
//! ```text
//! executable + SHA-256
//!   → Bloom filter negative  → Clean (0 SQLite reads)          [TDD 4.3]
//!   → Bloom filter positive  → SQLite PRIMARY KEY lookup       [ioc_hashes]
//!        → hit               → KnownHash → +100 ThreatIntelOrYaraMatch
//!        → miss              → yara-x scan (suspicious only)
//!             → rule hit     → YaraMatch → +100 ThreatIntelOrYaraMatch
//!             → no hit       → Clean
//! ```
//!
//! [`IntelScanner`] ties the filter, the store and the rule engine together and reports how
//! many SQLite lookups a decision actually needed, which is what the integration tests in
//! `blackwall-svc` assert on ("a clean binary costs zero disk reads").

#![deny(unsafe_code)]

pub mod abusech;
pub mod app_update;
pub mod bloom;
pub mod db;
pub mod scanner;
pub mod transport;
pub mod updater;
pub mod yara_engine;

use std::path::Path;

use serde::{Deserialize, Serialize};

pub use abusech::{AbuseChClient, AuthKey, FeedSnapshot, SecretStore, Tier1Report};
pub use app_update::{
    app_trust_key, app_trust_key_optional, pubkey_from_text, safe_msi_name, seed_from_hex,
    sign_manifest, AppCheckOutcome, AppManifest, AppRelease, AppUpdater, StagedPackage,
    APP_MANIFEST_NAME, APP_SIGNATURE_NAME, APP_STAGING_SUBDIR, MAX_APP_MANIFEST_BYTES,
    MAX_APP_MSI_BYTES,
};
pub use bloom::BloomFilter;
pub use db::{
    digest_hex, HashIoc, IncidentRecord, NetworkIoc, NewIncident, SyncMeta, ThreatDb, DB_FILE_NAME,
};
pub use scanner::{sha256_file, IntelScanner, ScannerStats};
pub use transport::{FsTransport, HttpRequest, HttpResponse, HttpTransport, MockTransport};
pub use updater::{
    load_active_bundle, verify_rule_dir, ApplyReport, BundleLoad, BundleSource, CheckOutcome,
    RollbackRecord, TrustStore, UpdateCheck, UpdateManifest, Updater, ACTIVE_RULES_FILE,
    MAX_BACKUPS, RULES_SUBDIR, STAGING_SUBDIR,
};
pub use yara_engine::{RuleHit, YaraEngine, YaraScan, YaraSource};

/// Errors raised by the intelligence layer.
///
/// One enum for the whole crate keeps the service code readable; the variants carry the
/// detail the caller needs to log or to assert on in a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntelError {
    /// SQLite reported an error (message only: rusqlite errors are not `Clone`).
    Db(String),
    /// The database was written by a newer BlackWall (`PRAGMA user_version` is higher).
    ///
    /// Opening it anyway would migrate *backwards*: the older build would create its own
    /// tables, stamp its own version and leave the newer schema half-claimed.
    SchemaTooNew {
        /// Version found in the file.
        found: i64,
        /// Version this build understands.
        supported: i64,
    },
    /// Filesystem error.
    Io(String),
    /// Malformed JSON manifest/feed.
    Json(String),
    /// Downloaded asset does not match the digest the manifest pinned.
    HashMismatch {
        /// Digest from the signed manifest.
        expected: String,
        /// Digest actually computed over the downloaded bytes.
        actual: String,
    },
    /// Ed25519 signature verification failed (bad key, bad signature, tampered payload).
    InvalidSignature,
    /// Manifest is structurally invalid or names an unsafe path.
    InvalidManifest(String),
    /// The staged rule set did not compile (staging dry-run failed).
    DryRun(String),
    /// The new rule set was activated but failed the activation check (or the rollback
    /// itself did); the message says whether protection is still intact.
    Activation(String),
    /// Network/transport failure.
    Transport(String),
    /// Tier 2 was requested but no `Auth-Key` is configured.
    Tier2Disabled,
    /// The updater has no trust anchor (Ed25519 public key) configured.
    MissingTrustKey,
    /// Feed reported `304 Not Modified`.
    NotModified,
    /// `yara-x` reported a compile or scan error.
    Yara(String),
    /// The supplied abuse.ch `Auth-Key` is not plausible (empty, wrong length, whitespace).
    InvalidAuthKey(String),
}

impl std::fmt::Display for IntelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(detail) => write!(f, "sqlite: {detail}"),
            Self::SchemaTooNew { found, supported } => write!(
                f,
                "the database schema is {found}, but this build supports {supported}: it was written by a newer BlackWall"
            ),
            Self::Io(detail) => write!(f, "io: {detail}"),
            Self::Json(detail) => write!(f, "json: {detail}"),
            Self::HashMismatch { expected, actual } => {
                write!(f, "sha256 mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidSignature => write!(f, "ed25519 signature verification failed"),
            Self::InvalidManifest(detail) => write!(f, "invalid manifest: {detail}"),
            Self::DryRun(detail) => write!(f, "staging dry-run failed: {detail}"),
            Self::Activation(detail) => write!(f, "activation failed: {detail}"),
            Self::Transport(detail) => write!(f, "transport: {detail}"),
            Self::Tier2Disabled => write!(f, "tier 2 disabled: no abuse.ch Auth-Key configured"),
            Self::MissingTrustKey => write!(f, "no ed25519 trust anchor configured"),
            Self::NotModified => write!(f, "feed not modified (304)"),
            Self::Yara(detail) => write!(f, "yara: {detail}"),
            Self::InvalidAuthKey(detail) => write!(f, "invalid abuse.ch Auth-Key: {detail}"),
        }
    }
}

impl std::error::Error for IntelError {}

impl From<rusqlite::Error> for IntelError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Db(error.to_string())
    }
}

impl From<std::io::Error> for IntelError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<serde_json::Error> for IntelError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}

/// Lowercase hex rendering without pulling in another crate.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Parses lowercase or uppercase hex. Returns `None` for odd length or a non-hex digit.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

/// Decodes a 64-character hex SHA-256 into its 32 raw bytes.
pub fn parse_sha256_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(text)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Depth of one intelligence evaluation.
///
/// The fast path only answers "is this digest known?"; the deep path additionally runs the
/// `yara-x` rule set, which costs a file read and a scan and is therefore reserved for
/// processes the scorer already considers suspicious (TDD 4.1 Slow-Path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanDepth {
    /// Bloom filter + SQLite only.
    Fast,
    /// Bloom filter + SQLite + `yara-x`.
    Deep,
}

/// What the intelligence layer concluded about one executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ThreatVerdict {
    /// No indicator and no rule matched.
    Clean,
    /// SHA-256 is in `ioc_hashes`.
    KnownHash {
        /// Malware family.
        family: String,
        /// `malwarebazaar` | `feed_snapshot` | `local`.
        source: String,
        /// Feed confidence, 0..=100.
        confidence: u8,
    },
    /// A `yara-x` rule matched.
    YaraMatch {
        /// Matching rule identifiers.
        rules: Vec<String>,
        /// Namespace of the first matching rule.
        namespace: String,
    },
}

impl ThreatVerdict {
    /// `true` for anything that must add `Signal::ThreatIntelOrYaraMatch` (+100) in the scorer.
    pub fn is_match(&self) -> bool {
        !matches!(self, Self::Clean)
    }

    /// Short greppable code for logs (`clean`, `known_hash:lockbit`, `yara:rule`).
    pub fn code(&self) -> String {
        match self {
            Self::Clean => "clean".to_string(),
            Self::KnownHash { family, source, .. } => format!("known_hash:{family}:{source}"),
            Self::YaraMatch { rules, .. } => {
                format!("yara:{}", rules.join(","))
            }
        }
    }
}

/// Result of one evaluation, including the cost breakdown the tests assert on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Conclusion.
    pub verdict: ThreatVerdict,
    /// SHA-256 of the scanned bytes.
    pub sha256: [u8; 32],
    /// `true` when the Bloom filter answered "definitely not an IOC".
    pub bloom_negative: bool,
    /// Number of SQLite `ioc_hashes` lookups this decision performed (0 for clean files).
    pub db_lookups: u64,
    /// `true` when the `yara-x` rule set was executed.
    pub yara_scanned: bool,
    /// Depth that was requested.
    pub depth: ScanDepth,
}

impl Answer {
    /// Hex digest of the evaluated bytes.
    pub fn sha256_hex(&self) -> String {
        hex_encode(&self.sha256)
    }
}

/// Bloom filter + SQLite IOC store, rebuilt together at start-up.
///
/// The filter is sized from the live row count (and grown by a `VACUUM`-free rebuild when
/// the store more than doubles), so memory stays proportional to the actual feed size.
pub struct IntelIndex {
    bloom: BloomFilter,
    db: ThreatDb,
}

impl IntelIndex {
    /// Opens the store at `path` and rebuilds the Bloom filter from the live hashes.
    pub fn open(path: impl AsRef<Path>, now: i64) -> Result<Self, IntelError> {
        let db = ThreatDb::open(path)?;
        Self::from_db(db, now)
    }

    /// In-memory store (tests, and the fallback when the data directory is unusable).
    pub fn open_in_memory(now: i64) -> Result<Self, IntelError> {
        let db = ThreatDb::open_in_memory()?;
        Self::from_db(db, now)
    }

    fn from_db(db: ThreatDb, now: i64) -> Result<Self, IntelError> {
        let live = db.all_hashes(now)?;
        // Size for the current set plus 50% headroom: the feed grows by a few percent a
        // day, and a rebuild is cheap but not free.
        let capacity = (live.len() + live.len() / 2).max(1_024);
        let mut bloom = BloomFilter::with_capacity(capacity, 0.001);
        for sha in &live {
            bloom.insert(sha);
        }
        Ok(Self { bloom, db })
    }

    /// The underlying store.
    pub fn db(&self) -> &ThreatDb {
        &self.db
    }

    /// The live filter.
    pub fn bloom(&self) -> &BloomFilter {
        &self.bloom
    }

    /// Number of digests the filter currently believes it holds.
    pub fn len(&self) -> u64 {
        self.bloom.len()
    }

    /// `true` when no IOC is loaded.
    pub fn is_empty(&self) -> bool {
        self.bloom.is_empty()
    }

    /// Adds (or refreshes) one hash in both the store and the filter.
    pub fn insert_hash(&mut self, ioc: &HashIoc) -> Result<bool, IntelError> {
        let is_new = self.db.upsert_hash(ioc)?;
        self.bloom.insert(&ioc.sha256);
        Ok(is_new)
    }

    /// Adds a network indicator to the store.
    pub fn insert_network(&self, ioc: &NetworkIoc) -> Result<bool, IntelError> {
        self.db.upsert_network(ioc)
    }

    /// Fast check: Bloom filter first, SQLite only on a positive.
    ///
    /// A negative Bloom answer returns immediately with `db_lookup == 0`, which is the
    /// "clean binaries never touch the disk" guarantee.
    pub fn check_hash(
        &self,
        sha256: &[u8; 32],
        now: i64,
    ) -> Result<(Option<HashIoc>, bool), IntelError> {
        if !self.bloom.contains(sha256) {
            return Ok((None, true));
        }
        let hit = self.db.lookup_hash(sha256, now)?;
        Ok((hit, false))
    }

    /// Rebuilds the filter from the live rows (after a feed sync or a purge).
    pub fn rebuild_bloom(&mut self, now: i64) -> Result<usize, IntelError> {
        let live = self.db.all_hashes(now)?;
        // Bits against bits: `bit_len` is ~14 bits per item at 0.1 %, so comparing the *item*
        // count against it let a first sync pour ten times the sized load into the filter
        // (every probe a false positive, every clean binary a SQLite read) before it regrew.
        if BloomFilter::with_capacity(live.len(), 0.001).bit_len() > self.bloom.bit_len() {
            // The feed outgrew the sizing: re-derive the geometry so the false-positive rate
            // stays at the configured 0.1 % instead of degrading silently.
            let capacity = (live.len() + live.len() / 2).max(1_024);
            self.bloom = BloomFilter::with_capacity(capacity, 0.001);
        } else {
            self.bloom.clear();
        }
        for sha in &live {
            self.bloom.insert(sha);
        }
        Ok(live.len())
    }

    /// Drops expired hashes from the store and refreshes the filter.
    pub fn purge_expired(&mut self, now: i64) -> Result<usize, IntelError> {
        let removed = self.db.purge_expired_hashes(now)?;
        if removed > 0 {
            self.rebuild_bloom(now)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        let text = hex_encode(&bytes);
        assert_eq!(text.len(), 512);
        assert_eq!(hex_decode(&text).expect("decode"), bytes);
        assert_eq!(hex_decode("ABC0").expect("uppercase"), vec![0xab, 0xc0]);
        assert!(hex_decode("abc").is_none(), "odd length");
        assert!(hex_decode("zz").is_none(), "not hex");
    }

    #[test]
    fn sha256_hex_parsing_requires_exactly_32_bytes() {
        let text = "ab".repeat(32);
        let sha = parse_sha256_hex(&text).expect("parse");
        assert_eq!(sha[0], 0xab);
        assert!(parse_sha256_hex(&"ab".repeat(31)).is_none());
        assert!(parse_sha256_hex("not-hex").is_none());
    }

    #[test]
    fn a_clean_digest_costs_zero_sqlite_lookups() {
        let index = IntelIndex::open_in_memory(0).expect("index");
        let sha = parse_sha256_hex(&"11".repeat(32)).expect("sha");
        let (hit, bloom_negative) = index.check_hash(&sha, 0).expect("check");
        assert!(hit.is_none());
        assert!(bloom_negative, "an unknown digest must be a final negative");
        assert!(index.is_empty());
    }

    #[test]
    fn an_inserted_digest_is_found_through_the_filter() {
        let mut index = IntelIndex::open_in_memory(0).expect("index");
        let sha = parse_sha256_hex(&"22".repeat(32)).expect("sha");
        let ioc = HashIoc {
            sha256: sha,
            family: "LockBit".to_string(),
            source: "local".to_string(),
            confidence: 90,
            first_seen: 1,
            expires_at: None,
        };
        assert!(index.insert_hash(&ioc).expect("insert"));
        let (hit, bloom_negative) = index.check_hash(&sha, 2).expect("check");
        assert!(!bloom_negative);
        assert_eq!(hit.expect("hit").family, "LockBit");
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn a_sync_that_outgrows_the_filter_regrows_it_instead_of_saturating_it() {
        let mut index = IntelIndex::open_in_memory(0).expect("index");
        let sized_for_empty = index.bloom().bit_len();
        // Ten times the 1 024-item start-up sizing, written the way a feed sync writes it:
        // straight into the store, then one rebuild.
        for n in 0u32..10_240 {
            let mut sha = [0u8; 32];
            sha[..4].copy_from_slice(&n.to_le_bytes());
            let ioc = HashIoc {
                sha256: sha,
                family: "Feed".to_string(),
                source: "feed_snapshot".to_string(),
                confidence: 90,
                first_seen: 1,
                expires_at: None,
            };
            index.db().upsert_hash(&ioc).expect("upsert");
        }
        assert_eq!(index.rebuild_bloom(2).expect("rebuild"), 10_240);
        assert!(
            index.bloom().bit_len() > sized_for_empty,
            "the filter must grow"
        );
        assert!(
            index.bloom().estimated_false_positive_rate() < 0.01,
            "a saturated filter sends every clean binary to SQLite"
        );
    }

    #[test]
    fn a_verdict_reports_a_greppable_code() {
        assert_eq!(ThreatVerdict::Clean.code(), "clean");
        assert_eq!(
            ThreatVerdict::KnownHash {
                family: "LockBit".to_string(),
                source: "feed_snapshot".to_string(),
                confidence: 90
            }
            .code(),
            "known_hash:LockBit:feed_snapshot"
        );
        assert_eq!(
            ThreatVerdict::YaraMatch {
                rules: vec!["A".to_string(), "B".to_string()],
                namespace: "core".to_string()
            }
            .code(),
            "yara:A,B"
        );
        assert!(!ThreatVerdict::Clean.is_match());
    }
}
