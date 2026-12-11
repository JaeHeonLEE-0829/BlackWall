//! Wire between the detection runtime and `blackwall-intel`.
//!
//! The runtime only needs three things from the intelligence layer, so this module keeps the
//! surface small:
//!
//! * [`IntelService::evaluate`] — Bloom filter → SQLite → `yara-x` for one executable, with
//!   the cost breakdown (`db_lookups`, `yara_scanned`) that the tests assert on.
//! * [`IntelService::record_incident`] — append the responded detection to `incidents`.
//! * [`IntelService::stats`] — counters for the status log, so a run can show how many
//!   digests were checked and how many actually reached SQLite.
//!
//! The store lives behind a `Mutex` because `rusqlite::Connection` is `Send` but not `Sync`;
//! the runtime is already serialised by `ServiceState`, so this never contends in practice.
//! If the database cannot be opened (read-only volume, corrupt file), the service keeps
//! working with an **in-memory** store instead of losing its detection path, and says so in
//! the log.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use blackwall_intel::db::{HashIoc, NewIncident, DB_FILE_NAME};
use blackwall_intel::{Answer, IntelError, IntelScanner, ScanDepth, ScannerStats};

/// Directory name below `%ProgramData%\BlackWall\` that holds the intel database.
pub const INTEL_SUBDIR: &str = "intel";

/// The intel gate owned by the service.
pub struct IntelService {
    scanner: Mutex<IntelScanner>,
    data_dir: PathBuf,
    open_error: Option<String>,
    memory_only: bool,
}

impl IntelService {
    /// Opens `<data_dir>/blackwall_intel.db`, falling back to an in-memory store.
    ///
    /// The fallback is deliberate: a detection engine that cannot look up IOCs still
    /// protects the host through canaries and entropy, while a service that refuses to start
    /// protects nothing (KH-003).
    pub fn open(data_dir: PathBuf, now: i64) -> Self {
        let db_path = data_dir.join(DB_FILE_NAME);
        match IntelScanner::open(&db_path, now) {
            Ok(scanner) => Self {
                scanner: Mutex::new(scanner),
                data_dir,
                open_error: None,
                memory_only: false,
            },
            Err(error) => {
                let message = error.to_string();
                // A failure to open the in-memory store too would be a programming error;
                // constructing it must not panic in a running service, so keep the message.
                let scanner = IntelScanner::open_in_memory(now).unwrap_or_else(|_| {
                    IntelScanner::open_in_memory(0).expect("in-memory intel store")
                });
                Self {
                    scanner: Mutex::new(scanner),
                    data_dir,
                    open_error: Some(message),
                    memory_only: true,
                }
            }
        }
    }

    /// In-memory service (tests, `--console` runs without a data directory).
    pub fn in_memory(now: i64) -> Self {
        Self {
            scanner: Mutex::new(IntelScanner::open_in_memory(now).expect("in-memory intel store")),
            data_dir: PathBuf::new(),
            open_error: None,
            memory_only: true,
        }
    }

    /// Where the database lives (empty for the in-memory service).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// `true` when the persistent database could not be opened.
    pub fn is_memory_only(&self) -> bool {
        self.memory_only
    }

    /// Detail of the open failure, if any (for the `ready` log line).
    pub fn open_error(&self) -> Option<&str> {
        self.open_error.as_deref()
    }

    /// Evaluates one executable.
    ///
    /// `Err` is returned to the caller so the runtime can log it and carry on; a lookup
    /// failure must never be translated into "clean".
    pub fn evaluate(&self, image: &Path, depth: ScanDepth, now: i64) -> Result<Answer, IntelError> {
        let scanner = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        scanner.evaluate_path(image, depth, now)
    }

    /// Adds one hash (used by the Tier 1 sync and by tests/CI seeding).
    pub fn insert_hash(&self, ioc: &HashIoc) -> Result<bool, IntelError> {
        let mut scanner = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        scanner.insert_hash(ioc)
    }

    /// Adds a hash from its hex digest, which is what a feed or a CLI flag carries.
    pub fn insert_hash_hex(
        &self,
        sha256_hex: &str,
        family: &str,
        source: &str,
        now: i64,
    ) -> Result<bool, IntelError> {
        let sha256 = blackwall_intel::parse_sha256_hex(sha256_hex).ok_or_else(|| {
            IntelError::InvalidManifest(format!("`{sha256_hex}` is not a SHA-256 hex digest"))
        })?;
        self.insert_hash(&HashIoc {
            sha256,
            family: family.to_string(),
            source: source.to_string(),
            confidence: 90,
            first_seen: now,
            expires_at: None,
        })
    }

    /// Appends a responded detection to the `incidents` table.
    pub fn record_incident(&self, incident: &NewIncident) -> Result<i64, IntelError> {
        let scanner = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        scanner.index().db().record_incident(incident)
    }

    /// Runs one Tier 1 sync and folds the new digests into the Bloom filter.
    ///
    /// The filter is the fast path, so it must be updated in the same call that commits the
    /// new hashes; otherwise a freshly synced IOC would still cost a SQLite lookup (or, worse,
    /// be missed until the next restart).
    pub fn sync_tier1<T: blackwall_intel::HttpTransport>(
        &self,
        client: &blackwall_intel::AbuseChClient<T>,
        now: i64,
    ) -> Result<blackwall_intel::Tier1Report, IntelError> {
        let mut scanner = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let report = client.sync_tier1(scanner.index().db(), now)?;
        if !report.new_hashes.is_empty() {
            scanner.index_mut().rebuild_bloom(now)?;
        }
        Ok(report)
    }

    /// Most recent incidents, newest first (tray timeline / diagnostics).
    pub fn recent_incidents(
        &self,
        limit: usize,
    ) -> Result<Vec<blackwall_intel::IncidentRecord>, IntelError> {
        let scanner = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        scanner.index().db().recent_incidents(limit)
    }

    /// Number of hashes currently loaded.
    pub fn ioc_count(&self) -> usize {
        self.scanner
            .lock()
            .map(|scanner| scanner.index().len() as usize)
            .unwrap_or(0)
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.scanner
            .lock()
            .map(|scanner| scanner.yara().rule_count())
            .unwrap_or(0)
    }

    /// Counter snapshot (status log).
    pub fn stats(&self) -> ScannerStats {
        self.scanner
            .lock()
            .map(|scanner| scanner.stats())
            .unwrap_or_default()
    }

    /// Default scan deadline used by the runtime (kept here so tests can read it).
    pub const SCAN_TIMEOUT: Duration = blackwall_intel::yara_engine::DEFAULT_SCAN_TIMEOUT;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_intel_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn a_persistent_service_creates_its_database_below_the_data_dir() {
        let dir = temp_dir("open");
        let service = IntelService::open(dir.clone(), 0);
        assert!(!service.is_memory_only(), "sqlite must open here");
        assert!(service.open_error().is_none());
        assert!(dir.join(DB_FILE_NAME).is_file());
        assert_eq!(service.ioc_count(), 0);
        assert!(service.rule_count() >= 3, "the builtin bundle is loaded");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_hash_can_be_added_from_its_hex_digest() {
        let service = IntelService::in_memory(0);
        let sha = "ab".repeat(32);
        assert!(service
            .insert_hash_hex(&sha, "LockBit", "local", 1)
            .expect("insert"));
        assert_eq!(service.ioc_count(), 1);
        assert!(service
            .insert_hash_hex("not-a-digest", "X", "local", 1)
            .is_err());
    }

    #[test]
    fn a_tier1_sync_folds_new_digests_into_the_bloom_filter() {
        use blackwall_intel::{AbuseChClient, HttpResponse, MockTransport};

        let service = IntelService::in_memory(0);
        // The feed entry pins the digest of a file we then evaluate.
        let dir = temp_dir("sync");
        let image = dir.join("sample.exe");
        std::fs::write(&image, b"MZ a synced sample").expect("image");
        let sha = blackwall_intel::sha256_file(&image).expect("digest");

        let body = format!(
            r#"{{"schema":1,"hashes":[{{"sha256":"{}","family":"LockBit"}}]}}"#,
            blackwall_intel::hex_encode(&sha)
        );
        let client = AbuseChClient::new(MockTransport::new(vec![HttpResponse::ok(
            body.into_bytes(),
        )]))
        .with_tier1_url("https://example.test/feed");

        let report = service.sync_tier1(&client, 10).expect("sync");
        assert_eq!(report.hashes_inserted, 1);
        assert_eq!(service.ioc_count(), 1);

        // The filter knows the digest without a SQLite lookup being needed to find it.
        let answer = service
            .evaluate(&image, blackwall_intel::ScanDepth::Fast, 11)
            .expect("evaluate");
        assert!(
            !answer.bloom_negative,
            "the synced IOC must be in the filter"
        );
        assert_eq!(answer.db_lookups, 1);
        assert!(answer.verdict.is_match());
        assert_eq!(service.stats().db_lookups, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn incidents_are_recorded_in_the_store() {
        let service = IntelService::in_memory(0);
        service
            .record_incident(&NewIncident {
                pid: 42,
                image_path: "C:/sandbox/sim.exe".to_string(),
                sha256: Some("cd".repeat(32)),
                score: 100,
                action_taken: "FROZEN_DUMPED_ISOLATED".to_string(),
                quarantine_dir: "C:/quarantine/42".to_string(),
                created_at: 7,
            })
            .expect("record");
        let incidents = service.recent_incidents(5).expect("recent");
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].pid, 42);
        assert_eq!(incidents[0].action_taken, "FROZEN_DUMPED_ISOLATED");
        let stats = service.stats();
        assert_eq!(stats.db_lookups, 0, "recording is not a lookup");
    }

    #[test]
    fn an_unwritable_data_dir_falls_back_to_memory_instead_of_failing() {
        // A path below a regular file can never be created.
        let dir = temp_dir("blocked");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").expect("write");
        let service = IntelService::open(blocker.join("intel"), 0);
        assert!(service.is_memory_only());
        assert!(service.open_error().is_some());
        assert_eq!(service.ioc_count(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
