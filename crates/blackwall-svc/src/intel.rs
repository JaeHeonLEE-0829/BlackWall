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

    /// Runs one Tier 1 sync through the **real** TLS transport.
    ///
    /// Three things matter here and each is observable in the returned outcome:
    /// a per-attempt timeout, retry-with-backoff for transient failures, and a graceful
    /// offline fallback (`Offline`) that leaves the cached IOC set untouched instead of
    /// failing the caller. An HTTP status the server really answered is not a transport
    /// failure, so it is not retried (see [`blackwall_intel::transport::RetryingTransport`]).
    pub fn sync_tier1_over_tls(
        &self,
        url: Option<&str>,
        timeout: Duration,
        attempts: u32,
        now: i64,
    ) -> FeedSyncOutcome {
        use blackwall_intel::transport::{RetryPolicy, RetryingTransport, TlsHttpTransport};

        let transport = RetryingTransport::with_policy(
            TlsHttpTransport::new().with_timeout(timeout),
            RetryPolicy {
                attempts: attempts.max(1),
                backoff: Duration::from_millis(250),
            },
        );
        let mut client = blackwall_intel::AbuseChClient::new(transport);
        if let Some(url) = url {
            client = client.with_tier1_url(url);
        }

        let result = self.sync_tier1(&client, now);
        let stats = client.transport().stats();
        let status = match &result {
            Ok(report) if report.not_modified => FeedSyncStatus::NotModified,
            Ok(_) => FeedSyncStatus::Ok,
            Err(IntelError::Transport(_)) => FeedSyncStatus::Offline,
            Err(_) => FeedSyncStatus::Error,
        };
        FeedSyncOutcome {
            status,
            attempts: stats.attempts,
            transport_failures: stats.failures,
            inserted: result
                .as_ref()
                .map(|report| report.hashes_inserted as usize)
                .unwrap_or(0),
            etag: result.as_ref().ok().and_then(|report| report.etag.clone()),
            detail: result.err().map(|err| err.to_string()),
        }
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

/// How one feed sync ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedSyncStatus {
    /// The feed was fetched and merged.
    Ok,
    /// The feed had not changed (`304`): no writes were needed.
    NotModified,
    /// No answer after every attempt. The cached IOCs stay in force.
    Offline,
    /// The server answered with something we cannot use (bad JSON, HTTP error).
    Error,
}

impl FeedSyncStatus {
    /// Name used in the log line and in `--sync-feed-only` output.
    pub const fn name(self) -> &'static str {
        match self {
            FeedSyncStatus::Ok => "ok",
            FeedSyncStatus::NotModified => "not_modified",
            FeedSyncStatus::Offline => "offline",
            FeedSyncStatus::Error => "error",
        }
    }

    /// `true` when the cached intelligence is still valid (everything but `Error`).
    pub const fn keeps_cache(self) -> bool {
        !matches!(self, FeedSyncStatus::Error)
    }
}

/// Result of one [`IntelService::sync_tier1_over_tls`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedSyncOutcome {
    /// How it ended.
    pub status: FeedSyncStatus,
    /// HTTP attempts made (including retries).
    pub attempts: u64,
    /// Attempts that ended in a transport error.
    pub transport_failures: u64,
    /// New digests merged into the store.
    pub inserted: usize,
    /// ETag the server reported, when it sent one.
    pub etag: Option<String>,
    /// Error text, when something went wrong.
    pub detail: Option<String>,
}

impl FeedSyncOutcome {
    /// One-line `key=value` summary for the service log and the CLI.
    pub fn summary(&self) -> String {
        format!(
            "status={} attempts={} transport_failures={} inserted={} etag={} detail={}",
            self.status.name(),
            self.attempts,
            self.transport_failures,
            self.inserted,
            self.etag.as_deref().unwrap_or("-"),
            self.detail.as_deref().unwrap_or("-")
        )
    }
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
    fn the_offline_fallback_reports_itself_instead_of_failing() {
        // On this host `TlsHttpTransport` has no TLS stack, which is exactly the
        // "no network" path: every attempt fails, the outcome says so, and the cached IOC
        // set is declared still valid.
        let dir = temp_dir("offline");
        let service = IntelService::open(dir.join("intel"), 0);
        let outcome = service.sync_tier1_over_tls(
            Some("https://127.0.0.1:1/feed.json"),
            Duration::from_millis(200),
            2,
            0,
        );
        assert_eq!(outcome.status, FeedSyncStatus::Offline);
        assert_eq!(outcome.attempts, 2, "both attempts were made");
        assert_eq!(outcome.transport_failures, 1);
        assert_eq!(outcome.inserted, 0);
        assert!(outcome.detail.is_some());
        assert!(outcome.status.keeps_cache());
        assert!(outcome.summary().contains("status=offline"));
        assert!(outcome.summary().contains("attempts=2"));
        assert_eq!(service.ioc_count(), 0, "no IOCs were invented");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn feed_sync_status_names_are_stable() {
        assert_eq!(FeedSyncStatus::Ok.name(), "ok");
        assert_eq!(FeedSyncStatus::NotModified.name(), "not_modified");
        assert_eq!(FeedSyncStatus::Offline.name(), "offline");
        assert_eq!(FeedSyncStatus::Error.name(), "error");
        assert!(FeedSyncStatus::Ok.keeps_cache());
        assert!(FeedSyncStatus::NotModified.keeps_cache());
        assert!(!FeedSyncStatus::Error.keeps_cache());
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
