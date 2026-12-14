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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use blackwall_intel::db::{HashIoc, NewIncident, DB_FILE_NAME};
use blackwall_intel::{Answer, IntelError, IntelScanner, ScanDepth, ScannerStats};

/// Directory name below `%ProgramData%\BlackWall\` that holds the intel database.
pub const INTEL_SUBDIR: &str = "intel";
/// Marker the running service leaves while its persistent IOC store is unusable.
///
/// The service and the tray are different processes and, in the built-in service install, the
/// tray is not even the same user: "your service is running with an in-memory IOC store" has to
/// travel through a file both of them can read. `--doctor` reads this marker, and the Overview
/// panel is the doctor's own output, so one small file is enough to surface the state where the
/// user looks for it.
pub const DEGRADED_MARKER: &str = "intel_degraded.json";

/// The intel gate owned by the service.
pub struct IntelService {
    scanner: Mutex<Option<IntelScanner>>,
    data_dir: PathBuf,
    open_error: Option<String>,
    memory_only: bool,
    degraded: Option<Degraded>,
    rules: RulesState,
    errors: AtomicU64,
    streak: AtomicU64,
    logger: Option<std::sync::Arc<crate::logging::Logger>>,
}

/// Why the persistent IOC store could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradeReason {
    /// The file is not a SQLite database any more (truncated header, garbage bytes, a
    /// `quick_check` that failed).
    Corrupt,
    /// Another BlackWall process holds the write lock.
    Busy,
    /// The file exists but this process may not read or write it.
    Permission,
    /// Written by a newer build: migrating it backwards would corrupt it.
    SchemaTooNew,
    /// The path cannot be used at all (a directory where the file should be, a missing
    /// volume, a read-only container).
    Unwritable,
    /// Even the in-memory store could not be created (out of memory, SQLite unusable).
    Unavailable,
    /// A lookup failed while the store was open (I/O error, a table dropped under us).
    Query,
    /// None of the above, and the message is kept in the marker.
    Unknown,
}

impl DegradeReason {
    /// One word for the log line, the marker and `--doctor`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Busy => "busy",
            Self::Permission => "permission",
            Self::SchemaTooNew => "schema_too_new",
            Self::Unwritable => "unwritable",
            Self::Unavailable => "unavailable",
            Self::Query => "query",
            Self::Unknown => "unknown",
        }
    }

    /// `true` when moving the file aside and rebuilding is the right repair.
    pub const fn is_corrupt_file(self) -> bool {
        matches!(self, Self::Corrupt)
    }
}

/// Classifies an open failure from its message.
///
/// Pure (and therefore tested on Linux): the classification decides whether the service
/// **quarantines and rebuilds** (a file that is not a database any more is a rebuildable
/// cache), **waits** (a lock is somebody else's work in progress), or simply reports (a schema
/// from a newer build must never be rewritten).
pub fn classify_intel_failure(message: &str) -> DegradeReason {
    let text = message.to_ascii_lowercase();
    if text.contains("written by a newer blackwall") || text.contains("database schema is") {
        return DegradeReason::SchemaTooNew;
    }
    if text.contains("not a database")
        || text.contains("malformed")
        || text.contains("file is encrypted")
        || text.contains("file is not a database")
    {
        return DegradeReason::Corrupt;
    }
    if text.contains("locked") || text.contains("busy") {
        return DegradeReason::Busy;
    }
    if text.contains("access is denied")
        || text.contains("permission denied")
        || text.contains("readonly")
        || text.contains("read-only")
        || text.contains("os error 5")
        || text.contains("os error 13")
    {
        return DegradeReason::Permission;
    }
    if text.contains("unable to open")
        || text.contains("cannot open")
        || text.contains("not a directory")
        || text.contains("os error 2")
        || text.contains("os error 20")
        || text.contains("no such file")
    {
        return DegradeReason::Unwritable;
    }
    DegradeReason::Unknown
}

/// The state the service records while it protects without its persistent IOC store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Degraded {
    /// What went wrong.
    pub reason: DegradeReason,
    /// The message behind it (never contains a secret: these are SQLite and OS errors).
    pub detail: String,
    /// When the service entered the state, Unix epoch milliseconds.
    pub since_ms: u64,
    /// `open` (the store never opened) or `runtime` (a lookup failed while it was open).
    pub source: String,
}

impl Degraded {
    /// `reason=corrupt source=open since_ms=… detail=…`
    pub fn summary(&self) -> String {
        format!(
            "reason={} source={} since_ms={} detail={}",
            self.reason.name(),
            self.source,
            self.since_ms,
            self.detail
        )
    }

    /// The body of the marker file.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "version": 1,
            "reason": self.reason.name(),
            "detail": self.detail,
            "since_ms": self.since_ms,
            "source": self.source,
            "pid": std::process::id(),
        })
        .to_string()
    }

    /// Parses a marker written by [`Degraded::to_json`].
    ///
    /// A marker from a future version, or one that is not JSON at all, is `None`: the doctor
    /// reports "unreadable marker" rather than inventing a state.
    pub fn from_json(text: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(text).ok()?;
        if value.get("version").and_then(|v| v.as_u64()) != Some(1) {
            return None;
        }
        let reason = match value.get("reason").and_then(|v| v.as_str())? {
            "corrupt" => DegradeReason::Corrupt,
            "busy" => DegradeReason::Busy,
            "permission" => DegradeReason::Permission,
            "schema_too_new" => DegradeReason::SchemaTooNew,
            "unwritable" => DegradeReason::Unwritable,
            "unavailable" => DegradeReason::Unavailable,
            "query" => DegradeReason::Query,
            _ => DegradeReason::Unknown,
        };
        Some(Self {
            reason,
            detail: value
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            since_ms: value.get("since_ms").and_then(|v| v.as_u64()).unwrap_or(0),
            source: value
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("open")
                .to_string(),
        })
    }
}

/// `<intel_dir>/intel_degraded.json`.
pub fn degraded_marker_path(intel_dir: &Path) -> PathBuf {
    intel_dir.join(DEGRADED_MARKER)
}

/// Largest `intel_degraded.json` a reader will load (64 KiB).
///
/// The document is six short fields — a few hundred bytes. Sixty-four kibibytes is two orders
/// of magnitude of headroom, and it means a marker replaced by something huge cannot be read
/// into `--doctor` or the Overview (hardening wave 22: the ceiling belongs to the reader, not
/// to the caller's memory — see `blackwall_core::robust::MAX_ARTIFACT_BYTES` for the general
/// rule).
pub const MAX_DEGRADED_MARKER_BYTES: u64 = 64 * 1024;

/// What the marker file a previous (or running) service left behind says.
///
/// Three answers, not two, because "there is no marker" and "there is a marker I cannot read"
/// are different facts about protection. Wave 15's marker is how the doctor learns that a
/// service is protecting *without* its IOC store; a reader that folds an unreadable marker
/// into `None` reports a green intel check over exactly the state the marker exists to
/// announce (KH-139, KH-147: the green light that lies is the worst kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DegradedMarker {
    /// No marker: the service's last start was healthy, or it never ran.
    Missing,
    /// The running service is protecting without its persistent IOC store.
    Degraded(Degraded),
    /// A file is there and cannot be trusted: too large, not JSON, or a schema this build does
    /// not know. The text is a sentence a doctor can show.
    Unreadable(String),
}

impl DegradedMarker {
    /// The degraded state, when the marker names one.
    pub fn degraded(&self) -> Option<&Degraded> {
        match self {
            DegradedMarker::Degraded(state) => Some(state),
            _ => None,
        }
    }
}

/// Reads the marker a running service left behind, and says which of the three it is.
pub fn inspect_degraded_marker(intel_dir: &Path) -> DegradedMarker {
    let path = degraded_marker_path(intel_dir);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return DegradedMarker::Missing,
        Err(err) => {
            return DegradedMarker::Unreadable(blackwall_core::robust::describe_io_error(&err))
        }
    };
    if metadata.len() > MAX_DEGRADED_MARKER_BYTES {
        return DegradedMarker::Unreadable(format!(
            "the marker is {} bytes, larger than the {MAX_DEGRADED_MARKER_BYTES} byte ceiling",
            metadata.len()
        ));
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            return DegradedMarker::Unreadable(blackwall_core::robust::describe_io_error(&err))
        }
    };
    match Degraded::from_json(&text) {
        Some(degraded) => DegradedMarker::Degraded(degraded),
        None => DegradedMarker::Unreadable(
            "the file is not an intel_degraded.json this build understands".to_string(),
        ),
    }
}

/// Reads the marker a running service left behind, if any.
///
/// Kept for callers that only care about the degraded state; [`inspect_degraded_marker`] is the
/// answer the doctor uses, because it can also say "there is a file here I could not read".
pub fn read_degraded_marker(intel_dir: &Path) -> Option<Degraded> {
    inspect_degraded_marker(intel_dir).degraded().cloned()
}

/// Current wall-clock milliseconds (the marker's clock).
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// What the installed rule bundle looked like at start-up.
///
/// The service logs this and `--doctor` can call it up: "you are running the built-in rules
/// because your installed bundle would not load" is the difference between a degraded system
/// and a broken one, and the user has to be able to see which it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesState {
    /// `active`, `last_good` or `builtin`.
    pub source: String,
    /// Rules compiled from the installed bundle (0 for the built-in set).
    pub rules: usize,
    /// `true` when the active directory was replaced by the last known good copy.
    pub rolled_back: bool,
    /// Why the active bundle was rejected, and what the rollback did.
    pub warnings: Vec<String>,
}

impl RulesState {
    /// `source=active rules=12 rolled_back=false warnings=0`.
    pub fn summary(&self) -> String {
        format!(
            "source={} rules={} rolled_back={} warnings={}",
            if self.source.is_empty() {
                "builtin"
            } else {
                &self.source
            },
            self.rules,
            self.rolled_back,
            self.warnings.len()
        )
    }
}

impl IntelService {
    /// Opens `<data_dir>/blackwall_intel.db`, falling back to an in-memory store.
    ///
    /// The fallback is deliberate: a detection engine that cannot look up IOCs still
    /// protects the host through canaries and entropy, while a service that refuses to start
    /// protects nothing (KH-003).
    ///
    /// Hardening wave 15 added three things this path needs to survive a damaged file on a
    /// user's real PC: a **retry** when the database is merely locked (another BlackWall
    /// process is writing), a **quarantine and rebuild** when the file is not a database any more
    /// — the corrupt bytes are kept, never deleted — and a **marker** (`intel_degraded.json`)
    /// when neither works, so `--doctor` and the Overview can say the service is protecting
    /// without its IOC store. Nothing on this path panics, and nothing on it can make the service
    /// exit: a defence tool that stops defending because a cache file is broken is the outage it
    /// was installed to prevent.
    pub fn open(data_dir: PathBuf, now: i64) -> Self {
        Self::open_with(data_dir, now, now_ms(), None)
    }

    /// [`IntelService::open`] that also writes the degradation to the service log.
    pub fn open_logged(
        data_dir: PathBuf,
        now: i64,
        now_ms: u64,
        logger: std::sync::Arc<crate::logging::Logger>,
    ) -> Self {
        Self::open_with(data_dir, now, now_ms, Some(logger))
    }

    fn open_with(
        data_dir: PathBuf,
        now: i64,
        now_ms: u64,
        logger: Option<std::sync::Arc<crate::logging::Logger>>,
    ) -> Self {
        let log = logger.as_deref();
        // The installed rule bundle is loaded the same way a start-up loads it: verified,
        // compiled from disk, and — if it will not load — replaced by the last known good
        // copy instead of silently leaving the host with no behavioural rules (KH-076).
        let (bundle, rules) = load_bundle(&data_dir);
        let db_path = data_dir.join(DB_FILE_NAME);

        let opened = open_store(&db_path, now, log);
        let (scanner, failure) = match opened {
            Ok(scanner) => {
                // A healthy store means the last run's marker is stale: remove it, or the doctor
                // keeps reporting a degradation that ended.
                clear_marker(&data_dir, log);
                (Some(scanner), None)
            }
            Err(failure) => {
                // The persistent store is gone; the detection path must not be. The in-memory
                // store keeps the Bloom filter, the yara rules and the incident table alive
                // until the next start (or until the user repairs the file).
                let scanner = open_in_memory_resilient(now, now_ms);
                let reason = if scanner.is_some() {
                    failure.reason
                } else {
                    DegradeReason::Unavailable
                };
                let degraded = Degraded {
                    reason,
                    detail: failure.detail.clone(),
                    since_ms: now_ms,
                    source: "open".to_string(),
                };
                write_marker(&data_dir, &degraded, log);
                (scanner, Some(degraded))
            }
        };

        let scanner = match (scanner, bundle) {
            (Some(scanner), Some(engine)) => Some(scanner.with_yara(engine)),
            (scanner, _) => scanner,
        };

        Self {
            scanner: Mutex::new(scanner),
            data_dir,
            open_error: failure.as_ref().map(|degraded| degraded.detail.clone()),
            memory_only: failure.is_some(),
            degraded: failure,
            rules,
            errors: AtomicU64::new(0),
            streak: AtomicU64::new(0),
            logger,
        }
    }

    /// In-memory service (tests, `--console` runs without a data directory).
    pub fn in_memory(now: i64) -> Self {
        Self {
            scanner: Mutex::new(IntelScanner::open_in_memory(now).ok()),
            data_dir: PathBuf::new(),
            open_error: None,
            memory_only: true,
            degraded: None,
            rules: RulesState {
                source: "builtin".to_string(),
                ..RulesState::default()
            },
            errors: AtomicU64::new(0),
            streak: AtomicU64::new(0),
            logger: None,
        }
    }

    /// What the installed rule bundle looked like at start-up.
    pub fn rules_state(&self) -> &RulesState {
        &self.rules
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

    /// The degradation the service is running under, if any.
    pub fn degraded(&self) -> Option<&Degraded> {
        self.degraded.as_ref()
    }

    /// `true` when protection runs without the persistent IOC store.
    pub fn is_degraded(&self) -> bool {
        self.degraded.is_some() || self.scanner.lock().map(|s| s.is_none()).unwrap_or(true)
    }

    /// How many lookups have failed since start (a saturated counter, not a rate).
    pub fn db_errors(&self) -> u64 {
        self.errors.load(Ordering::SeqCst)
    }

    /// Consecutive lookup failures; reset by any success.
    pub fn db_error_streak(&self) -> u64 {
        self.streak.load(Ordering::SeqCst)
    }

    /// Counts one successful lookup (resets the streak).
    fn note_success(&self) {
        self.streak.store(0, Ordering::SeqCst);
    }

    /// Counts one failed lookup and reports it without flooding the log.
    ///
    /// A damaged store during a burst would otherwise write one warning per event — the log is
    /// the one place the user looks afterwards, so it must stay readable: the first failure, the
    /// third (where the run is declared degraded), and then every hundredth.
    fn note_failure(&self, error: &IntelError) {
        let total = self.errors.fetch_add(1, Ordering::SeqCst) + 1;
        let streak = self.streak.fetch_add(1, Ordering::SeqCst) + 1;
        let reason = match error {
            IntelError::SchemaTooNew { .. } => DegradeReason::SchemaTooNew,
            other => classify_intel_failure(&other.to_string()),
        };
        let report = match (streak, total) {
            (3, _) => true,
            (_, 1) => true,
            _ => total.is_multiple_of(100),
        };
        if !report {
            return;
        }
        if let Some(logger) = &self.logger {
            logger.warn(
                "intel_db_error",
                &[
                    ("reason", reason.name().to_string()),
                    ("streak", streak.to_string()),
                    ("total", total.to_string()),
                    ("detail", error.to_string()),
                    (
                        "impact",
                        "behavioural, canary and kernel protection keep running; IOC lookups and yara rules for this file were skipped, never read as clean"
                            .to_string(),
                    ),
                ],
            );
        }
    }

    /// The error every method returns when there is no store at all.
    ///
    /// Counted like any other lookup failure: a run that keeps asking a store that is not there
    /// must show up as a rate in the log, not as one line per event.
    fn unavailable_error(&self) -> IntelError {
        let error = match &self.degraded {
            Some(degraded) => IntelError::Db(format!(
                "the intel store is unavailable (degraded: {}): {}",
                degraded.reason.name(),
                degraded.detail
            )),
            None => IntelError::Db("the intel store is unavailable".to_string()),
        };
        self.note_failure(&error);
        error
    }

    /// Evaluates one executable.
    ///
    /// `Err` is returned to the caller so the runtime can log it and carry on; a lookup
    /// failure must never be translated into "clean".
    pub fn evaluate(&self, image: &Path, depth: ScanDepth, now: i64) -> Result<Answer, IntelError> {
        let mut guard = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let Some(scanner) = guard.as_mut() else {
            return Err(self.unavailable_error());
        };
        match scanner.evaluate_path(image, depth, now) {
            Ok(answer) => {
                self.note_success();
                Ok(answer)
            }
            Err(err) => {
                self.note_failure(&err);
                Err(err)
            }
        }
    }

    /// Adds one hash (used by the Tier 1 sync and by tests/CI seeding).
    pub fn insert_hash(&self, ioc: &HashIoc) -> Result<bool, IntelError> {
        let mut guard = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let Some(scanner) = guard.as_mut() else {
            return Err(self.unavailable_error());
        };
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
        let guard = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let Some(scanner) = guard.as_ref() else {
            return Err(self.unavailable_error());
        };
        let result = scanner.index().db().record_incident(incident);
        match &result {
            Ok(_) => self.note_success(),
            Err(err) => self.note_failure(err),
        }
        result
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
        let mut guard = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let Some(scanner) = guard.as_mut() else {
            return Err(self.unavailable_error());
        };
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
        let guard = self.scanner.lock().map_err(|_| {
            IntelError::Db("intel scanner mutex poisoned by a panicking worker".to_string())
        })?;
        let Some(scanner) = guard.as_ref() else {
            return Err(self.unavailable_error());
        };
        scanner.index().db().recent_incidents(limit)
    }

    /// Number of hashes currently loaded.
    pub fn ioc_count(&self) -> usize {
        self.scanner
            .lock()
            .map(|scanner| {
                scanner
                    .as_ref()
                    .map(|s| s.index().len() as usize)
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.scanner
            .lock()
            .map(|scanner| scanner.as_ref().map(|s| s.yara().rule_count()).unwrap_or(0))
            .unwrap_or(0)
    }

    /// Counter snapshot (status log).
    pub fn stats(&self) -> ScannerStats {
        self.scanner
            .lock()
            .map(|scanner| scanner.as_ref().map(|s| s.stats()).unwrap_or_default())
            .unwrap_or_default()
    }

    /// Default scan deadline used by the runtime (kept here so tests can read it).
    pub const SCAN_TIMEOUT: Duration = blackwall_intel::yara_engine::DEFAULT_SCAN_TIMEOUT;
}

/// Why the persistent store could not be opened, and what was tried.
#[derive(Debug, Clone)]
struct OpenFailure {
    reason: DegradeReason,
    detail: String,
}

/// How many times a **locked** database is retried before the run is declared degraded.
///
/// `--doctor` and `--sync-feed-only` write the same file, and `PRAGMA journal_mode = WAL`
/// needs the write lock for a moment; a service starting while the doctor is repairing is a
/// normal race, not a broken database.
const BUSY_RETRIES: usize = 3;
/// Pause between those retries (each one already waits the 5 s SQLite busy timeout).
const BUSY_RETRY_SLEEP: Duration = Duration::from_millis(200);

/// Opens the store, retrying a lock and rebuilding a file that is no longer a database.
///
/// The order matters and is tested:
///
/// 1. try to open,
/// 2. a **busy** answer is retried (`BUSY_RETRIES`), because waiting is the correct answer,
/// 3. a **corrupt** answer is confirmed with `PRAGMA quick_check` and then quarantined — the
///    bad bytes are moved aside, never deleted — and the open is tried once more,
/// 4. anything else is reported and the caller degrades to memory.
fn open_store(
    db_path: &Path,
    now: i64,
    logger: Option<&crate::logging::Logger>,
) -> Result<IntelScanner, OpenFailure> {
    let mut repaired = false;
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match IntelScanner::open(db_path, now) {
            Ok(scanner) => return Ok(scanner),
            Err(error) => {
                let detail = error.to_string();
                let reason = match &error {
                    IntelError::SchemaTooNew { .. } => DegradeReason::SchemaTooNew,
                    other => classify_intel_failure(&other.to_string()),
                };
                if reason == DegradeReason::Busy && attempt <= BUSY_RETRIES {
                    if let Some(logger) = logger {
                        logger.info(
                            "intel_db_busy",
                            &[("attempt", attempt.to_string()), ("detail", detail.clone())],
                        );
                    }
                    std::thread::sleep(BUSY_RETRY_SLEEP);
                    continue;
                }
                if reason.is_corrupt_file() && !repaired {
                    repaired = true;
                    match blackwall_intel::db::quarantine_and_rebuild(db_path, &stamp()) {
                        Ok(backup) => {
                            if let Some(logger) = logger {
                                logger.warn(
                                    "intel_db_recovered",
                                    &[
                                        ("detail", detail.clone()),
                                        (
                                            "backup",
                                            backup.display().to_string(),
                                        ),
                                        (
                                            "remediation",
                                            "the IOC set rebuilds itself on the next feed sync; the damaged file was kept beside the new one"
                                                .to_string(),
                                        ),
                                    ],
                                );
                            }
                            continue;
                        }
                        Err(rebuild_error) => {
                            if let Some(logger) = logger {
                                logger.warn(
                                    "intel_db_rebuild_failed",
                                    &[("detail", rebuild_error.to_string())],
                                );
                            }
                            return Err(OpenFailure {
                                reason,
                                detail: format!("{detail}; rebuilding it failed: {rebuild_error}"),
                            });
                        }
                    }
                }
                return Err(OpenFailure { reason, detail });
            }
        }
    }
}

/// In-memory store, tried twice, never a panic.
///
/// The old fallback-of-the-fallback used `.expect()`; an allocation failure under memory
/// pressure would then kill the service — a protection tool dying because it could not make
/// its cache is worse than one running without it.
fn open_in_memory_resilient(now: i64, now_ms: u64) -> Option<IntelScanner> {
    for attempt in 0..2 {
        if let Ok(scanner) =
            IntelScanner::open_in_memory(if attempt == 0 { now } else { now_ms as i64 })
        {
            return Some(scanner);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Writes the degradation marker so `--doctor` and the Overview can see it.
///
/// Written atomically (temp file + rename) and best-effort: failing to write the marker must
/// not stop protection, so the error is only logged.
fn write_marker(data_dir: &Path, degraded: &Degraded, logger: Option<&crate::logging::Logger>) {
    if data_dir.as_os_str().is_empty() {
        return;
    }
    if let Some(logger) = logger {
        logger.warn(
            "intel_degraded",
            &[
                ("state", degraded.summary()),
                ("intel_off", "sqlite".to_string()),
                (
                    "still_on",
                    "behavioural scoring, canary files, ETW, minifilter and the decoy watchdog"
                        .to_string(),
                ),
                (
                    "marker",
                    degraded_marker_path(data_dir).display().to_string(),
                ),
            ],
        );
    }
    let path = degraded_marker_path(data_dir);
    // Hardening wave 17: the temporary is this writer's own, so a `--doctor --fix` that
    // rewrites the marker while the service rewrites it cannot truncate the other's body.
    let write = blackwall_core::atomic::replace(&path, degraded.to_json().as_bytes());
    if let Err(err) = write {
        if let Some(logger) = logger {
            logger.warn(
                "intel_degraded_marker_failed",
                &[("detail", err.to_string())],
            );
        }
    }
}

/// Removes a marker left by an earlier run (the store is healthy again).
fn clear_marker(data_dir: &Path, logger: Option<&crate::logging::Logger>) {
    if data_dir.as_os_str().is_empty() {
        return;
    }
    let path = degraded_marker_path(data_dir);
    if !path.exists() {
        return;
    }
    if std::fs::remove_file(&path).is_ok() {
        if let Some(logger) = logger {
            logger.info("intel_recovered", &[("marker", path.display().to_string())]);
        }
    }
}

/// Millisecond stamp used in the quarantine file name (`…db.corrupt-<stamp>`).
fn stamp() -> String {
    now_ms().to_string()
}

/// Loads `<data_dir>/rules` for the scanner, reporting what happened.///
/// Returns the compiled engine (when the bundle provided one) and the state to log. A
/// directory that does not exist yet is the normal first-run case and is not a warning the
/// user must act on — it only says the built-in rules are in use.
fn load_bundle(data_dir: &Path) -> (Option<blackwall_intel::YaraEngine>, RulesState) {
    if data_dir.as_os_str().is_empty() {
        return (None, RulesState::default());
    }
    let active = data_dir.join(blackwall_intel::RULES_SUBDIR);
    let load = blackwall_intel::load_active_bundle(&active);
    let state = RulesState {
        source: load.source.name().to_string(),
        rules: load.rules,
        rolled_back: load.rolled_back,
        warnings: load.warnings.clone(),
    };
    (load.into_engine(), state)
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

    // -----------------------------------------------------------------------------------
    // Hardening wave 15: a damaged intel.db must not stop the service from protecting
    // -----------------------------------------------------------------------------------

    #[test]
    fn open_failures_are_classified_into_the_five_answers_that_need_five_responses() {
        // Rebuild (the bytes are not a database any more).
        assert_eq!(
            classify_intel_failure("sqlite: file is not a database"),
            DegradeReason::Corrupt
        );
        assert_eq!(
            classify_intel_failure("database disk image is malformed"),
            DegradeReason::Corrupt
        );
        // Wait (somebody else is writing).
        assert_eq!(
            classify_intel_failure("sqlite: database is locked"),
            DegradeReason::Busy
        );
        // Never rewrite a newer schema.
        assert_eq!(
            classify_intel_failure(
                "the database schema is 2, but this build supports 1: it was written by a newer BlackWall"
            ),
            DegradeReason::SchemaTooNew
        );
        // Report the permission as a permission.
        assert_eq!(
            classify_intel_failure("io: Access is denied. (os error 5)"),
            DegradeReason::Permission
        );
        assert_eq!(
            classify_intel_failure("io: Permission denied (os error 13)"),
            DegradeReason::Permission
        );
        // Report an unusable path as one.
        assert_eq!(
            classify_intel_failure("io: Not a directory (os error 20)"),
            DegradeReason::Unwritable
        );
        assert_eq!(
            classify_intel_failure("sqlite: unable to open database file"),
            DegradeReason::Unwritable
        );
        assert_eq!(
            classify_intel_failure("something nobody predicted"),
            DegradeReason::Unknown
        );
    }

    #[test]
    fn a_corrupt_database_is_moved_aside_and_rebuilt_instead_of_taken_offline() {
        let dir = temp_dir("corrupt");
        let db_path = dir.join(DB_FILE_NAME);
        // Exactly what a killed write or a bad sector looks like: bytes that are not SQLite.
        std::fs::write(
            &db_path,
            b"this is definitely not sqlite, it is a truncated header",
        )
        .expect("write");

        let service = IntelService::open(dir.clone(), 0);
        assert!(
            !service.is_memory_only(),
            "a rebuildable cache is rebuilt, not abandoned: {:?}",
            service.degraded()
        );
        assert!(service.degraded().is_none());
        assert!(service.open_error().is_none());
        // The damaged bytes were kept, not deleted, and a fresh WAL database took their place.
        let entries: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            entries
                .iter()
                .any(|name| name.starts_with("blackwall_intel.db.corrupt-")),
            "the corrupt file must be kept for analysis: {entries:?}"
        );
        assert!(entries.iter().any(|name| name == DB_FILE_NAME));
        assert!(matches!(
            blackwall_intel::db::quick_check(&db_path),
            blackwall_intel::db::DbHealth::Ok
        ));
        // And the rebuilt store is usable: the detection path never stopped existing.
        assert!(service
            .insert_hash_hex(&"ab".repeat(32), "LockBit", "local", 1)
            .expect("insert"));
        assert_eq!(service.ioc_count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_database_file_is_not_corruption() {
        // A zero-length file is what a crash between `create` and the first page leaves; SQLite
        // treats it as a new database, and calling that corrupt would rebuild a healthy store.
        let dir = temp_dir("empty");
        std::fs::write(dir.join(DB_FILE_NAME), b"").expect("write");
        let service = IntelService::open(dir.clone(), 0);
        assert!(!service.is_memory_only());
        assert!(service.degraded().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_database_path_that_cannot_be_used_degrades_with_a_marker_and_never_panics() {
        // A *directory* where the file should be: the worst case the OS can hand back, and the
        // one an older build answered with a panic-free-but-silent fallback.
        let dir = temp_dir("path-is-a-dir");
        std::fs::create_dir_all(dir.join(DB_FILE_NAME)).expect("dir");

        let service = IntelService::open(dir.clone(), 0);
        assert!(service.is_memory_only());
        let degraded = service.degraded().expect("the degradation is named");
        assert_eq!(degraded.reason, DegradeReason::Unwritable, "{degraded:?}");
        assert_eq!(degraded.source, "open");
        assert!(service.is_degraded());

        // The marker is what the doctor and the Overview read (different process, real install:
        // a different user).
        let marker = read_degraded_marker(&dir).expect("marker");
        assert_eq!(marker.reason, DegradeReason::Unwritable);
        assert!(marker.since_ms > 0);

        // Protection continues: the in-memory store still evaluates and still answers.
        let image = dir.join("sample.exe");
        std::fs::write(&image, b"MZ a harmless sample").expect("image");
        let answer = service
            .evaluate(&image, blackwall_intel::ScanDepth::Fast, 10)
            .expect("the detection path survives a dead database");
        assert!(!answer.verdict.is_match());
        assert!(
            service.rule_count() >= 3,
            "the built-in rules are still loaded"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_healthy_start_removes_the_marker_of_the_run_that_degraded() {
        let dir = temp_dir("marker-cleared");
        let degraded = Degraded {
            reason: DegradeReason::Corrupt,
            detail: "was corrupt".to_string(),
            since_ms: 1_700_000_000_000,
            source: "open".to_string(),
        };
        std::fs::write(degraded_marker_path(&dir), degraded.to_json()).expect("marker");
        assert!(read_degraded_marker(&dir).is_some());

        let service = IntelService::open(dir.clone(), 0);
        assert!(!service.is_degraded());
        assert!(
            read_degraded_marker(&dir).is_none(),
            "a stale marker would keep telling the user about a degradation that ended"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_marker_that_cannot_be_read_is_not_the_same_answer_as_no_marker() {
        // Hardening wave 22. The doctor read this file with `read_to_string(..).ok()?`, so all
        // four of these looked identical: no marker at all. A green `intel-db` check over a
        // degraded service (or over a marker replaced by four gigabytes) is the green light
        // that lies (KH-139, KH-147).
        let dir = temp_dir("marker-tri-state");
        assert_eq!(inspect_degraded_marker(&dir), DegradedMarker::Missing);

        // A marker this build understands.
        let degraded = Degraded {
            reason: DegradeReason::Busy,
            detail: "database is locked".to_string(),
            since_ms: 7,
            source: "runtime".to_string(),
        };
        std::fs::write(degraded_marker_path(&dir), degraded.to_json()).expect("marker");
        match inspect_degraded_marker(&dir) {
            DegradedMarker::Degraded(state) => assert_eq!(state, degraded),
            other => panic!("expected the degraded state, got {other:?}"),
        }

        // Too large to read: named by size, and not one byte of it read.
        let file = std::fs::File::create(degraded_marker_path(&dir)).expect("create");
        file.set_len(MAX_DEGRADED_MARKER_BYTES + 1).expect("grow");
        drop(file);
        match inspect_degraded_marker(&dir) {
            DegradedMarker::Unreadable(detail) => {
                assert!(detail.contains("larger than"), "{detail}");
                assert!(
                    detail.contains(&MAX_DEGRADED_MARKER_BYTES.to_string()),
                    "{detail}"
                );
            }
            other => panic!("expected an unreadable marker, got {other:?}"),
        }

        // A document from some other program (or a newer schema): unreadable, said so.
        std::fs::write(degraded_marker_path(&dir), b"{\"version\":99}").expect("marker");
        assert!(matches!(
            inspect_degraded_marker(&dir),
            DegradedMarker::Unreadable(_)
        ));
        std::fs::write(degraded_marker_path(&dir), b"not json at all").expect("marker");
        assert!(matches!(
            inspect_degraded_marker(&dir),
            DegradedMarker::Unreadable(_)
        ));
        // The old accessor still answers "no usable marker" for the callers that only want
        // the state, without pretending the file is absent.
        assert!(read_degraded_marker(&dir).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The ceiling is a real number, not an accident: a marker is six short fields.
    #[test]
    fn the_marker_ceiling_is_far_above_what_the_service_writes() {
        const { assert!(MAX_DEGRADED_MARKER_BYTES >= 16 * 1024) };
        const { assert!(MAX_DEGRADED_MARKER_BYTES < blackwall_core::robust::MAX_ARTIFACT_BYTES) };
        let degraded = Degraded {
            reason: DegradeReason::Corrupt,
            detail: "x".repeat(512),
            since_ms: u64::MAX,
            source: "open".to_string(),
        };
        assert!(degraded.to_json().len() < 1024);
    }

    #[test]
    fn the_marker_round_trips_and_refuses_what_it_cannot_read() {
        let degraded = Degraded {
            reason: DegradeReason::SchemaTooNew,
            detail: "the database schema is 2, but this build supports 1".to_string(),
            since_ms: 42,
            source: "runtime".to_string(),
        };
        let text = degraded.to_json();
        assert_eq!(Degraded::from_json(&text), Some(degraded.clone()));
        assert!(degraded.summary().contains("reason=schema_too_new"));
        assert!(degraded.summary().contains("source=runtime"));

        assert_eq!(Degraded::from_json("not json at all"), None);
        assert_eq!(
            Degraded::from_json(r#"{"version":2,"reason":"corrupt"}"#),
            None,
            "a marker from a future build is reported as unreadable, not guessed"
        );
        assert_eq!(
            Degraded::from_json(r#"{"version":1,"reason":"something_new"}"#)
                .map(|value| value.reason),
            Some(DegradeReason::Unknown)
        );
        // Every reason has a stable name (the log line, the marker and the doctor share it).
        for (reason, name) in [
            (DegradeReason::Corrupt, "corrupt"),
            (DegradeReason::Busy, "busy"),
            (DegradeReason::Permission, "permission"),
            (DegradeReason::SchemaTooNew, "schema_too_new"),
            (DegradeReason::Unwritable, "unwritable"),
            (DegradeReason::Unavailable, "unavailable"),
            (DegradeReason::Query, "query"),
            (DegradeReason::Unknown, "unknown"),
        ] {
            assert_eq!(reason.name(), name);
        }
    }

    #[test]
    fn lookup_failures_are_counted_and_a_success_clears_the_streak() {
        // The one state no filesystem trick can produce reliably: even the in-memory store could
        // not be created. It is built directly here (same module) so the answer is proven: every
        // lookup reports an error, none of them is read as "clean", and nothing panics.
        let unavailable = IntelService {
            scanner: Mutex::new(None),
            data_dir: PathBuf::from("/nonexistent"),
            open_error: Some("out of memory".to_string()),
            memory_only: true,
            degraded: Some(Degraded {
                reason: DegradeReason::Unavailable,
                detail: "out of memory".to_string(),
                since_ms: 1,
                source: "open".to_string(),
            }),
            rules: RulesState::default(),
            errors: AtomicU64::new(0),
            streak: AtomicU64::new(0),
            logger: None,
        };
        assert!(unavailable.is_degraded());

        let incident = NewIncident {
            pid: 1,
            image_path: "C:/x.exe".to_string(),
            sha256: None,
            score: 100,
            action_taken: "FROZEN".to_string(),
            quarantine_dir: "C:/q".to_string(),
            created_at: 1,
        };
        for _ in 0..3 {
            let error = unavailable
                .record_incident(&incident)
                .expect_err("no store");
            assert!(
                error.to_string().contains("degraded: unavailable"),
                "{error}"
            );
        }
        assert_eq!(unavailable.db_errors(), 3);
        assert_eq!(unavailable.db_error_streak(), 3);
        assert_eq!(unavailable.ioc_count(), 0);
        assert_eq!(unavailable.rule_count(), 0);

        let healthy = IntelService::in_memory(0);
        healthy
            .record_incident(&incident)
            .expect("in-memory record");
        assert_eq!(healthy.db_error_streak(), 0);
        assert_eq!(healthy.db_errors(), 0);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 4: the installed rule bundle at start-up
    // -----------------------------------------------------------------------------------

    fn write_bundle(dir: &Path, rules: &str, version: &str) {
        std::fs::create_dir_all(dir).expect("rules dir");
        std::fs::write(dir.join(blackwall_intel::ACTIVE_RULES_FILE), rules).expect("rules");
        let digest =
            blackwall_intel::hex_encode(&<sha2::Sha256 as sha2::Digest>::digest(rules.as_bytes()));
        let audit = serde_json::json!({
            "version": version,
            "rules_bytes": rules.len(),
            "dry_run_rules": 1,
            "active_dir": dir.display().to_string(),
            "backup_dir": null,
            "applied_at": 1,
            "rules_sha256": digest,
            "verified": true
        });
        std::fs::write(
            dir.join("applied.json"),
            serde_json::to_vec(&audit).expect("json"),
        )
        .expect("audit");
    }

    #[test]
    fn a_service_without_an_installed_bundle_keeps_the_builtin_rules() {
        let dir = temp_dir("rules-none");
        let service = IntelService::open(dir.clone(), 0);
        assert_eq!(service.rules_state().source, "builtin");
        assert_eq!(service.rules_state().rules, 0);
        assert!(!service.rules_state().rolled_back);
        assert!(service.rule_count() >= 3, "the built-in bundle is loaded");
        assert!(service.rules_state().summary().contains("source=builtin"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_installed_bundle_replaces_the_builtin_rules() {
        let dir = temp_dir("rules-active");
        let rules_dir = dir.join(blackwall_intel::RULES_SUBDIR);
        write_bundle(
            &rules_dir,
            "rule Installed_One { strings: $a = \"INSTALLED_BUNDLE\" ascii condition: $a }",
            "2026.12.4",
        );
        let service = IntelService::open(dir.clone(), 0);
        assert_eq!(service.rules_state().source, "active");
        assert_eq!(service.rules_state().rules, 1);
        assert_eq!(
            service.rule_count(),
            1,
            "only the installed rule set is compiled"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_broken_installed_bundle_is_replaced_by_the_last_known_good_one() {
        let dir = temp_dir("rules-rollback");
        let rules_dir = dir.join(blackwall_intel::RULES_SUBDIR);
        write_bundle(&rules_dir, "rule Good { condition: true }", "2026.12.4");
        let good = rules_dir.with_file_name("rules.good");
        write_bundle(&good, "rule Old_Good { condition: true }", "2026.12.3");
        // Break the installed one the way a killed download does.
        std::fs::write(
            rules_dir.join(blackwall_intel::ACTIVE_RULES_FILE),
            b"rule Broken { condition: $missing }",
        )
        .expect("write");

        let service = IntelService::open(dir.clone(), 0);
        assert_eq!(service.rules_state().source, "last_good");
        assert!(service.rules_state().rolled_back);
        assert_eq!(service.rules_state().rules, 1);
        assert_eq!(service.rule_count(), 1);
        assert!(!service.rules_state().warnings.is_empty());
        assert!(service
            .rules_state()
            .warnings
            .iter()
            .any(|warning| warning.contains("did not load")));
        // The rollback is on disk, so the next start is clean.
        assert_eq!(
            std::fs::read_to_string(rules_dir.join(blackwall_intel::ACTIVE_RULES_FILE))
                .expect("rules"),
            "rule Old_Good { condition: true }"
        );
        assert!(dir.join("rollback.json").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }
}
