//! SQLite (WAL) IOC store — the authoritative copy behind the Bloom filter.
//!
//! Schema, pragmas and column semantics follow TDD 3.3.A/4.3 exactly:
//!
//! * `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `cache_size = -2000` (2 MB cap),
//!   `temp_store = MEMORY`, `mmap_size = 0` — the store must stay inside the 18 MB service
//!   budget, so the page cache is capped and the OS page cache is not used.
//! * `ioc_hashes.sha256` is a 32-byte BLOB primary key (half the space of the hex string).
//! * `sync_meta` keeps one ETag/last-sync row per feed, which is what makes the Tier 1
//!   `If-None-Match` request cheap.
//!
//! Every method takes `&self`: `rusqlite::Connection` is `Send` but not `Sync`, so callers
//! that share the store across threads own it behind a `Mutex` (see `blackwall-intel`'s
//! [`crate::IntelIndex`]).

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{hex_encode, IntelError};

/// File name of the local intel database below the service data directory.
pub const DB_FILE_NAME: &str = "blackwall_intel.db";

/// Page-cache cap in KiB (`PRAGMA cache_size = -2000` -> 2 MB), TDD 2.1/4.3.
pub const CACHE_SIZE_KIB: i64 = -2000;

/// Current schema version written into `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

/// How long one statement waits for the other BlackWall processes' write lock.
///
/// Three processes may touch this file at once — the service, `--doctor`, `--sync-feed-only`
/// — and WAL allows a single writer. A transient `SQLITE_BUSY` must never surface as a
/// detection failure, so every connection waits instead of failing fast.
pub const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Tables this version requires. A missing one is repaired, not treated as corruption:
/// `CREATE TABLE IF NOT EXISTS` cannot resurrect a row, only the table it lived in.
pub const REQUIRED_TABLES: [&str; 6] = [
    "ioc_hashes",
    "ioc_network",
    "yara_bundles",
    "whitelist",
    "incidents",
    "sync_meta",
];

/// One binary indicator from `ioc_hashes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashIoc {
    /// SHA-256 of the sample, 32 raw bytes.
    pub sha256: [u8; 32],
    /// Malware family, e.g. `LockBit`.
    pub family: String,
    /// `malwarebazaar` | `feed_snapshot` | `local`.
    pub source: String,
    /// 0..=100.
    pub confidence: u8,
    /// Unix epoch seconds.
    pub first_seen: i64,
    /// Unix epoch seconds; `None` means "never expires".
    pub expires_at: Option<i64>,
}

/// One network indicator from `ioc_network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkIoc {
    /// IPv4/IPv6 address (optionally with port), domain or URL host.
    pub indicator: String,
    /// `ip_port` | `domain` | `url_host`.
    pub ioc_type: String,
    /// Malware family.
    pub family: String,
    /// `threatfox` | `feed_snapshot`.
    pub source: String,
    /// 0..=100.
    pub confidence: u8,
    /// Unix epoch seconds.
    pub last_seen: i64,
}

/// A row of the `incidents` table (written when a detection is responded to).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRecord {
    /// Row id.
    pub id: i64,
    /// Frozen process.
    pub pid: u32,
    /// Executable path.
    pub image_path: String,
    /// Executable digest, when it could be read.
    pub sha256: Option<String>,
    /// Score at detection time.
    pub score: u32,
    /// `FROZEN_DUMPED_ISOLATED` | `RESUMED` | `TERMINATED`.
    pub action_taken: String,
    /// Quarantine directory.
    pub quarantine_dir: String,
    /// Unix epoch seconds.
    pub created_at: i64,
}

/// A freshly inserted incident (no id yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIncident {
    /// Frozen process.
    pub pid: u32,
    /// Executable path.
    pub image_path: String,
    /// Executable digest, when it could be read.
    pub sha256: Option<String>,
    /// Score at detection time.
    pub score: u32,
    /// `FROZEN_DUMPED_ISOLATED` | `RESUMED` | `TERMINATED`.
    pub action_taken: String,
    /// Quarantine directory.
    pub quarantine_dir: String,
    /// Unix epoch seconds.
    pub created_at: i64,
}

/// Per-feed synchronisation state (`sync_meta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncMeta {
    /// Feed identifier, e.g. `tier1_feed` or `threatfox`.
    pub feed_key: String,
    /// Last ETag seen for the feed (used for `If-None-Match`).
    pub etag: Option<String>,
    /// Unix epoch seconds of the last successful sync.
    pub last_sync_at: i64,
    /// `ok` | `not_modified` | `error:<detail>`.
    pub status: String,
}

/// The intel database.
pub struct ThreatDb {
    conn: Connection,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for ThreatDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreatDb")
            .field("path", &self.path)
            .field("schema_version", &SCHEMA_VERSION)
            .finish()
    }
}

impl ThreatDb {
    /// Opens (or creates) the database at `path`, applying the pragmas and the schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IntelError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path)?;
        Self::prepare(conn, Some(path))
    }

    /// In-memory database with the same schema (tests and the "no data dir" fallback).
    ///
    /// `journal_mode = WAL` is not available for `:memory:`; SQLite reports `memory` and
    /// the rest of the pragmas still apply.
    pub fn open_in_memory() -> Result<Self, IntelError> {
        let conn = Connection::open_in_memory()?;
        Self::prepare(conn, None)
    }

    fn prepare(conn: Connection, path: Option<PathBuf>) -> Result<Self, IntelError> {
        // First, before anything that writes the file: wait rather than fail on a busy
        // database.
        conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
        // Then read the schema marker *before* a pragma can rewrite the header. A database
        // written by a newer BlackWall must not be migrated (or, worse, stamped back to our
        // version) by an older build: that is how a downgrade silently corrupts data.
        let found: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if found > SCHEMA_VERSION {
            return Err(IntelError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        // WAL keeps readers from blocking the single writer and survives a crash without
        // losing committed IOCs; `synchronous = NORMAL` is the WAL-appropriate durability
        // level for a rebuildable cache (TDD 3.3.A).
        let _journal_mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "cache_size", CACHE_SIZE_KIB)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "mmap_size", 0i64)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let db = Self { conn, path };
        db.apply_schema(found < SCHEMA_VERSION)?;
        Ok(db)
    }

    /// Creates whatever is missing. The version marker is stamped only when this build has
    /// actually brought an older file up to date.
    fn apply_schema(&self, stamp_version: bool) -> Result<(), IntelError> {
        self.conn.execute_batch(
            r"
            CREATE TABLE IF NOT EXISTS ioc_hashes (
                sha256       BLOB PRIMARY KEY,
                family       TEXT NOT NULL,
                source       TEXT NOT NULL,
                confidence   INTEGER NOT NULL DEFAULT 90,
                first_seen   INTEGER NOT NULL,
                expires_at   INTEGER
            );

            CREATE TABLE IF NOT EXISTS ioc_network (
                indicator    TEXT NOT NULL,
                ioc_type     TEXT NOT NULL,
                family       TEXT NOT NULL,
                source       TEXT NOT NULL,
                confidence   INTEGER NOT NULL DEFAULT 80,
                last_seen    INTEGER NOT NULL,
                PRIMARY KEY (indicator, ioc_type)
            );

            CREATE TABLE IF NOT EXISTS yara_bundles (
                bundle_name  TEXT PRIMARY KEY,
                version      TEXT NOT NULL,
                sha256       TEXT NOT NULL,
                file_path    TEXT NOT NULL,
                updated_at   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS whitelist (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                match_type   TEXT NOT NULL,
                match_value  TEXT NOT NULL UNIQUE,
                note         TEXT,
                created_at   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                pid            INTEGER NOT NULL,
                image_path     TEXT NOT NULL,
                sha256         TEXT,
                score          INTEGER NOT NULL,
                action_taken   TEXT NOT NULL,
                quarantine_dir TEXT NOT NULL,
                created_at     INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_meta (
                feed_key     TEXT PRIMARY KEY,
                etag         TEXT,
                last_sync_at INTEGER NOT NULL,
                status       TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ioc_hashes_expires  ON ioc_hashes(expires_at);
            CREATE INDEX IF NOT EXISTS idx_incidents_created   ON incidents(created_at DESC);
            ",
        )?;
        if stamp_version {
            self.conn
                .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(())
    }

    /// Path of the database file, `None` for the in-memory variant.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// How long this connection waits for a lock, in milliseconds.
    pub fn busy_timeout_ms(&self) -> Result<i64, IntelError> {
        let millis: i64 = self
            .conn
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
        Ok(millis)
    }

    /// `PRAGMA user_version` (schema migration marker).
    pub fn schema_version(&self) -> Result<i64, IntelError> {
        let version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        Ok(version)
    }

    /// Active journal mode (`wal` for a file database, `memory` for `:memory:`).
    pub fn journal_mode(&self) -> Result<String, IntelError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Configured page-cache size in KiB (negative = KiB budget).
    pub fn cache_size(&self) -> Result<i64, IntelError> {
        let size: i64 = self
            .conn
            .pragma_query_value(None, "cache_size", |row| row.get(0))?;
        Ok(size)
    }

    // ---- ioc_hashes -------------------------------------------------------------------

    /// Inserts or updates one binary indicator. Returns `true` when the row is new.
    ///
    /// Re-seeing the same hash (a later feed refresh) keeps the original `first_seen`,
    /// raises the confidence to the highest value seen and refreshes the expiry: a hash
    /// that is still being reported by the feed is not stale.
    pub fn upsert_hash(&self, ioc: &HashIoc) -> Result<bool, IntelError> {
        let existing: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT first_seen, confidence FROM ioc_hashes WHERE sha256 = ?1",
                params![ioc.sha256.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (first_seen, confidence) = match existing {
            Some((first_seen, confidence)) => (
                first_seen,
                confidence.max(i64::from(ioc.confidence)).min(100),
            ),
            None => (ioc.first_seen, i64::from(ioc.confidence)),
        };

        self.conn.execute(
            "INSERT INTO ioc_hashes (sha256, family, source, confidence, first_seen, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(sha256) DO UPDATE SET
                 family     = excluded.family,
                 source     = excluded.source,
                 confidence = excluded.confidence,
                 expires_at = excluded.expires_at",
            params![
                ioc.sha256.as_slice(),
                ioc.family,
                ioc.source,
                confidence,
                first_seen,
                ioc.expires_at
            ],
        )?;
        Ok(existing.is_none())
    }

    /// Looks a digest up. Expired rows (`expires_at <= now`) are treated as absent.
    pub fn lookup_hash(&self, sha256: &[u8; 32], now: i64) -> Result<Option<HashIoc>, IntelError> {
        let row = self
            .conn
            .query_row(
                "SELECT sha256, family, source, confidence, first_seen, expires_at
                   FROM ioc_hashes
                  WHERE sha256 = ?1 AND (expires_at IS NULL OR expires_at > ?2)",
                params![sha256.as_slice(), now],
                hash_from_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Every live digest, used to rebuild the Bloom filter at start-up.
    pub fn all_hashes(&self, now: i64) -> Result<Vec<[u8; 32]>, IntelError> {
        let mut statement = self
            .conn
            .prepare("SELECT sha256 FROM ioc_hashes WHERE expires_at IS NULL OR expires_at > ?1")?;
        let rows = statement.query_map(params![now], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            if bytes.len() == 32 {
                let mut sha = [0u8; 32];
                sha.copy_from_slice(&bytes);
                out.push(sha);
            }
        }
        Ok(out)
    }

    /// Number of stored digests, expired ones included.
    pub fn hash_count(&self) -> Result<u64, IntelError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ioc_hashes", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    /// Deletes hashes whose `expires_at` is in the past. Returns the number removed.
    pub fn purge_expired_hashes(&self, now: i64) -> Result<usize, IntelError> {
        let removed = self.conn.execute(
            "DELETE FROM ioc_hashes WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now],
        )?;
        Ok(removed)
    }

    // ---- ioc_network ------------------------------------------------------------------

    /// Inserts or updates one network indicator. Returns `true` when the row is new.
    pub fn upsert_network(&self, ioc: &NetworkIoc) -> Result<bool, IntelError> {
        let existed: Option<i64> = self
            .conn
            .query_row(
                "SELECT last_seen FROM ioc_network WHERE indicator = ?1 AND ioc_type = ?2",
                params![ioc.indicator, ioc.ioc_type],
                |row| row.get(0),
            )
            .optional()?;
        self.conn.execute(
            "INSERT INTO ioc_network (indicator, ioc_type, family, source, confidence, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(indicator, ioc_type) DO UPDATE SET
                 family     = excluded.family,
                 source     = excluded.source,
                 confidence = MAX(ioc_network.confidence, excluded.confidence),
                 last_seen  = MAX(ioc_network.last_seen, excluded.last_seen)",
            params![
                ioc.indicator,
                ioc.ioc_type,
                ioc.family,
                ioc.source,
                i64::from(ioc.confidence),
                ioc.last_seen
            ],
        )?;
        Ok(existed.is_none())
    }

    /// Looks a network indicator up by its `(indicator, ioc_type)` key.
    pub fn lookup_network(
        &self,
        indicator: &str,
        ioc_type: &str,
    ) -> Result<Option<NetworkIoc>, IntelError> {
        let row = self
            .conn
            .query_row(
                "SELECT indicator, ioc_type, family, source, confidence, last_seen
                   FROM ioc_network WHERE indicator = ?1 AND ioc_type = ?2",
                params![indicator, ioc_type],
                |row| {
                    Ok(NetworkIoc {
                        indicator: row.get(0)?,
                        ioc_type: row.get(1)?,
                        family: row.get(2)?,
                        source: row.get(3)?,
                        confidence: row.get::<_, i64>(4)?.clamp(0, 100) as u8,
                        last_seen: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Number of stored network indicators.
    pub fn network_count(&self) -> Result<u64, IntelError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ioc_network", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    /// Drops network IOCs whose `last_seen` is older than `cutoff` (ThreatFox expires at
    /// six months, TDD 3.3.B).
    pub fn purge_network_before(&self, cutoff: i64) -> Result<usize, IntelError> {
        let removed = self.conn.execute(
            "DELETE FROM ioc_network WHERE last_seen < ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }

    // ---- incidents --------------------------------------------------------------------

    /// Records one responded incident. Returns the new row id.
    pub fn record_incident(&self, incident: &NewIncident) -> Result<i64, IntelError> {
        self.conn.execute(
            "INSERT INTO incidents (pid, image_path, sha256, score, action_taken, quarantine_dir, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                incident.pid,
                incident.image_path,
                incident.sha256,
                incident.score,
                incident.action_taken,
                incident.quarantine_dir,
                incident.created_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Most recent incidents, newest first.
    pub fn recent_incidents(&self, limit: usize) -> Result<Vec<IncidentRecord>, IntelError> {
        let mut statement = self.conn.prepare(
            "SELECT id, pid, image_path, sha256, score, action_taken, quarantine_dir, created_at
               FROM incidents ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], |row| {
            Ok(IncidentRecord {
                id: row.get(0)?,
                pid: row.get::<_, i64>(1)?.clamp(0, i64::from(u32::MAX)) as u32,
                image_path: row.get(2)?,
                sha256: row.get(3)?,
                score: row.get::<_, i64>(4)?.clamp(0, i64::from(u32::MAX)) as u32,
                action_taken: row.get(5)?,
                quarantine_dir: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Number of stored incidents.
    pub fn incident_count(&self) -> Result<u64, IntelError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM incidents", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    // ---- sync_meta --------------------------------------------------------------------

    /// Reads the synchronisation state of one feed.
    pub fn get_sync_meta(&self, feed_key: &str) -> Result<Option<SyncMeta>, IntelError> {
        let meta = self
            .conn
            .query_row(
                "SELECT feed_key, etag, last_sync_at, status FROM sync_meta WHERE feed_key = ?1",
                params![feed_key],
                |row| {
                    Ok(SyncMeta {
                        feed_key: row.get(0)?,
                        etag: row.get(1)?,
                        last_sync_at: row.get(2)?,
                        status: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(meta)
    }

    /// Writes (or replaces) the synchronisation state of one feed.
    pub fn put_sync_meta(&self, meta: &SyncMeta) -> Result<(), IntelError> {
        self.conn.execute(
            "INSERT INTO sync_meta (feed_key, etag, last_sync_at, status)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(feed_key) DO UPDATE SET
                 etag         = excluded.etag,
                 last_sync_at = excluded.last_sync_at,
                 status       = excluded.status",
            params![meta.feed_key, meta.etag, meta.last_sync_at, meta.status],
        )?;
        Ok(())
    }

    // ---- whitelist / yara_bundles -----------------------------------------------------

    /// Adds a whitelist match (idempotent on `match_value`).
    pub fn whitelist_add(
        &self,
        match_type: &str,
        match_value: &str,
        note: Option<&str>,
        created_at: i64,
    ) -> Result<bool, IntelError> {
        let changed = self.conn.execute(
            "INSERT INTO whitelist (match_type, match_value, note, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(match_value) DO UPDATE SET note = excluded.note",
            params![match_type, match_value, note, created_at],
        )?;
        Ok(changed > 0)
    }

    /// `true` when `match_value` is whitelisted.
    pub fn whitelist_contains(&self, match_value: &str) -> Result<bool, IntelError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM whitelist WHERE match_value = ?1",
                params![match_value],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Records an installed YARA bundle (name, version, digest, path, time).
    pub fn put_yara_bundle(
        &self,
        name: &str,
        version: &str,
        sha256: &str,
        file_path: &str,
        updated_at: i64,
    ) -> Result<(), IntelError> {
        self.conn.execute(
            "INSERT INTO yara_bundles (bundle_name, version, sha256, file_path, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(bundle_name) DO UPDATE SET
                 version    = excluded.version,
                 sha256     = excluded.sha256,
                 file_path  = excluded.file_path,
                 updated_at = excluded.updated_at",
            params![name, version, sha256, file_path, updated_at],
        )?;
        Ok(())
    }

    /// Version of the installed bundle, if any.
    pub fn yara_bundle_version(&self, name: &str) -> Result<Option<String>, IntelError> {
        let version: Option<String> = self
            .conn
            .query_row(
                "SELECT version FROM yara_bundles WHERE bundle_name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(version)
    }
}

fn hash_from_row(row: &Row<'_>) -> rusqlite::Result<HashIoc> {
    let bytes: Vec<u8> = row.get(0)?;
    let mut sha256 = [0u8; 32];
    if bytes.len() != 32 {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("sha256 blob has {} bytes, expected 32", bytes.len()),
            )),
        ));
    }
    sha256.copy_from_slice(&bytes);
    Ok(HashIoc {
        sha256,
        family: row.get(1)?,
        source: row.get(2)?,
        confidence: row.get::<_, i64>(3)?.clamp(0, 100) as u8,
        first_seen: row.get(4)?,
        expires_at: row.get(5)?,
    })
}

/// Renders a digest as lowercase hex (the form feeds and logs use).
pub fn digest_hex(sha256: &[u8; 32]) -> String {
    hex_encode(sha256)
}

/// Result of checking a database file's structural integrity and schema.
///
/// The doctor reports every state differently: a missing database is normal before the
/// first run, `Ok` means `PRAGMA quick_check` returned `ok` *and* the schema is one this
/// build understands, `Busy` means another BlackWall process holds the write lock (retry,
/// never "repair": quarantining a perfectly good database because a sync was running would
/// throw away the user's IOC set), `SchemaNewer` means a downgrade, and `MissingTables`
/// means a table the queries need is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbHealth {
    /// No database file yet (first run, or the user deleted it).
    Missing,
    /// `PRAGMA quick_check` said `ok` and the schema is current (or older and migratable).
    Ok,
    /// The file exists but SQLite rejected it (or the pragma itself failed).
    Corrupt(String),
    /// Another process holds the write lock; nothing was read.
    Busy(String),
    /// The file's `user_version` is newer than this build supports (a downgrade).
    SchemaNewer {
        /// Version found in the file.
        found: i64,
    },
    /// Tables this build needs are absent.
    MissingTables(Vec<String>),
}

impl DbHealth {
    /// One-word state, for logs and JSON.
    pub const fn name(&self) -> &'static str {
        match self {
            DbHealth::Missing => "missing",
            DbHealth::Ok => "ok",
            DbHealth::Corrupt(_) => "corrupt",
            DbHealth::Busy(_) => "busy",
            DbHealth::SchemaNewer { .. } => "schema_newer",
            DbHealth::MissingTables(_) => "missing_tables",
        }
    }

    /// The reason, when there is one worth showing.
    pub fn detail(&self) -> Option<String> {
        match self {
            DbHealth::Corrupt(detail) | DbHealth::Busy(detail) => Some(detail.clone()),
            DbHealth::SchemaNewer { found } => {
                Some(format!("schema {found} is newer than {SCHEMA_VERSION}"))
            }
            DbHealth::MissingTables(tables) => Some(format!("missing: {}", tables.join(", "))),
            DbHealth::Missing | DbHealth::Ok => None,
        }
    }
}

/// `true` when the failure means "someone else has the file", not "the file is broken".
///
/// `SQLITE_BUSY` / `SQLITE_LOCKED` are the lock codes; `SQLITE_CANTOPEN` is what Windows
/// returns when another process (a backup tool, an antivirus, a second BlackWall) holds the
/// file with an exclusive share mode — exactly the case a doctor must never call corruption,
/// because its "repair" would move a perfectly good database aside.
fn is_busy_error(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
            | Some(rusqlite::ErrorCode::DatabaseLocked)
            | Some(rusqlite::ErrorCode::CannotOpen)
    )
}

/// Runs `PRAGMA quick_check` against an existing database file.
///
/// `Connection::open` succeeds on a non-database file (SQLite is lazy), so the pragma is
/// what actually reads the header and decides. The schema is checked in the same pass, in
/// the order that matters: integrity first (a garbage file cannot even be asked about
/// tables), then the version, then the tables.
pub fn quick_check(path: &Path) -> DbHealth {
    quick_check_with_timeout(path, BUSY_TIMEOUT_MS)
}

/// [`quick_check`] with an explicit lock wait (tests, and a doctor that must not hang).
pub fn quick_check_with_timeout(path: &Path, busy_ms: u64) -> DbHealth {
    if !path.is_file() {
        return DbHealth::Missing;
    }
    let conn = match Connection::open(path) {
        Ok(conn) => conn,
        Err(err) if is_busy_error(&err) => return DbHealth::Busy(err.to_string()),
        Err(err) => return DbHealth::Corrupt(err.to_string()),
    };
    let _ = conn.busy_timeout(std::time::Duration::from_millis(busy_ms));

    match conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0)) {
        Ok(text) if text.eq_ignore_ascii_case("ok") => {}
        Ok(text) => return DbHealth::Corrupt(text),
        Err(err) if is_busy_error(&err) => return DbHealth::Busy(err.to_string()),
        Err(err) => return DbHealth::Corrupt(err.to_string()),
    }

    let found: i64 = match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
        Ok(found) => found,
        Err(err) if is_busy_error(&err) => return DbHealth::Busy(err.to_string()),
        Err(err) => return DbHealth::Corrupt(err.to_string()),
    };
    if found > SCHEMA_VERSION {
        return DbHealth::SchemaNewer { found };
    }

    match missing_tables(&conn) {
        Ok(missing) if missing.is_empty() => DbHealth::Ok,
        Ok(missing) => DbHealth::MissingTables(missing),
        Err(err) if is_busy_error(&err) => DbHealth::Busy(err.to_string()),
        Err(err) => DbHealth::Corrupt(err.to_string()),
    }
}

/// Tables from [`REQUIRED_TABLES`] that the file does not have.
pub fn missing_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut statement = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    let mut present = Vec::new();
    for row in rows {
        present.push(row?);
    }
    Ok(REQUIRED_TABLES
        .iter()
        .filter(|required| !present.iter().any(|name| name.as_str() == **required))
        .map(|name| (*name).to_string())
        .collect())
}

/// Creates any missing table (and, when the file is older, stamps the current version).
///
/// This is the doctor's repair for `MissingTables` and for a staler version: it never
/// deletes data and never touches a file from a newer build (see [`ThreatDb::open`]).
pub fn rebuild_schema(path: &Path) -> Result<(), IntelError> {
    let db = ThreatDb::open(path)?;
    drop(db);
    Ok(())
}

/// Moves a corrupt database (plus its WAL sidecars) aside and creates a fresh one.
///
/// The old file is **never deleted**: it is renamed to `<name>.corrupt-<stamp>` so a user
/// can still hand it to someone for analysis. Returns the path the database was moved to.
pub fn quarantine_and_rebuild(path: &Path, stamp: &str) -> Result<PathBuf, IntelError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| DB_FILE_NAME.to_string());
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let backup = parent.join(format!("{name}.corrupt-{stamp}"));

    if path.is_file() {
        std::fs::rename(path, &backup)?;
    }
    // `-wal` / `-shm`: leaving a stale WAL next to a fresh database would resurrect the
    // corruption on the next open.
    for suffix in ["-wal", "-shm"] {
        let sidecar = parent.join(format!("{name}{suffix}"));
        if sidecar.is_file() {
            let _ = std::fs::rename(
                &sidecar,
                parent.join(format!("{name}{suffix}.corrupt-{stamp}")),
            );
        }
    }

    // Recreate the schema immediately: a doctor run that leaves the service without a
    // database would just move the failure to the next start-up.
    let fresh = ThreatDb::open(path)?;
    drop(fresh);
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_intel_db_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn digest(seed: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        out
    }

    fn hash_ioc(seed: u8, family: &str) -> HashIoc {
        HashIoc {
            sha256: digest(seed),
            family: family.to_string(),
            source: "feed_snapshot".to_string(),
            confidence: 90,
            first_seen: 1_700_000_000,
            expires_at: None,
        }
    }

    #[test]
    fn a_file_database_uses_wal_and_a_two_megabyte_page_cache() {
        let dir = temp_dir("pragma");
        let db = ThreatDb::open(dir.join(DB_FILE_NAME)).expect("open");
        assert_eq!(db.journal_mode().expect("mode"), "wal");
        assert_eq!(db.cache_size().expect("cache"), CACHE_SIZE_KIB);
        assert_eq!(db.schema_version().expect("schema"), SCHEMA_VERSION);
        assert_eq!(db.path(), Some(dir.join(DB_FILE_NAME).as_path()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_in_memory_database_keeps_the_schema_but_not_wal() {
        let db = ThreatDb::open_in_memory().expect("open");
        assert_eq!(db.journal_mode().expect("mode"), "memory");
        assert_eq!(db.schema_version().expect("schema"), SCHEMA_VERSION);
        assert_eq!(db.hash_count().expect("count"), 0);
    }

    #[test]
    fn hash_round_trip_uses_the_raw_blob_primary_key() {
        let db = ThreatDb::open_in_memory().expect("open");
        let ioc = hash_ioc(1, "LockBit");
        assert!(db.upsert_hash(&ioc).expect("insert"), "row is new");

        let found = db.lookup_hash(&ioc.sha256, 1_700_000_100).expect("lookup");
        assert_eq!(found.as_ref(), Some(&ioc));
        assert_eq!(db.hash_count().expect("count"), 1);

        // The primary key is the 32-byte blob, not the hex string.
        let stored: Vec<u8> = db
            .conn
            .query_row("SELECT sha256 FROM ioc_hashes", [], |row| row.get(0))
            .expect("stored");
        assert_eq!(stored, ioc.sha256.to_vec());
    }

    #[test]
    fn reinserting_a_hash_keeps_first_seen_and_raises_confidence() {
        let db = ThreatDb::open_in_memory().expect("open");
        let mut ioc = hash_ioc(2, "LockBit");
        ioc.confidence = 70;
        ioc.first_seen = 100;
        assert!(db.upsert_hash(&ioc).expect("insert"));
        assert!(
            !db.upsert_hash(&ioc).expect("update"),
            "row already existed"
        );

        let mut again = ioc.clone();
        again.family = "LockBit 3.0".to_string();
        again.confidence = 95;
        again.first_seen = 999;
        assert!(!db.upsert_hash(&again).expect("update"));

        let found = db
            .lookup_hash(&ioc.sha256, 0)
            .expect("lookup")
            .expect("row");
        assert_eq!(found.family, "LockBit 3.0");
        assert_eq!(found.confidence, 95);
        assert_eq!(found.first_seen, 100, "first_seen must not move");
        assert_eq!(db.hash_count().expect("count"), 1);
    }

    #[test]
    fn an_expired_hash_is_invisible_and_purgeable() {
        let db = ThreatDb::open_in_memory().expect("open");
        let mut ioc = hash_ioc(3, "Expired");
        ioc.expires_at = Some(1_000);
        db.upsert_hash(&ioc).expect("insert");

        assert!(db.lookup_hash(&ioc.sha256, 999).expect("before").is_some());
        assert!(
            db.lookup_hash(&ioc.sha256, 1_000)
                .expect("at expiry")
                .is_none(),
            "expires_at is exclusive"
        );
        assert!(db.all_hashes(1_000).expect("live hashes").is_empty());

        assert_eq!(db.purge_expired_hashes(1_000).expect("purge"), 1);
        assert_eq!(db.hash_count().expect("count"), 0);
    }

    #[test]
    fn all_hashes_returns_every_live_digest_for_the_bloom_rebuild() {
        let db = ThreatDb::open_in_memory().expect("open");
        for seed in 0..5u8 {
            db.upsert_hash(&hash_ioc(seed, "Family")).expect("insert");
        }
        let mut hashes = db.all_hashes(0).expect("hashes");
        hashes.sort();
        assert_eq!(hashes.len(), 5);
        assert!(hashes.contains(&digest(3)));
    }

    #[test]
    fn network_indicators_round_trip_on_the_composite_key() {
        let db = ThreatDb::open_in_memory().expect("open");
        let ioc = NetworkIoc {
            indicator: "203.0.113.7:443".to_string(),
            ioc_type: "ip_port".to_string(),
            family: "BlackCat".to_string(),
            source: "threatfox".to_string(),
            confidence: 80,
            last_seen: 1_700_000_000,
        };
        assert!(db.upsert_network(&ioc).expect("insert"));
        assert_eq!(
            db.lookup_network("203.0.113.7:443", "ip_port")
                .expect("lookup"),
            Some(ioc.clone())
        );
        assert_eq!(
            db.lookup_network("203.0.113.7:443", "domain")
                .expect("other type"),
            None
        );
        assert_eq!(db.network_count().expect("count"), 1);
    }

    #[test]
    fn an_older_network_report_does_not_roll_back_last_seen() {
        let db = ThreatDb::open_in_memory().expect("open");
        let mut ioc = NetworkIoc {
            indicator: "c2.example".to_string(),
            ioc_type: "domain".to_string(),
            family: "Family".to_string(),
            source: "feed_snapshot".to_string(),
            confidence: 60,
            last_seen: 2_000,
        };
        db.upsert_network(&ioc).expect("insert");
        ioc.last_seen = 1_000;
        ioc.confidence = 90;
        db.upsert_network(&ioc).expect("update");

        let found = db
            .lookup_network("c2.example", "domain")
            .expect("lookup")
            .expect("row");
        assert_eq!(found.last_seen, 2_000);
        assert_eq!(found.confidence, 90);
    }

    #[test]
    fn network_purge_uses_the_six_month_cutoff() {
        let db = ThreatDb::open_in_memory().expect("open");
        for (index, last_seen) in [100i64, 500, 900].into_iter().enumerate() {
            db.upsert_network(&NetworkIoc {
                indicator: format!("host{index}.example"),
                ioc_type: "domain".to_string(),
                family: "Family".to_string(),
                source: "feed_snapshot".to_string(),
                confidence: 80,
                last_seen,
            })
            .expect("insert");
        }
        assert_eq!(db.purge_network_before(600).expect("purge"), 2);
        assert_eq!(db.network_count().expect("count"), 1);
    }

    #[test]
    fn incidents_are_listed_newest_first() {
        let db = ThreatDb::open_in_memory().expect("open");
        for pid in [111u32, 222, 333] {
            db.record_incident(&NewIncident {
                pid,
                image_path: format!("C:/sandbox/sim{pid}.exe"),
                sha256: Some("ab".repeat(32)),
                score: 100,
                action_taken: "FROZEN_DUMPED_ISOLATED".to_string(),
                quarantine_dir: format!("C:/quarantine/{pid}"),
                created_at: i64::from(pid),
            })
            .expect("insert");
        }
        let recent = db.recent_incidents(2).expect("recent");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].pid, 333);
        assert_eq!(recent[1].pid, 222);
        assert_eq!(recent[0].action_taken, "FROZEN_DUMPED_ISOLATED");
        assert_eq!(db.incident_count().expect("count"), 3);
    }

    #[test]
    fn sync_meta_keeps_the_etag_per_feed() {
        let db = ThreatDb::open_in_memory().expect("open");
        assert_eq!(db.get_sync_meta("tier1_feed").expect("empty"), None);

        db.put_sync_meta(&SyncMeta {
            feed_key: "tier1_feed".to_string(),
            etag: Some("\"abc\"".to_string()),
            last_sync_at: 10,
            status: "ok".to_string(),
        })
        .expect("put");
        let meta = db.get_sync_meta("tier1_feed").expect("get").expect("row");
        assert_eq!(meta.etag.as_deref(), Some("\"abc\""));

        db.put_sync_meta(&SyncMeta {
            feed_key: "tier1_feed".to_string(),
            etag: Some("\"abc\"".to_string()),
            last_sync_at: 20,
            status: "not_modified".to_string(),
        })
        .expect("update");
        let meta = db.get_sync_meta("tier1_feed").expect("get").expect("row");
        assert_eq!(meta.last_sync_at, 20);
        assert_eq!(meta.status, "not_modified");
    }

    #[test]
    fn whitelist_matches_are_idempotent() {
        let db = ThreatDb::open_in_memory().expect("open");
        assert!(!db
            .whitelist_contains("C:/tools/backup.exe")
            .expect("lookup"));
        db.whitelist_add("path", "C:/tools/backup.exe", Some("user"), 5)
            .expect("add");
        db.whitelist_add("path", "C:/tools/backup.exe", Some("user again"), 6)
            .expect("add again");
        assert!(db
            .whitelist_contains("C:/tools/backup.exe")
            .expect("lookup"));
    }

    #[test]
    fn yara_bundle_versions_are_tracked() {
        let db = ThreatDb::open_in_memory().expect("open");
        assert_eq!(db.yara_bundle_version("core").expect("empty"), None);
        db.put_yara_bundle("core", "2026.12.1", &"0f".repeat(32), "rules/core.yar", 7)
            .expect("put");
        assert_eq!(
            db.yara_bundle_version("core").expect("get").as_deref(),
            Some("2026.12.1")
        );
        db.put_yara_bundle("core", "2026.12.2", &"0f".repeat(32), "rules/core.yar", 8)
            .expect("update");
        assert_eq!(
            db.yara_bundle_version("core").expect("get").as_deref(),
            Some("2026.12.2")
        );
    }

    #[test]
    fn a_digest_shorter_than_32_bytes_is_rejected_not_panicking() {
        let db = ThreatDb::open_in_memory().expect("open");
        db.conn
            .execute(
                "INSERT INTO ioc_hashes (sha256, family, source, confidence, first_seen)
                 VALUES (?1, 'X', 'local', 90, 0)",
                params![vec![1u8, 2, 3]],
            )
            .expect("raw insert");
        // A corrupt row can only be reached without the primary-key filter, so exercise the
        // row converter directly: it must report the length instead of slicing out of bounds.
        let err = db
            .conn
            .query_row(
                "SELECT sha256, family, source, confidence, first_seen, expires_at FROM ioc_hashes",
                [],
                hash_from_row,
            )
            .expect_err("must fail");
        assert!(err.to_string().contains("expected 32"), "{err}");
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 3: concurrency and schema/downgrade protection
    // -----------------------------------------------------------------------------------

    #[test]
    fn every_connection_waits_five_seconds_for_the_write_lock() {
        let dir = temp_dir("busy-timeout");
        let db = ThreatDb::open(dir.join(DB_FILE_NAME)).expect("open");
        assert_eq!(
            db.busy_timeout_ms().expect("timeout"),
            BUSY_TIMEOUT_MS as i64
        );
        assert_eq!(BUSY_TIMEOUT_MS, 5_000);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn four_writers_on_one_file_never_fail_with_busy() {
        let dir = temp_dir("concurrent");
        let path = dir.join(DB_FILE_NAME);
        // Create the schema first so the threads do not race on the first write.
        drop(ThreatDb::open(&path).expect("open"));

        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for worker in 0..4u8 {
                let path = path.clone();
                handles.push(scope.spawn(move || {
                    let db = ThreatDb::open(&path).expect("each thread opens its own connection");
                    for step in 0..25u8 {
                        let seed = worker.wrapping_mul(25).wrapping_add(step);
                        db.upsert_hash(&hash_ioc(seed, "Concurrent"))
                            .unwrap_or_else(|err| panic!("worker {worker} step {step}: {err}"));
                    }
                }));
            }
            for handle in handles {
                handle.join().expect("worker finished");
            }
        });

        let db = ThreatDb::open(&path).expect("reopen");
        assert_eq!(db.hash_count().expect("count"), 100);
        assert_eq!(db.journal_mode().expect("mode"), "wal");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused_and_left_untouched() {
        let dir = temp_dir("schema-newer");
        let path = dir.join(DB_FILE_NAME);
        drop(ThreatDb::open(&path).expect("open"));

        {
            let conn = Connection::open(&path).expect("raw open");
            conn.pragma_update(None, "user_version", 99i64)
                .expect("stamp");
        }

        let error = ThreatDb::open(&path).expect_err("a downgrade must be refused");
        assert_eq!(
            error,
            crate::IntelError::SchemaTooNew {
                found: 99,
                supported: SCHEMA_VERSION
            }
        );
        assert!(error.to_string().contains("newer BlackWall"), "{error}");

        // The file still says 99: the older build did not stamp it back.
        let conn = Connection::open(&path).expect("raw open");
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, 99);
        // And the doctor calls it a newer schema, not corruption.
        assert_eq!(quick_check(&path), DbHealth::SchemaNewer { found: 99 });
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_table_is_recreated_and_the_rows_are_kept() {
        let dir = temp_dir("schema-missing");
        let path = dir.join(DB_FILE_NAME);
        {
            let db = ThreatDb::open(&path).expect("open");
            db.upsert_hash(&hash_ioc(7, "Kept")).expect("insert");
        }
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch("DROP TABLE sync_meta;").expect("drop");
        }
        assert_eq!(
            quick_check(&path),
            DbHealth::MissingTables(vec!["sync_meta".to_string()])
        );

        let db = ThreatDb::open(&path).expect("reopen repairs the schema");
        assert_eq!(db.schema_version().expect("version"), SCHEMA_VERSION);
        db.put_sync_meta(&SyncMeta {
            feed_key: "tier1_feed".to_string(),
            etag: None,
            last_sync_at: 1,
            status: "ok".to_string(),
        })
        .expect("the table is back");
        assert_eq!(db.hash_count().expect("count"), 1, "no IOC was lost");
        assert_eq!(quick_check(&path), DbHealth::Ok);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_locked_database_is_busy_not_corrupt() {
        let dir = temp_dir("busy");
        let path = dir.join(DB_FILE_NAME);
        drop(ThreatDb::open(&path).expect("open"));

        // A rollback journal plus an exclusive lock blocks readers deterministically; the
        // point of the test is that the doctor must never call this "corrupt" and quarantine
        // a database another BlackWall process is simply writing.
        let holder = Connection::open(&path).expect("holder");
        holder
            .pragma_update(None, "journal_mode", "DELETE")
            .expect("journal mode");
        holder
            .execute_batch("BEGIN EXCLUSIVE; INSERT INTO sync_meta (feed_key, etag, last_sync_at, status) VALUES ('lock', NULL, 0, 'ok');")
            .expect("exclusive lock");

        let health = quick_check_with_timeout(&path, 50);
        assert!(
            matches!(health, DbHealth::Busy(_)),
            "expected busy, got {health:?}"
        );
        assert_eq!(health.name(), "busy");
        let _ = holder.execute_batch("ROLLBACK;");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_garbage_file_is_corrupt_and_quarantining_it_rebuilds_an_older_schema() {
        let dir = temp_dir("garbage");
        let path = dir.join(DB_FILE_NAME);
        std::fs::write(&path, b"not a database at all").expect("write");
        assert!(matches!(quick_check(&path), DbHealth::Corrupt(_)));
        assert_eq!(quick_check(&path).name(), "corrupt");

        let backup = quarantine_and_rebuild(&path, "1").expect("rebuild");
        assert!(backup.is_file(), "the damaged file is kept");
        assert_eq!(quick_check(&path), DbHealth::Ok);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_older_schema_version_is_migrated_and_stamped() {
        let dir = temp_dir("schema-older");
        let path = dir.join(DB_FILE_NAME);
        drop(ThreatDb::open(&path).expect("open"));
        {
            // A pre-versioning file: tables present, `user_version` still 0.
            let conn = Connection::open(&path).expect("raw open");
            conn.pragma_update(None, "user_version", 0i64)
                .expect("reset");
        }
        let db = ThreatDb::open(&path).expect("migrate");
        assert_eq!(db.schema_version().expect("version"), SCHEMA_VERSION);
        assert_eq!(
            db.busy_timeout_ms().expect("timeout"),
            BUSY_TIMEOUT_MS as i64
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
