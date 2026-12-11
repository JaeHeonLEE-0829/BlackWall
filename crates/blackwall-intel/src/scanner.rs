//! The combined evaluator: Bloom filter → SQLite → `yara-x`, with a cost breakdown.
//!
//! [`IntelScanner`] is what the service actually uses. It owns one [`IntelIndex`] (filter +
//! store) and one compiled [`YaraEngine`], and every decision comes back as an [`Answer`]
//! that says which steps ran:
//!
//! | Step | `Clean` binary | Positive Bloom | Suspicious (`Deep`) |
//! | :--- | :---: | :---: | :---: |
//! | Bloom probe | ✔ (final) | ✔ | ✔ |
//! | SQLite lookup | — | ✔ | ✔ |
//! | `yara-x` scan | — | only on a miss | ✔ |
//!
//! A clean binary therefore costs one in-memory probe and **zero** SQLite reads, which is
//! the TDD 4.3 requirement and the property the service integration tests assert on.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::bloom::BloomFilter;
use crate::db::{HashIoc, NetworkIoc, ThreatDb};
use crate::yara_engine::YaraEngine;
use crate::{Answer, IntelError, IntelIndex, ScanDepth, ThreatVerdict};

/// Monotonic counters for one scanner (cheap atomics, no locks).
#[derive(Debug, Default)]
pub struct ScannerCounters {
    bloom_checks: AtomicU64,
    db_lookups: AtomicU64,
    yara_scans: AtomicU64,
    known_hits: AtomicU64,
}

/// A point-in-time copy of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScannerStats {
    /// Bloom filter probes.
    pub bloom_checks: u64,
    /// SQLite `ioc_hashes` lookups (the I/O the fast path must avoid).
    pub db_lookups: u64,
    /// `yara-x` scans.
    pub yara_scans: u64,
    /// Decisions that ended in a known hash or a rule match.
    pub known_hits: u64,
}

/// Filter + store + rule engine.
pub struct IntelScanner {
    index: IntelIndex,
    yara: YaraEngine,
    counters: ScannerCounters,
}

impl IntelScanner {
    /// Opens the store at `db_path` (rebuilding the filter) with the built-in rule bundle.
    pub fn open(db_path: impl AsRef<Path>, now: i64) -> Result<Self, IntelError> {
        let index = IntelIndex::open(db_path, now)?;
        Ok(Self {
            index,
            yara: YaraEngine::builtin(),
            counters: ScannerCounters::default(),
        })
    }

    /// In-memory variant (tests, and the fallback when the data directory is unusable).
    pub fn open_in_memory(now: i64) -> Result<Self, IntelError> {
        let index = IntelIndex::open_in_memory(now)?;
        Ok(Self {
            index,
            yara: YaraEngine::builtin(),
            counters: ScannerCounters::default(),
        })
    }

    /// Replaces the built-in rule bundle (installed bundle, staged bundle, test rule set).
    pub fn with_yara(mut self, yara: YaraEngine) -> Self {
        self.yara = yara;
        self
    }

    /// The filter + store.
    pub fn index(&self) -> &IntelIndex {
        &self.index
    }

    /// Mutable access (inserts, purges, Tier 1 sync).
    pub fn index_mut(&mut self) -> &mut IntelIndex {
        &mut self.index
    }

    /// The compiled rules.
    pub fn yara(&self) -> &YaraEngine {
        &self.yara
    }

    /// Adds one hash to the store and the filter.
    pub fn insert_hash(&mut self, ioc: &HashIoc) -> Result<bool, IntelError> {
        self.index.insert_hash(ioc)
    }

    /// Adds one network indicator to the store.
    pub fn insert_network(&self, ioc: &NetworkIoc) -> Result<bool, IntelError> {
        self.index.insert_network(ioc)
    }

    /// Counters since start-up.
    pub fn stats(&self) -> ScannerStats {
        ScannerStats {
            bloom_checks: self.counters.bloom_checks.load(Ordering::Relaxed),
            db_lookups: self.counters.db_lookups.load(Ordering::Relaxed),
            yara_scans: self.counters.yara_scans.load(Ordering::Relaxed),
            known_hits: self.counters.known_hits.load(Ordering::Relaxed),
        }
    }

    /// Evaluates a file on disk.
    ///
    /// The digest is streamed (never the whole file at once), and `yara-x` maps the file
    /// itself, so a 2 GB installer cannot blow the service's memory budget.
    pub fn evaluate_path(
        &self,
        path: &Path,
        depth: ScanDepth,
        now: i64,
    ) -> Result<Answer, IntelError> {
        let sha256 = sha256_file(path)?;
        let (verdict, bloom_negative, db_lookups, yara_scanned) =
            self.decide(sha256, depth, now, || {
                self.yara
                    .scan_file(path, None)
                    .map(|scan| (scan.rule_names(), scan.namespace()))
            })?;
        Ok(Answer {
            verdict,
            sha256,
            bloom_negative,
            db_lookups,
            yara_scanned,
            depth,
        })
    }

    /// Evaluates an in-memory buffer.
    pub fn evaluate_bytes(
        &self,
        data: &[u8],
        depth: ScanDepth,
        now: i64,
    ) -> Result<Answer, IntelError> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(hasher.finalize().as_slice());
        let (verdict, bloom_negative, db_lookups, yara_scanned) =
            self.decide(sha256, depth, now, || {
                self.yara
                    .scan_bytes(data, None)
                    .map(|scan| (scan.rule_names(), scan.namespace()))
            })?;
        Ok(Answer {
            verdict,
            sha256,
            bloom_negative,
            db_lookups,
            yara_scanned,
            depth,
        })
    }

    /// The shared decision ladder. `scan` is only invoked on the deep path.
    fn decide<F>(
        &self,
        sha256: [u8; 32],
        depth: ScanDepth,
        now: i64,
        scan: F,
    ) -> Result<(ThreatVerdict, bool, u64, bool), IntelError>
    where
        F: FnOnce() -> Result<(Vec<String>, String), IntelError>,
    {
        self.counters.bloom_checks.fetch_add(1, Ordering::Relaxed);
        let bloom_negative = !self.index.bloom().contains(&sha256);
        let mut db_lookups = 0;
        if !bloom_negative {
            self.counters.db_lookups.fetch_add(1, Ordering::Relaxed);
            db_lookups = 1;
            if let Some(ioc) = self.index.db().lookup_hash(&sha256, now)? {
                self.counters.known_hits.fetch_add(1, Ordering::Relaxed);
                return Ok((
                    ThreatVerdict::KnownHash {
                        family: ioc.family,
                        source: ioc.source,
                        confidence: ioc.confidence,
                    },
                    false,
                    db_lookups,
                    false,
                ));
            }
        }

        // The deep path is only reached for processes the scorer already called suspicious
        // (`Score >= 60`), so it runs the rule set even when the digest is completely
        // unknown — that is exactly how a novel sample is caught (TDD 4.1 Slow-Path).
        if depth == ScanDepth::Deep {
            self.counters.yara_scans.fetch_add(1, Ordering::Relaxed);
            let (rules, namespace) = scan()?;
            if !rules.is_empty() {
                self.counters.known_hits.fetch_add(1, Ordering::Relaxed);
                return Ok((
                    ThreatVerdict::YaraMatch { rules, namespace },
                    bloom_negative,
                    db_lookups,
                    true,
                ));
            }
            return Ok((ThreatVerdict::Clean, bloom_negative, db_lookups, true));
        }

        Ok((ThreatVerdict::Clean, bloom_negative, db_lookups, false))
    }
}

impl std::fmt::Debug for IntelScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntelScanner")
            .field("iocs", &self.index.len())
            .field("rules", &self.yara.rule_count())
            .field("stats", &self.stats())
            .finish()
    }
}

/// Streaming SHA-256 of a file, read in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> Result<[u8; 32], IntelError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());
    Ok(sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yara_engine::{YaraSource, TEST_MARKER};
    use crate::{hex_encode, parse_sha256_hex};

    fn temp_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_scanner_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(name);
        std::fs::write(&path, contents).expect("write");
        path
    }

    fn ioc(sha256: [u8; 32], family: &str) -> HashIoc {
        HashIoc {
            sha256,
            family: family.to_string(),
            source: "local".to_string(),
            confidence: 90,
            first_seen: 1,
            expires_at: None,
        }
    }

    #[test]
    fn a_clean_binary_is_dismissed_without_a_single_sqlite_lookup() {
        let scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let path = temp_file("clean.exe", b"MZ\x90\x00 a perfectly normal installer");

        // Fast path: the digest is unknown, so the filter alone answers and no I/O happens.
        let answer = scanner
            .evaluate_path(&path, ScanDepth::Fast, 1)
            .expect("evaluate");
        assert_eq!(answer.verdict, ThreatVerdict::Clean);
        assert!(answer.bloom_negative, "the filter must answer alone");
        assert_eq!(answer.db_lookups, 0, "a clean file must not read SQLite");
        assert!(!answer.yara_scanned);

        // Deep path (suspicious process): rules run, but SQLite is still not touched.
        let deep = scanner
            .evaluate_path(&path, ScanDepth::Deep, 2)
            .expect("evaluate deep");
        assert_eq!(deep.verdict, ThreatVerdict::Clean);
        assert!(deep.yara_scanned, "the deep path always applies the rules");
        assert_eq!(
            deep.db_lookups, 0,
            "an unknown digest still costs no DB read"
        );

        let stats = scanner.stats();
        assert_eq!(stats.bloom_checks, 2);
        assert_eq!(stats.db_lookups, 0);
        assert_eq!(stats.yara_scans, 1);
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_known_digest_is_reported_with_its_family() {
        let mut scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let bytes = b"MZ known bad sample";
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let mut sha = [0u8; 32];
        sha.copy_from_slice(hasher.finalize().as_slice());
        scanner.insert_hash(&ioc(sha, "LockBit")).expect("insert");

        let answer = scanner
            .evaluate_bytes(bytes, ScanDepth::Fast, 2)
            .expect("evaluate");
        assert_eq!(
            answer.verdict,
            ThreatVerdict::KnownHash {
                family: "LockBit".to_string(),
                source: "local".to_string(),
                confidence: 90
            }
        );
        assert!(!answer.bloom_negative);
        assert_eq!(answer.db_lookups, 1);
        assert!(!answer.yara_scanned);
        assert_eq!(scanner.stats().known_hits, 1);
    }

    #[test]
    fn the_deep_path_runs_yara_on_a_suspicious_binary() {
        let scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let data = format!("MZ .... {TEST_MARKER} ....");
        let answer = scanner
            .evaluate_bytes(data.as_bytes(), ScanDepth::Deep, 1)
            .expect("evaluate");
        let ThreatVerdict::YaraMatch { rules, namespace } = &answer.verdict else {
            panic!("expected a YARA match, got {:?}", answer.verdict);
        };
        assert_eq!(rules, &vec!["Synthetic_Test_Marker".to_string()]);
        assert_eq!(namespace, "blackwall");
        assert!(answer.yara_scanned);
        assert!(
            answer.bloom_negative,
            "the digest was unknown, but the suspicious process still got a deep scan"
        );
        assert_eq!(
            answer.db_lookups, 0,
            "an unknown digest costs no SQLite read"
        );
        assert_eq!(scanner.stats().yara_scans, 1);
    }

    #[test]
    fn the_fast_path_never_pays_for_a_yara_scan() {
        let scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let data = format!("MZ .... {TEST_MARKER} ....");
        let answer = scanner
            .evaluate_bytes(data.as_bytes(), ScanDepth::Fast, 1)
            .expect("evaluate");
        assert_eq!(answer.verdict, ThreatVerdict::Clean);
        assert!(!answer.yara_scanned);
        assert_eq!(scanner.stats().yara_scans, 0);
    }

    #[test]
    fn the_answer_carries_the_digest_of_what_was_scanned() {
        let scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let answer = scanner
            .evaluate_bytes(b"abc", ScanDepth::Fast, 1)
            .expect("evaluate");
        assert_eq!(
            answer.sha256_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_file_digest_matches_the_byte_digest() {
        let path = temp_file("hash.bin", b"abc");
        assert_eq!(
            hex_encode(&sha256_file(&path).expect("hash")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_missing_file_is_an_io_error() {
        let scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let err = scanner
            .evaluate_path(
                Path::new("/nonexistent/blackwall/sample.exe"),
                ScanDepth::Fast,
                1,
            )
            .expect_err("must fail");
        assert!(matches!(err, IntelError::Io(_)), "{err}");
    }

    #[test]
    fn an_expired_ioc_no_longer_produces_a_match() {
        let mut scanner = IntelScanner::open_in_memory(0).expect("scanner");
        let sha = parse_sha256_hex(&"77".repeat(32)).expect("sha");
        let mut expired = ioc(sha, "Old");
        expired.expires_at = Some(50);
        scanner.insert_hash(&expired).expect("insert");

        let answer = scanner
            .evaluate_bytes(b"x", ScanDepth::Fast, 100)
            .expect("eval");
        assert_eq!(answer.verdict, ThreatVerdict::Clean);
    }

    #[test]
    fn a_custom_rule_bundle_can_replace_the_builtin_one() {
        let engine = YaraEngine::compile(&[YaraSource::new(
            "custom",
            r#"rule Custom { strings: $a = "custom-marker" condition: $a }"#,
        )])
        .expect("compile");
        let scanner = IntelScanner::open_in_memory(0)
            .expect("scanner")
            .with_yara(engine);
        let answer = scanner
            .evaluate_bytes(b"hello custom-marker world", ScanDepth::Deep, 1)
            .expect("eval");
        let ThreatVerdict::YaraMatch { namespace, .. } = answer.verdict else {
            panic!("expected a match");
        };
        assert_eq!(namespace, "custom");
    }
}
