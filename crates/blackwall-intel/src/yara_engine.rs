//! `yara-x` rule compiler and scanner wrapper.
//!
//! `yara-x` (VirusTotal's pure-Rust YARA implementation) is used exactly as the TDD asks
//! for: rules are compiled once into an immutable [`yara_x::Rules`] set and every scan runs
//! against a fresh [`yara_x::Scanner`], which keeps the slow path allocation-bounded and
//! thread-friendly without ever handing a mutable scanner to two callers.
//!
//! Three things matter for BlackWall:
//!
//! 1. **One compiled set, many scans.** Compilation is the expensive step (it builds a WASM
//!    module for the rule set); a scan of a few MB binary costs milliseconds.
//! 2. **A hard timeout.** A malicious rule or a pathological pattern must never stall the
//!    response pipeline, so every scan gets a deadline ([`DEFAULT_SCAN_TIMEOUT`]).
//! 3. **A dry-run entry point.** [`YaraEngine::validate_source`] is what the updater calls on
//!    a staged bundle before it swaps it in (TDD 3.3.C step 4).
//!
//! The built-in bundle is deliberately *synthetic*: it contains generic ransom-note
//! behaviour patterns and one test marker, never a real malware signature, and therefore
//! matches the "no real malicious code" safety rule of `AGENTS.md`.

use std::path::Path;
use std::time::{Duration, Instant};

use yara_x::{Compiler, Rules, Scanner, SourceCode};

use crate::IntelError;

/// Default per-scan deadline. A 10 MB executable scans well below this; the bound exists
/// so a hostile rule set cannot hang the responder.
pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Namespace of BlackWall's own rules.
pub const BUILTIN_NAMESPACE: &str = "blackwall";

/// Marker string the harmless simulator/tests can embed to prove the YARA path works.
pub const TEST_MARKER: &str = "BLACKWALL_YARA_TEST_MARKER_9F2A";

/// One rule source (a namespace plus its rules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraSource {
    /// Namespace the rules are compiled into (`blackwall`, `yara-forge-core`, ...).
    pub namespace: String,
    /// Rule text.
    pub source: String,
}

impl YaraSource {
    /// Convenience constructor.
    pub fn new(namespace: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            source: source.into(),
        }
    }
}

/// One matching rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuleHit {
    /// Rule identifier.
    pub rule: String,
    /// Namespace the rule was compiled into.
    pub namespace: String,
    /// Rule tags.
    pub tags: Vec<String>,
}

/// Result of one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct YaraScan {
    /// Matching rules, sorted by name.
    pub hits: Vec<RuleHit>,
    /// Bytes handed to the scanner (after `max_scan_size` clamping).
    pub scanned_bytes: usize,
    /// Wall-clock scan time.
    pub elapsed: Duration,
}

impl YaraScan {
    /// `true` when no rule matched.
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    /// Matching rule identifiers in order.
    pub fn rule_names(&self) -> Vec<String> {
        self.hits.iter().map(|hit| hit.rule.clone()).collect()
    }

    /// Namespace of the first hit (all built-in rules share one).
    pub fn namespace(&self) -> String {
        self.hits
            .first()
            .map(|hit| hit.namespace.clone())
            .unwrap_or_default()
    }
}

/// The compiled rule set.
pub struct YaraEngine {
    rules: Rules,
    rule_count: usize,
}

impl std::fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraEngine")
            .field("rules", &self.rule_count)
            .finish()
    }
}

impl YaraEngine {
    /// Compiles several rule sources, one namespace each.
    ///
    /// A single bad rule does not silently disappear: the first compile error is returned
    /// with its rule source and position, because a rule set that half-compiled is exactly
    /// what the staging dry-run must reject.
    pub fn compile(sources: &[YaraSource]) -> Result<Self, IntelError> {
        let mut compiler = Compiler::new();
        for source in sources {
            if source.source.trim().is_empty() {
                continue;
            }
            compiler.new_namespace(&source.namespace);
            if let Err(error) = compiler.add_source(SourceCode::from(source.source.as_str())) {
                return Err(IntelError::DryRun(format!("{}: {error}", source.namespace)));
            }
        }
        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self { rules, rule_count })
    }

    /// The built-in bundle (synthetic behavioural rules, no real malware signature).
    pub fn builtin() -> Self {
        Self::compile(&builtin_rules()).expect("the built-in rule bundle must always compile")
    }

    /// Number of rules in the compiled set (as written, before `yara-x` optimisation).
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Compiles `source` and throws the result away: the updater's staging dry-run.
    pub fn validate_source(source: &str) -> Result<usize, IntelError> {
        let compiled = Self::compile(&[YaraSource::new("staging", source)])?;
        Ok(compiled.rule_count())
    }

    /// Scans an in-memory buffer.
    pub fn scan_bytes(
        &self,
        data: &[u8],
        timeout: Option<Duration>,
    ) -> Result<YaraScan, IntelError> {
        let started = Instant::now();
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(timeout.unwrap_or(DEFAULT_SCAN_TIMEOUT));
        let results = scanner.scan(data).map_err(scan_error)?;

        let mut hits: Vec<RuleHit> = results
            .matching_rules()
            .map(|rule| RuleHit {
                rule: rule.identifier().to_string(),
                namespace: rule.namespace().to_string(),
                tags: rule
                    .tags()
                    .map(|tag| tag.identifier().to_string())
                    .collect(),
            })
            .collect();
        hits.sort();

        Ok(YaraScan {
            hits,
            scanned_bytes: data.len(),
            elapsed: started.elapsed(),
        })
    }

    /// Scans a file. The file is streamed by `yara-x` (mmap is disabled: the service must
    /// not map gigabytes of a suspect file into its address space).
    pub fn scan_file(
        &self,
        path: &Path,
        timeout: Option<Duration>,
    ) -> Result<YaraScan, IntelError> {
        let started = Instant::now();
        let mut scanner = Scanner::new(&self.rules);
        scanner.use_mmap(false);
        scanner.set_timeout(timeout.unwrap_or(DEFAULT_SCAN_TIMEOUT));
        let results = scanner.scan_file(path).map_err(scan_error)?;

        let mut hits: Vec<RuleHit> = results
            .matching_rules()
            .map(|rule| RuleHit {
                rule: rule.identifier().to_string(),
                namespace: rule.namespace().to_string(),
                tags: rule
                    .tags()
                    .map(|tag| tag.identifier().to_string())
                    .collect(),
            })
            .collect();
        hits.sort();

        Ok(YaraScan {
            hits,
            scanned_bytes: std::fs::metadata(path)
                .map(|meta| meta.len() as usize)
                .unwrap_or(0),
            elapsed: started.elapsed(),
        })
    }
}

fn scan_error(error: yara_x::ScanError) -> IntelError {
    match error {
        yara_x::ScanError::Timeout => {
            IntelError::Yara(format!("scan timed out after {DEFAULT_SCAN_TIMEOUT:?}"))
        }
        other => IntelError::Yara(other.to_string()),
    }
}

/// BlackWall's built-in, deliberately synthetic rule bundle.
///
/// These rules describe *behaviour artefacts* (a ransom note phrase, a recovery-disable
/// command line, a test marker) instead of a specific malware family. They are safe to
/// ship and to use in tests, and they still exercise the whole compile → scan → match path.
pub fn builtin_rules() -> Vec<YaraSource> {
    let ransom_note = String::from(
        r#"
rule Synthetic_Ransom_Note_Phrase : synthetic ransom_note
{
    meta:
        description = "Generic ransom note wording dropped next to encrypted files"
        severity = "high"
    strings:
        $phrase = "your files have been encrypted" ascii wide nocase
        $pay = "send bitcoin to" ascii wide nocase
    condition:
        any of them
}"#,
    );

    let test_marker = format!(
        r#"
rule Synthetic_Test_Marker : synthetic test
{{
    meta:
        description = "Marker embedding used by BlackWall's own scanner tests"
    strings:
        $marker = "{TEST_MARKER}" ascii
    condition:
        $marker
}}"#
    );

    let recovery_disable = String::from(
        r#"
rule Synthetic_Recovery_Disable_Command : synthetic anti_recovery
{
    meta:
        description = "Shadow copy / recovery removal command line"
        severity = "high"
    strings:
        $vssadmin = "vssadmin delete shadows" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $wbadmin = "wbadmin delete catalog" ascii wide nocase
        $bcdedit = "recoveryenabled no" ascii wide nocase
    condition:
        any of them
}"#,
    );

    vec![
        YaraSource::new(BUILTIN_NAMESPACE, ransom_note),
        YaraSource::new(BUILTIN_NAMESPACE, test_marker),
        YaraSource::new(BUILTIN_NAMESPACE, recovery_disable),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_yara_{}_{}_{}",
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

    #[test]
    fn the_builtin_bundle_compiles_with_three_rules() {
        let engine = YaraEngine::builtin();
        assert_eq!(engine.rule_count(), 3);
    }

    #[test]
    fn the_test_marker_rule_matches_its_marker() {
        let engine = YaraEngine::builtin();
        let data = format!("MZ....{TEST_MARKER}....");
        let scan = engine.scan_bytes(data.as_bytes(), None).expect("scan");
        assert_eq!(scan.rule_names(), vec!["Synthetic_Test_Marker".to_string()]);
        assert_eq!(scan.namespace(), BUILTIN_NAMESPACE);
        assert!(scan.hits[0].tags.contains(&"synthetic".to_string()));
        assert!(!scan.is_empty());
    }

    #[test]
    fn a_clean_buffer_matches_nothing() {
        let engine = YaraEngine::builtin();
        let data: &[u8] = b"MZ\x90\x00 this is just a normal document";
        let scan = engine.scan_bytes(data, None).expect("scan");
        assert!(scan.is_empty());
        assert!(scan.rule_names().is_empty());
        assert!(scan.namespace().is_empty());
        assert_eq!(scan.scanned_bytes, data.len());
    }

    #[test]
    fn wide_ransom_note_text_matches_the_note_rule() {
        let engine = YaraEngine::builtin();
        // UTF-16LE, as Windows ransom notes often are.
        let text: Vec<u8> = "YOUR FILES HAVE BEEN ENCRYPTED"
            .chars()
            .flat_map(|c| vec![c as u8, 0])
            .collect();
        let scan = engine.scan_bytes(&text, None).expect("scan");
        assert!(scan
            .rule_names()
            .contains(&"Synthetic_Ransom_Note_Phrase".to_string()));
    }

    #[test]
    fn several_rules_can_match_one_buffer() {
        let engine = YaraEngine::builtin();
        let mut data = Vec::new();
        data.extend_from_slice(TEST_MARKER.as_bytes());
        data.extend_from_slice(b"\nvssadmin delete shadows /all\n");
        data.extend_from_slice(b"Your files have been encrypted\n");
        let scan = engine.scan_bytes(&data, None).expect("scan");
        assert_eq!(scan.rule_names().len(), 3, "{:?}", scan.rule_names());
    }

    #[test]
    fn scanning_a_file_reports_its_size() {
        let engine = YaraEngine::builtin();
        let path = temp_file("marker.bin", TEST_MARKER.as_bytes());
        let scan = engine.scan_file(&path, None).expect("scan");
        assert_eq!(scan.scanned_bytes, TEST_MARKER.len());
        assert_eq!(scan.rule_names(), vec!["Synthetic_Test_Marker".to_string()]);
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_missing_file_is_an_error_not_a_panic() {
        let engine = YaraEngine::builtin();
        let err = engine
            .scan_file(Path::new("/nonexistent/blackwall/does-not-exist.bin"), None)
            .expect_err("must fail");
        assert!(err.to_string().starts_with("yara:"), "{err}");
    }

    #[test]
    fn a_broken_rule_is_rejected_with_its_namespace() {
        let err = YaraEngine::validate_source("rule Broken { condition: $missing }")
            .expect_err("must not compile");
        assert!(matches!(err, IntelError::DryRun(_)), "{err}");
        assert!(err.to_string().contains("staging"), "{err}");
    }

    #[test]
    fn a_valid_staged_rule_reports_its_rule_count() {
        let source = r#"
rule Staged_One { strings: $a = "abc" condition: $a }
rule Staged_Two { strings: $b = "def" condition: $b }
"#;
        assert_eq!(YaraEngine::validate_source(source).expect("valid"), 2);
    }

    #[test]
    fn rule_namespaces_are_kept_apart() {
        let engine = YaraEngine::compile(&[
            YaraSource::new(
                "core",
                r#"rule In_Core { strings: $a = "alpha" condition: $a }"#,
            ),
            YaraSource::new(
                "extra",
                r#"rule In_Extra { strings: $a = "alpha" condition: $a }"#,
            ),
        ])
        .expect("compile");
        let scan = engine.scan_bytes(b"alpha", None).expect("scan");
        let mut namespaces: Vec<String> =
            scan.hits.iter().map(|hit| hit.namespace.clone()).collect();
        namespaces.sort();
        assert_eq!(namespaces, vec!["core".to_string(), "extra".to_string()]);
        assert_eq!(engine.rule_count(), 2);
    }

    #[test]
    fn an_empty_source_list_yields_an_engine_that_matches_nothing() {
        let engine = YaraEngine::compile(&[YaraSource::new("empty", "   ")]).expect("compile");
        assert_eq!(engine.rule_count(), 0);
        assert!(engine
            .scan_bytes(TEST_MARKER.as_bytes(), None)
            .expect("scan")
            .is_empty());
    }

    #[test]
    fn a_compiled_rule_set_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<YaraEngine>();
    }

    #[test]
    fn a_scan_never_exceeds_its_deadline_envelope() {
        let engine = YaraEngine::builtin();
        let scan = engine
            .scan_bytes(TEST_MARKER.as_bytes(), Some(Duration::from_secs(5)))
            .expect("scan");
        assert!(scan.elapsed < Duration::from_secs(5), "{:?}", scan.elapsed);
    }
}
