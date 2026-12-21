//! Integration false-positive and fast-path stress tests for `blackwall-intel`.
//!
//! Pure in-memory tests (zero `*bw_canary*` filenames on disk, safe to run on a host where
//! live BlackWall 1.3.1 is active).

use std::time::Duration;

use blackwall_intel::yara_engine::{BUILTIN_NAMESPACE, TEST_MARKER};
use blackwall_intel::{HashIoc, IntelError, IntelScanner, ScanDepth, ThreatVerdict, YaraEngine};

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn synthetic_digest(seed: u64) -> [u8; 32] {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = [0u8; 32];
    for chunk in out.as_chunks_mut::<8>().0 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    out
}

#[test]
fn builtin_yara_produces_zero_false_positives_on_benign_corpus() {
    let engine = YaraEngine::builtin();

    let benign_pe = b"MZ\x90\x00\x03\x00\x00\x00PE\x00\x00CreateFileW ReadFile WriteFile CloseHandle GetProcessTimes NtSuspendProcess";
    let benign_ps_admin = concat!(
        "Get-Service BlackWall | Format-Table -AutoSize\n",
        "Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ExecutablePath\n",
        "vssadmin list shadows\n",
        "bcdedit /enum {current}\n",
        "wbadmin get versions\n",
        "Get-Volume | Where-Object DriveLetter -eq 'C'\n",
        "Restart-Service -Name Spooler -WhatIf\n",
    );
    let benign_ko_doc = "블랙월 v1.3.2 배포 점검 보고서\n일일 백업 상태: 정상\n오탐률: 0.00%\n주의: 실제 공격 명령어나 복구 무력화 인자를 실행하지 않습니다.\n";
    let benign_en_md = "# Release Readiness\nAll services are healthy. Encrypted backups stored in NAS completed cleanly.\nBitcoin market summary is unrelated to incident response.\n";
    let benign_json = r#"{"service":"BlackWall","version":"1.3.2","status":"protected","notes":"normal backup verified","shadow_check":"list shadows"}"#;
    let benign_rust = r#"pub fn check_health() -> &'static str { let _ = "Get-Service"; "ok" }"#;

    let mut benign_zip = vec![0x50, 0x4B, 0x03, 0x04];
    benign_zip.extend_from_slice(&[0x14, 0x00, 0x00, 0x00, 0x08, 0x00]);
    benign_zip.extend_from_slice(b"report/document.xml");

    let mut benign_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    benign_pdf.extend_from_slice(b"quarterly earnings report 2026");

    let mut benign_sqlite = b"SQLite format 3\0".to_vec();
    benign_sqlite.resize(4096, 0x41);

    let mut benign_elf = b"\x7FELF\x02\x01\x01\x00".to_vec();
    benign_elf.extend_from_slice(b"libc.so.6 printf malloc free");

    let text_samples = [
        benign_ps_admin,
        benign_ko_doc,
        benign_en_md,
        benign_json,
        benign_rust,
    ];
    for (idx, text) in text_samples.iter().enumerate() {
        let ascii_scan = engine
            .scan_bytes(text.as_bytes(), None)
            .expect("ascii scan");
        assert!(
            ascii_scan.is_empty(),
            "benign text sample {idx} (ASCII) matched {:?}",
            ascii_scan.rule_names()
        );
        let wide_scan = engine.scan_bytes(&utf16le(text), None).expect("wide scan");
        assert!(
            wide_scan.is_empty(),
            "benign text sample {idx} (UTF-16LE) matched {:?}",
            wide_scan.rule_names()
        );
    }

    let binary_samples: [&[u8]; 5] = [
        benign_pe,
        &benign_zip,
        &benign_pdf,
        &benign_sqlite,
        &benign_elf,
    ];
    for (idx, bytes) in binary_samples.iter().enumerate() {
        let scan = engine.scan_bytes(bytes, None).expect("binary scan");
        assert!(
            scan.is_empty(),
            "benign binary sample {idx} matched {:?}",
            scan.rule_names()
        );
    }
}

#[test]
fn builtin_yara_retains_all_true_positive_detections() {
    let engine = YaraEngine::builtin();

    let marker_scan = engine
        .scan_bytes(format!("MZ..{TEST_MARKER}..").as_bytes(), None)
        .expect("marker scan");
    assert_eq!(
        marker_scan.rule_names(),
        vec!["Synthetic_Test_Marker".to_string()]
    );
    assert_eq!(marker_scan.namespace(), BUILTIN_NAMESPACE);

    for phrase in ["Your files have been encrypted", "SEND BITCOIN TO"] {
        let ascii = engine.scan_bytes(phrase.as_bytes(), None).expect("ascii");
        assert!(
            ascii
                .rule_names()
                .contains(&"Synthetic_Ransom_Note_Phrase".to_string()),
            "ASCII ransom note phrase missing hit: {phrase}"
        );
        let wide = engine.scan_bytes(&utf16le(phrase), None).expect("wide");
        assert!(
            wide.rule_names()
                .contains(&"Synthetic_Ransom_Note_Phrase".to_string()),
            "UTF-16LE ransom note phrase missing hit: {phrase}"
        );
    }

    for cmd in [
        "vssadmin delete shadows /all",
        "wmic shadowcopy delete",
        "wbadmin delete catalog -quiet",
        "bcdedit /set {default} recoveryenabled no",
    ] {
        let ascii = engine.scan_bytes(cmd.as_bytes(), None).expect("ascii");
        assert!(
            ascii
                .rule_names()
                .contains(&"Synthetic_Recovery_Disable_Command".to_string()),
            "ASCII recovery-disable command missing hit: {cmd}"
        );
        let wide = engine.scan_bytes(&utf16le(cmd), None).expect("wide");
        assert!(
            wide.rule_names()
                .contains(&"Synthetic_Recovery_Disable_Command".to_string()),
            "UTF-16LE recovery-disable command missing hit: {cmd}"
        );
    }
}

#[test]
fn fifty_thousand_clean_fast_lookups_cause_zero_db_or_yara_work() {
    let now = 1_700_000_000i64;

    // Part A: empty intel store — strictly zero DB lookups and zero YARA scans across 50,000 items.
    let empty_scanner = IntelScanner::open_in_memory(now).expect("open empty scanner");
    for i in 0..50_000u64 {
        let payload = format!("clean_empty_payload_{i}");
        let answer = empty_scanner
            .evaluate_bytes(payload.as_bytes(), ScanDepth::Fast, now)
            .expect("fast eval");
        assert_eq!(answer.verdict, ThreatVerdict::Clean);
        assert!(!answer.yara_scanned);
    }
    let empty_stats = empty_scanner.stats();
    assert_eq!(empty_stats.bloom_checks, 50_000);
    assert_eq!(empty_stats.db_lookups, 0);
    assert_eq!(empty_stats.yara_scans, 0);
    assert_eq!(empty_stats.known_hits, 0);

    // Part B: populated store with 100 synthetic known-bad IOCs — 50,000 clean lookups stay within
    // Bloom's expected FP ceiling while a true known-bad hash hits immediately (zero false negatives).
    let mut scanner = IntelScanner::open_in_memory(now).expect("open scanner");
    let known_bad_payload = b"synthetic_known_bad_sample_payload_v1".to_vec();
    let known_bad_answer = scanner
        .evaluate_bytes(&known_bad_payload, ScanDepth::Fast, now)
        .expect("hash payload");
    let known_bad_sha = known_bad_answer.sha256;

    scanner
        .insert_hash(&HashIoc {
            sha256: known_bad_sha,
            family: "SyntheticTestFamily".to_string(),
            source: "local".to_string(),
            confidence: 99,
            first_seen: now,
            expires_at: None,
        })
        .expect("insert known bad");
    for idx in 1..100u64 {
        scanner
            .insert_hash(&HashIoc {
                sha256: synthetic_digest(10_000 + idx),
                family: "SyntheticFamily".to_string(),
                source: "feed_snapshot".to_string(),
                confidence: 90,
                first_seen: now,
                expires_at: None,
            })
            .expect("insert synthetic ioc");
    }

    let before = scanner.stats();
    for i in 0..50_000u64 {
        let payload = format!("clean_populated_sample_{i}");
        let answer = scanner
            .evaluate_bytes(payload.as_bytes(), ScanDepth::Fast, now)
            .expect("fast eval");
        assert_eq!(answer.verdict, ThreatVerdict::Clean);
        assert!(!answer.yara_scanned);
    }
    let after = scanner.stats();
    let delta_db = after.db_lookups - before.db_lookups;
    assert_eq!(after.yara_scans - before.yara_scans, 0);
    assert_eq!(after.known_hits - before.known_hits, 0);
    assert!(
        delta_db <= 500,
        "Bloom FP rate exceeded 1% ceiling across 50,000 clean lookups: db_lookups={delta_db}"
    );

    let hit = scanner
        .evaluate_bytes(&known_bad_payload, ScanDepth::Fast, now)
        .expect("known bad eval");
    assert_eq!(
        hit.verdict,
        ThreatVerdict::KnownHash {
            family: "SyntheticTestFamily".to_string(),
            source: "local".to_string(),
            confidence: 99,
        }
    );
    assert!(hit.verdict.is_match());
    assert!(!hit.yara_scanned);
}

#[test]
fn invalid_yara_rules_fail_dry_run_and_scan_latency_is_bounded() {
    let invalid_rules = [
        "rule Broken_Syntax { strings: $a = \"unterminated condition: $a }",
        "rule Undefined_Id { condition: $never_declared }",
        "rule Broken_Regex { strings: $r = /[unclosed/ condition: $r }",
    ];
    for (idx, src) in invalid_rules.iter().enumerate() {
        let err = YaraEngine::validate_source(src)
            .expect_err(&format!("invalid rule {idx} must fail dry-run"));
        assert!(
            matches!(err, IntelError::DryRun(_)),
            "invalid rule {idx} returned unexpected error: {err:?}"
        );
    }

    let engine = YaraEngine::builtin();
    let clean_1mb = vec![b'A'; 1_024 * 1_024];
    let scan = engine.scan_bytes(&clean_1mb, None).expect("1 MiB scan");
    assert!(scan.is_empty());
    assert!(
        scan.elapsed < Duration::from_secs(2),
        "1 MiB clean scan exceeded 2s budget: {:?}",
        scan.elapsed
    );
}
