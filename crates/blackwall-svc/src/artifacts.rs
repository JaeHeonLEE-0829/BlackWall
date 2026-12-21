//! Quarantine artifacts: `incident.json` and `key_candidates.json`.
//!
//! After a critical detection the responder writes a fast memory dump
//! (`fast_rw_dump.bin`) into a per-incident quarantine folder. This module completes the
//! forensic bundle:
//!
//! * `key_candidates.json` — every AES-128/192/256 round-key schedule the
//!   [`blackwall_core::key_scanner`] finds inside the dump, with absolute offset,
//!   variant and the recovered raw key in hex (KH-007),
//! * `incident.json` — who was frozen, why, how much memory was captured, which PIDs were
//!   suspended, how long the response took and that nothing was terminated.
//!
//! Everything here is platform independent: the Windows dumper only has to produce the
//! dump file, which keeps the whole artifact path testable on Linux.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use blackwall_core::ipc::{AlertEvent, SignalHit};
use blackwall_core::key_scanner::{self, AesVariant};
use blackwall_core::pipeline::{
    FrozenLineageMember, ResponseOutcome, ResponseStep, ResponseTimings,
};
use blackwall_core::traits::DumpReport;

/// Incident report file name.
pub const INCIDENT_FILE: &str = "incident.json";
/// Key candidate file name (kept identical to the core constant).
pub const KEY_CANDIDATES_FILE: &str = key_scanner::KEY_CANDIDATES_FILE;
/// Version of the artifact schema below.
pub const SCHEMA_VERSION: u32 = 1;
/// Upper bound on reported key candidates per incident.
pub const MAX_KEY_CANDIDATES: usize = 32;

/// One recovered AES key schedule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyCandidate {
    /// Byte offset inside `fast_rw_dump.bin`.
    pub offset: u64,
    /// `AES-128`, `AES-192` or `AES-256`.
    pub variant: String,
    /// Raw key length in bytes.
    pub key_len: usize,
    /// Expanded schedule length in bytes.
    pub schedule_len: usize,
    /// Recovered raw key, lower-case hex.
    pub key_hex: String,
}

/// Contents of `key_candidates.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyCandidatesDocument {
    /// Schema version.
    pub schema_version: u32,
    /// Process the dump belongs to.
    pub pid: u32,
    /// Dump file that was scanned.
    pub dump_path: String,
    /// Dump size in bytes.
    pub dump_bytes: u64,
    /// When the scan finished, Unix epoch milliseconds.
    pub scanned_at_ms: u64,
    /// Number of candidates in `candidates`.
    pub candidate_count: usize,
    /// `true` when the scan stopped at [`MAX_KEY_CANDIDATES`].
    pub truncated: bool,
    /// Recovery error, when the dump could not be scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_error: Option<String>,
    /// Candidates, ordered by offset.
    pub candidates: Vec<KeyCandidate>,
}

/// Dump summary embedded in `incident.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DumpSection {
    /// `fast_rw_dump.bin` path.
    pub path: String,
    /// Bytes captured.
    pub bytes_written: u64,
    /// `MEM_PRIVATE | PAGE_READWRITE` regions captured.
    pub regions: u32,
    /// Wall-clock dump cost.
    pub elapsed_ms: u64,
    /// Whether this was the optional full minidump.
    pub full_dump: bool,
}

/// Key-scan summary embedded in `incident.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyScanSection {
    /// `key_candidates.json` path.
    pub path: String,
    /// Number of recovered schedules.
    pub candidate_count: usize,
    /// `true` when the cap was hit.
    pub truncated: bool,
}

/// Why an **allowlisted** path was frozen anyway (hardening wave 7).
///
/// Without this section the user sees a program they personally cleared frozen with score 100
/// and no explanation: the allowlist decision was recorded for a *different* file at that path,
/// so it is deliberately not applied. That is the right decision and a terrible experience —
/// "내가 허용한 프로그램이 왜 동결됐지?" — so the reason travels with the incident instead of
/// living only in a log line nobody opens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowlistSection {
    /// Stable reason code; today always `hash_mismatch`.
    pub status: String,
    /// Path the user cleared (the path the program ran from).
    pub image_path: String,
    /// Digest recorded with the user's decision.
    pub expected_sha256: String,
    /// Digest of the file that is there now.
    pub actual_sha256: String,
    /// One sentence for the person reading the banner.
    pub note: String,
    /// When the cleared decision was recorded (Unix epoch milliseconds).
    ///
    /// The age is what separates "Chrome updated itself this morning" from "a file was
    /// replaced a month after I approved it" (wave 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at_ms: Option<u64>,
    /// Whole days since the decision was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_age_days: Option<u64>,
    /// Authenticode verdict of the file that is there now (`signed`/`unsigned`/`unknown`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Folder component that looks like an application version (`120.0.6099.109`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_folder: Option<String>,
    /// `true` when the evidence fits an application updating itself.
    ///
    /// Never an automatic decision: the freeze stands and the bypass stays off. It only
    /// chooses which two instructions the banner prints first.
    #[serde(default)]
    pub likely_update: bool,
    /// The measurements behind `likely_update`, for the banner and the support bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// What to do when the change was an update.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub if_update: Vec<String>,
    /// What to do when it was not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub if_not_update: Vec<String>,
}

impl AllowlistSection {
    /// `hash_mismatch`: the file at the cleared path is not the file that was cleared.
    pub fn hash_mismatch(
        image_path: impl Into<String>,
        expected_sha256: impl Into<String>,
        actual_sha256: impl Into<String>,
    ) -> Self {
        Self {
            status: "hash_mismatch".to_string(),
            image_path: image_path.into(),
            expected_sha256: expected_sha256.into(),
            actual_sha256: actual_sha256.into(),
            note: "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨 — 이전 승인은 다른 \
                   파일에 대한 것이므로 적용되지 않았습니다."
                .to_string(),
            approved_at_ms: None,
            approval_age_days: None,
            signature: None,
            version_folder: None,
            likely_update: false,
            evidence: Vec::new(),
            if_update: Vec::new(),
            if_not_update: Vec::new(),
        }
    }

    /// The same section, with the explanation a digest mismatch deserves (wave 9).
    pub fn from_triage(triage: &crate::allowlist::MismatchTriage) -> Self {
        Self {
            status: "hash_mismatch".to_string(),
            image_path: triage.image_path.clone(),
            expected_sha256: triage.expected.clone(),
            actual_sha256: triage.actual.clone(),
            note: triage.summary(),
            approved_at_ms: triage.approved_at_ms,
            approval_age_days: triage.approval_age_days,
            signature: Some(triage.signature.clone()),
            version_folder: triage.version_folder.clone(),
            likely_update: triage.likely_update,
            evidence: triage.evidence.clone(),
            if_update: triage.if_update.clone(),
            if_not_update: triage.if_not_update.clone(),
        }
    }
}

/// One line of the score arithmetic (`카나리 변조 +100 ×1 = 100`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreLine {
    /// Stable signal code (`canary_modify`, ...).
    pub code: String,
    /// Korean label for the person reading the incident.
    pub label: String,
    /// Weight of one occurrence.
    pub weight: u32,
    /// Occurrences inside the scoring window.
    pub occurrences: u32,
    /// `weight × occurrences` (saturating).
    pub points: u32,
}

/// The measured facts the score was made of.
///
/// Signals are evidence, but a person asking "why did BlackWall freeze my program?" needs the
/// measurements behind them: *which* canary, *how many* renames, whether the image carried a
/// signature, and whether the never-freeze table or the user's allowlist had anything to say.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreFacts {
    /// A decoy file was modified by this process.
    pub canary_hit: bool,
    /// Decoy file that was touched, when the trigger carried it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_path: Option<String>,
    /// What started the response: `canary_file`, `signal`, `binary_scan` or `watchdog_kill`.
    pub trigger: String,
    /// Renames to non-container names this process made inside the scoring window.
    pub rename_burst: u32,
    /// The rename-burst signal was scored (`mass_modify_or_ext_change`).
    pub mass_modify: bool,
    /// A high-entropy write was scored (`entropy_spike`).
    pub entropy_spike: bool,
    /// The executable matched threat intelligence or a YARA rule.
    pub intel_match: bool,
    /// A decoy watchdog process was killed by this process.
    pub watchdog_kill: bool,
    /// The process tried to disable recovery (`vssadmin delete shadows`, ...).
    pub recovery_disable: bool,
    /// The process tried to reach a command-and-control address.
    pub c2_attempt: bool,
    /// Authenticode state of the image: `signed`, `unsigned` or `unknown`.
    pub authenticode: String,
    /// The never-freeze table was consulted and did **not** match (`not_excluded`), or the
    /// reason it would have been excluded had this not been a real detection.
    pub exclusion: String,
    /// The allowlist verdict at freeze time (`verified`, `not_listed`, `hash_mismatch`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<String>,
}

/// `incident.json` → `score_breakdown`: why this process was frozen, in arithmetic and facts.
///
/// A bare `"score": 100` plus a signal list answers "what" but not "why": 100 is also the
/// sum of two unrelated weak signals, and the tray, the support bundle and a support
/// engineer all need to tell a decisive signal from an accumulated one (KH-091).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreBreakdown {
    /// Score recorded in the incident.
    pub total: u32,
    /// Score that justifies a response (`100`).
    pub critical_threshold: u32,
    /// The signal(s) that justified the freeze on their own.
    pub decisive: Vec<String>,
    /// Per-signal arithmetic, highest weight first.
    pub lines: Vec<ScoreLine>,
    /// Measurements behind the signals and the fast-path decisions.
    pub facts: ScoreFacts,
    /// Evidence that was deliberately **not** scored, with the reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<String>,
    /// One Korean sentence for the banner and the support bundle.
    pub note: String,
}

/// Everything the response learned about *why*, handed to the artifact writer.
///
/// Two optional parts because either can be absent: an incident without an allowlist reason
/// is the normal case, and a caller that does not build a breakdown (older tests, the
/// simulator) must still get a valid `incident.json`.
#[derive(Debug, Clone, Copy, Default)]
pub struct IncidentEvidence<'a> {
    /// Why an allowlisted path was frozen anyway.
    pub allowlist: Option<&'a AllowlistSection>,
    /// The score arithmetic and its measured facts.
    pub breakdown: Option<&'a ScoreBreakdown>,
    /// `true` when the upward lineage walk stopped at a spawn broker (`WmiPrvSE`, `svchost`).
    pub spawn_broker_boundary: bool,
}

/// Inputs the responder knows and the artifact writer does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownInput {
    /// What started the response (`canary_file`, `signal`, `binary_scan`, `watchdog_kill`).
    pub trigger: String,
    /// The file that started it, when the trigger was a file event.
    pub trigger_path: Option<String>,
    /// Renames to non-container names inside the scoring window.
    pub rename_burst: u32,
    /// Evidence the weak-signal guard refused to score, as `code: reason` strings.
    pub suppressed: Vec<String>,
    /// Authenticode state: `signed`, `unsigned` or `unknown`.
    pub authenticode: String,
    /// Never-freeze table verdict (`not_excluded`, ...).
    pub exclusion: String,
    /// The user's allowlist verdict, when one was read.
    pub allowlist: Option<String>,
    /// `true` when the severity was raised above what the weight alone justifies.
    pub escalated: bool,
}

impl Default for BreakdownInput {
    fn default() -> Self {
        Self {
            trigger: "signal".to_string(),
            trigger_path: None,
            rename_burst: 0,
            suppressed: Vec::new(),
            authenticode: "unknown".to_string(),
            exclusion: "not_excluded".to_string(),
            allowlist: None,
            escalated: false,
        }
    }
}

/// Korean label of one signal code, for the incident and the support bundle.
pub fn signal_label(code: &str) -> &'static str {
    match code {
        "canary_modify" => "카나리(미끼 문서) 변조",
        "threat_intel_or_yara_match" => "위협 인텔/룰 일치",
        "watchdog_kill_attempt" => "디코이 프로세스 종료 시도",
        "recovery_disable_cmd" => "복구 기능 무력화 명령",
        "c2_network_attempt" => "C2 네트워크 시도",
        "mass_modify_or_ext_change" => "대량 변경/확장자 변조",
        "entropy_spike" => "고엔트로피 쓰기",
        "read_canary_access" => "크레덴셜 허니토큰 열람",
        "volume_tamper" => "볼륨 잠금/직접 쓰기 시도",
        "mass_unique_read" => "대량 고유 파일 읽기",
        "exfil_outbound_confirmed" => "외부로의 활성 유출 연결",
        "header_destruction" => "파일 매직 헤더 파괴",
        _ => "알 수 없는 신호",
    }
}

/// Signal codes that justify a freeze **on their own** (weight ≥ threshold, or escalated).
fn is_decisive(code: &str) -> bool {
    matches!(
        code,
        "canary_modify"
            | "threat_intel_or_yara_match"
            | "watchdog_kill_attempt"
            | "read_canary_access"
            | "volume_tamper"
            | "recovery_disable_cmd"
    )
}

/// Builds the breakdown from the alert and what the responder measured.
pub fn score_breakdown(alert: &AlertEvent, input: &BreakdownInput) -> ScoreBreakdown {
    let mut lines: Vec<ScoreLine> = alert
        .signals
        .iter()
        .map(|signal| ScoreLine {
            code: signal.code.clone(),
            label: signal_label(&signal.code).to_string(),
            weight: signal.weight,
            occurrences: signal.occurrences,
            points: signal.weight.saturating_mul(signal.occurrences),
        })
        .collect();
    lines.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.code.cmp(&b.code)));

    let decisive: Vec<String> = alert
        .signals
        .iter()
        .filter(|signal| is_decisive(&signal.code))
        .map(|signal| signal.code.clone())
        .collect();
    let has = |code: &str| alert.signals.iter().any(|signal| signal.code == code);

    let facts = ScoreFacts {
        canary_hit: has("canary_modify"),
        canary_path: input
            .trigger_path
            .clone()
            .filter(|_| input.trigger == "canary_file"),
        trigger: input.trigger.clone(),
        rename_burst: input.rename_burst,
        mass_modify: has("mass_modify_or_ext_change"),
        entropy_spike: has("entropy_spike"),
        intel_match: has("threat_intel_or_yara_match"),
        watchdog_kill: has("watchdog_kill_attempt"),
        recovery_disable: has("recovery_disable_cmd"),
        c2_attempt: has("c2_network_attempt"),
        authenticode: input.authenticode.clone(),
        exclusion: input.exclusion.clone(),
        allowlist: input.allowlist.clone(),
    };

    let note = breakdown_note(alert, &decisive, &facts, &input.suppressed, input.escalated);

    ScoreBreakdown {
        total: alert.score,
        critical_threshold: blackwall_core::scorer::CRITICAL_THRESHOLD,
        decisive,
        lines,
        facts,
        suppressed: input.suppressed.clone(),
        note,
    }
}

/// One Korean sentence: what the score was made of and which evidence was refused.
fn breakdown_note(
    alert: &AlertEvent,
    decisive: &[String],
    facts: &ScoreFacts,
    suppressed: &[String],
    escalated: bool,
) -> String {
    let arithmetic = if alert.signals.is_empty() {
        "기록된 신호 없음".to_string()
    } else {
        alert
            .signals
            .iter()
            .map(|signal| {
                if signal.occurrences > 1 {
                    format!(
                        "{} +{}×{}",
                        signal_label(&signal.code),
                        signal.weight,
                        signal.occurrences
                    )
                } else {
                    format!("{} +{}", signal_label(&signal.code), signal.weight)
                }
            })
            .collect::<Vec<_>>()
            .join(" · ")
    };

    let mut note = format!(
        "점수 {} (임계값 {}) — {arithmetic}",
        alert.score,
        blackwall_core::scorer::CRITICAL_THRESHOLD
    );
    if escalated && !decisive.is_empty() {
        note.push_str(&format!(
            "; {}은(는) 오탐이 될 수 없어 가중치({})보다 먼저 동결했습니다",
            signal_label(&decisive[0]),
            alert
                .signals
                .iter()
                .find(|signal| signal.code == decisive[0])
                .map(|signal| signal.weight)
                .unwrap_or(0)
        ));
    } else if !decisive.is_empty() {
        note.push_str(&format!("; 결정적 신호: {}", signal_label(&decisive[0])));
    } else if facts.rename_burst > 0 || facts.entropy_spike {
        note.push_str("; 약한 신호의 합산 — 단독으로는 동결하지 않습니다");
    }

    let signature = match facts.authenticode.as_str() {
        "signed" => "서명됨",
        "unsigned" => "인증서 없음",
        _ => "서명 확인 불가",
    };
    note.push_str(&format!(" · {signature}"));
    if facts.exclusion == "not_excluded" {
        note.push_str(" · 제외 목록(OS/백신/동기화/자기 자신) 해당 없음");
    } else {
        note.push_str(&format!(" · 제외 판정: {}", facts.exclusion));
    }
    match facts.allowlist.as_deref() {
        Some("hash_mismatch") => note.push_str(" · 허용 목록: 해시 불일치"),
        Some("verified") => note.push_str(" · 허용 목록: 확인됨"),
        Some(other) => note.push_str(&format!(" · 허용 목록: {other}")),
        None => {}
    }
    if !suppressed.is_empty() {
        note.push_str(" · 약한 신호 일부는 근거 부족으로 제외");
    }
    note
}

/// Contents of `incident.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IncidentDocument {
    /// Schema version.
    pub schema_version: u32,
    /// Alert id (`<epoch_ms>-<pid>`).
    pub event_id: String,
    /// Frozen process.
    pub pid: u32,
    /// Process group the score belongs to.
    pub group_id: u64,
    /// Executable path.
    pub image_path: String,
    /// Command line, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// SHA-256 of the executable, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Score that triggered the response.
    pub score: u32,
    /// `critical` (the only severity that reaches this code path).
    pub severity: String,
    /// Signals that contributed to the score.
    pub signals: Vec<SignalHit>,
    /// Detection time, Unix epoch milliseconds.
    pub detected_at_ms: u64,
    /// Report generation time, Unix epoch milliseconds.
    pub generated_at_ms: u64,
    /// `true` when the root process is suspended.
    pub frozen: bool,
    /// PIDs suspended as part of the response.
    pub suspended_pids: Vec<u32>,
    /// Always `false`: the responder never calls `TerminateProcess`.
    pub terminated: bool,
    /// Detection → response latency in milliseconds (the whole responder, dump included).
    pub latency_ms: u64,
    /// Detection → freeze latency in milliseconds: `NtSuspendProcess` completed.
    ///
    /// The TDD's `< 150 ms` criterion, and the number a user cares about: the encryption
    /// stopped here (issue #17, `KH-185`). `latency_ms` keeps growing after this point — the
    /// WFP block and the dump do — which is why the two are separate fields. `0` in reports
    /// written before this field existed.
    #[serde(default)]
    pub freeze_latency_ms: u64,
    /// Per-stage durations, so a slow response says which stage was slow.
    ///
    /// Optional and defaulted: the report stays readable by a reader that predates it, and an
    /// older report still parses (all zeros).
    #[serde(default, skip_serializing_if = "timings_are_unset")]
    pub response_timings: ResponseTimings,
    /// Quarantine directory holding this report.
    pub quarantine_dir: String,
    /// Dump summary, when a dump was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dump: Option<DumpSection>,
    /// Key-scan summary, when the dump was scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_scan: Option<KeyScanSection>,
    /// Why an allowlisted path was frozen anyway, when that is what happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<AllowlistSection>,
    /// Why the score justified the freeze, with the measurements behind it.
    ///
    /// Added as an optional field: an older reader ignores it, and a newer reader no longer
    /// has to reconstruct the arithmetic from `signals[]` and guess at the fast-path
    /// decisions (hardening wave 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<ScoreBreakdown>,
    /// Ordered response steps (`suspend:4242:ok`, `isolate:4242:ok`, ...).
    pub response_steps: Vec<String>,
    /// Non-fatal errors collected during the response.
    pub errors: Vec<String>,
    /// Phase 4 (Task 4-1.4): every process really suspended in this response, with its role
    /// in the attack tree (`attack_root` | `primary_offender` | `worker`).
    ///
    /// Defaulted and omitted when empty so reports written before this field existed — and
    /// reports from responses that froze nothing — stay byte-compatible with older readers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen_lineage: Vec<FrozenProcessEntry>,
    /// `true` when the upward walk stopped at a spawn broker (`WmiPrvSE.exe`, `svchost.exe`).
    /// The broker itself was left running; only its untrusted child subtree was frozen.
    #[serde(default)]
    pub spawn_broker_boundary: bool,
}

/// One entry of `incident.json`'s `frozen_lineage[]` (Phase 4, Task 4-1.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrozenProcessEntry {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    /// Creation time in Unix epoch milliseconds.
    #[serde(default)]
    pub create_time_ms: u64,
    /// Executable path.
    pub image_path: String,
    /// SHA-256 of the executable, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `attack_root` | `primary_offender` | `worker`.
    pub role: String,
}

fn frozen_process_entry(member: &FrozenLineageMember) -> FrozenProcessEntry {
    let sha256 = if member.image_path.is_empty() {
        None
    } else {
        crate::runtime::sha256_file(Path::new(&member.image_path))
    };
    FrozenProcessEntry {
        pid: member.pid,
        ppid: member.ppid,
        create_time_ms: member.create_time_ms,
        image_path: member.image_path.clone(),
        sha256,
        role: member.role.clone(),
    }
}

/// Result of writing the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactReport {
    /// Quarantine directory.
    pub directory: PathBuf,
    /// `incident.json` path.
    pub incident_path: PathBuf,
    /// `key_candidates.json` path.
    pub key_candidates_path: PathBuf,
    /// Dump size in bytes (0 when no dump).
    pub dump_bytes: u64,
    /// Recovered key schedules.
    pub candidate_count: usize,
    /// `true` when the candidate list hit the cap.
    pub truncated: bool,
}

impl ArtifactReport {
    /// Recovered candidates are the interesting part of a successful response.
    pub fn has_candidates(&self) -> bool {
        self.candidate_count > 0
    }
}

/// Renders one response step as `stage:pid:ok|fail`.
pub fn describe_step(step: &ResponseStep) -> String {
    match step {
        ResponseStep::TreeDiscovered { pids } => format!("tree:{pids:?}"),
        ResponseStep::Suspend { pid, ok } => format!("suspend:{pid}:{}", ok_word(*ok)),
        ResponseStep::IsolateNetwork { pid, ok } => format!("isolate:{pid}:{}", ok_word(*ok)),
        ResponseStep::Dump { pid, path, bytes } => {
            format!("dump:{pid}:{bytes}:{}", path.display())
        }
        ResponseStep::DumpSkipped { pid, reason } => format!("dump_skipped:{pid}:{reason}"),
        ResponseStep::Failed { stage, detail } => format!("failed:{stage}:{detail}"),
    }
}

fn ok_word(ok: bool) -> &'static str {
    if ok {
        "ok"
    } else {
        "fail"
    }
}

/// Writes `key_candidates.json` and `incident.json` into `directory`.
///
/// The dump is scanned with the core key scanner; a missing or unreadable dump does not
/// abort the report — the incident is still written and the failure is recorded.
pub fn write_quarantine_artifacts(
    directory: &Path,
    alert: &AlertEvent,
    outcome: &ResponseOutcome,
    latency_ms: u64,
    now_ms: u64,
) -> io::Result<ArtifactReport> {
    write_quarantine_artifacts_full(
        directory,
        alert,
        outcome,
        latency_ms,
        now_ms,
        IncidentEvidence::default(),
    )
}

/// [`write_quarantine_artifacts`] plus the allowlist verdict that explains the freeze.
///
/// Kept as a second entry point so the existing calls (and their tests) do not have to spell
/// `None`: an incident without an allowlist reason is the normal case.
pub fn write_quarantine_artifacts_with(
    directory: &Path,
    alert: &AlertEvent,
    outcome: &ResponseOutcome,
    latency_ms: u64,
    now_ms: u64,
    allowlist: Option<&AllowlistSection>,
) -> io::Result<ArtifactReport> {
    write_quarantine_artifacts_full(
        directory,
        alert,
        outcome,
        latency_ms,
        now_ms,
        IncidentEvidence {
            allowlist,
            breakdown: None,
            ..IncidentEvidence::default()
        },
    )
}

/// Writes `key_candidates.json` and `incident.json` with everything the response learned.
///
/// The dump is scanned with the core key scanner; a missing or unreadable dump does not
/// abort the report — the incident is still written and the failure is recorded.
pub fn write_quarantine_artifacts_full(
    directory: &Path,
    alert: &AlertEvent,
    outcome: &ResponseOutcome,
    latency_ms: u64,
    now_ms: u64,
    evidence: IncidentEvidence<'_>,
) -> io::Result<ArtifactReport> {
    let allowlist = evidence.allowlist;
    let breakdown = evidence.breakdown;
    std::fs::create_dir_all(directory)?;
    let dump_section = outcome.dump.as_ref().map(dump_section);
    let dump_path = outcome
        .dump
        .as_ref()
        .map(|dump| dump.path.clone())
        .unwrap_or_else(|| directory.join("fast_rw_dump.bin"));

    let (candidates, truncated, scan_error) = scan_dump(&dump_path);
    let key_document = KeyCandidatesDocument {
        schema_version: SCHEMA_VERSION,
        pid: alert.pid,
        dump_path: dump_path.display().to_string(),
        dump_bytes: outcome.dump.as_ref().map_or(0, |dump| dump.bytes_written),
        scanned_at_ms: now_ms,
        candidate_count: candidates.len(),
        truncated,
        scan_error: scan_error.clone(),
        candidates: candidates.clone(),
    };

    let key_candidates_path = directory.join(KEY_CANDIDATES_FILE);
    write_json(&key_candidates_path, &key_document)?;

    let key_scan = if scan_error.is_none() {
        Some(KeyScanSection {
            path: key_candidates_path.display().to_string(),
            candidate_count: candidates.len(),
            truncated,
        })
    } else {
        None
    };

    let mut errors = outcome.errors.clone();
    if let Some(err) = &scan_error {
        errors.push(format!("key_scan: {err}"));
    }

    let incident = IncidentDocument {
        schema_version: SCHEMA_VERSION,
        event_id: alert.event_id.clone(),
        pid: alert.pid,
        group_id: alert.group_id,
        image_path: alert.image_path.clone(),
        command_line: alert.command_line.clone(),
        sha256: alert.sha256.clone(),
        score: alert.score,
        severity: alert.severity.to_string(),
        signals: alert.signals.clone(),
        detected_at_ms: alert.detected_at_ms,
        generated_at_ms: now_ms,
        frozen: outcome.fully_frozen,
        suspended_pids: outcome.suspended_pids(),
        terminated: false,
        latency_ms,
        freeze_latency_ms: outcome.timings.freeze_latency_ms,
        response_timings: outcome.timings,
        quarantine_dir: directory.display().to_string(),
        dump: dump_section,
        key_scan,
        allowlist: allowlist.cloned(),
        score_breakdown: breakdown.cloned(),
        response_steps: outcome.steps.iter().map(describe_step).collect(),
        errors,
        frozen_lineage: outcome
            .frozen_lineage
            .iter()
            .map(frozen_process_entry)
            .collect(),
        spawn_broker_boundary: evidence.spawn_broker_boundary,
    };

    let incident_path = directory.join(INCIDENT_FILE);
    write_json(&incident_path, &incident)?;

    Ok(ArtifactReport {
        directory: directory.to_path_buf(),
        incident_path,
        key_candidates_path,
        dump_bytes: outcome.dump.as_ref().map_or(0, |dump| dump.bytes_written),
        candidate_count: candidates.len(),
        truncated,
    })
}

/// `true` when every stage is zero, i.e. the report predates the per-stage timings.
///
/// Serde's `skip_serializing_if` needs a free function; a report without the field is what an
/// older reader (and an older incident) looks like, so the new field does not appear until it
/// means something.
fn timings_are_unset(timings: &ResponseTimings) -> bool {
    *timings == ResponseTimings::default()
}

fn dump_section(dump: &DumpReport) -> DumpSection {
    DumpSection {
        path: dump.path.display().to_string(),
        bytes_written: dump.bytes_written,
        regions: dump.regions,
        elapsed_ms: dump.elapsed_ms,
        full_dump: dump.full_dump,
    }
}

/// Scans the dump for AES key schedules.
fn scan_dump(path: &Path) -> (Vec<KeyCandidate>, bool, Option<String>) {
    if !path.is_file() {
        return (
            Vec::new(),
            false,
            Some(format!("dump not found: {}", path.display())),
        );
    }

    match key_scanner::scan_file(path, MAX_KEY_CANDIDATES + 1) {
        Ok(hits) => {
            let truncated = hits.len() > MAX_KEY_CANDIDATES;
            let candidates = hits
                .into_iter()
                .take(MAX_KEY_CANDIDATES)
                .map(|hit| KeyCandidate {
                    offset: hit.offset as u64,
                    variant: hit.variant.name().to_string(),
                    key_len: hit.variant.key_len(),
                    schedule_len: hit.variant.schedule_len(),
                    key_hex: hit.key_hex(),
                })
                .collect();
            (candidates, truncated, None)
        }
        Err(err) => (Vec::new(), false, Some(err.to_string())),
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let temporary = path.with_extension("json.partial");
    std::fs::write(&temporary, &bytes)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

/// `true` when `variant` names a supported AES variant (used by tests and tooling).
pub fn is_supported_variant(name: &str) -> bool {
    AesVariant::ALL
        .iter()
        .any(|variant| variant.name().eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::key_scanner::expand_key_with;
    use blackwall_core::scorer::{Severity, Signal};
    use blackwall_core::traits::ProcessId;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_artifacts_{}_{}_{}",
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

    fn key() -> [u8; 32] {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = 0xA0u8.wrapping_add(index as u8 * 7);
        }
        key
    }

    fn alert(pid: u32) -> AlertEvent {
        AlertEvent {
            event_id: format!("1765000000000-{pid}"),
            pid,
            group_id: u64::from(pid),
            image_path: r"C:\BlackWallSandbox_CI\blackwall-sim.exe".to_string(),
            command_line: Some(
                r"C:\BlackWallSandbox_CI\blackwall-sim.exe --target-dir C:\BlackWallSandbox_CI"
                    .to_string(),
            ),
            sha256: None,
            score: 100,
            severity: Severity::Critical,
            signals: vec![SignalHit::new(Signal::CanaryModify, 1, 1_765_000_000_000)],
            detected_at_ms: 1_765_000_000_500,
            quarantine_dir: None,
            frozen: true,
        }
    }

    fn outcome(dump_path: PathBuf, bytes: u64) -> ResponseOutcome {
        ResponseOutcome {
            steps: vec![
                ResponseStep::TreeDiscovered { pids: vec![4242] },
                ResponseStep::Suspend {
                    pid: 4242,
                    ok: true,
                },
                ResponseStep::IsolateNetwork {
                    pid: 4242,
                    ok: true,
                },
                ResponseStep::Dump {
                    pid: 4242,
                    path: dump_path.clone(),
                    bytes,
                },
            ],
            fully_frozen: true,
            dump: Some(DumpReport {
                pid: ProcessId(4242),
                path: dump_path,
                bytes_written: bytes,
                regions: 7,
                elapsed_ms: 4,
                full_dump: false,
            }),
            quarantine_dir: None,
            errors: Vec::new(),
            timings: ResponseTimings {
                tree_expand_ms: 1,
                suspend_ms: 2,
                freeze_latency_ms: 3,
                isolate_ms: 4,
                quarantine_ms: 0,
                dump_ms: 6,
                total_ms: 13,
            },
            frozen_lineage: vec![FrozenLineageMember {
                pid: 4242,
                ppid: None,
                create_time_ms: 1,
                image_path: r"C:\BlackWallSandbox\sim.exe".to_string(),
                role: "attack_root".to_string(),
            }],
        }
    }

    /// Writes a dump that holds an AES-256 schedule at a non-zero offset.
    fn write_dump(path: &Path, seed: &[u8; 32]) -> u64 {
        let schedule = expand_key_with(seed, AesVariant::Aes256);
        let mut bytes = vec![0u8; 1024];
        bytes.extend_from_slice(b"BWKEY");
        bytes.extend_from_slice(&schedule);
        bytes.extend(std::iter::repeat_n(0x5Au8, 2048));
        std::fs::write(path, &bytes).expect("dump");
        bytes.len() as u64
    }

    #[test]
    fn artifacts_recover_the_planted_key() {
        // Hardening wave 22: the recovery wizard's reader keeps at most
        // `recover::MAX_LOADED_CANDIDATES` candidates, and its comment promises the two numbers
        // still line up with what this writer produces. A writer that started reporting more
        // than the reader keeps would turn every incident file into a truncation warning.
        assert_eq!(
            MAX_KEY_CANDIDATES,
            blackwall_core::recover::KEY_CANDIDATES_WRITTEN_MAX
        );
        // The reading ceiling must leave room for a hand-edited file; a compile-time check so
        // shrinking one constant without the other fails the build.
        const { assert!(blackwall_core::recover::MAX_LOADED_CANDIDATES >= 8 * MAX_KEY_CANDIDATES) };

        let dir = temp_dir("recover");
        let dump = dir.join("fast_rw_dump.bin");
        let bytes = write_dump(&dump, &key());

        let report = write_quarantine_artifacts(
            &dir,
            &alert(4242),
            &outcome(dump.clone(), bytes),
            12,
            1_765_000_001_000,
        )
        .expect("artifacts");

        assert_eq!(report.candidate_count, 1);
        assert!(report.has_candidates());
        assert_eq!(report.dump_bytes, bytes);

        let keys: KeyCandidatesDocument =
            serde_json::from_slice(&std::fs::read(&report.key_candidates_path).expect("json"))
                .expect("parse keys");
        assert_eq!(keys.schema_version, SCHEMA_VERSION);
        assert_eq!(keys.pid, 4242);
        assert_eq!(keys.candidate_count, 1);
        assert_eq!(keys.candidates[0].variant, "AES-256");
        assert_eq!(keys.candidates[0].key_len, 32);
        assert_eq!(keys.candidates[0].schedule_len, 240);
        assert_eq!(keys.candidates[0].offset, 1024 + 5);
        assert_eq!(
            keys.candidates[0].key_hex,
            blackwall_core::key_scanner::ScheduleHit {
                offset: 0,
                variant: AesVariant::Aes256,
                key: key().to_vec(),
            }
            .key_hex()
        );

        let incident: IncidentDocument =
            serde_json::from_slice(&std::fs::read(&report.incident_path).expect("json"))
                .expect("parse incident");
        assert_eq!(incident.pid, 4242);
        assert_eq!(incident.severity, "critical");
        assert!(incident.frozen);
        assert!(!incident.terminated);
        assert_eq!(incident.suspended_pids, vec![4242]);
        assert_eq!(incident.latency_ms, 12);
        // Issue #17: the freeze latency is its own field, and the stages behind it are in the
        // report so a slow response can say which stage was slow.
        assert_eq!(incident.freeze_latency_ms, 3);
        assert_eq!(incident.response_timings.total_ms, 13);
        assert_eq!(incident.response_timings.dump_ms, 6);
        assert!(incident.key_scan.is_some());
        assert!(incident
            .response_steps
            .iter()
            .any(|step| step == "suspend:4242:ok"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_dump_still_writes_both_documents() {
        let dir = temp_dir("nodump");
        let missing = dir.join("fast_rw_dump.bin");

        let report = write_quarantine_artifacts(&dir, &alert(7), &outcome(missing, 0), 0, 1)
            .expect("artifacts");

        assert_eq!(report.candidate_count, 0);
        assert!(!report.has_candidates());

        let keys: KeyCandidatesDocument =
            serde_json::from_slice(&std::fs::read(&report.key_candidates_path).expect("json"))
                .expect("parse keys");
        assert!(keys.scan_error.is_some());

        let incident: IncidentDocument =
            serde_json::from_slice(&std::fs::read(&report.incident_path).expect("json"))
                .expect("parse incident");
        assert!(incident.key_scan.is_none());
        assert!(incident.errors.iter().any(|err| err.contains("key_scan")));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn every_step_kind_has_a_stable_encoding() {
        assert_eq!(
            describe_step(&ResponseStep::TreeDiscovered { pids: vec![1, 2] }),
            "tree:[1, 2]"
        );
        assert_eq!(
            describe_step(&ResponseStep::Suspend { pid: 3, ok: false }),
            "suspend:3:fail"
        );
        assert_eq!(
            describe_step(&ResponseStep::IsolateNetwork { pid: 3, ok: true }),
            "isolate:3:ok"
        );
        assert_eq!(
            describe_step(&ResponseStep::DumpSkipped {
                pid: 3,
                reason: "still running"
            }),
            "dump_skipped:3:still running"
        );
        assert_eq!(
            describe_step(&ResponseStep::Failed {
                stage: "dump",
                detail: "denied".to_string()
            }),
            "failed:dump:denied"
        );
    }

    #[test]
    fn variant_names_are_recognized() {
        assert!(is_supported_variant("AES-256"));
        assert!(is_supported_variant("aes-128"));
        assert!(!is_supported_variant("DES"));
    }

    // ---------------------------------------------------------------- score breakdown

    fn breakdown_alert(signals: Vec<SignalHit>, score: u32) -> AlertEvent {
        let mut alert = alert(4242);
        alert.signals = signals;
        alert.score = score;
        alert
    }

    #[test]
    fn a_canary_freeze_says_exactly_which_signal_justified_it() {
        let alert = breakdown_alert(vec![SignalHit::new(Signal::CanaryModify, 1, 1)], 100);
        let input = BreakdownInput {
            trigger: "canary_file".to_string(),
            trigger_path: Some(r"C:\Docs\!00_bw_canary_01.docx".to_string()),
            authenticode: "unsigned".to_string(),
            ..BreakdownInput::default()
        };
        let breakdown = score_breakdown(&alert, &input);

        assert_eq!(breakdown.total, 100);
        assert_eq!(breakdown.critical_threshold, 100);
        assert_eq!(breakdown.decisive, vec!["canary_modify"]);
        assert_eq!(breakdown.lines.len(), 1);
        assert_eq!(breakdown.lines[0].points, 100);
        assert!(breakdown.lines[0].label.contains("카나리"));
        assert!(breakdown.facts.canary_hit);
        assert_eq!(
            breakdown.facts.canary_path.as_deref(),
            Some(r"C:\Docs\!00_bw_canary_01.docx")
        );
        assert_eq!(breakdown.facts.authenticode, "unsigned");
        assert!(breakdown.note.contains("카나리(미끼 문서) 변조 +100"));
        assert!(breakdown.note.contains("인증서 없음"));
        assert!(breakdown.note.contains("제외 목록"));
    }

    #[test]
    fn a_watchdog_kill_is_explained_as_an_escalated_weight() {
        let alert = breakdown_alert(vec![SignalHit::new(Signal::WatchdogKillAttempt, 1, 1)], 90);
        let input = BreakdownInput {
            trigger: "watchdog_kill".to_string(),
            escalated: true,
            ..BreakdownInput::default()
        };
        let breakdown = score_breakdown(&alert, &input);

        assert_eq!(breakdown.total, 90, "the weight stays honest");
        assert_eq!(breakdown.decisive, vec!["watchdog_kill_attempt"]);
        assert!(breakdown.facts.watchdog_kill);
        assert!(!breakdown.facts.canary_hit);
        assert!(
            breakdown
                .note
                .contains("오탐이 될 수 없어 가중치(90)보다 먼저 동결"),
            "{}",
            breakdown.note
        );
    }

    #[test]
    fn an_accumulated_score_lists_every_line_and_the_measurements() {
        let alert = breakdown_alert(
            vec![
                SignalHit::new(Signal::C2NetworkAttempt, 1, 1),
                SignalHit::new(Signal::EntropySpike, 1, 2),
            ],
            120,
        );
        let input = BreakdownInput {
            trigger: "signal".to_string(),
            rename_burst: 42,
            suppressed: vec!["entropy_spike: benign_container".to_string()],
            authenticode: "unsigned".to_string(),
            allowlist: Some("not_listed".to_string()),
            ..BreakdownInput::default()
        };
        let breakdown = score_breakdown(&alert, &input);

        assert!(breakdown.decisive.is_empty(), "neither signal is decisive");
        assert_eq!(breakdown.lines.len(), 2);
        assert_eq!(breakdown.lines[0].code, "c2_network_attempt");
        assert_eq!(breakdown.facts.rename_burst, 42);
        assert_eq!(breakdown.facts.allowlist.as_deref(), Some("not_listed"));
        assert_eq!(breakdown.suppressed.len(), 1);
        assert!(breakdown
            .note
            .contains("약한 신호 일부는 근거 부족으로 제외"));
        assert!(breakdown.note.contains("C2 네트워크 시도 +75"));

        // Phase 4 raised RecoveryDisableCmd to 100, so it is now decisive on its own.
        let recovery = breakdown_alert(vec![SignalHit::new(Signal::RecoveryDisableCmd, 1, 1)], 100);
        let recovery_breakdown = score_breakdown(&recovery, &BreakdownInput::default());
        assert_eq!(recovery_breakdown.decisive, vec!["recovery_disable_cmd"]);
        assert!(recovery_breakdown
            .note
            .contains("복구 기능 무력화 명령 +100"));
    }

    #[test]
    fn the_breakdown_reaches_incident_json_and_is_optional() {
        let dir = temp_dir("breakdown");
        let alert = breakdown_alert(vec![SignalHit::new(Signal::CanaryModify, 2, 1)], 100);
        let input = BreakdownInput {
            trigger: "canary_file".to_string(),
            trigger_path: Some(r"C:\Docs\zzz_bw_canary_03.pdf".to_string()),
            ..BreakdownInput::default()
        };
        let breakdown = score_breakdown(&alert, &input);
        let report = write_quarantine_artifacts_full(
            &dir,
            &alert,
            &outcome(dir.join("fast_rw_dump.bin"), 0),
            5,
            10,
            IncidentEvidence {
                allowlist: None,
                breakdown: Some(&breakdown),
                ..IncidentEvidence::default()
            },
        )
        .expect("artifacts");

        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&report.incident_path).expect("json"))
                .expect("parse");
        assert_eq!(document["score_breakdown"]["total"], 100);
        assert_eq!(document["score_breakdown"]["decisive"][0], "canary_modify");
        assert_eq!(
            document["score_breakdown"]["facts"]["trigger"],
            "canary_file"
        );
        assert_eq!(document["score_breakdown"]["lines"][0]["occurrences"], 2);

        // The older entry point writes no breakdown at all (a reader must not assume one).
        let plain = temp_dir("nobreakdown");
        let plain_report = write_quarantine_artifacts(
            &plain,
            &alert,
            &outcome(plain.join("fast_rw_dump.bin"), 0),
            5,
            10,
        )
        .expect("artifacts");
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&plain_report.incident_path).expect("json"))
                .expect("parse");
        assert!(document.get("score_breakdown").is_none());

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&plain).ok();
    }
}
