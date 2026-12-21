//! Reader for the `incident.json` the service writes into a quarantine folder.
//!
//! The dashboard has two data sources and they answer different questions:
//!
//! * the IPC status snapshot (a `StatusSnapshot`) says *what is frozen right now*,
//! * `incident.json` says *what actually happened* — the signals that scored the process,
//!   the response steps, the dump and the key-scan result.
//!
//! The banner ("동결·덤프·키 상태") and the response timeline are built from the second one,
//! so they show measured facts instead of guessed ones. The file is written by the service
//! with [`blackwall_svc::artifacts`]' schema 1 and lives next to `fast_rw_dump.bin`, which
//! is the only quarantine path the status snapshot carries.
//!
//! Nothing here fails loudly: a quarantine folder can be cleaned, locked or owned by
//! another account, and the dashboard still has to open. [`read`] returns a `Result` and
//! the caller falls back to the snapshot-only view.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::model::TrayState;

/// Artifact file written by `artifacts::write_quarantine_artifacts`.
pub const INCIDENT_FILE: &str = "incident.json";
/// Schema version this reader understands (the service's `artifacts::SCHEMA_VERSION`).
pub const SUPPORTED_SCHEMA: u32 = 1;

/// One scoring signal that fired, with the Korean label the UI shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalRow {
    /// Stable code (`canary_modify`, ...).
    pub code: String,
    /// Korean label for the code.
    pub label: String,
    /// Weight of one occurrence.
    pub weight: u32,
    /// Occurrences inside the scoring window.
    pub occurrences: u32,
}

/// One step of the response the service executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRow {
    /// Raw step (`suspend:4242:ok`).
    pub raw: String,
    /// Korean description for the timeline.
    pub label: String,
    /// Short right-hand value (`PID 4242`, `128 MiB`, ...).
    pub value: String,
    /// Whether the step succeeded.
    pub ok: bool,
}

/// Dump section of the incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpRow {
    /// Dump file path.
    pub path: String,
    /// Bytes written.
    pub bytes: u64,
    /// Memory regions included.
    pub regions: u32,
    /// Time the dump took.
    pub elapsed_ms: u64,
    /// Whether it was a full dump.
    pub full_dump: bool,
}

/// Why an allowlisted path was frozen anyway (`incident.json` → `allowlist`).
///
/// Written by the service when the file at a path the user had cleared is no longer the file
/// that was cleared. The freeze is correct; the *silence* around it was the bug: a user who
/// allowed a program and later saw it frozen had nothing on screen that explained why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistRow {
    /// Stable reason code (`hash_mismatch`).
    pub status: String,
    /// Path the user cleared.
    pub image_path: String,
    /// Digest recorded with the decision.
    pub expected: String,
    /// Digest of the file that is there now.
    pub actual: String,
    /// The service's one-sentence explanation.
    pub note: String,
    /// When the decision was recorded, when the incident carries it (wave 9).
    pub approved_at_ms: Option<u64>,
    /// Whole days since the decision.
    pub approval_age_days: Option<u64>,
    /// Authenticode verdict of the new file (`signed`/`unsigned`/`unknown`/`unavailable`).
    pub signature: Option<String>,
    /// Folder component that looks like an application version.
    pub version_folder: Option<String>,
    /// The evidence fits a program updating itself (never an automatic decision).
    pub likely_update: bool,
}

impl AllowlistRow {
    /// `true` when the file at the cleared path is a different binary.
    pub fn is_hash_mismatch(&self) -> bool {
        self.status == "hash_mismatch"
    }

    /// The sentence the banner shows, in the dashboard's Korean.
    ///
    /// It is spelled here rather than copied from the service's note so the approved wording
    /// lives with the screen it appears on; an unknown future reason falls back to the
    /// service's own note instead of disappearing (the same rule as an unknown check id).
    pub fn headline(&self) -> &str {
        if self.is_hash_mismatch() {
            "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
        } else {
            &self.note
        }
    }

    /// `이전 승인 a1b2c3d4… → 현재 …` — the two digests, abbreviated for one line.
    pub fn digests(&self) -> String {
        format!(
            "이전 승인 {}… → 현재 {}…",
            self.expected.chars().take(12).collect::<String>(),
            self.actual.chars().take(12).collect::<String>()
        )
    }

    /// The measurement line: what the new file looks like, and how old the approval is.
    ///
    /// This is the half of the explanation the digests cannot give. A user who sees
    /// `서명 유효 · 버전 폴더 120.0.6099.109 · 승인 3일 전` knows what to check next; a user who
    /// sees only two hex strings does not (wave 9).
    pub fn evidence(&self) -> Option<String> {
        let signature = match self.signature.as_deref() {
            Some("signed") => Some("서명 유효"),
            Some("unsigned") => Some("서명 없음"),
            Some("unknown") => Some("서명 확인 불가"),
            Some("unavailable") => None,
            _ => None,
        };
        let mut parts: Vec<String> = Vec::new();
        if let Some(label) = signature {
            parts.push(label.to_string());
        }
        if let Some(folder) = &self.version_folder {
            parts.push(format!("버전 폴더 {folder}"));
        }
        if let Some(days) = self.approval_age_days {
            parts.push(format!("승인 {days}일 전"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" · "))
        }
    }

    /// The banner note: the reason, the evidence, the branch that applies, and the commands.
    ///
    /// Two branches, because the freeze has two honest explanations and they need different
    /// actions. Re-approving is a button; the other branch is "do not touch it, keep a
    /// record". Neither is decided here — the user is.
    pub fn banner_note(&self) -> String {
        let branch = if self.likely_update {
            "서명된 프로그램이 버전 폴더에서 교체되었습니다 — 방금 그 앱이 업데이트했다면 \
             [오탐: 재개]로 새 파일을 승인하십시오."
        } else {
            "정상 업데이트일 수도, 교체일 수도 있습니다 — 방금 그 앱을 업데이트했다면 \
             [오탐: 재개], 아니라면 재개하지 말고 지원 번들을 보관하십시오."
        };
        let mut note = format!("{} — {}. {branch}", self.headline(), self.digests());
        if let Some(evidence) = self.evidence() {
            note.push_str(&format!(" ({evidence})"));
        }
        note.push_str(
            " 허용 목록에서 이 경로를 빼려면 [허용 목록에서 제거]를 누르십시오 \
             (`blackwall-svc --allowlist-remove \"<경로>\"`).",
        );
        note
    }
}

/// The parts of `incident.json` the dashboard uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncidentSummary {
    /// Process the incident is about.
    pub pid: u32,
    /// Executable path as recorded.
    pub image_path: String,
    /// Score at detection time.
    pub score: u32,
    /// `critical` / `suspicious` / `normal`.
    pub severity: String,
    /// SHA-256 of the image, when it was hashed.
    pub sha256: Option<String>,
    /// Command line, when it was captured.
    pub command_line: Option<String>,
    /// Detection time (Unix epoch milliseconds).
    pub detected_at_ms: u64,
    /// Time the response started (Unix epoch milliseconds).
    pub frozen_at_ms: u64,
    /// Time the whole response took.
    pub latency_ms: u64,
    /// Whether the process tree was fully suspended.
    pub frozen: bool,
    /// `true` when the response's `isolate:{pid}:ok` step blocked outbound traffic (WFP).
    ///
    /// Issue #35: a protected process cannot be suspended but its network block can land.
    /// The incident then reads `frozen: false` while the block is real and the user can lift
    /// it — the banner must say that, not "부분 동결".
    pub network_isolated: bool,
    /// How many processes were suspended.
    pub suspended: usize,
    /// Signals that scored the process.
    pub signals: Vec<SignalRow>,
    /// Response steps in the order the service ran them.
    pub steps: Vec<StepRow>,
    /// Dump, when one was written.
    pub dump: Option<DumpRow>,
    /// Key candidates found in the dump.
    pub key_candidates: Option<usize>,
    /// Key-scan failure, when the scan could not run.
    pub key_scan_error: Option<String>,
    /// Why an allowlisted path was frozen anyway, when that is what happened.
    pub allowlist: Option<AllowlistRow>,
    /// Why the score justified the freeze, in the service's own words
    /// (`score_breakdown.note`, hardening wave 8).
    pub why: Option<String>,
    /// Quarantine directory recorded by the service.
    pub quarantine_dir: String,
    /// Errors the response recorded.
    pub errors: Vec<String>,
}

impl IncidentSummary {
    /// File name of the image, for the banner headline.
    pub fn image_name(&self) -> String {
        crate::model::image_name(&self.image_path)
    }

    /// Korean label of the severity.
    pub fn severity_label(&self) -> &'static str {
        match self.severity.as_str() {
            "critical" => "치명적",
            "suspicious" => "의심",
            _ => "정상",
        }
    }

    /// One-line description of the freeze state for the banner badge.
    pub fn freeze_label(&self) -> &'static str {
        if self.frozen {
            "동결됨"
        } else if self.network_isolated {
            // The suspend failed but the WFP block is in place (issue #35).
            "네트워크 차단"
        } else {
            "부분 동결"
        }
    }

    /// One-line description of the dump state.
    pub fn dump_label(&self) -> String {
        match &self.dump {
            Some(dump) => format!("덤프 {}", bytes_label(dump.bytes)),
            None => "덤프 없음".to_string(),
        }
    }

    /// One-line description of the key status.
    pub fn key_label(&self) -> String {
        match (self.key_candidates, &self.key_scan_error) {
            (Some(count), _) if count > 0 => format!("추출 키 {count}건"),
            (Some(_), _) => "추출 키 없음".to_string(),
            (None, Some(_)) => "키 스캔 실패".to_string(),
            (None, None) => "키 스캔 안 함".to_string(),
        }
    }

    /// Signals as `카나리 변조 시도 +100 ×3` items, for the banner detail line.
    pub fn signal_summary(&self) -> String {
        if self.signals.is_empty() {
            return "기록된 신호 없음".to_string();
        }
        self.signals
            .iter()
            .map(|signal| {
                if signal.occurrences > 1 {
                    format!("{} ×{}", signal.label, signal.occurrences)
                } else {
                    signal.label.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

impl IncidentSummary {
    /// One line that says *why* this process was frozen, for the banner note.
    ///
    /// Prefers the service's own sentence (`score_breakdown.note`); a document from before the
    /// breakdown existed still gets an answer built from the signals it does carry, so the
    /// banner never shows a freeze with no reason.
    pub fn why_line(&self) -> Option<String> {
        if let Some(why) = &self.why {
            return Some(why.clone());
        }
        if self.signals.is_empty() {
            return None;
        }
        let label = if self.frozen || !self.network_isolated {
            "동결 근거"
        } else {
            // Nothing was frozen; the score justified a network block instead (issue #35).
            "차단 근거"
        };
        Some(format!(
            "{label}: {} (점수 {})",
            self.signal_summary(),
            self.score
        ))
    }
}

/// Reads and parses `incident.json` in `dir`.
///
/// Read through [`blackwall_core::robust`], so a byte-order mark, UTF-16 output from
/// PowerShell 5.1 or an empty file is described instead of surfacing as a bare serde error.
/// A damaged incident only costs the banner and the timeline: the recovery and doctor tabs
/// keep working.
pub fn read(dir: &Path) -> Result<IncidentSummary, String> {
    let path = dir.join(INCIDENT_FILE);
    // Bounded (hardening wave 18): `incident.json` is a few kilobytes in a normal life, and a
    // dashboard that `fs::read`s a two-gigabyte one stops answering exactly when the user
    // needs it. The ceiling is three orders of magnitude over the real document, so a refused
    // read means the file is not an incident file any more.
    let artifact = blackwall_core::robust::read_artifact_text_limited(
        &path,
        blackwall_core::robust::MAX_ARTIFACT_BYTES,
    )
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidData {
            // A sentence a user can act on, not the number alone.
            return format!(
                "{}: 진단 파일로 보기에는 너무 큽니다 ({}). 이 사건 폴더는 배너와 타임라인 없이 \
                 열립니다",
                path.display(),
                err
            );
        }
        format!(
            "{}: {}",
            path.display(),
            blackwall_core::robust::describe_io_error(&err)
        )
    })?;
    parse(&artifact.text).map_err(|reason| {
        if artifact.notes.is_empty() {
            reason
        } else {
            format!("{reason} ({})", artifact.notes.join("; "))
        }
    })
}

/// The quarantine folder of the newest frozen process, when the snapshot tells us one.
///
/// The snapshot carries the dump path (`…\Quarantine\inc_…\fast_rw_dump.bin`), and the
/// incident folder is its parent. A process frozen without a dump has no path to guess
/// from, and the caller offers the manual input instead of inventing one.
pub fn quarantine_dir_of(dump_path: Option<&str>) -> Option<PathBuf> {
    parent_dir(dump_path?)
}

/// Parent of a Windows *or* POSIX path, taken as text.
///
/// `Path::parent` only knows the separator of the host it runs on, so on Linux it reads
/// `C:\a\b.bin` as one file name and returns `""` — the trap KH-030 records. The tray's
/// paths always come from the service on Windows, and the unit tests run on Linux, so the
/// split is done on both separators explicitly.
pub fn parent_dir(path: &str) -> Option<PathBuf> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let cut = trimmed.rfind(['\\', '/'])?;
    if cut == 0 {
        return None;
    }
    Some(PathBuf::from(&trimmed[..cut]))
}

/// Reads the incident of the newest freeze in `state`.
pub fn for_state(state: &TrayState) -> Option<IncidentSummary> {
    let process = state.recent_freeze()?;
    // The snapshot names the incident folder directly when the service wrote one (issue #35: an
    // isolate-only response has no dump path to derive it from); older snapshots only carry
    // the dump path, so its parent is still the fallback.
    let dir = process
        .quarantine_dir
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| quarantine_dir_of(process.dump_path.as_deref()))?;
    read(&dir).ok()
}

/// Parses an `incident.json` document.
///
/// Unknown fields are ignored and missing ones default, so a document written by a newer or
/// older service still renders the parts it does have (KH-008's rule for IPC, applied to the
/// artifacts too). A schema version above [`SUPPORTED_SCHEMA`] is named explicitly rather
/// than misread.
pub fn parse(text: &str) -> Result<IncidentSummary, String> {
    let value = blackwall_core::robust::parse_json(text)
        .map_err(|problem| format!("incident.json: {}", problem.describe()))?;
    let document: Document =
        serde_json::from_value(value).map_err(|err| format!("incident.json: {err}"))?;
    if document.schema_version > SUPPORTED_SCHEMA {
        return Err(format!(
            "incident.json: schema {} is newer than {SUPPORTED_SCHEMA}",
            document.schema_version
        ));
    }

    Ok(IncidentSummary {
        pid: document.pid,
        image_path: document.image_path,
        score: document.score,
        severity: document.severity,
        sha256: document.sha256,
        command_line: document.command_line,
        detected_at_ms: document.detected_at_ms,
        frozen_at_ms: document.generated_at_ms,
        latency_ms: document.latency_ms,
        frozen: document.frozen,
        network_isolated: document
            .response_steps
            .iter()
            .any(|step| step.starts_with("isolate:") && step.ends_with(":ok")),
        suspended: document.suspended_pids.len(),
        signals: document
            .signals
            .iter()
            .map(|signal| SignalRow {
                code: signal.code.clone(),
                label: signal_label(&signal.code).to_string(),
                weight: signal.weight,
                occurrences: signal.occurrences,
            })
            .collect(),
        steps: {
            let mut steps: Vec<StepRow> = document
                .response_steps
                .iter()
                .map(|raw| describe_step(raw))
                .collect();
            // The allowlist reason is the *first* thing that happened (the bypass was refused
            // before anything was scored), so it leads the timeline rather than trailing it.
            if let Some(row) = document.allowlist.as_ref() {
                let allowlist = AllowlistRow {
                    status: row.status.clone(),
                    image_path: row.image_path.clone(),
                    expected: row.expected_sha256.clone(),
                    actual: row.actual_sha256.clone(),
                    note: row.note.clone(),
                    approved_at_ms: row.approved_at_ms,
                    approval_age_days: row.approval_age_days,
                    signature: row.signature.clone(),
                    version_folder: row.version_folder.clone(),
                    likely_update: row.likely_update,
                };
                steps.insert(
                    0,
                    StepRow {
                        raw: format!("allowlist:{}", allowlist.status),
                        label: allowlist.headline().to_string(),
                        value: allowlist.digests(),
                        ok: false,
                    },
                );
            }
            steps
        },
        dump: document.dump.map(|dump| DumpRow {
            path: dump.path,
            bytes: dump.bytes_written,
            regions: dump.regions,
            elapsed_ms: dump.elapsed_ms,
            full_dump: dump.full_dump,
        }),
        key_candidates: document.key_scan.as_ref().map(|scan| scan.candidate_count),
        why: document
            .score_breakdown
            .as_ref()
            .map(|breakdown| breakdown.note.trim().to_string())
            .filter(|note| !note.is_empty()),
        allowlist: document.allowlist.map(|section| AllowlistRow {
            status: section.status,
            image_path: section.image_path,
            expected: section.expected_sha256,
            actual: section.actual_sha256,
            note: section.note,
            approved_at_ms: section.approved_at_ms,
            approval_age_days: section.approval_age_days,
            signature: section.signature,
            version_folder: section.version_folder,
            likely_update: section.likely_update,
        }),
        key_scan_error: document
            .errors
            .iter()
            .find(|error| error.starts_with("key_scan"))
            .cloned(),
        quarantine_dir: document.quarantine_dir,
        errors: document.errors,
    })
}

/// Korean label of a scoring signal code.
///
/// Unknown codes keep their raw text: a new signal must still be visible in the timeline
/// rather than silently disappearing (the same rule as the scorer's own log lines).
pub fn signal_label(code: &str) -> &str {
    match code {
        "canary_modify" => "카나리 변조 시도",
        "watchdog_kill_attempt" => "워치독 종료 시도",
        "recovery_disable_cmd" => "복구 비활성화 명령",
        "threat_intel_or_yara_match" => "위협 인텔·YARA 매치",
        "c2_network_attempt" => "C2 연결 시도",
        "mass_modify_or_ext_change" => "대량 파일 변경",
        "entropy_spike" => "엔트로피 급증",
        other => other,
    }
}

/// Korean description of one `response_steps` entry (see `artifacts::describe_step`).
fn describe_step(raw: &str) -> StepRow {
    let mut parts = raw.splitn(4, ':');
    let kind = parts.next().unwrap_or_default();
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    let rest = parts.next().unwrap_or_default();

    let (label, value, ok) = match kind {
        "tree" => (
            "프로세스 트리 탐색 (NtQuerySystemInformation)".to_string(),
            first.to_string(),
            true,
        ),
        "suspend" => (
            "프로세스 트리 동결 (NtSuspendProcess)".to_string(),
            format!("PID {first}"),
            second == "ok",
        ),
        "isolate" => (
            "네트워크 차단 (WFP 아웃바운드)".to_string(),
            format!("PID {first}"),
            second == "ok",
        ),
        "dump" => (
            "메모리 덤프 (MiniDumpWriteDump)".to_string(),
            format!("{} · PID {first}", bytes_label(second.parse().unwrap_or(0))),
            true,
        ),
        "dump_skipped" => (
            "메모리 덤프 건너뜀".to_string(),
            format!("PID {first} · {second} {rest}").trim().to_string(),
            false,
        ),
        "failed" => (
            format!("실패: {first}"),
            format!("{second} {rest}").trim().to_string(),
            false,
        ),
        other => (other.to_string(), rest.to_string(), true),
    };

    StepRow {
        raw: raw.to_string(),
        label,
        value,
        ok,
    }
}

/// `1.4 MB` / `420 KB` style size for the UI.
pub fn bytes_label(bytes: u64) -> String {
    const KB: u64 = 1_024;
    const MB: u64 = KB * 1_024;
    const GB: u64 = MB * 1_024;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{} KB", bytes / KB)
    } else {
        format!("{bytes} B")
    }
}

// ---------------------------------------------------------------------------------------
// serde mirror of `blackwall_svc::artifacts::IncidentDocument` (schema 1)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Document {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    image_path: String,
    #[serde(default)]
    command_line: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    score: u32,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    signals: Vec<Signal>,
    #[serde(default)]
    detected_at_ms: u64,
    #[serde(default)]
    generated_at_ms: u64,
    #[serde(default)]
    frozen: bool,
    #[serde(default)]
    suspended_pids: Vec<u32>,
    #[serde(default)]
    latency_ms: u64,
    #[serde(default)]
    quarantine_dir: String,
    #[serde(default)]
    dump: Option<Dump>,
    #[serde(default)]
    key_scan: Option<KeyScan>,
    #[serde(default)]
    allowlist: Option<AllowlistDoc>,
    #[serde(default)]
    score_breakdown: Option<ScoreBreakdownDoc>,
    #[serde(default)]
    response_steps: Vec<String>,
    #[serde(default)]
    errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Signal {
    #[serde(default)]
    code: String,
    #[serde(default)]
    weight: u32,
    #[serde(default)]
    occurrences: u32,
}

#[derive(Debug, Deserialize)]
struct Dump {
    #[serde(default)]
    path: String,
    #[serde(default)]
    bytes_written: u64,
    #[serde(default)]
    regions: u32,
    #[serde(default)]
    elapsed_ms: u64,
    #[serde(default)]
    full_dump: bool,
}

#[derive(Debug, Deserialize)]
struct KeyScan {
    #[serde(default)]
    candidate_count: usize,
}

/// `score_breakdown` as far as the banner needs it: the service's own one-sentence answer to
/// "why was this frozen?" (hardening wave 8).
#[derive(Debug, Deserialize)]
struct ScoreBreakdownDoc {
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
struct AllowlistDoc {
    #[serde(default)]
    status: String,
    #[serde(default)]
    image_path: String,
    #[serde(default)]
    expected_sha256: String,
    #[serde(default)]
    actual_sha256: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    approved_at_ms: Option<u64>,
    #[serde(default)]
    approval_age_days: Option<u64>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    version_folder: Option<String>,
    #[serde(default)]
    likely_update: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::ipc::FrozenProcess;

    /// A trimmed `incident.json` as the service writes it (schema 1).
    const SAMPLE: &str = r#"{
        "schema_version": 1,
        "event_id": "evt-1",
        "pid": 14820,
        "group_id": 14820,
        "image_path": "C:\\BlackWallSandbox\\blackwall-sim.exe",
        "command_line": "blackwall-sim.exe --target-dir C:\\BlackWallSandbox",
        "sha256": "abc123",
        "score": 125,
        "severity": "critical",
        "signals": [
            {"code": "canary_modify", "weight": 100, "occurrences": 3, "first_seen_ms": 1},
            {"code": "unknown_future_signal", "weight": 25, "occurrences": 1, "first_seen_ms": 2}
        ],
        "detected_at_ms": 1765500000000,
        "generated_at_ms": 1765500000033,
        "frozen": true,
        "suspended_pids": [14820, 14821],
        "terminated": false,
        "latency_ms": 33,
        "quarantine_dir": "C:\\ProgramData\\BlackWall\\Quarantine\\inc_1765500000000_14820",
        "dump": {"path": "C:\\q\\fast_rw_dump.bin", "bytes_written": 1468006, "regions": 1200, "elapsed_ms": 9, "full_dump": false},
        "key_scan": {"path": "C:\\q\\key_candidates.json", "candidate_count": 1, "truncated": false},
        "response_steps": [
            "tree:[14820, 14821]",
            "suspend:14820:ok",
            "isolate:14820:ok",
            "dump:14820:1468006:C:\\q\\fast_rw_dump.bin"
        ],
        "errors": []
    }"#;

    #[test]
    fn a_score_breakdown_becomes_the_banners_reason() {
        // Hardening wave 8: the service writes why the score justified the freeze.
        let sample = SAMPLE.replacen(
            "\"errors\": []",
            "\"score_breakdown\": {\"total\": 125, \"decisive\": [\"canary_modify\"], \"note\": \"점수 125 (임계값 100) — 카나리(미끼 문서) 변조 +100×3; 결정적 신호: 카나리(미끼 문서) 변조 · 인증서 없음\"}, \"errors\": []",
            1,
        );
        let incident = parse(&sample).expect("parse");
        let why = incident.why_line().expect("a reason");
        assert!(why.starts_with("점수 125 (임계값 100)"), "{why}");
        assert!(why.contains("인증서 없음"), "{why}");
        // The signals still drive the detail line; the sentence is only the note.
        assert_eq!(incident.signals.len(), 2);
    }

    #[test]
    fn an_incident_without_a_breakdown_still_says_why() {
        let incident = parse(SAMPLE).expect("parse");
        let why = incident.why_line().expect("a fallback sentence");
        assert!(why.contains("동결 근거"), "{why}");
        assert!(why.contains("카나리 변조 시도"), "{why}");
        assert!(why.contains("125"), "{why}");
    }

    #[test]
    fn a_real_document_is_parsed_into_ui_facts() {
        let incident = parse(SAMPLE).expect("parse");
        assert_eq!(incident.pid, 14820);
        assert_eq!(incident.image_name(), "blackwall-sim.exe");
        assert_eq!(incident.score, 125);
        assert_eq!(incident.severity_label(), "치명적");
        assert!(incident.frozen);
        assert_eq!(incident.freeze_label(), "동결됨");
        assert_eq!(incident.suspended, 2);
        assert_eq!(incident.latency_ms, 33);
        assert_eq!(incident.frozen_at_ms, 1765500000033);

        assert_eq!(incident.signals.len(), 2);
        assert_eq!(incident.signals[0].label, "카나리 변조 시도");
        assert_eq!(
            incident.signals[1].label, "unknown_future_signal",
            "an unknown signal keeps its code instead of vanishing"
        );
        assert_eq!(
            incident.signal_summary(),
            "카나리 변조 시도 ×3 · unknown_future_signal"
        );

        let dump = incident.dump.as_ref().expect("dump");
        assert_eq!(dump.bytes, 1_468_006);
        assert_eq!(incident.dump_label(), "덤프 1.4 MB");
        assert_eq!(incident.key_label(), "추출 키 1건");
        assert!(incident.quarantine_dir.ends_with("inc_1765500000000_14820"));
    }

    #[test]
    fn response_steps_become_korean_timeline_rows() {
        let incident = parse(SAMPLE).expect("parse");
        let labels: Vec<&str> = incident
            .steps
            .iter()
            .map(|step| step.label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec![
                "프로세스 트리 탐색 (NtQuerySystemInformation)",
                "프로세스 트리 동결 (NtSuspendProcess)",
                "네트워크 차단 (WFP 아웃바운드)",
                "메모리 덤프 (MiniDumpWriteDump)",
            ]
        );
        assert!(incident.steps.iter().all(|step| step.ok));
        assert_eq!(incident.steps[1].value, "PID 14820");
        assert_eq!(incident.steps[3].value, "1.4 MB · PID 14820");
    }

    #[test]
    fn failed_steps_are_visible_and_not_silently_healthy() {
        let document = r#"{
            "schema_version": 1,
            "pid": 7,
            "response_steps": ["suspend:7:fail", "dump_skipped:7:too_large", "failed:isolate:access_denied"],
            "errors": ["key_scan: dump missing"]
        }"#;
        let incident = parse(document).expect("parse");
        assert!(!incident.steps[0].ok);
        assert_eq!(
            incident.steps[0].label,
            "프로세스 트리 동결 (NtSuspendProcess)"
        );
        assert!(!incident.steps[1].ok);
        assert!(incident.steps[1].label.contains("건너뜀"));
        assert!(!incident.steps[2].ok);
        assert!(incident.steps[2].label.contains("실패: isolate"));
        assert_eq!(incident.key_label(), "키 스캔 실패");
        assert_eq!(incident.dump_label(), "덤프 없음");
        assert_eq!(incident.freeze_label(), "부분 동결");
    }

    #[test]
    fn a_newer_schema_is_reported_instead_of_misread() {
        let error = parse(r#"{"schema_version": 2}"#).expect_err("newer schema");
        assert!(error.contains("newer than 1"), "{error}");
        assert!(parse("not json").is_err());
    }

    #[test]
    fn reading_a_missing_file_is_an_error_not_a_panic() {
        let dir = std::env::temp_dir().join("bw_tray_incident_missing");
        assert!(read(&dir).is_err());
    }

    #[test]
    fn an_incident_file_over_the_ceiling_is_refused_with_a_sentence() {
        // Hardening wave 18: the dashboard reads `incident.json` with a 4 MiB ceiling, so a
        // folder somebody filled with a huge file costs the banner and the timeline — not the
        // dashboard.
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_incident_huge_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(INCIDENT_FILE);
        let file = std::fs::File::create(&path).expect("create");
        // Sparse-ish: the reader refuses on metadata, so the bytes are never read. Writing
        // one byte past the ceiling is enough and keeps the test fast.
        file.set_len(blackwall_core::robust::MAX_ARTIFACT_BYTES + 1)
            .expect("len");
        drop(file);

        let error = read(&dir).expect_err("too large");
        assert!(error.contains("너무 큽니다"), "{error}");
        assert!(error.contains(&path.display().to_string()), "{error}");
        // The quarantine folder itself is untouched: this is a read refusal, not a repair.
        assert!(path.is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_incident_file_is_described_not_panicked_on() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_incident_damaged_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");

        // 0 bytes: the banner simply has nothing to show, with a reason.
        std::fs::write(dir.join(INCIDENT_FILE), b"").expect("write");
        let error = read(&dir).expect_err("empty");
        assert!(error.contains("empty"), "{error}");

        // Cut off halfway: the message says where, not just "invalid".
        std::fs::write(
            dir.join(INCIDENT_FILE),
            br#"{"schema_version":1,"pid":1482"#,
        )
        .expect("write");
        let error = read(&dir).expect_err("truncated");
        assert!(error.contains("invalid JSON"), "{error}");

        // A byte-order mark is a formatting detail, not damage: the incident reads.
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(SAMPLE.as_bytes());
        std::fs::write(dir.join(INCIDENT_FILE), bytes).expect("write");
        let incident = read(&dir).expect("BOM is tolerated");
        assert_eq!(incident.pid, 14820);
        assert!(read(&dir).expect("read").frozen);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reading_a_file_that_is_not_an_incident_is_an_error() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_incident_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(INCIDENT_FILE), "{\"schema_version\":1}").expect("write");
        let incident = read(&dir).expect("parse");
        assert_eq!(incident.pid, 0);
        assert!(incident.signals.is_empty());
        assert_eq!(incident.dump_label(), "덤프 없음");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_quarantine_folder_comes_from_the_dump_path() {
        let dir = quarantine_dir_of(Some(
            r"C:\ProgramData\BlackWall\Quarantine\inc_1_2\fast_rw_dump.bin",
        ))
        .expect("parent");
        assert_eq!(
            dir.to_string_lossy().replace('\\', "/"),
            "C:/ProgramData/BlackWall/Quarantine/inc_1_2"
        );
        assert_eq!(quarantine_dir_of(None), None);
    }

    #[test]
    fn the_state_lookup_only_uses_a_real_incident_file() {
        let mut state = TrayState::disconnected("test");
        assert_eq!(for_state(&state), None, "no snapshot, no incident");

        state.apply_status(blackwall_core::ipc::StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated: false,
            uptime_secs: 1,
            frozen_processes: vec![FrozenProcess {
                pid: 1,
                group_id: 1,
                image_path: "C:\\x\\a.exe".to_string(),
                score: 100,
                frozen_at_ms: 1,
                // A path that no incident file sits next to: the reader must say so.
                dump_path: Some("C:\\definitely\\not\\here\\fast_rw_dump.bin".to_string()),
                quarantine_dir: None,
                suspended: true,
            }],
            active_alerts: 1,
            watched_directories: Vec::new(),
            captured_at_ms: 1,
            frozen_truncated: 0,
        });
        assert_eq!(for_state(&state), None);
    }

    #[test]
    fn sizes_read_like_a_human_wrote_them() {
        assert_eq!(bytes_label(512), "512 B");
        assert_eq!(bytes_label(1_024), "1 KB");
        assert_eq!(bytes_label(430_080), "420 KB");
        assert_eq!(bytes_label(1_468_006), "1.4 MB");
        assert_eq!(bytes_label(3_221_225_472), "3.0 GB");
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: an allowlisted path that was frozen anyway says why
    // -----------------------------------------------------------------------------------

    /// `SAMPLE` plus the allowlist section the service writes on a digest mismatch.
    fn sample_with_allowlist(status: &str) -> String {
        SAMPLE.replace(
            "\"errors\": []",
            &format!(
                "\"allowlist\": {{\"status\": \"{status}\", \
                 \"image_path\": \"C:\\\\Apps\\\\agent.exe\", \
                 \"expected_sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", 
                 \"actual_sha256\": \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\", 
                 \"note\": \"서비스가 쓴 설명\"}}, \"errors\": []"
            ),
        )
    }

    #[test]
    fn an_allowlist_mismatch_is_parsed_and_leads_the_timeline() {
        let incident = parse(&sample_with_allowlist("hash_mismatch")).expect("parse");
        let row = incident.allowlist.as_ref().expect("allowlist row");
        assert!(row.is_hash_mismatch());
        assert_eq!(row.expected, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(row.actual, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(
            row.headline(),
            "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
        );
        assert!(row.digests().contains("aaaaaaaaaaaa…"), "{}", row.digests());
        assert!(row.digests().contains("bbbbbbbbbbbb…"), "{}", row.digests());

        // The reason is the first step: the bypass was refused before anything was scored.
        let first = incident.steps.first().expect("a step");
        assert_eq!(first.raw, "allowlist:hash_mismatch");
        assert_eq!(
            first.label,
            "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
        );
        assert!(!first.ok, "a mismatched allowlist is not a healthy step");
        assert!(
            incident
                .steps
                .iter()
                .any(|step| step.raw == "suspend:14820:ok"),
            "the real response steps are kept"
        );
    }

    #[test]
    fn an_incident_without_the_section_has_no_extra_step() {
        let incident = parse(SAMPLE).expect("parse");
        assert!(incident.allowlist.is_none());
        assert!(!incident
            .steps
            .iter()
            .any(|step| step.raw.starts_with("allowlist:")));
    }

    #[test]
    fn an_unknown_allowlist_reason_keeps_the_services_own_words() {
        let incident = parse(&sample_with_allowlist("future_reason")).expect("parse");
        let row = incident.allowlist.as_ref().expect("allowlist row");
        assert!(!row.is_hash_mismatch());
        assert_eq!(row.headline(), "서비스가 쓴 설명");
    }

    #[test]
    fn an_isolate_only_incident_is_not_called_partly_frozen() {
        // Issue #35: the incident of a suspend that failed on a protected attack root while
        // the WFP block landed on the detected process.
        let document = r#"{
            "schema_version": 1,
            "event_id": "1766330977416-22412",
            "pid": 22412,
            "group_id": 18196,
            "image_path": "D:\\Maple\\NxOverlay\\DwarfAxe.exe",
            "score": 100,
            "severity": "critical",
            "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1, "first_seen_ms": 1}],
            "detected_at_ms": 1766330977416,
            "generated_at_ms": 1766330977531,
            "frozen": false,
            "suspended_pids": [],
            "terminated": false,
            "latency_ms": 115,
            "quarantine_dir": "C:\\ProgramData\\BlackWall\\Quarantine\\1766330977416_22412",
            "response_steps": [
                "tree:[18196, 22412]",
                "suspend:18196:fail",
                "isolate:22412:ok",
                "dump_skipped:22412:process still running; §Suspend failed, not dumping live RAM"
            ],
            "errors": ["NtSuspendProcess failed: pid:18196: NTSTATUS 0xc0000022"]
        }"#;
        let incident = parse(document).expect("parse");
        assert!(!incident.frozen);
        assert!(incident.network_isolated);
        assert_eq!(incident.freeze_label(), "네트워크 차단");
        let why = incident.why_line().expect("a reason");
        assert!(why.starts_with("차단 근거"), "{why}");
        assert!(
            incident
                .steps
                .iter()
                .any(|step| step.raw == "isolate:22412:ok" && step.ok),
            "the block is a successful step"
        );
        assert!(
            incident
                .steps
                .iter()
                .any(|step| step.raw.starts_with("suspend:18196:fail") && !step.ok),
            "the failed suspend stays visible"
        );
        // An old incident without an isolate step keeps the old wording.
        let old = parse(&SAMPLE.replace("isolate:14820:ok", "isolate:14820:fail")).expect("parse");
        assert!(!old.network_isolated);
    }
}
