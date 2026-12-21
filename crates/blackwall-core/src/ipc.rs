//! Named-pipe IPC schemas shared by `blackwall-svc` and `blackwall-tray`.
//!
//! The wire format is UTF-8 JSON framed with a 4-byte little-endian length prefix.
//! Messages come in three kinds:
//!
//! * [`AlertEvent`] — service → tray, "this process tripped the scorer".
//! * [`StatusSnapshot`] — service → tray (on demand) or tray → service (read-only query).
//! * [`UserAction`] — tray → service, an explicit user decision: terminate,
//!   false-positive resume (+whitelist), host isolate, host unisolate.
//! * [`ActionResult`] — service → tray, whether that decision was accepted and executed
//!   (added in protocol version 2 so a headless client, and the CI smoke script, can
//!   tell a *refused* action apart from an executed one).
//!
//! The tray is only allowed to *read* status with a normal user token; every
//! [`UserAction`] that unfreezes or permanently whitelists must be re-verified by the
//! service through the caller's administrator token (TDD 3.4, PICKLE_BRIEF 4.3).

use serde::{Deserialize, Serialize};

use crate::scorer::{Severity, Signal};

/// Name of the service pipe (`\\.\pipe\BlackWallIPC`).
pub const PIPE_NAME: &str = r"\\.\pipe\BlackWallIPC";
/// Name of the **control** pipe (`\\.\pipe\BlackWallIPCControl`), hardening wave 16.
///
/// Same framing, same requests, same dispatcher as [`PIPE_NAME`] — a second name whose
/// instance pool no flood can share. An unelevated process can connect to the documented pipe
/// as often as it likes (the DACL allows the interactive user, because the tray itself is not
/// elevated). With one pool, a client that reconnects in a tight loop takes the instance the
/// tray would have used, and *no* server-side budget wins that race: the kernel hands a freed
/// instance to whoever calls `CreateFileW` first. Two pools that do not compete is the answer
/// that does not depend on winning a race.
///
/// The tray and the headless CLI try this lane first and fall back to [`PIPE_NAME`], so a
/// service build without the lane, or a non-Windows host, still answers.
pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\BlackWallIPCControl";
/// The order a client connects in: the reserved control lane first, the shared lane second.
///
/// Both names answer the same requests, so the order is a *priority* statement, not a protocol
/// difference. It lives here, next to the names, so a client and a test agree on it.
pub const CONNECT_ORDER: [&str; 2] = [CONTROL_PIPE_NAME, PIPE_NAME];
/// IPC schema version carried in [`StatusSnapshot`].
///
/// * `1` — alert / status / user action (Milestone 2).
/// * `2` — adds [`IpcMessage::ActionResult`] so the tray learns the outcome of a user
///   decision (Milestone 3).
///
/// The tray and the service are shipped together, but a mismatch is harmless in one
/// direction: a version-1 service never answers with `action_result`, and the tray then
/// falls back to re-reading the status snapshot.
pub const PROTOCOL_VERSION: u16 = 2;
/// Bytes of length prefix in front of every JSON frame.
pub const FRAME_HEADER_LEN: usize = 4;
/// Largest frame the reader will accept (1 MiB) — protection against a hostile writer.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Envelope tag for [`IpcMessage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcMessage {
    /// Service → tray detection alert.
    Alert(AlertEvent),
    /// Service → tray status reply.
    Status(StatusSnapshot),
    /// Tray → service user decision.
    UserAction(UserAction),
    /// Service → tray outcome of a [`UserAction`].
    ActionResult(ActionResult),
}

impl IpcMessage {
    /// Serializes to compact JSON (without the frame header).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Parses JSON produced by [`IpcMessage::to_json`].
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes and prepends the 4-byte little-endian length prefix.
    pub fn to_frame(&self) -> Result<Vec<u8>, IpcError> {
        let body = serde_json::to_vec(self).map_err(IpcError::Json)?;
        if body.len() > MAX_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                size: body.len(),
                limit: MAX_FRAME_BYTES,
            });
        }
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Reads one frame from the start of `buffer`.
    ///
    /// Returns `Ok(None)` when the buffer holds only part of a frame (keep reading),
    /// and the message plus the number of consumed bytes otherwise.
    pub fn from_frame(buffer: &[u8]) -> Result<Option<(Self, usize)>, IpcError> {
        if buffer.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let mut len_bytes = [0u8; FRAME_HEADER_LEN];
        len_bytes.copy_from_slice(&buffer[..FRAME_HEADER_LEN]);
        let body_len = u32::from_le_bytes(len_bytes) as usize;
        if body_len > MAX_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                size: body_len,
                limit: MAX_FRAME_BYTES,
            });
        }
        if buffer.len() < FRAME_HEADER_LEN + body_len {
            return Ok(None);
        }
        let body = &buffer[FRAME_HEADER_LEN..FRAME_HEADER_LEN + body_len];
        let message = serde_json::from_slice(body).map_err(IpcError::Json)?;
        Ok(Some((message, FRAME_HEADER_LEN + body_len)))
    }
}

/// Error raised while framing or parsing IPC messages.
#[derive(Debug)]
pub enum IpcError {
    /// Body was not valid JSON for the schema.
    Json(serde_json::Error),
    /// Frame exceeded [`MAX_FRAME_BYTES`].
    FrameTooLarge {
        /// Declared or produced body length.
        size: usize,
        /// Allowed maximum.
        limit: usize,
    },
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcError::Json(err) => write!(f, "invalid IPC JSON: {err}"),
            IpcError::FrameTooLarge { size, limit } => {
                write!(f, "IPC frame of {size} bytes exceeds limit {limit}")
            }
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IpcError::Json(err) => Some(err),
            IpcError::FrameTooLarge { .. } => None,
        }
    }
}

/// Incremental frame reader for one stream of bytes (`\\.\pipe\BlackWallIPC`).
///
/// The service and the tray both read frames from a **byte-mode** pipe, which makes no
/// promise that a write arrives as one read: a frame can be split across several reads, and
/// two frames can arrive together. [`IpcMessage::from_frame`] answers "is the buffer a whole
/// frame yet?", but a reader that simply grows a `Vec` for every read still has two ways to
/// hurt itself, and both were real gaps before hardening wave 13:
///
/// 1. **A forged length prefix.** The 4 header bytes are attacker-controlled on the server
///    side (any interactive user may connect). Buffering "until the frame is complete" then
///    means trusting that number: a client that declares 4 GiB pins memory until the reader
///    gives up. This reader reads the header first and refuses the frame *before* a byte of
///    body is buffered.
/// 2. **Unbounded growth.** Even a legal 1 MiB frame plus 4 KiB reads overshoots; the buffer
///    is capped at exactly `FRAME_HEADER_LEN + MAX_FRAME_BYTES` and nothing past the declared
///    body is kept (one connection carries exactly one request).
///
/// The state machine itself is platform independent, so the partial / oversized / malformed
/// cases are unit tested on Linux and the Windows pipe loop only has to feed it.
#[derive(Debug, Default)]
pub struct FrameReader {
    buffer: Vec<u8>,
}

impl FrameReader {
    /// An empty reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes buffered so far (a whole frame once [`Self::try_decode`] succeeds).
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Body length declared by the header, once the four header bytes are in.
    pub fn declared_body_len(&self) -> Option<usize> {
        if self.buffer.len() < FRAME_HEADER_LEN {
            return None;
        }
        let mut header = [0u8; FRAME_HEADER_LEN];
        header.copy_from_slice(&self.buffer[..FRAME_HEADER_LEN]);
        Some(u32::from_le_bytes(header) as usize)
    }

    /// Appends bytes from a read, keeping only what the declared frame needs.
    ///
    /// Returns [`IpcError::FrameTooLarge`] as soon as the header declares more than
    /// [`MAX_FRAME_BYTES`], so the caller can reject the connection instead of reading a
    /// body it will never accept. Extra bytes past the declared body are discarded: the
    /// protocol is one request per connection, and keeping them would let a client make the
    /// reader hold arbitrary data.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), IpcError> {
        if self.buffer.len() < FRAME_HEADER_LEN {
            let take = (FRAME_HEADER_LEN - self.buffer.len()).min(chunk.len());
            self.buffer.extend_from_slice(&chunk[..take]);
            if self.buffer.len() >= FRAME_HEADER_LEN {
                if let Some(declared) = self.declared_body_len() {
                    if declared > MAX_FRAME_BYTES {
                        return Err(IpcError::FrameTooLarge {
                            size: declared,
                            limit: MAX_FRAME_BYTES,
                        });
                    }
                }
            }
            if take == chunk.len() {
                return Ok(());
            }
            return self.push(&chunk[take..]);
        }

        let declared = self.declared_body_len().unwrap_or(0);
        let needed = FRAME_HEADER_LEN + declared;
        let room = needed.saturating_sub(self.buffer.len());
        let take = room.min(chunk.len());
        self.buffer.extend_from_slice(&chunk[..take]);
        Ok(())
    }

    /// Returns the message once the buffer holds a whole frame, consuming it.
    ///
    /// `Ok(None)` means "read more"; a complete frame whose body is not valid JSON is
    /// [`IpcError::Json`] (the caller answers it and drops the connection).
    pub fn try_decode(&mut self) -> Result<Option<IpcMessage>, IpcError> {
        match IpcMessage::from_frame(&self.buffer)? {
            Some((message, consumed)) => {
                self.buffer.drain(..consumed);
                Ok(Some(message))
            }
            None => Ok(None),
        }
    }

    /// How many more bytes the declared frame still needs (0 when it is complete).
    ///
    /// The read loop uses it to ask for exactly the rest of the frame instead of a fixed
    /// 64 KiB, so a legitimate message is one read and a forged header is one rejection.
    pub fn missing(&self) -> usize {
        let declared = match self.declared_body_len() {
            Some(declared) => declared.min(MAX_FRAME_BYTES),
            None => 0,
        };
        (FRAME_HEADER_LEN + declared).saturating_sub(self.buffer.len())
    }
}

/// One signal recorded in an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalHit {
    /// Stable code, see [`Signal::code`].
    pub code: String,
    /// Weight of one occurrence.
    pub weight: u32,
    /// Occurrences inside the window.
    pub occurrences: u32,
    /// When it first fired, Unix epoch milliseconds.
    pub first_seen_ms: u64,
}

impl SignalHit {
    /// Builds a hit from a signal and occurrence data.
    pub fn new(signal: Signal, occurrences: u32, first_seen_ms: u64) -> Self {
        Self {
            code: signal.code().to_string(),
            weight: signal.weight(),
            occurrences,
            first_seen_ms,
        }
    }

    /// Maps the code back to a [`Signal`], if it is known.
    pub fn signal(&self) -> Option<Signal> {
        Signal::from_code(&self.code)
    }
}

/// Detection alert pushed from the service to the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Unique alert id (service-generated, e.g. `<epoch_ms>-<pid>`).
    pub event_id: String,
    /// Process that tripped the threshold.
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
    /// Score at detection time.
    pub score: u32,
    /// Severity for that score.
    pub severity: Severity,
    /// Signals that contributed.
    pub signals: Vec<SignalHit>,
    /// Detection time, Unix epoch milliseconds.
    pub detected_at_ms: u64,
    /// Quarantine directory holding the dump, once written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_dir: Option<String>,
    /// Whether the process tree is currently suspended.
    pub frozen: bool,
}

/// One frozen process as shown in the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenProcess {
    /// Process ID.
    pub pid: u32,
    /// Group ID.
    pub group_id: u64,
    /// Executable path.
    pub image_path: String,
    /// Score at freeze time.
    pub score: u32,
    /// Freeze time, Unix epoch milliseconds.
    pub frozen_at_ms: u64,
    /// Dump file, when written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dump_path: Option<String>,
    /// Quarantine folder holding this incident's `incident.json`, when one was written.
    ///
    /// Issue #35: when the suspend failed and only the WFP block landed there is no dump
    /// path to derive the folder from, and the dashboard still needs the incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_dir: Option<String>,
    /// `false` when the process could **not** be suspended (`NtSuspendProcess` failed) and the
    /// WFP network block is the only containment (issue #35). Defaults to `true` so a snapshot
    /// written before this field existed keeps meaning "frozen".
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub suspended: bool,
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// Reply to a status request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// IPC schema version, defaults to [`PROTOCOL_VERSION`] when omitted.
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    /// Service build version.
    pub service_version: String,
    /// Protection enabled.
    pub protected: bool,
    /// Host-wide isolation active.
    pub host_isolated: bool,
    /// Service uptime in seconds.
    pub uptime_secs: u64,
    /// Processes currently suspended.
    pub frozen_processes: Vec<FrozenProcess>,
    /// Alerts that have not been acknowledged.
    pub active_alerts: u32,
    /// Directories currently watched.
    pub watched_directories: Vec<String>,
    /// Capture time, Unix epoch milliseconds.
    pub captured_at_ms: u64,
    /// Frozen processes this reply could **not** carry, because the whole list did not fit in
    /// one frame (hardening wave 18).
    ///
    /// Zero (and then omitted from the JSON) in every normal case. It exists because the
    /// alternative the service used to take — failing the snapshot and answering a fallback
    /// that said `protected: false` — turned "the list was too long" into "nothing is
    /// protected", which is the one lie a defence tool must never tell. A user who sees a
    /// number here knows the list is partial; an older tray ignores the field.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub frozen_truncated: u32,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Longest image/dump path a status reply carries, in characters (hardening wave 18).
///
/// A Windows path can be ~32k UTF-16 units. `MAX_FROZEN_RECORDS` (512) of those would be
/// three orders of magnitude over the frame budget, and a path that long is already a
/// diagnosis in itself. 512 characters keeps the drive, the folders and the file name — what
/// the user needs to recognise the program — and bounds the list at ~2 MiB before the trim.
pub const STATUS_PATH_CHARS: usize = 512;

/// How many watched directories a trimmed reply keeps.
pub const STATUS_WATCHED_DIRS: usize = 8;

/// Serialises a status snapshot into a frame that **fits**, keeping the truth.
///
/// Returns the frame and how many frozen entries it had to leave out. The order of the
/// concessions is deliberate: detail first, then records, then directories — and never
/// `protected`, `host_isolated` or `uptime_secs`, because those are the answers the tray turns
/// into the shield. A reply that says "you are not protected" while protection runs is worse
/// than a reply that shows four frozen processes out of twelve.
///
/// `Err` only when even the emptiest possible snapshot will not fit, which cannot happen with
/// `MAX_FRAME_BYTES` = 1 MiB and three short strings; the caller answers its own minimal frame
/// then, and the service logs that it did.
pub fn fit_status_frame(snapshot: &StatusSnapshot) -> Result<(Vec<u8>, u32), IpcError> {
    // 1. The whole answer, when it fits (the normal case: three kilobytes).
    if let Ok(frame) = IpcMessage::Status(snapshot.clone()).to_frame() {
        return Ok((frame, 0));
    }

    // 2. Shorter paths, same records: this alone covers a mass freeze whose image paths are
    //    absurdly long.
    let mut trimmed = snapshot.clone();
    for process in &mut trimmed.frozen_processes {
        process.image_path = truncate_chars(&process.image_path, STATUS_PATH_CHARS);
        if let Some(dump) = &process.dump_path {
            process.dump_path = Some(truncate_chars(dump, STATUS_PATH_CHARS));
        }
        if let Some(dir) = &process.quarantine_dir {
            process.quarantine_dir = Some(truncate_chars(dir, STATUS_PATH_CHARS));
        }
    }
    if let Ok(frame) = IpcMessage::Status(trimmed.clone()).to_frame() {
        return Ok((frame, 0));
    }

    // 3. Fewer records, newest kept (the ones a user acts on), the rest counted.
    let total = trimmed.frozen_processes.len();
    let mut keep = total / 2;
    while keep > 0 {
        let mut fewer = trimmed.clone();
        fewer.frozen_processes = fewer.frozen_processes.split_off(total - keep);
        fewer.frozen_truncated = (total - keep) as u32;
        if let Ok(frame) = IpcMessage::Status(fewer).to_frame() {
            return Ok((frame, (total - keep) as u32));
        }
        keep /= 2;
    }

    // 4. No records, and only the first watched directories: the shield, the counts and the
    //    isolation state survive, which is what the tray needs to tell the truth.
    let mut empty = trimmed.clone();
    empty.frozen_truncated = total as u32;
    empty.frozen_processes.clear();
    empty.watched_directories.truncate(STATUS_WATCHED_DIRS);
    match IpcMessage::Status(empty).to_frame() {
        Ok(frame) => Ok((frame, total as u32)),
        Err(err) => Err(err),
    }
}

/// `value` cut to at most `max` characters, with an ellipsis marking the cut.
fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn default_protocol_version() -> u16 {
    PROTOCOL_VERSION
}

/// Outcome of one [`UserAction`], answered by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    /// Action name, see [`UserAction::name`].
    pub action: String,
    /// Target process, when the action had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// `true` when the service executed the decision.
    pub accepted: bool,
    /// Human-readable detail: `resume:<pid>:ok`, `elevation_required`, an OS error, ...
    pub detail: String,
    /// Completion time, Unix epoch milliseconds.
    pub completed_at_ms: u64,
}

impl ActionResult {
    /// Builds a result for `action`.
    pub fn new(
        action: &UserAction,
        pid: Option<u32>,
        accepted: bool,
        detail: impl Into<String>,
        completed_at_ms: u64,
    ) -> Self {
        Self {
            action: action.name().to_string(),
            pid,
            accepted,
            detail: detail.into(),
            completed_at_ms,
        }
    }
}

/// An explicit decision made by the user in the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UserAction {
    /// Terminate the frozen process (never done automatically).
    Terminate {
        /// Target PID.
        pid: u32,
        /// Optionally the whole tree.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<u64>,
    },
    /// "False positive: resume" — resume, lift the WFP block and whitelist.
    FalsePositiveResume {
        /// Target PID.
        pid: u32,
        /// Persist the binary on the whitelist.
        add_to_whitelist: bool,
        /// Audited reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// Host-wide emergency isolation.
    HostIsolate {
        /// Why the isolation was requested.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Lift host-wide isolation.
    HostUnisolate,
}

impl UserAction {
    /// Stable wire name, used by [`ActionResult`] and by the service log.
    pub const fn name(&self) -> &'static str {
        match self {
            UserAction::Terminate { .. } => "terminate",
            UserAction::FalsePositiveResume { .. } => "false_positive_resume",
            UserAction::HostIsolate { .. } => "host_isolate",
            UserAction::HostUnisolate => "host_unisolate",
        }
    }

    /// Target process, when the action applies to one.
    pub const fn target_pid(&self) -> Option<u32> {
        match self {
            UserAction::Terminate { pid, .. } | UserAction::FalsePositiveResume { pid, .. } => {
                Some(*pid)
            }
            UserAction::HostIsolate { .. } | UserAction::HostUnisolate => None,
        }
    }

    /// `true` when executing the action changes host state rather than one process.
    pub const fn is_host_action(&self) -> bool {
        matches!(
            self,
            UserAction::HostIsolate { .. } | UserAction::HostUnisolate
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert() -> AlertEvent {
        AlertEvent {
            event_id: "1765000000000-4242".to_string(),
            pid: 4242,
            group_id: 4242,
            image_path: r"C:\Users\test\AppData\Local\Temp\sim.exe".to_string(),
            command_line: Some("sim.exe --target-dir C:\\BlackWallSandbox".to_string()),
            sha256: Some("00ff".repeat(16)),
            score: 145,
            severity: Severity::Critical,
            signals: vec![
                SignalHit::new(Signal::CanaryModify, 1, 1_700_000_000_000),
                SignalHit::new(Signal::EntropySpike, 1, 1_700_000_000_500),
            ],
            detected_at_ms: 1_700_000_001_000,
            quarantine_dir: Some(
                r"C:\ProgramData\BlackWall\Quarantine\20261211_140000_4242".into(),
            ),
            frozen: true,
        }
    }

    fn sample_status() -> StatusSnapshot {
        StatusSnapshot {
            protocol_version: PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated: false,
            uptime_secs: 3_600,
            frozen_processes: vec![FrozenProcess {
                pid: 4242,
                group_id: 4242,
                image_path: r"C:\Temp\sim.exe".to_string(),
                score: 145,
                frozen_at_ms: 1_700_000_000_900,
                dump_path: Some(r"C:\ProgramData\BlackWall\Quarantine\run\fast_rw_dump.bin".into()),
                quarantine_dir: Some(r"C:\ProgramData\BlackWall\Quarantine\run".into()),
                suspended: true,
            }],
            active_alerts: 1,
            watched_directories: vec![r"C:\Users\test\Documents".to_string()],
            captured_at_ms: 1_700_000_002_000,
            frozen_truncated: 0,
        }
    }

    #[test]
    fn alert_round_trips_through_json() {
        let alert = sample_alert();
        let message = IpcMessage::Alert(alert.clone());
        let json = message.to_json().expect("serialize");

        assert!(
            json.contains(r#""type":"alert""#),
            "unexpected envelope: {json}"
        );
        assert!(json.contains(r#""severity":"critical""#));

        let parsed = IpcMessage::from_json(&json).expect("deserialize");
        assert_eq!(parsed, message);
        if let IpcMessage::Alert(parsed_alert) = parsed {
            assert_eq!(parsed_alert.signals[0].signal(), Some(Signal::CanaryModify));
        } else {
            panic!("wrong variant");
        }
    }

    /// A frozen record whose image path is `path_len` characters long.
    fn big_frozen(pid: u32, path_len: usize) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!("C:\\{}\\sim.exe", "x".repeat(path_len)),
            score: 100,
            frozen_at_ms: 1,
            dump_path: None,
            quarantine_dir: None,
            suspended: true,
        }
    }

    #[test]
    fn an_oversized_status_reply_keeps_the_shield_and_shortens_paths_first() {
        // 512 records with 30k-character paths: ~15 MiB as JSON, far over the 1 MiB frame.
        // The first concession is the path, so every record survives.
        let mut snapshot = sample_status();
        snapshot.frozen_processes.clear();
        for pid in 0..512 {
            snapshot.frozen_processes.push(big_frozen(pid, 30_000));
        }
        assert!(
            IpcMessage::Status(snapshot.clone()).to_frame().is_err(),
            "the fixture has to be over the budget, or the trim is never exercised"
        );

        let (frame, dropped) = fit_status_frame(&snapshot).expect("a fitted frame");
        assert_eq!(dropped, 0, "only the paths had to go");
        assert!(frame.len() <= FRAME_HEADER_LEN + MAX_FRAME_BYTES);
        let (message, consumed) = IpcMessage::from_frame(&frame)
            .expect("a decodable frame")
            .expect("a whole frame");
        assert_eq!(consumed, frame.len());
        match message {
            IpcMessage::Status(trimmed) => {
                assert!(trimmed.protected, "protection is a fact, not a size");
                assert_eq!(trimmed.frozen_processes.len(), 512);
                assert_eq!(trimmed.frozen_truncated, 0);
                let longest = trimmed
                    .frozen_processes
                    .iter()
                    .map(|process| process.image_path.chars().count())
                    .max()
                    .expect("records");
                assert_eq!(longest, STATUS_PATH_CHARS, "paths are cut, not dropped");
                assert!(
                    trimmed.frozen_processes[0].image_path.ends_with('…'),
                    "a cut path says it was cut"
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn a_status_reply_that_still_does_not_fit_drops_the_oldest_records_and_counts_them() {
        // 5,000 records with already-short paths: no shortening can save this one, so the
        // oldest go and the reply says how many. `protected` survives either way.
        let mut snapshot = sample_status();
        snapshot.frozen_processes.clear();
        for pid in 0..5_000 {
            snapshot.frozen_processes.push(big_frozen(pid, 200));
        }
        let (frame, dropped) = fit_status_frame(&snapshot).expect("a fitted frame");
        assert!(dropped > 0, "records had to go: dropped={dropped}");
        assert!(frame.len() <= FRAME_HEADER_LEN + MAX_FRAME_BYTES);
        let (message, _) = IpcMessage::from_frame(&frame)
            .expect("a decodable frame")
            .expect("a whole frame");
        match message {
            IpcMessage::Status(trimmed) => {
                assert!(trimmed.protected);
                assert!(trimmed.host_isolated == snapshot.host_isolated);
                assert_eq!(trimmed.uptime_secs, snapshot.uptime_secs);
                assert_eq!(trimmed.frozen_truncated, dropped);
                assert_eq!(
                    trimmed.frozen_processes.len() + dropped as usize,
                    5_000,
                    "every record is either carried or counted"
                );
                // The newest records are the ones a user acts on.
                assert_eq!(trimmed.frozen_processes.last().expect("kept").pid, 4_999);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn a_normal_status_reply_is_not_touched_and_says_nothing_about_truncation() {
        let snapshot = sample_status();
        let (frame, dropped) = fit_status_frame(&snapshot).expect("a frame");
        assert_eq!(dropped, 0);
        assert_eq!(
            frame,
            IpcMessage::Status(snapshot.clone())
                .to_frame()
                .expect("full")
        );
        let json = serde_json::to_string(&snapshot).expect("json");
        assert!(
            !json.contains("frozen_truncated"),
            "a zero is omitted, so an old reader sees the document it always saw: {json}"
        );
    }

    #[test]
    fn a_truncation_count_survives_a_round_trip_and_is_ignored_by_an_old_reader() {
        let mut snapshot = sample_status();
        snapshot.frozen_truncated = 7;
        let json = serde_json::to_string(&snapshot).expect("json");
        assert!(json.contains("\"frozen_truncated\":7"), "{json}");
        let back: StatusSnapshot = serde_json::from_str(&json).expect("parse");
        assert_eq!(back.frozen_truncated, 7);

        // A document from before wave 18 has no such field: it reads as zero, not an error.
        let old = json.replace(",\"frozen_truncated\":7", "");
        let old: StatusSnapshot = serde_json::from_str(&old).expect("parse old");
        assert_eq!(old.frozen_truncated, 0);
    }

    #[test]
    fn status_round_trips_and_keeps_protocol_version() {
        let status = sample_status();
        let json = IpcMessage::Status(status.clone())
            .to_json()
            .expect("serialize");
        let parsed = IpcMessage::from_json(&json).expect("deserialize");
        assert_eq!(parsed, IpcMessage::Status(status));
    }

    #[test]
    fn missing_protocol_version_defaults_to_current() {
        let json = r#"{"type":"status","payload":{"service_version":"0.1.0","protected":true,"host_isolated":false,"uptime_secs":1,"frozen_processes":[],"active_alerts":0,"watched_directories":[],"captured_at_ms":0}}"#;
        let parsed = IpcMessage::from_json(json).expect("deserialize");
        match parsed {
            IpcMessage::Status(status) => assert_eq!(status.protocol_version, PROTOCOL_VERSION),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn every_user_action_round_trips_with_expected_tag() {
        let actions = vec![
            (
                UserAction::Terminate {
                    pid: 42,
                    group_id: Some(42),
                },
                r#""action":"terminate""#,
            ),
            (
                UserAction::FalsePositiveResume {
                    pid: 42,
                    add_to_whitelist: true,
                    note: Some("signed backup agent".to_string()),
                },
                r#""action":"false_positive_resume""#,
            ),
            (
                UserAction::HostIsolate {
                    reason: Some("two hosts encrypting".to_string()),
                },
                r#""action":"host_isolate""#,
            ),
            (UserAction::HostUnisolate, r#""action":"host_unisolate""#),
        ];

        for (action, expected_tag) in actions {
            let message = IpcMessage::UserAction(action.clone());
            let json = message.to_json().expect("serialize");
            assert!(json.contains(expected_tag), "{json} missing {expected_tag}");
            assert_eq!(IpcMessage::from_json(&json).expect("deserialize"), message);
        }
    }

    #[test]
    fn host_unisolate_has_no_optional_fields() {
        let json = IpcMessage::UserAction(UserAction::HostUnisolate)
            .to_json()
            .expect("serialize");
        assert_eq!(
            json,
            r#"{"type":"user_action","payload":{"action":"host_unisolate"}}"#
        );
    }

    #[test]
    fn unknown_action_is_rejected() {
        let json = r#"{"type":"user_action","payload":{"action":"encrypt_everything"}}"#;
        assert!(IpcMessage::from_json(json).is_err());
    }

    #[test]
    fn omitted_optional_alert_fields_are_not_serialized() {
        let mut alert = sample_alert();
        alert.command_line = None;
        alert.sha256 = None;
        alert.quarantine_dir = None;
        let json = IpcMessage::Alert(alert.clone())
            .to_json()
            .expect("serialize");
        assert!(!json.contains("command_line"), "{json}");
        assert!(!json.contains("sha256"), "{json}");
        assert!(!json.contains("quarantine_dir"), "{json}");
        assert_eq!(
            IpcMessage::from_json(&json).expect("deserialize"),
            IpcMessage::Alert(alert)
        );
    }

    #[test]
    fn frames_round_trip_and_report_consumed_bytes() {
        let message = IpcMessage::Alert(sample_alert());
        let frame = message.to_frame().expect("frame");
        assert_eq!(&frame[..4], &((frame.len() - 4) as u32).to_le_bytes()[..]);

        let (parsed, consumed) = IpcMessage::from_frame(&frame)
            .expect("parse frame")
            .expect("complete frame");
        assert_eq!(parsed, message);
        assert_eq!(consumed, frame.len());

        let mut two = frame.clone();
        two.extend_from_slice(&frame);
        let (_, first_len) = IpcMessage::from_frame(&two).expect("first").expect("first");
        assert_eq!(first_len, frame.len());
    }

    #[test]
    fn partial_frame_returns_none() {
        let frame = IpcMessage::Status(sample_status())
            .to_frame()
            .expect("frame");
        assert_eq!(
            IpcMessage::from_frame(&frame[..2]).expect("partial header"),
            None
        );
        assert_eq!(
            IpcMessage::from_frame(&frame[..frame.len() - 1]).expect("partial body"),
            None
        );
    }

    #[test]
    fn oversized_and_malformed_frames_are_rejected() {
        let mut huge = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec();
        huge.extend_from_slice(&[0u8; 8]);
        assert!(matches!(
            IpcMessage::from_frame(&huge),
            Err(IpcError::FrameTooLarge { .. })
        ));

        let body = b"{\"type\":\"user_action\"}";
        let mut malformed = (body.len() as u32).to_le_bytes().to_vec();
        malformed.extend_from_slice(body);
        assert!(matches!(
            IpcMessage::from_frame(&malformed),
            Err(IpcError::Json(_))
        ));
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 13: a byte-mode pipe can split, pad, forge or truncate a frame
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_reader_assembles_a_frame_that_arrives_one_byte_at_a_time() {
        let message = IpcMessage::Status(sample_status());
        let frame = message.to_frame().expect("frame");
        let mut reader = FrameReader::new();
        for byte in &frame {
            assert!(reader.try_decode().expect("decode").is_none());
            reader.push(std::slice::from_ref(byte)).expect("push");
        }
        assert_eq!(reader.try_decode().expect("decode"), Some(message));
        assert_eq!(reader.buffered(), 0, "the frame is consumed");
    }

    #[test]
    fn the_reader_survives_a_header_split_across_two_reads() {
        let message = IpcMessage::UserAction(UserAction::HostUnisolate);
        let frame = message.to_frame().expect("frame");
        let mut reader = FrameReader::new();

        reader.push(&frame[..2]).expect("two header bytes");
        assert_eq!(
            reader.declared_body_len(),
            None,
            "a partial header declares nothing"
        );
        reader.push(&frame[2..]).expect("the rest");
        assert_eq!(
            reader.declared_body_len(),
            Some(frame.len() - FRAME_HEADER_LEN)
        );
        assert_eq!(reader.try_decode().expect("decode"), Some(message));
    }

    #[test]
    fn a_forged_length_prefix_is_refused_before_any_body_is_buffered() {
        let mut reader = FrameReader::new();
        let forged = 0xFFFF_FFFFu32.to_le_bytes();
        let error = reader.push(&forged).expect_err("must reject the header");
        assert!(matches!(
            error,
            IpcError::FrameTooLarge { size, limit }
                if size == 0xFFFF_FFFFusize && limit == MAX_FRAME_BYTES
        ));
        assert_eq!(
            reader.buffered(),
            FRAME_HEADER_LEN,
            "only the four header bytes were kept"
        );

        // One byte over the limit is refused the same way, and nothing is allocated for it.
        let mut reader = FrameReader::new();
        let over = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes();
        assert!(matches!(
            reader.push(&over),
            Err(IpcError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn a_large_but_legal_frame_is_buffered_exactly_and_no_more() {
        let body = format!(
            r#"{{"type":"status","payload":{{"protocol_version":2,"service_version":"{}","protected":false,"host_isolated":false,"uptime_secs":0,"frozen_processes":[],"active_alerts":0,"watched_directories":[],"captured_at_ms":0}}}}"#,
            "v".repeat(MAX_FRAME_BYTES - 400)
        );
        let message = IpcMessage::from_json(&body).expect("a legal frame just under the cap");
        let frame = message.to_frame().expect("frame");
        let mut reader = FrameReader::new();

        // Two reads: the header plus one byte, then a read that overshoots the frame.
        reader.push(&frame[..FRAME_HEADER_LEN + 1]).expect("push");
        let mut padded = frame[FRAME_HEADER_LEN + 1..].to_vec();
        padded.extend_from_slice(&[0xAA; 4096]);
        reader.push(&padded).expect("push");
        assert_eq!(
            reader.buffered(),
            frame.len(),
            "bytes past the declared body are discarded, not memorised"
        );
        assert_eq!(reader.missing(), 0);
        assert_eq!(reader.try_decode().expect("decode"), Some(message));
    }

    #[test]
    fn a_complete_frame_with_broken_json_is_an_error_not_a_hang() {
        let body = b"{not json at all}";
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        let mut reader = FrameReader::new();
        reader.push(&frame).expect("push");
        assert!(matches!(reader.try_decode(), Err(IpcError::Json(_))));
    }

    #[test]
    fn an_empty_read_changes_nothing() {
        let mut reader = FrameReader::new();
        reader.push(&[]).expect("no bytes");
        assert_eq!(reader.buffered(), 0);
        assert_eq!(reader.missing(), FRAME_HEADER_LEN);
        assert_eq!(reader.try_decode().expect("nothing to decode"), None);
    }

    #[test]
    fn pipe_name_matches_design() {
        assert_eq!(PIPE_NAME, r"\\.\pipe\BlackWallIPC");
        assert_eq!(PROTOCOL_VERSION, 2);
    }

    #[test]
    fn the_connect_order_puts_the_reserved_lane_first_and_both_names_are_pipes() {
        // Hardening wave 16: the tray must reach the lane a flood cannot fill before the lane a
        // flood can. Both names are machine-local and distinct, or the "second name" would be
        // the first one again.
        assert_eq!(CONNECT_ORDER, [CONTROL_PIPE_NAME, PIPE_NAME]);
        assert_ne!(CONTROL_PIPE_NAME, PIPE_NAME);
        for name in CONNECT_ORDER {
            assert!(
                name.starts_with(r"\\.\pipe\"),
                "{name} is not a named-pipe path"
            );
        }
        assert!(CONTROL_PIPE_NAME.contains("Control"));
    }

    #[test]
    fn action_result_round_trips_and_names_the_action() {
        let action = UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: Some("signed backup agent".to_string()),
        };
        let result = ActionResult::new(&action, action.target_pid(), true, "resume:4242:ok", 7);
        assert_eq!(result.action, "false_positive_resume");
        assert_eq!(result.pid, Some(4242));

        let message = IpcMessage::ActionResult(result.clone());
        let json = message.to_json().expect("serialize");
        assert!(json.contains(r#""type":"action_result""#), "{json}");
        assert_eq!(IpcMessage::from_json(&json).expect("parse"), message);
    }

    #[test]
    fn action_names_and_targets_are_stable() {
        let terminate = UserAction::Terminate {
            pid: 7,
            group_id: None,
        };
        assert_eq!(terminate.name(), "terminate");
        assert_eq!(terminate.target_pid(), Some(7));
        assert!(!terminate.is_host_action());
        assert_eq!(UserAction::HostUnisolate.name(), "host_unisolate");
        assert_eq!(UserAction::HostUnisolate.target_pid(), None);
        assert!(UserAction::HostIsolate { reason: None }.is_host_action());
    }

    #[test]
    fn a_denied_action_result_still_round_trips() {
        let result = ActionResult::new(
            &UserAction::HostUnisolate,
            None,
            false,
            "elevation_required",
            1,
        );
        let json = IpcMessage::ActionResult(result.clone())
            .to_json()
            .expect("serialize");
        assert!(
            !json.contains("pid"),
            "no pid field for host actions: {json}"
        );
        assert_eq!(
            IpcMessage::from_json(&json).expect("parse"),
            IpcMessage::ActionResult(result)
        );
    }
}
