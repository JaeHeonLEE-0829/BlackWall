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
            }],
            active_alerts: 1,
            watched_directories: vec![r"C:\Users\test\Documents".to_string()],
            captured_at_ms: 1_700_000_002_000,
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

    #[test]
    fn pipe_name_matches_design() {
        assert_eq!(PIPE_NAME, r"\\.\pipe\BlackWallIPC");
        assert_eq!(PROTOCOL_VERSION, 2);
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
