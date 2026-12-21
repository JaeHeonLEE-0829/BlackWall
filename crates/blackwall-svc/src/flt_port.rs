//! Client for the Phase 3 minifilter `blackwall_flt.sys` (`\BlackWallFltPort`).
//!
//! The kernel filter is deliberately small: it decides nothing about threats. It only
//! answers one question faster than any user-mode watcher can, namely *"is this write
//! aimed at a canary file, and who is writing?"*, because it sees the request before the
//! bytes reach the disk (TDD 3.1.C, Phase 3 DoD).
//!
//! Protocol (see `driver/blackwall_flt/blackwall_protocol.h`, the two files are one spec):
//!
//!# Configuration (user → kernel, synchronous request/reply)
//!
//! `FilterSendMessage` with a [`POLICY_BYTES`]-byte [`PolicyRequest`]; the kernel answers in
//! the same call with a [`PolicyAck`]. The request carries
//!
//! * which file-name tokens identify a canary (`bw_canary_`),
//! * which PIDs the kernel must never police (the service itself),
//! * whether enforcement is on and how long the kernel may wait for a verdict.
//!
//!# Events (kernel → user, with a mandatory verdict)
//!
//! When a non-protected process opens or writes a matching file, the kernel sends a
//! [`KernelEvent`] through `FltSendMessage` and waits (default 500 ms) for the
//! [`Verdict`] the service writes back with `FilterReplyMessage`. The verdict is `Block`
//! for every canary operation: no legitimate program writes a decoy (TDD 3.1.A), so the
//! first byte of the attack never reaches the disk even when detection is slow.
//!
//! Everything in this module except the Win32 handle wrapper is platform independent and
//! covered by unit tests on Linux, matching the workspace rule that Windows-only OS code
//! hides behind `#[cfg(windows)]` (AGENTS.md non-negotiable #6).
//!
//! Graceful fallback: when the driver is not loaded, [`start`] returns
//! `Err(PortError::Unavailable)` and the service keeps running on ETW + WFP + the
//! directory watcher (Phase 1/2 behaviour). Nothing else changes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use blackwall_core::canary;
use blackwall_core::read_canary::{ReadCanaryId, READ_CANARY_TOKEN};
use blackwall_core::traits::FileAction;

/// Name of the minifilter communication port created by `blackwall_flt.sys`.
pub const PORT_NAME: &str = r"\BlackWallFltPort";
/// Wire protocol version shared with `blackwall_protocol.h`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest normalized path the driver sends, in UTF-16 code units.
pub const MAX_PATH_CHARS: usize = 260;
/// Number of canary name tokens the driver can hold.
pub const MAX_PATTERNS: usize = 4;
/// Length of one name token, in UTF-16 code units (including the terminator).
pub const MAX_PATTERN_CHARS: usize = 32;
/// Number of protected PIDs the driver can hold.
pub const MAX_PROTECTED_PIDS: usize = 16;

/// Size of the fixed `BW_EVENT` header, in bytes.
pub const EVENT_HEADER_BYTES: usize = 40;
/// Size of a whole `BW_EVENT` message, in bytes (`40 + 260 * 2`).
pub const EVENT_BYTES: usize = EVENT_HEADER_BYTES + MAX_PATH_CHARS * 2;
/// Size of a `BW_VERDICT` message, in bytes.
pub const VERDICT_BYTES: usize = 16;
/// Size of the pre-Phase-4 `BW_POLICY` request, in bytes (`24 + 4*32*2 + 16*4`).
///
/// Still accepted by the driver so an older service keeps working; the new request appends a
/// Read-Canary identity table after these 344 bytes.
pub const POLICY_LEGACY_BYTES: usize =
    POLICY_HEADER_BYTES + MAX_PATTERNS * MAX_PATTERN_CHARS * 2 + MAX_PROTECTED_PIDS * 4;
/// Read-Canary identities the driver can hold (Phase 4, Task 4-2).
pub const MAX_READ_CANARIES: usize = 64;
/// Size of one Read-Canary identity entry on the wire (`volume u32 + file_id 16 + flags u32`).
pub const READ_CANARY_ENTRY_BYTES: usize = 24;
/// Size of the `BW_POLICY` request, in bytes: legacy 344 + `CanaryCount` u32 + 64 × 24.
pub const POLICY_BYTES: usize =
    POLICY_LEGACY_BYTES + 4 + MAX_READ_CANARIES * READ_CANARY_ENTRY_BYTES;
/// Size of the `BW_POLICY` fixed fields, in bytes.
pub const POLICY_HEADER_BYTES: usize = 24;
/// Size of the `BW_POLICY_ACK` reply, in bytes.
///
/// Grown from 24 to 28 by issue #10, which appended `SelfProtectStatus`; the first 24 bytes
/// are unchanged, so [`POLICY_ACK_LEGACY_BYTES`] is still a readable answer.
pub const POLICY_ACK_BYTES: usize = 28;
/// Size of the pre-#10 `BW_POLICY_ACK` (no `SelfProtectStatus`), still accepted.
pub const POLICY_ACK_LEGACY_BYTES: usize = 24;
/// Size of `FILTER_MESSAGE_HEADER` / `FILTER_REPLY_HEADER` on x64, in bytes.
pub const FLT_HEADER_BYTES: usize = 16;
/// Size of one `FilterReplyMessage` frame: the header plus a [`Verdict`].
/// The kernel's smallest acceptable reply is exactly this (see [`encode_reply_frame`]).
pub const REPLY_BYTES: usize = FLT_HEADER_BYTES + VERDICT_BYTES;

/// How long the kernel may wait for a verdict before it applies its safe fallback.
///
/// TDD 6.1 asks for a bounded wait so a wedged service can never stall the file system.
pub const DEFAULT_VERDICT_TIMEOUT_MS: u32 = 500;

/// Verdict the kernel applies to one event.
pub const ACTION_ALLOW: u32 = 0;
/// Verdict that makes the kernel fail the operation with `STATUS_ACCESS_DENIED`.
pub const ACTION_BLOCK: u32 = 1;

/// `BW_ACK_FLAG_SELF_PROTECTED`: the driver strips process handle rights on the
/// protected PIDs (mirrors `blackwall_protocol.h`).
pub const ACK_FLAG_SELF_PROTECTED: u32 = 0x4;
/// `BW_ACK_FLAG_THREAD_PROTECTED`: the driver strips thread handle rights too, so
/// `TerminateThread`/`SuspendThread`/`SetThreadContext` against the service fail as
/// well as `TerminateProcess` (Phase 3 Milestone 2).
pub const ACK_FLAG_THREAD_PROTECTED: u32 = 0x8;

/// The file operation that triggered an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOperation {
    /// `IRP_MJ_CREATE` that asked for write access (truncate, append, delete-on-close).
    CreateWrite,
    /// `IRP_MJ_WRITE` on an already open handle.
    Write,
    /// `IRP_MJ_SET_INFORMATION` with a rename.
    Rename,
    /// `IRP_MJ_SET_INFORMATION` with a delete/disposition change.
    Delete,
    /// `IRP_MJ_CREATE` with read access to a Read-Canary (Pre-Create name gate or file id).
    ReadCanary,
    /// A hardlink creation on a registered Read-Canary was denied (Phase 4).
    HardlinkDeny,
    /// A volume lock/dismount/direct write was denied (Phase 4, Task 4-4).
    VolumeTamper,
}

impl FileOperation {
    /// Wire value used by `BW_OPERATION`.
    pub const fn code(self) -> u32 {
        match self {
            Self::CreateWrite => 0,
            Self::Write => 1,
            Self::Rename => 2,
            Self::Delete => 3,
            Self::ReadCanary => 4,
            Self::HardlinkDeny => 5,
            Self::VolumeTamper => 6,
        }
    }

    /// Stable short name for logs and for the CI smoke script to grep.
    pub const fn name(self) -> &'static str {
        match self {
            Self::CreateWrite => "create_write",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Delete => "delete",
            Self::ReadCanary => "read_canary",
            Self::HardlinkDeny => "hardlink_deny",
            Self::VolumeTamper => "volume_tamper",
        }
    }

    /// Decodes `BW_OPERATION`.
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::CreateWrite),
            1 => Some(Self::Write),
            2 => Some(Self::Rename),
            3 => Some(Self::Delete),
            4 => Some(Self::ReadCanary),
            5 => Some(Self::HardlinkDeny),
            6 => Some(Self::VolumeTamper),
            _ => None,
        }
    }

    /// The [`FileAction`] the runtime scores for this operation.
    pub const fn file_action(self) -> FileAction {
        match self {
            Self::CreateWrite | Self::Write | Self::ReadCanary | Self::HardlinkDeny => {
                FileAction::Modified
            }
            Self::Rename => FileAction::Renamed,
            Self::Delete | Self::VolumeTamper => FileAction::Deleted,
        }
    }

    /// `true` for operations whose verdict is always `Block`.
    ///
    /// Every one of them modifies a decoy, and no legitimate program does that. The
    /// allowlist is still consulted by the detection runtime, but the byte itself is
    /// refused: a false positive on a `!00_bw_canary_*` write is impossible by design
    /// (`canary::MARKER` is a BlackWall-only name).
    pub const fn is_canary_modification(self) -> bool {
        matches!(
            self,
            Self::CreateWrite | Self::Write | Self::Rename | Self::Delete
        )
    }

    /// `true` for the Phase 4 denied-or-tripped operations (`read_canary`, `hardlink_deny`,
    /// `volume_tamper`) that the service always scores as a critical, unpreventable signal.
    pub const fn is_phase4_trip(self) -> bool {
        matches!(
            self,
            Self::ReadCanary | Self::HardlinkDeny | Self::VolumeTamper
        )
    }
}

/// One event sent by the minifilter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEvent {
    /// Kernel-assigned id that the verdict must echo.
    pub decision_id: u32,
    /// What the process tried to do.
    pub operation: FileOperation,
    /// Exact writer PID (`FltGetRequestorProcessId`), never inferred.
    pub pid: u32,
    /// Wall-clock time of the attempt, Unix epoch milliseconds.
    pub at_unix_ms: u64,
    /// Normalized NT path (`\Device\HarddiskVolume3\Users\...\!00_bw_canary_01.docx`).
    pub path: String,
    /// Driver flags (bit 0: the path was truncated to [`MAX_PATH_CHARS`]).
    pub flags: u32,
}

impl KernelEvent {
    /// `true` when the driver had to shorten the path.
    pub fn path_truncated(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// Why a message could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than the fixed header.
    TooShort,
    /// `Size` field does not match the fixed layout of this protocol version.
    BadSize(u32),
    /// The driver speaks a different protocol version.
    BadVersion(u32),
    /// Unknown `BW_OPERATION`.
    UnknownOperation(u32),
    /// Path length outside `0..=MAX_PATH_CHARS`.
    BadPathLength(u32),
    /// The path was not valid UTF-16.
    BadUtf16,
}

/// A rejected policy request (a programming error, not an OS error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// More tokens than the driver can hold.
    TooManyPatterns(usize),
    /// A token longer than [`MAX_PATTERN_CHARS`] - 1 code units.
    PatternTooLong(usize),
    /// A token that is not plain ASCII (the kernel match is ASCII-only).
    PatternNotAscii,
    /// More PIDs than the driver can hold.
    TooManyPids(usize),
    /// More Read-Canary identities than the driver can hold.
    TooManyCanaries(usize),
}

/// Configuration request sent to the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequest {
    /// Enforce blocking (`false` turns the filter into a pass-through).
    pub enforce: bool,
    /// How long the kernel waits for a verdict.
    pub verdict_timeout_ms: u32,
    /// File-name tokens (ASCII, case-insensitive) that mark a canary.
    pub patterns: Vec<String>,
    /// PIDs the kernel never polices (the service, and its decoys if ever added).
    pub protected_pids: Vec<u32>,
    /// Read-Canary `(volume serial, file id)` identities for the Post-Create check (max 64).
    pub read_canaries: Vec<ReadCanaryId>,
}

impl PolicyRequest {
    /// The policy the service actually sends: the canary marker and the Read-Canary token,
    /// itself, no enforcement until the connection is acknowledged.
    pub fn for_service(service_pid: u32, verdict_timeout_ms: u32) -> Self {
        Self {
            enforce: true,
            verdict_timeout_ms,
            patterns: vec![canary::MARKER.to_string(), READ_CANARY_TOKEN.to_string()],
            protected_pids: vec![service_pid],
            read_canaries: Vec::new(),
        }
    }

    /// Adds the Read-Canary identity table (truncated only by `encode` refusing > 64).
    pub fn with_read_canaries(mut self, ids: impl IntoIterator<Item = ReadCanaryId>) -> Self {
        self.read_canaries = ids.into_iter().collect();
        self
    }

    /// Serializes the request into the exact `BW_POLICY` layout.
    pub fn encode(&self) -> Result<[u8; POLICY_BYTES], PolicyError> {
        if self.patterns.len() > MAX_PATTERNS {
            return Err(PolicyError::TooManyPatterns(self.patterns.len()));
        }
        if self.protected_pids.len() > MAX_PROTECTED_PIDS {
            return Err(PolicyError::TooManyPids(self.protected_pids.len()));
        }
        if self.read_canaries.len() > MAX_READ_CANARIES {
            return Err(PolicyError::TooManyCanaries(self.read_canaries.len()));
        }

        let mut buffer = [0u8; POLICY_BYTES];
        put_u32(&mut buffer, 0, POLICY_BYTES as u32);
        put_u32(&mut buffer, 4, PROTOCOL_VERSION);
        put_u32(&mut buffer, 8, u32::from(self.enforce));
        put_u32(&mut buffer, 12, self.verdict_timeout_ms);
        put_u32(&mut buffer, 16, self.patterns.len() as u32);
        put_u32(&mut buffer, 20, self.protected_pids.len() as u32);

        for (index, pattern) in self.patterns.iter().enumerate() {
            if pattern.len() >= MAX_PATTERN_CHARS {
                return Err(PolicyError::PatternTooLong(pattern.len()));
            }
            if !pattern.is_ascii() || pattern.contains('\0') {
                return Err(PolicyError::PatternNotAscii);
            }
            let base = POLICY_HEADER_BYTES + index * MAX_PATTERN_CHARS * 2;
            for (offset, unit) in pattern.encode_utf16().enumerate() {
                put_u16(&mut buffer, base + offset * 2, unit);
            }
        }

        let pid_base = POLICY_HEADER_BYTES + MAX_PATTERNS * MAX_PATTERN_CHARS * 2;
        for (index, pid) in self.protected_pids.iter().enumerate() {
            put_u32(&mut buffer, pid_base + index * 4, *pid);
        }

        put_u32(
            &mut buffer,
            POLICY_LEGACY_BYTES,
            self.read_canaries.len() as u32,
        );
        let canary_base = POLICY_LEGACY_BYTES + 4;
        for (index, id) in self.read_canaries.iter().enumerate() {
            let entry = id.encode();
            let start = canary_base + index * READ_CANARY_ENTRY_BYTES;
            buffer[start..start + READ_CANARY_ENTRY_BYTES].copy_from_slice(&entry);
        }
        Ok(buffer)
    }
}

/// Driver's answer to a [`PolicyRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyAck {
    /// 0 = the driver accepted the whole request.
    pub status: u32,
    /// Tokens the driver now holds.
    pub active_patterns: u32,
    /// PIDs the driver now protects.
    pub active_pids: u32,
    /// Bit 0: enforcement on. Bit 1: the driver will block creates too.
    /// Bit 2: process handle rights are stripped. Bit 3: thread handle rights are
    /// stripped as well.
    pub flags: u32,
    /// `NTSTATUS` of the driver's `ObRegisterCallbacks`, the call the two self-protection
    /// flags are derived from (0 = `STATUS_SUCCESS`, the callbacks are live).
    ///
    /// `None` when the driver predates the field (a 24-byte acknowledgement), which is not
    /// the same statement as `Some(0)`: unknown versus known-good. Issue #10 asked for this
    /// value because a failed registration used to be visible only to a kernel debugger.
    pub self_protect_status: Option<u32>,
}

impl PolicyAck {
    /// Decodes the driver's `BW_POLICY_ACK`.
    ///
    /// Two sizes are accepted and nothing else: the current 28-byte layout and the pre-#10
    /// 24-byte one, which is the same fields without `SelfProtectStatus`. Any other `Size`
    /// is a layout this build does not know, so it is rejected rather than guessed at.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < POLICY_ACK_LEGACY_BYTES {
            return Err(DecodeError::TooShort);
        }
        let size = get_u32(bytes, 0);
        if size as usize != POLICY_ACK_BYTES && size as usize != POLICY_ACK_LEGACY_BYTES {
            return Err(DecodeError::BadSize(size));
        }
        if bytes.len() < size as usize {
            return Err(DecodeError::TooShort);
        }
        let version = get_u32(bytes, 4);
        if version != PROTOCOL_VERSION {
            return Err(DecodeError::BadVersion(version));
        }
        let self_protect_status = if size as usize >= POLICY_ACK_BYTES {
            Some(get_u32(bytes, 24))
        } else {
            None
        };
        Ok(Self {
            status: get_u32(bytes, 8),
            active_patterns: get_u32(bytes, 12),
            active_pids: get_u32(bytes, 16),
            flags: get_u32(bytes, 20),
            self_protect_status,
        })
    }

    /// `true` when the driver accepted the request.
    pub fn is_ok(&self) -> bool {
        self.status == 0
    }

    /// `true` when the driver is enforcing.
    pub fn enforcing(&self) -> bool {
        self.flags & 1 != 0
    }

    /// `true` when the kernel strips process handle rights on protected PIDs.
    pub fn self_protected(&self) -> bool {
        self.flags & ACK_FLAG_SELF_PROTECTED != 0
    }

    /// `true` when the kernel also strips thread handle rights on protected PIDs.
    pub fn thread_protected(&self) -> bool {
        self.flags & ACK_FLAG_THREAD_PROTECTED != 0
    }

    /// `NTSTATUS` of the driver's `ObRegisterCallbacks`, when the driver reports it.
    pub fn self_protect_status(&self) -> Option<u32> {
        self.self_protect_status
    }

    /// `self_protect_status=0x%08X` for a log field, or `unknown` for a pre-#10 driver.
    pub fn self_protect_status_text(&self) -> String {
        match self.self_protect_status {
            Some(status) => format!("0x{status:08X}"),
            None => "unknown".to_string(),
        }
    }
}

/// Decodes a `BW_EVENT` message body (the bytes after `FILTER_MESSAGE_HEADER`).
pub fn decode_event(bytes: &[u8]) -> Result<KernelEvent, DecodeError> {
    if bytes.len() < EVENT_HEADER_BYTES {
        return Err(DecodeError::TooShort);
    }
    let size = get_u32(bytes, 0);
    if size as usize != EVENT_BYTES {
        return Err(DecodeError::BadSize(size));
    }
    let version = get_u32(bytes, 4);
    if version != PROTOCOL_VERSION {
        return Err(DecodeError::BadVersion(version));
    }
    let operation_code = get_u32(bytes, 8);
    let operation = FileOperation::from_code(operation_code)
        .ok_or(DecodeError::UnknownOperation(operation_code))?;
    let path_chars = get_u32(bytes, 32);
    if path_chars as usize > MAX_PATH_CHARS {
        return Err(DecodeError::BadPathLength(path_chars));
    }

    let mut units = Vec::with_capacity(path_chars as usize);
    for index in 0..path_chars as usize {
        let offset = EVENT_HEADER_BYTES + index * 2;
        if offset + 2 > bytes.len() {
            return Err(DecodeError::TooShort);
        }
        units.push(get_u16(bytes, offset));
    }
    let path = String::from_utf16(&units).map_err(|_| DecodeError::BadUtf16)?;

    Ok(KernelEvent {
        decision_id: get_u32(bytes, 16),
        operation,
        pid: get_u32(bytes, 12),
        at_unix_ms: get_u64(bytes, 24),
        path,
        flags: get_u32(bytes, 20),
    })
}

/// Serializes the verdict for one decision id.
pub fn encode_verdict(decision_id: u32, block: bool) -> [u8; VERDICT_BYTES] {
    let mut buffer = [0u8; VERDICT_BYTES];
    put_u32(&mut buffer, 0, VERDICT_BYTES as u32);
    put_u32(&mut buffer, 4, PROTOCOL_VERSION);
    put_u32(&mut buffer, 8, decision_id);
    put_u32(
        &mut buffer,
        12,
        if block { ACTION_BLOCK } else { ACTION_ALLOW },
    );
    buffer
}

/// One `FilterReplyMessage` frame: `FILTER_REPLY_HEADER` + [`Verdict`].
///
/// The kernel receives this frame *with* its header and reads the verdict at
/// `offsetof(REPLY_STRUCT, Data)` - the FltSendMessage documentation's own wording is
/// "use offsetof(REPLY_STRUCT, Data) to locate the beginning of the Data structure within
/// ReplyBuffer, and examine the ReplyLength output value" - so the body starts at
/// [`FLT_HEADER_BYTES`] and the shortest acceptable reply is [`REPLY_BYTES`]
/// (BlackWall issue #1-4). Keeping the layout in one platform-independent function is what
/// lets a unit test on Linux pin the byte offsets the driver depends on.
pub fn encode_reply_frame(message_id: u64, decision_id: u32, block: bool) -> [u8; REPLY_BYTES] {
    let mut frame = [0u8; REPLY_BYTES];
    // FILTER_REPLY_HEADER { NTSTATUS Status; ULONG_PTR MessageId; }: Status 0 means "the
    // verdict is in the payload", MessageId must echo the id FilterGetMessage reported.
    frame[0..4].copy_from_slice(&0i32.to_le_bytes());
    frame[8..FLT_HEADER_BYTES].copy_from_slice(&message_id.to_le_bytes());
    frame[FLT_HEADER_BYTES..].copy_from_slice(&encode_verdict(decision_id, block));
    frame
}

/// What the reader thread produced for the main loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortError {
    /// `blackwall_flt.sys` is not loaded or its port is not accepting connections.
    Unavailable,
    /// The port was connected and then closed (service shutdown or driver unload).
    Disconnected,
    /// A Win32 call failed with this status.
    Os(i64),
    /// The driver sent something this protocol version cannot read.
    Protocol(DecodeError),
    /// The driver is not Windows (nothing to connect to).
    UnsupportedPlatform,
}

impl std::fmt::Display for PortError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => write!(formatter, "blackwall_flt.sys is not loaded"),
            Self::Disconnected => write!(formatter, "filter port disconnected"),
            Self::Os(status) => write!(formatter, "filter port call failed (0x{status:08X})"),
            Self::Protocol(error) => write!(formatter, "filter protocol error: {error:?}"),
            Self::UnsupportedPlatform => write!(formatter, "filter port is Windows-only"),
        }
    }
}

/// Maps the status of a failed `FilterConnectCommunicationPort` onto a [`PortError`].
///
/// "The minifilter is not loaded" is the normal case on a machine that has not
/// installed `blackwall_flt.sys`, and the service must log it as a fallback rather
/// than as an error. Win32 reports it in several ways depending on whether the port
/// name, the filter or the altitude is missing, so the whole family is mapped here -
/// once, in a platform-independent function that Linux tests can cover.
pub fn classify_connect_error(status: i64) -> PortError {
    let raw = status as u32;
    let low = raw & 0xFFFF;
    // ERROR_FILE_NOT_FOUND(2) / ERROR_PATH_NOT_FOUND(3) / ERROR_PIPE_NOT_CONNECTED(0x6D)
    // / STATUS_OBJECT_NAME_NOT_FOUND(0xC0000034) / any 0x801F00xx FLT error.
    if low == 2
        || low == 3
        || low == 0x6D
        || raw == 0xC000_0034
        || (raw & 0xFFFF_F000) == 0x801F_0000
    {
        return PortError::Unavailable;
    }
    PortError::Os(status)
}

/// One message read from the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingMessage {
    /// `FILTER_MESSAGE_HEADER.MessageId`, echoed in the reply.
    pub message_id: u64,
    /// Expected reply size including the reply header (0 = no reply wanted).
    pub reply_length: u32,
    /// The decoded event.
    pub event: KernelEvent,
}

impl IncomingMessage {
    /// `true` when the driver is waiting for a verdict.
    pub fn expects_reply(&self) -> bool {
        self.reply_length as usize >= FLT_HEADER_BYTES + VERDICT_BYTES
    }
}

/// Transport to the minifilter. Implemented by the Win32 client and by test doubles.
pub trait FilterPort: Send + Sync {
    /// Connects to `\BlackWallFltPort`.
    fn connect() -> Result<Self, PortError>
    where
        Self: Sized;

    /// Sends the policy and returns the driver's acknowledgement.
    fn configure(&self, request: &PolicyRequest) -> Result<PolicyAck, PortError>;

    /// Blocks until the driver sends an event (or the port closes).
    fn read_message(&self) -> Result<IncomingMessage, PortError>;

    /// Answers one event with the verdict the kernel must apply.
    fn reply(&self, message_id: u64, decision_id: u32, block: bool) -> Result<(), PortError>;

    /// Closes the port; a blocked [`FilterPort::read_message`] returns afterwards.
    fn close(&self);
}

/// Bounded queue between the reader thread and the detection loop.
#[derive(Debug, Default)]
pub struct KernelEventQueue {
    entries: Mutex<VecDeque<(KernelEvent, u64)>>,
    dropped: AtomicU64,
}

/// Capacity of the queue. Canary events are rare; anything beyond this is a storm we must
/// not let grow without bound (the kernel already blocked those writes).
pub const QUEUE_CAPACITY: usize = 1_024;

impl KernelEventQueue {
    /// Appends an event; drops the oldest one when full and counts the loss.
    pub fn push(&self, event: KernelEvent, now_ms: u64) {
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        if entries.len() >= QUEUE_CAPACITY {
            entries.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        entries.push_back((event, now_ms));
    }

    /// Moves up to `max` events into `out`.
    pub fn drain(&self, mut out: impl FnMut(KernelEvent, u64), max: usize) {
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        for _ in 0..max {
            match entries.pop_front() {
                Some((event, now_ms)) => out(event, now_ms),
                None => break,
            }
        }
    }

    /// Number of queued events.
    pub fn len(&self) -> usize {
        match self.entries.lock() {
            Ok(entries) => entries.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// `true` when nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Events dropped because the loop could not keep up.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Counters the service logs at shutdown.
#[derive(Debug, Default)]
pub struct PortCounters {
    /// Events the driver sent.
    pub received: AtomicU64,
    /// Verdicts answered (block).
    pub blocked: AtomicU64,
    /// Verdicts answered (allow).
    pub allowed: AtomicU64,
    /// Failures while reading or answering.
    pub errors: AtomicU64,
    /// Policy requests the driver rejected.
    pub policy_rejected: AtomicU64,
}

/// Handle the service keeps to stop the bridge at shutdown.
pub struct FltPortHandle {
    port: Arc<dyn FilterPort>,
    stop: Arc<AtomicBool>,
    counters: Arc<PortCounters>,
    queue: Arc<KernelEventQueue>,
    worker: Option<std::thread::JoinHandle<()>>,
    /// `BW_POLICY_ACK.Flags` as acknowledged when the policy was installed.
    kernel_flags: u32,
    /// `BW_POLICY_ACK.SelfProtectStatus` as acknowledged, `None` for a pre-#10 driver.
    kernel_self_protect_status: Option<u32>,
}

impl FltPortHandle {
    /// `true` when the kernel acknowledged stripping process handle rights.
    pub fn self_protected(&self) -> bool {
        self.kernel_flags & ACK_FLAG_SELF_PROTECTED != 0
    }

    /// `true` when the kernel acknowledged stripping thread handle rights too.
    pub fn thread_protected(&self) -> bool {
        self.kernel_flags & ACK_FLAG_THREAD_PROTECTED != 0
    }

    /// `NTSTATUS` of the driver's `ObRegisterCallbacks` (`None` = the driver does not say).
    pub fn self_protect_status(&self) -> Option<u32> {
        self.kernel_self_protect_status
    }

    /// `self_protect_status=0x%08X` value for the connection log line.
    pub fn self_protect_status_text(&self) -> String {
        match self.kernel_self_protect_status {
            Some(status) => format!("0x{status:08X}"),
            None => "unknown".to_string(),
        }
    }

    /// Queue the detection loop drains.
    pub fn queue(&self) -> &Arc<KernelEventQueue> {
        &self.queue
    }

    /// Shared counters.
    pub fn counters(&self) -> &Arc<PortCounters> {
        &self.counters
    }

    /// One-line `key=value` summary for the shutdown log.
    pub fn summary(&self) -> String {
        format!(
            "received={} blocked={} allowed={} errors={} queued={} dropped={}",
            self.counters.received.load(Ordering::Relaxed),
            self.counters.blocked.load(Ordering::Relaxed),
            self.counters.allowed.load(Ordering::Relaxed),
            self.counters.errors.load(Ordering::Relaxed),
            self.queue.len(),
            self.queue.dropped()
        )
    }

    /// Closes the port and waits (bounded) for the reader thread to finish.
    ///
    /// Closing the handle is what unblocks a pending `FilterGetMessage`, but the wait
    /// is capped: a wedged driver must not turn a clean service shutdown into a hang,
    /// and the process is about to exit anyway.
    pub fn stop(&mut self) {
        use std::time::{Duration, Instant};

        self.stop.store(true, Ordering::SeqCst);
        self.port.close();
        if let Some(worker) = self.worker.take() {
            let deadline = Instant::now() + Duration::from_millis(2_000);
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
}

/// Reads events from `port` and answers every one of them until `stop` is set.
///
/// Runs on its own thread so the detection loop can keep ticking: the kernel waits for
/// the verdict, not the other way round.
pub fn run_reader(
    port: Arc<dyn FilterPort>,
    queue: Arc<KernelEventQueue>,
    counters: Arc<PortCounters>,
    stop: Arc<AtomicBool>,
) {
    let mut consecutive_errors = 0u32;
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let message = match port.read_message() {
            Ok(message) => message,
            Err(PortError::Disconnected) | Err(PortError::Unavailable) => return,
            Err(error) => {
                counters.errors.fetch_add(1, Ordering::Relaxed);
                consecutive_errors += 1;
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                // A protocol error (an unexpected message) will not fix itself, and a
                // broken port must not become a busy loop: give up after 8 tries.
                if matches!(error, PortError::Protocol(_)) || consecutive_errors >= 8 {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
        };

        consecutive_errors = 0;
        counters.received.fetch_add(1, Ordering::Relaxed);
        let event = message.event.clone();
        let block = event.operation.is_canary_modification();
        if message.expects_reply() {
            match port.reply(message.message_id, event.decision_id, block) {
                Ok(()) => {
                    if block {
                        counters.blocked.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters.allowed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    counters.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        queue.push(event, now_ms());
    }
}

/// Result of a doctor probe of the kernel communication port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortProbe {
    /// `\BlackWallFltPort` accepted a connection (the driver is loaded and filtering).
    Connected,
    /// The port does not exist: the driver is not loaded. This is a supported state, not
    /// an error - the user-mode pipeline runs without it.
    NotLoaded,
    /// No minifilter exists on this platform.
    Unsupported,
    /// The port exists but the call failed for another reason (access denied, a protocol
    /// mismatch).
    Failed(PortError),
    /// The driver did not answer inside the probe budget.
    ///
    /// Its own state because it means something different from `Failed`: a wedged driver (a
    /// breakpoint in the filter, a driver stuck in its own I/O) is a host problem the user
    /// has to reboot out of, and the doctor must say so in bounded time instead of waiting
    /// inside `FilterConnectCommunicationPort` forever (hardening wave 10).
    TimedOut {
        /// The budget that was exceeded, in milliseconds.
        budget_ms: u64,
    },
}

/// How long the doctor waits for the minifilter port before calling it wedged.
///
/// Three seconds is far longer than a healthy driver needs (milliseconds) and short enough
/// that `--doctor` stays a command a user waits for.
pub const PORT_PROBE_BUDGET_MS: u64 = 3_000;

impl PortProbe {
    /// Short state name for logs and JSON.
    pub const fn name(&self) -> &'static str {
        match self {
            PortProbe::Connected => "connected",
            PortProbe::NotLoaded => "not_loaded",
            PortProbe::Unsupported => "unsupported_platform",
            PortProbe::Failed(_) => "failed",
            PortProbe::TimedOut { .. } => "timed_out",
        }
    }
}

/// Connects to the kernel port, then closes it again (doctor only).
///
/// This deliberately does **not** send a policy: a diagnostic run must not change how the
/// driver treats I/O. `FilterConnectCommunicationPort` itself proves both that the filter
/// is loaded and that the caller passes the port's ACL.
///
/// The call runs on a worker thread with [`PORT_PROBE_BUDGET_MS`] to wait for it: a driver
/// that is loaded but wedged makes the API block, and `--doctor` is the command a user runs
/// *because* something is wrong — it must not be the thing that hangs.
pub fn probe_kernel_port() -> PortProbe {
    let probe = blackwall_core::robust::with_deadline(
        std::time::Duration::from_millis(PORT_PROBE_BUDGET_MS),
        || match platform::PlatformPort::connect() {
            Ok(port) => {
                port.close();
                PortProbe::Connected
            }
            Err(PortError::Unavailable) => PortProbe::NotLoaded,
            Err(PortError::UnsupportedPlatform) => PortProbe::Unsupported,
            Err(err) => PortProbe::Failed(err),
        },
    );
    match probe {
        Ok(state) => state,
        Err(err) => PortProbe::TimedOut {
            budget_ms: match err {
                blackwall_core::robust::DeadlineError::Timeout { budget_ms } => budget_ms,
                blackwall_core::robust::DeadlineError::Unavailable => 0,
            },
        },
    }
}

/// Starts the bridge: connects, sends the policy, then reads events on a worker thread.
///
/// Returns `Err(PortError::Unavailable)` when the driver is not loaded - the caller logs
/// it and keeps the ETW + WFP + watcher path (graceful fallback).
pub fn start(
    request: &PolicyRequest,
    queue: Arc<KernelEventQueue>,
    counters: Arc<PortCounters>,
) -> Result<FltPortHandle, PortError> {
    let port: Arc<dyn FilterPort> = Arc::new(platform::PlatformPort::connect()?);
    let ack = port.configure(request)?;
    if !ack.is_ok() || !ack.enforcing() {
        counters.policy_rejected.fetch_add(1, Ordering::Relaxed);
        port.close();
        return Err(PortError::Os(ack.status as i64));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let port = port.clone();
        let queue = queue.clone();
        let counters = counters.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("blackwall-flt".to_string())
            .spawn(move || run_reader(port, queue, counters, stop))
            .map_err(|_| PortError::Unavailable)?
    };

    Ok(FltPortHandle {
        port,
        stop,
        counters,
        queue,
        worker: Some(worker),
        kernel_flags: ack.flags,
        kernel_self_protect_status: ack.self_protect_status(),
    })
}

#[cfg(windows)]
mod platform {
    //! Win32 `fltlib` client (`FilterConnectCommunicationPort` + friends).

    use std::sync::Mutex;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterGetMessage, FilterReplyMessage, FilterSendMessage,
        FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER,
    };

    use super::{
        decode_event, IncomingMessage, PolicyAck, PolicyRequest, PortError, EVENT_BYTES,
        POLICY_ACK_BYTES, PORT_NAME,
    };

    /// `FILTER_MESSAGE_HEADER` followed by one `BW_EVENT`, in one alignable buffer.
    #[repr(C)]
    struct MessageBuffer {
        header: FILTER_MESSAGE_HEADER,
        body: [u8; EVENT_BYTES],
    }

    /// The Win32 port handle. `Mutex<Option<HANDLE>>` so `close` can be called from the
    /// shutdown path without a data race against the reader thread.
    pub struct PlatformPort {
        handle: Mutex<Option<HANDLE>>,
    }

    // SAFETY: `HANDLE` is a plain pointer-sized value; the Win32 filter port API is
    // thread-safe (FltMgr serializes message delivery per client port).
    unsafe impl Send for PlatformPort {}
    unsafe impl Sync for PlatformPort {}

    impl PlatformPort {
        fn handle(&self) -> Result<HANDLE, PortError> {
            match self.handle.lock() {
                Ok(guard) => guard.as_ref().copied().ok_or(PortError::Disconnected),
                Err(poisoned) => poisoned
                    .into_inner()
                    .as_ref()
                    .copied()
                    .ok_or(PortError::Disconnected),
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        let mut units: Vec<u16> = value.encode_utf16().collect();
        units.push(0);
        units
    }

    impl super::FilterPort for PlatformPort {
        fn connect() -> Result<Self, PortError>
        where
            Self: Sized,
        {
            let name = wide(PORT_NAME);
            // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
            let handle = match unsafe {
                FilterConnectCommunicationPort(PCWSTR(name.as_ptr()), 0, None, 0, None)
            } {
                Ok(handle) => handle,
                // A missing port/filter is the normal "driver not loaded" state; the
                // classifier turns that family of statuses into PortError::Unavailable.
                Err(error) => return Err(super::classify_connect_error(error.code().0 as i64)),
            };
            Ok(Self {
                handle: Mutex::new(Some(handle)),
            })
        }

        fn configure(&self, request: &PolicyRequest) -> Result<PolicyAck, PortError> {
            let handle = self.handle()?;
            let input = request
                .encode()
                .map_err(|_| PortError::Protocol(super::DecodeError::BadSize(0)))?;
            let mut output = [0u8; POLICY_ACK_BYTES];
            let mut returned = 0u32;
            // SAFETY: both buffers outlive the call and their lengths are exact.
            let result = unsafe {
                FilterSendMessage(
                    handle,
                    input.as_ptr().cast(),
                    input.len() as u32,
                    Some(output.as_mut_ptr().cast()),
                    output.len() as u32,
                    &mut returned,
                )
            };
            result.map_err(|error| PortError::Os(error.code().0 as i64))?;
            // A pre-#10 driver fills only the 24 bytes it knows (blackwall_comm.c copies what
            // fits and reports the length), so both sizes are a complete answer here; the
            // decoder rejects anything else.
            if (returned as usize) < super::POLICY_ACK_LEGACY_BYTES {
                return Err(PortError::Protocol(super::DecodeError::TooShort));
            }
            PolicyAck::decode(&output).map_err(PortError::Protocol)
        }

        fn read_message(&self) -> Result<IncomingMessage, PortError> {
            let handle = self.handle()?;
            // The message body length is not reported by FilterGetMessage, only the size
            // of the reply the driver expects, so the buffer is the fixed protocol size.
            let mut storage = MessageBuffer {
                header: FILTER_MESSAGE_HEADER::default(),
                body: [0u8; EVENT_BYTES],
            };
            // SAFETY: the buffer starts with a `FILTER_MESSAGE_HEADER`, is exactly the
            // declared size and outlives the call; FltMgr fills it in.
            let result = unsafe {
                FilterGetMessage(
                    handle,
                    &mut storage.header,
                    std::mem::size_of::<MessageBuffer>() as u32,
                    None,
                )
            };
            result.map_err(|error| {
                let status = error.code().0 as i64;
                // 0x8007006D (ERROR_PIPE_NOT_CONNECTED) / port closed: the driver or the
                // service is going away.
                if status == 0x8007006D || status == 0x801F0003u32 as i64 {
                    PortError::Disconnected
                } else {
                    PortError::Os(status)
                }
            })?;

            let reply_length = storage.header.ReplyLength;
            let message_id = storage.header.MessageId;
            let event = decode_event(&storage.body).map_err(PortError::Protocol)?;
            Ok(IncomingMessage {
                message_id,
                reply_length,
                event,
            })
        }

        fn reply(&self, message_id: u64, decision_id: u32, block: bool) -> Result<(), PortError> {
            let handle = self.handle()?;
            let frame = super::encode_reply_frame(message_id, decision_id, block);
            // SAFETY: the frame is a complete `FILTER_REPLY_HEADER` + payload, which is what
            // FilterReplyMessage documents.
            let result = unsafe {
                FilterReplyMessage(
                    handle,
                    frame.as_ptr().cast::<FILTER_REPLY_HEADER>(),
                    frame.len() as u32,
                )
            };
            result.map_err(|error| PortError::Os(error.code().0 as i64))
        }

        fn close(&self) {
            if let Ok(mut guard) = self.handle.lock() {
                if let Some(handle) = guard.take() {
                    // SAFETY: the handle is owned by this struct and only closed once.
                    let _ = unsafe { CloseHandle(handle) };
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    //! Linux/macOS: there is no minifilter, so the bridge reports itself unavailable and
    //! the service runs the ETW/WFP/watcher path unchanged.

    use super::{FilterPort, IncomingMessage, PolicyAck, PolicyRequest, PortError};

    /// Placeholder that never connects.
    pub struct PlatformPort;

    impl FilterPort for PlatformPort {
        fn connect() -> Result<Self, PortError>
        where
            Self: Sized,
        {
            Err(PortError::UnsupportedPlatform)
        }

        fn configure(&self, _request: &PolicyRequest) -> Result<PolicyAck, PortError> {
            Err(PortError::UnsupportedPlatform)
        }

        fn read_message(&self) -> Result<IncomingMessage, PortError> {
            Err(PortError::UnsupportedPlatform)
        }

        fn reply(
            &self,
            _message_id: u64,
            _decision_id: u32,
            _block: bool,
        ) -> Result<(), PortError> {
            Err(PortError::UnsupportedPlatform)
        }

        fn close(&self) {}
    }
}

/// Current wall-clock milliseconds (the queue uses the same clock as the runtime).
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_u16(buffer: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buffer[offset], buffer[offset + 1]])
}

fn get_u32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
    ])
}

fn get_u64(buffer: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buffer[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// Test double that replays scripted messages and records the verdicts.
#[derive(Debug, Default)]
pub struct MockPort {
    messages: Mutex<Vec<IncomingMessage>>,
    replies: Mutex<Vec<(u64, u32, bool)>>,
    closed: AtomicBool,
}

impl MockPort {
    /// Creates a port that will yield `messages` in order and then report disconnection.
    pub fn with_messages(messages: Vec<IncomingMessage>) -> Self {
        Self {
            messages: Mutex::new(messages),
            replies: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
        }
    }

    /// Verdicts recorded so far.
    pub fn replies(&self) -> Vec<(u64, u32, bool)> {
        match self.replies.lock() {
            Ok(replies) => replies.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl FilterPort for MockPort {
    fn connect() -> Result<Self, PortError>
    where
        Self: Sized,
    {
        Ok(Self::default())
    }

    fn configure(&self, request: &PolicyRequest) -> Result<PolicyAck, PortError> {
        Ok(PolicyAck {
            status: 0,
            active_patterns: request.patterns.len() as u32,
            active_pids: request.protected_pids.len() as u32,
            flags: 0b11,
            self_protect_status: Some(0xC000_0022),
        })
    }

    fn read_message(&self) -> Result<IncomingMessage, PortError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(PortError::Disconnected);
        }
        match self.messages.lock() {
            Ok(mut messages) => {
                if messages.is_empty() {
                    return Err(PortError::Disconnected);
                }
                Ok(messages.remove(0))
            }
            Err(_) => Err(PortError::Disconnected),
        }
    }

    fn reply(&self, message_id: u64, decision_id: u32, block: bool) -> Result<(), PortError> {
        match self.replies.lock() {
            Ok(mut replies) => {
                replies.push((message_id, decision_id, block));
                Ok(())
            }
            Err(_) => Err(PortError::Disconnected),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(decision_id: u32) -> KernelEvent {
        KernelEvent {
            decision_id,
            operation: FileOperation::CreateWrite,
            pid: 4_242,
            at_unix_ms: 1_700_000_000_000,
            path: r"\Device\HarddiskVolume3\Users\me\Desktop\!00_bw_canary_01.docx".to_string(),
            flags: 0,
        }
    }

    /// Builds the exact bytes the driver produces, so the encoder/decoder pair is tested
    /// against the C layout (`blackwall_protocol.h`) and not only against itself.
    fn encode_event_like_the_driver(event: &KernelEvent) -> Vec<u8> {
        let mut buffer = vec![0u8; EVENT_BYTES];
        buffer[0..4].copy_from_slice(&(EVENT_BYTES as u32).to_le_bytes());
        buffer[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        buffer[8..12].copy_from_slice(&event.operation.code().to_le_bytes());
        buffer[12..16].copy_from_slice(&event.pid.to_le_bytes());
        buffer[16..20].copy_from_slice(&event.decision_id.to_le_bytes());
        buffer[20..24].copy_from_slice(&event.flags.to_le_bytes());
        buffer[24..32].copy_from_slice(&event.at_unix_ms.to_le_bytes());
        let units: Vec<u16> = event.path.encode_utf16().collect();
        buffer[32..36].copy_from_slice(&(units.len() as u32).to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let offset = EVENT_HEADER_BYTES + index * 2;
            buffer[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        buffer
    }

    #[test]
    fn layout_constants_match_the_c_header() {
        // `blackwall_protocol.h` documents the same numbers; a mismatch here means the
        // driver and the service disagree about the wire format.
        assert_eq!(EVENT_HEADER_BYTES, 40);
        assert_eq!(EVENT_BYTES, 560);
        assert_eq!(VERDICT_BYTES, 16);
        assert_eq!(POLICY_HEADER_BYTES, 24);
        assert_eq!(POLICY_LEGACY_BYTES, 24 + 4 * 32 * 2 + 16 * 4);
        assert_eq!(MAX_READ_CANARIES, 64);
        assert_eq!(READ_CANARY_ENTRY_BYTES, 24);
        assert_eq!(POLICY_BYTES, POLICY_LEGACY_BYTES + 4 + 64 * 24);
        assert_eq!(POLICY_BYTES, 1_884);
        assert_eq!(POLICY_ACK_BYTES, 28);
        assert_eq!(POLICY_ACK_LEGACY_BYTES, 24);
        assert_eq!(FLT_HEADER_BYTES, 16);
        assert_eq!(REPLY_BYTES, 32);
    }

    #[test]
    fn the_reply_frame_keeps_the_verdict_after_the_filter_reply_header() {
        // Issue #1-4: the kernel reads the verdict at offsetof(REPLY_STRUCT, Data) and needs
        // ReplyLength to be at least that offset plus 16. Moving the body would make every
        // verdict arrive "unusable", which the driver treats as BLOCK.
        let message_id = 0x1122_3344_5566_7788u64;
        let frame = encode_reply_frame(message_id, 77, true);
        assert_eq!(frame.len(), REPLY_BYTES);
        // FILTER_REPLY_HEADER { Status = 0 (the verdict is in the payload); MessageId echoed }.
        let status = i32::from_le_bytes(frame[0..4].try_into().expect("status"));
        let echoed = u64::from_le_bytes(frame[8..FLT_HEADER_BYTES].try_into().expect("id"));
        assert_eq!(status, 0);
        assert_eq!(echoed, message_id);
        // The body, read the way blackwall_comm.c reads it: Size, version, decision, action.
        assert_eq!(get_u32(&frame, FLT_HEADER_BYTES), VERDICT_BYTES as u32);
        assert_eq!(get_u32(&frame, FLT_HEADER_BYTES + 4), PROTOCOL_VERSION);
        assert_eq!(get_u32(&frame, FLT_HEADER_BYTES + 8), 77);
        assert_eq!(get_u32(&frame, FLT_HEADER_BYTES + 12), ACTION_BLOCK);
        let allow = encode_reply_frame(message_id, 77, false);
        assert_eq!(get_u32(&allow, FLT_HEADER_BYTES + 12), ACTION_ALLOW);
    }

    #[test]
    fn the_two_reply_layouts_accepted_by_the_driver_cannot_be_confused() {
        // The driver accepts the documented header+body layout first and a body-only layout
        // second, each validated field by field. That stays unambiguous only because the
        // header's first four bytes (STATUS_SUCCESS = 0) can never equal a verdict Size (16).
        let frame = encode_reply_frame(5, 9, true);
        assert_eq!(get_u32(&frame, 0), 0);
        assert_eq!(get_u32(&frame, FLT_HEADER_BYTES), VERDICT_BYTES as u32);
        assert_ne!(get_u32(&frame, 0), get_u32(&frame, FLT_HEADER_BYTES));
    }

    #[test]
    fn an_event_round_trips_with_its_full_path() {
        let event = sample_event(7);
        let bytes = encode_event_like_the_driver(&event);
        let decoded = decode_event(&bytes).expect("decode");
        assert_eq!(decoded, event);
        assert!(decoded.path.ends_with("!00_bw_canary_01.docx"));
        assert_eq!(decoded.operation, FileOperation::CreateWrite);
        assert!(!decoded.path_truncated());
    }

    #[test]
    fn every_operation_maps_to_a_file_action_and_is_blockable() {
        let cases = [
            (FileOperation::CreateWrite, 0u32, FileAction::Modified),
            (FileOperation::Write, 1, FileAction::Modified),
            (FileOperation::Rename, 2, FileAction::Renamed),
            (FileOperation::Delete, 3, FileAction::Deleted),
        ];
        for (operation, code, action) in cases {
            assert_eq!(operation.code(), code);
            assert_eq!(FileOperation::from_code(code), Some(operation));
            assert_eq!(operation.file_action(), action);
            assert!(operation.is_canary_modification());
            assert!(!operation.name().is_empty());
        }
        assert_eq!(FileOperation::from_code(9), None);
    }

    #[test]
    fn a_foreign_protocol_version_is_rejected() {
        let event = sample_event(1);
        let mut bytes = encode_event_like_the_driver(&event);
        bytes[4..8].copy_from_slice(&(PROTOCOL_VERSION + 1).to_le_bytes());
        assert_eq!(
            decode_event(&bytes),
            Err(DecodeError::BadVersion(PROTOCOL_VERSION + 1))
        );
    }

    #[test]
    fn a_wrong_size_field_is_rejected_before_anything_is_read() {
        let event = sample_event(1);
        let mut bytes = encode_event_like_the_driver(&event);
        bytes[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(decode_event(&bytes), Err(DecodeError::BadSize(64)));
    }

    #[test]
    fn short_and_truncated_messages_are_rejected() {
        assert_eq!(decode_event(&[]), Err(DecodeError::TooShort));
        assert_eq!(
            decode_event(&[0u8; EVENT_HEADER_BYTES - 1]),
            Err(DecodeError::TooShort)
        );
        let event = sample_event(3);
        let mut bytes = encode_event_like_the_driver(&event);
        // Claim 260 characters but hand over a 41-byte message.
        bytes.truncate(EVENT_HEADER_BYTES + 1);
        assert_eq!(decode_event(&bytes), Err(DecodeError::TooShort));
    }

    #[test]
    fn an_unknown_operation_and_an_oversized_path_are_rejected() {
        let event = sample_event(1);
        let mut bytes = encode_event_like_the_driver(&event);
        bytes[8..12].copy_from_slice(&77u32.to_le_bytes());
        assert_eq!(decode_event(&bytes), Err(DecodeError::UnknownOperation(77)));

        let mut bytes = encode_event_like_the_driver(&event);
        bytes[32..36].copy_from_slice(&((MAX_PATH_CHARS + 1) as u32).to_le_bytes());
        assert_eq!(
            decode_event(&bytes),
            Err(DecodeError::BadPathLength((MAX_PATH_CHARS + 1) as u32))
        );
    }

    #[test]
    fn a_non_utf16_path_is_reported_as_such() {
        let event = sample_event(1);
        let mut bytes = encode_event_like_the_driver(&event);
        // A lone high surrogate cannot be decoded.
        let offset = EVENT_HEADER_BYTES;
        bytes[offset..offset + 2].copy_from_slice(&0xD800u16.to_le_bytes());
        assert_eq!(decode_event(&bytes), Err(DecodeError::BadUtf16));
    }

    #[test]
    fn a_truncated_path_flag_is_visible_to_the_runtime() {
        let mut event = sample_event(1);
        event.flags = 1;
        let decoded = decode_event(&encode_event_like_the_driver(&event)).expect("decode");
        assert!(decoded.path_truncated());
    }

    #[test]
    fn verdicts_carry_the_decision_id_and_the_action() {
        let block = encode_verdict(0xDEAD_BEEF, true);
        assert_eq!(block.len(), VERDICT_BYTES);
        assert_eq!(u32::from_le_bytes(block[0..4].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(block[4..8].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(block[8..12].try_into().unwrap()),
            0xDEAD_BEEF
        );
        assert_eq!(
            u32::from_le_bytes(block[12..16].try_into().unwrap()),
            ACTION_BLOCK
        );

        let allow = encode_verdict(5, false);
        assert_eq!(
            u32::from_le_bytes(allow[12..16].try_into().unwrap()),
            ACTION_ALLOW
        );
    }

    #[test]
    fn the_service_policy_is_the_canary_marker_and_its_own_pid() {
        let request = PolicyRequest::for_service(1_234, 500);
        assert_eq!(
            request.patterns,
            vec![
                canary::MARKER.to_string(),
                blackwall_core::read_canary::READ_CANARY_TOKEN.to_string()
            ]
        );
        assert_eq!(request.protected_pids, vec![1_234]);
        assert!(request.enforce);
        assert!(request.read_canaries.is_empty());
        assert_eq!(request.encode().expect("encode").len(), POLICY_BYTES);
        assert_eq!(POLICY_LEGACY_BYTES, 344);
        assert_eq!(POLICY_BYTES, 1_884);
    }

    #[test]
    fn the_read_canary_table_is_appended_after_the_legacy_policy() {
        let request = PolicyRequest::for_service(1, 500).with_read_canaries([
            ReadCanaryId::from_index(0x1122_3344, 0x0102_0304_0506_0708),
            ReadCanaryId::from_index(9, 10),
        ]);
        let bytes = request.encode().expect("encode");
        let count = u32::from_le_bytes(
            bytes[POLICY_LEGACY_BYTES..POLICY_LEGACY_BYTES + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(count, 2);
        let entry = &bytes[POLICY_LEGACY_BYTES + 4..POLICY_LEGACY_BYTES + 4 + 24];
        assert_eq!(
            ReadCanaryId::decode(entry),
            request.read_canaries.first().copied()
        );
        let second_base = POLICY_LEGACY_BYTES + 4 + 24;
        assert_eq!(
            ReadCanaryId::decode(&bytes[second_base..second_base + 24]),
            Some(ReadCanaryId::from_index(9, 10))
        );
        let too_many = PolicyRequest::for_service(1, 500)
            .with_read_canaries((0..65u64).map(|index| ReadCanaryId::from_index(1, index)));
        assert_eq!(too_many.encode(), Err(PolicyError::TooManyCanaries(65)));
    }

    #[test]
    fn phase4_operation_codes_round_trip_and_are_trips() {
        for op in [
            FileOperation::ReadCanary,
            FileOperation::HardlinkDeny,
            FileOperation::VolumeTamper,
        ] {
            assert_eq!(FileOperation::from_code(op.code()), Some(op));
            assert!(op.is_phase4_trip());
            assert!(!op.is_canary_modification());
        }
        assert_eq!(FileOperation::ReadCanary.code(), 4);
        assert_eq!(FileOperation::HardlinkDeny.code(), 5);
        assert_eq!(FileOperation::VolumeTamper.code(), 6);
        assert!(!FileOperation::Write.is_phase4_trip());
    }

    #[test]
    fn the_policy_layout_puts_patterns_and_pids_where_the_driver_reads_them() {
        let request = PolicyRequest {
            enforce: true,
            verdict_timeout_ms: 500,
            patterns: vec!["bw_canary_".to_string(), "OTHER".to_string()],
            protected_pids: vec![42, 99],
            read_canaries: Vec::new(),
        };
        let bytes = request.encode().expect("encode");
        let size = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let enforce = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let timeout = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let patterns = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let pids = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        assert_eq!(size as usize, POLICY_BYTES);
        assert_eq!(version, PROTOCOL_VERSION);
        assert_eq!(enforce, 1);
        assert_eq!(timeout, 500);
        assert_eq!(patterns, 2);
        assert_eq!(pids, 2);

        let first_pattern: Vec<u16> = (0.."bw_canary_".len())
            .map(|index| {
                let offset = POLICY_HEADER_BYTES + index * 2;
                u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
            })
            .collect();
        assert_eq!(
            String::from_utf16(&first_pattern).expect("utf16"),
            "bw_canary_"
        );

        let pid_base = POLICY_HEADER_BYTES + MAX_PATTERNS * MAX_PATTERN_CHARS * 2;
        let first_pid = u32::from_le_bytes(bytes[pid_base..pid_base + 4].try_into().unwrap());
        let second_pid = u32::from_le_bytes(bytes[pid_base + 4..pid_base + 8].try_into().unwrap());
        assert_eq!((first_pid, second_pid), (42, 99));
    }

    #[test]
    fn an_out_of_range_policy_is_rejected_instead_of_silently_truncated() {
        let too_many = PolicyRequest {
            enforce: true,
            verdict_timeout_ms: 500,
            patterns: vec!["a".to_string(); MAX_PATTERNS + 1],
            protected_pids: Vec::new(),
            read_canaries: Vec::new(),
        };
        assert_eq!(
            too_many.encode(),
            Err(PolicyError::TooManyPatterns(MAX_PATTERNS + 1))
        );

        let long = PolicyRequest {
            enforce: true,
            verdict_timeout_ms: 500,
            patterns: vec!["x".repeat(MAX_PATTERN_CHARS)],
            protected_pids: Vec::new(),
            read_canaries: Vec::new(),
        };
        assert_eq!(
            long.encode(),
            Err(PolicyError::PatternTooLong(MAX_PATTERN_CHARS))
        );

        let non_ascii = PolicyRequest {
            enforce: true,
            verdict_timeout_ms: 500,
            patterns: vec!["카나리".to_string()],
            protected_pids: Vec::new(),
            read_canaries: Vec::new(),
        };
        assert_eq!(non_ascii.encode(), Err(PolicyError::PatternNotAscii));

        let many_pids = PolicyRequest {
            enforce: true,
            verdict_timeout_ms: 500,
            patterns: Vec::new(),
            protected_pids: vec![1; MAX_PROTECTED_PIDS + 1],
            read_canaries: Vec::new(),
        };
        assert_eq!(
            many_pids.encode(),
            Err(PolicyError::TooManyPids(MAX_PROTECTED_PIDS + 1))
        );
    }

    #[test]
    fn an_acknowledgement_is_decoded_and_must_match_the_protocol() {
        let mut bytes = [0u8; POLICY_ACK_BYTES];
        bytes[0..4].copy_from_slice(&(POLICY_ACK_BYTES as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&3u32.to_le_bytes());
        // Issue #10: STATUS_ACCESS_DENIED from ObRegisterCallbacks (the VM run's value, as a
        // sample) is readable without a kernel debugger.
        bytes[24..28].copy_from_slice(&0xC000_0022u32.to_le_bytes());
        let ack = PolicyAck::decode(&bytes).expect("ack");
        assert!(ack.is_ok());
        assert!(ack.enforcing());
        assert_eq!((ack.active_patterns, ack.active_pids), (1, 1));
        // Flags 0x3 = enforcing + create blocking, without self-protection.
        assert!(!ack.self_protected());
        assert!(!ack.thread_protected());
        assert_eq!(ack.self_protect_status(), Some(0xC000_0022));
        assert_eq!(ack.self_protect_status_text(), "0xC0000022");

        // 0xD = enforcing + process protection + thread protection (Phase 3 M2).
        let mut protected = bytes;
        protected[20..24].copy_from_slice(&(0xDu32).to_le_bytes());
        protected[24..28].copy_from_slice(&0u32.to_le_bytes());
        let ack = PolicyAck::decode(&protected).expect("ack");
        assert!(ack.enforcing());
        assert!(ack.self_protected());
        assert!(ack.thread_protected());
        assert_eq!(ack.self_protect_status(), Some(0));
        assert_eq!(ack.self_protect_status_text(), "0x00000000");

        // Process protection without thread protection is a partial driver (M1).
        let mut process_only = bytes;
        process_only[20..24].copy_from_slice(&(0x5u32).to_le_bytes());
        let ack = PolicyAck::decode(&process_only).expect("ack");
        assert!(ack.self_protected());
        assert!(!ack.thread_protected());

        let mut rejected = bytes;
        rejected[8..12].copy_from_slice(&(0xC000_0023u32).to_le_bytes());
        assert!(!PolicyAck::decode(&rejected).expect("ack").is_ok());

        let mut foreign = bytes;
        foreign[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(PolicyAck::decode(&foreign), Err(DecodeError::BadVersion(9)));
        assert_eq!(
            PolicyAck::decode(&bytes[..POLICY_ACK_BYTES - 1]),
            Err(DecodeError::TooShort)
        );
    }

    #[test]
    fn a_pre_issue_10_acknowledgement_is_read_without_its_status() {
        // A driver built before the field existed answers 24 bytes. The flags are still
        // meaningful (self-protection failed), so the answer is accepted and the status is
        // reported as unknown - never as 0, which would read as "registered, all good".
        let mut legacy = [0u8; POLICY_ACK_LEGACY_BYTES];
        legacy[0..4].copy_from_slice(&(POLICY_ACK_LEGACY_BYTES as u32).to_le_bytes());
        legacy[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        legacy[12..16].copy_from_slice(&1u32.to_le_bytes());
        legacy[16..20].copy_from_slice(&1u32.to_le_bytes());
        legacy[20..24].copy_from_slice(&3u32.to_le_bytes());
        let ack = PolicyAck::decode(&legacy).expect("legacy ack");
        assert!(ack.is_ok() && ack.enforcing());
        assert!(!ack.self_protected());
        assert_eq!(ack.self_protect_status(), None);
        assert_eq!(ack.self_protect_status_text(), "unknown");

        // A size that is neither layout is not guessed at.
        let mut between = [0u8; POLICY_ACK_BYTES];
        between[0..4].copy_from_slice(&30u32.to_le_bytes());
        between[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        assert_eq!(PolicyAck::decode(&between), Err(DecodeError::BadSize(30)));

        // Size says 32 but only 24 bytes arrived: the message was truncated in transit.
        let mut truncated = [0u8; POLICY_ACK_BYTES];
        truncated[0..4].copy_from_slice(&(POLICY_ACK_BYTES as u32).to_le_bytes());
        truncated[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        assert_eq!(
            PolicyAck::decode(&truncated[..POLICY_ACK_LEGACY_BYTES]),
            Err(DecodeError::TooShort)
        );
    }

    #[test]
    fn the_reader_blocks_every_canary_event_and_queues_it() {
        let messages = vec![
            IncomingMessage {
                message_id: 11,
                reply_length: (FLT_HEADER_BYTES + VERDICT_BYTES) as u32,
                event: sample_event(1),
            },
            IncomingMessage {
                message_id: 12,
                reply_length: (FLT_HEADER_BYTES + VERDICT_BYTES) as u32,
                event: KernelEvent {
                    decision_id: 2,
                    operation: FileOperation::Delete,
                    ..sample_event(2)
                },
            },
        ];
        let port = Arc::new(MockPort::with_messages(messages));
        let queue = Arc::new(KernelEventQueue::default());
        let counters = Arc::new(PortCounters::default());

        // The mock disconnects after the scripted messages, so this returns.
        run_reader(
            port.clone(),
            queue.clone(),
            counters.clone(),
            Arc::new(AtomicBool::new(false)),
        );

        assert_eq!(port.replies(), vec![(11, 1, true), (12, 2, true)]);
        assert_eq!(counters.received.load(Ordering::Relaxed), 2);
        assert_eq!(counters.blocked.load(Ordering::Relaxed), 2);
        assert_eq!(queue.len(), 2);
        let mut seen = Vec::new();
        queue.drain(|event, _now| seen.push(event.decision_id), 8);
        assert_eq!(seen, vec![1, 2]);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_message_without_a_reply_request_is_still_queued_but_not_answered() {
        let port = Arc::new(MockPort::with_messages(vec![IncomingMessage {
            message_id: 21,
            reply_length: 0,
            event: sample_event(3),
        }]));
        let queue = Arc::new(KernelEventQueue::default());
        let counters = Arc::new(PortCounters::default());
        run_reader(
            port.clone(),
            queue.clone(),
            counters.clone(),
            Arc::new(AtomicBool::new(false)),
        );
        assert!(port.replies().is_empty());
        assert_eq!(queue.len(), 1);
        assert_eq!(counters.received.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_reader_stops_on_a_protocol_error_instead_of_spinning() {
        struct Broken;
        impl FilterPort for Broken {
            fn connect() -> Result<Self, PortError> {
                Ok(Self)
            }
            fn configure(&self, _request: &PolicyRequest) -> Result<PolicyAck, PortError> {
                Err(PortError::Unavailable)
            }
            fn read_message(&self) -> Result<IncomingMessage, PortError> {
                Err(PortError::Protocol(DecodeError::TooShort))
            }
            fn reply(
                &self,
                _message_id: u64,
                _decision_id: u32,
                _block: bool,
            ) -> Result<(), PortError> {
                Ok(())
            }
            fn close(&self) {}
        }

        let counters = Arc::new(PortCounters::default());
        run_reader(
            Arc::new(Broken),
            Arc::new(KernelEventQueue::default()),
            counters.clone(),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(counters.errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_queue_is_bounded_and_counts_what_it_dropped() {
        let queue = KernelEventQueue::default();
        for decision_id in 0..(QUEUE_CAPACITY as u32 + 5) {
            queue.push(sample_event(decision_id), 1);
        }
        assert_eq!(queue.len(), QUEUE_CAPACITY);
        assert_eq!(queue.dropped(), 5);
        let mut first = None;
        queue.drain(
            |event, _now| {
                if first.is_none() {
                    first = Some(event.decision_id);
                }
            },
            1,
        );
        // The oldest entries were dropped, so the queue starts at 5.
        assert_eq!(first, Some(5));
    }

    #[test]
    fn a_missing_driver_is_reported_as_unavailable_not_as_a_crash() {
        // On Linux the placeholder port refuses to connect, which is exactly the
        // "driver not loaded" path the service must survive (graceful fallback).
        let request = PolicyRequest::for_service(1, 500);
        let result = start(
            &request,
            Arc::new(KernelEventQueue::default()),
            Arc::new(PortCounters::default()),
        );
        assert!(result.is_err());
        let error = result.err().expect("error");
        // Linux: no minifilter exists. Windows: the port is not there because the driver
        // is not loaded. Both must be a graceful "unavailable", never a panic.
        assert!(
            matches!(
                error,
                PortError::UnsupportedPlatform | PortError::Unavailable | PortError::Os(_)
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_missing_filter_port_is_classified_as_unavailable() {
        // The exact statuses Windows returns when blackwall_flt.sys is not loaded.
        for status in [
            0x8007_0002u32, // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
            0x8007_0003,    // HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)
            0x8007_006D,    // ERROR_PIPE_NOT_CONNECTED
            0x801F_0001,    // ERROR_FLT_FILTER_NOT_FOUND
            0x801F_0005,    // ERROR_FLT_INSTANCE_NOT_FOUND
            0xC000_0034,    // STATUS_OBJECT_NAME_NOT_FOUND
        ] {
            assert_eq!(
                classify_connect_error(status as i64),
                PortError::Unavailable,
                "status 0x{status:08X} should mean 'driver not loaded'"
            );
        }
        // Access denied is a real error (the port exists but refuses this caller).
        assert_eq!(
            classify_connect_error(0x8007_0005u32 as i64),
            PortError::Os(0x8007_0005)
        );
    }

    #[test]
    fn a_platform_error_keeps_its_status_for_the_log() {
        let error = classify_connect_error(0x8007_0005u32 as i64);
        assert!(error.to_string().contains("0x80070005"), "{error}");
    }
}
