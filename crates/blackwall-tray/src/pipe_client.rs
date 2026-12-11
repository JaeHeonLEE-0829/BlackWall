//! Named-pipe client for `\\.\pipe\BlackWallIPC`.
//!
//! The wire format is the shared framer from [`blackwall_core::ipc`]: a 4-byte little
//! endian length followed by UTF-8 JSON. This module owns the *protocol* half — build the
//! request, read one reply frame, decode it — behind the [`PipeTransport`] trait, so the
//! tray's service conversation is unit tested on Linux with a scripted transport, while
//! [`WindowsPipeTransport`] supplies the `CreateFileW` / `ReadFile` / `WriteFile` half.
//!
//! One connection carries exactly one request and one reply: the service creates the pipe
//! instances in blocking mode and serves a client until it disconnects. That keeps the
//! service side simple and means a stale connection can never deliver a reply to the
//! wrong request.
//!
//! The Windows transport is the only consumer of the OS half; the rest of this module
//! (framing, reply decoding, transport errors) is exercised on Linux with a scripted
//! transport, which is why this module opts out of the per-platform dead-code lint.

#![allow(dead_code)]

use std::fmt;

use blackwall_core::ipc::{ActionResult, IpcMessage, StatusSnapshot, UserAction};

/// Largest reply the client will buffer (matches the service cap).
pub const MAX_REPLY_BYTES: usize = blackwall_core::ipc::MAX_FRAME_BYTES;

/// Transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The service pipe does not exist (service stopped or never started).
    Unavailable(String),
    /// The OS call failed.
    Io(String),
    /// The reply was not a frame this client understands.
    Protocol(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Unavailable(detail) => write!(f, "pipe unavailable: {detail}"),
            TransportError::Io(detail) => write!(f, "pipe I/O failed: {detail}"),
            TransportError::Protocol(detail) => write!(f, "unexpected reply: {detail}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// A bidirectional, one-request-at-a-time pipe.
pub trait PipeTransport {
    /// Sends `request` and returns the reply frame body (without the length prefix).
    fn round_trip(&mut self, request: &IpcMessage) -> Result<IpcMessage, TransportError>;
}

/// Reply to a user action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionReply {
    /// The service executed or refused the decision (protocol ≥ 2).
    Confirmed(ActionResult),
    /// An older service answered with a status snapshot instead. The tray reports this
    /// honestly instead of pretending the action succeeded.
    Unconfirmed(StatusSnapshot),
}

/// Tray-side IPC client.
pub struct PipeClient<T: PipeTransport> {
    transport: T,
}

impl<T: PipeTransport> PipeClient<T> {
    /// Wraps an already-connected transport.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Reads the current status snapshot.
    pub fn status(&mut self) -> Result<StatusSnapshot, TransportError> {
        // Any well-formed status request works as a read; the service answers with its
        // current snapshot. Reusing the snapshot schema keeps the protocol small.
        let probe = IpcMessage::Status(StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            protected: false,
            host_isolated: false,
            uptime_secs: 0,
            frozen_processes: Vec::new(),
            active_alerts: 0,
            watched_directories: Vec::new(),
            captured_at_ms: 0,
        });

        match self.transport.round_trip(&probe)? {
            IpcMessage::Status(status) => Ok(status),
            other => Err(TransportError::Protocol(format!(
                "expected a status snapshot, got {other:?}"
            ))),
        }
    }

    /// Sends one user decision.
    pub fn action(&mut self, action: &UserAction) -> Result<ActionReply, TransportError> {
        match self
            .transport
            .round_trip(&IpcMessage::UserAction(action.clone()))?
        {
            IpcMessage::ActionResult(result) => Ok(ActionReply::Confirmed(result)),
            IpcMessage::Status(status) => Ok(ActionReply::Unconfirmed(status)),
            other => Err(TransportError::Protocol(format!(
                "expected an action result, got {other:?}"
            ))),
        }
    }
}

/// Reads one complete frame out of a byte buffer, growing it as needed.
///
/// `read` is called for more bytes; it returns `Ok(0)` at end of stream.
pub fn read_reply(
    buffer: &mut Vec<u8>,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, TransportError>,
) -> Result<IpcMessage, TransportError> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((message, consumed)) = IpcMessage::from_frame(buffer)
            .map_err(|err| TransportError::Protocol(err.to_string()))?
        {
            buffer.drain(..consumed);
            return Ok(message);
        }
        if buffer.len() > MAX_REPLY_BYTES {
            return Err(TransportError::Protocol(
                "reply exceeds the frame limit".to_string(),
            ));
        }
        let count = read(&mut chunk)?;
        if count == 0 {
            return Err(TransportError::Protocol(
                "service closed the pipe before replying".to_string(),
            ));
        }
        buffer.extend_from_slice(&chunk[..count]);
    }
}

/// Transport that is never usable: the service pipe exists on Windows only.
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableTransport;

#[cfg(not(windows))]
impl PipeTransport for UnavailableTransport {
    fn round_trip(&mut self, _request: &IpcMessage) -> Result<IpcMessage, TransportError> {
        Err(TransportError::Unavailable(
            "the BlackWall service pipe exists on Windows only".to_string(),
        ))
    }
}

#[cfg(windows)]
pub use windows_impl::WindowsPipeTransport;

#[cfg(windows)]
mod windows_impl {
    use blackwall_core::ipc::{IpcMessage, PIPE_NAME};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

    use super::{read_reply, PipeTransport, TransportError};

    /// How many times a client retries before calling the service unreachable.
    ///
    /// The service arms its pipe instances one at a time, so between serving a client and
    /// creating the next instance there is a sub-millisecond window in which the pipe name
    /// does not exist at all (`ERROR_FILE_NOT_FOUND`, not `ERROR_PIPE_BUSY`). A single
    /// `CreateFileW` inside that window would otherwise be reported as "the service is
    /// gone" — exactly the one flake a CI run saw (KH-018).
    const CONNECT_ATTEMPTS: usize = 12;
    /// Upper bound of one `WaitNamedPipeW`, in milliseconds.
    const CONNECT_WAIT_MS: u32 = 100;
    /// Extra pause between attempts: `WaitNamedPipeW` returns immediately when the pipe
    /// does not exist yet, so there is nothing to wait for.
    const CONNECT_RETRY_SLEEP: std::time::Duration = std::time::Duration::from_millis(25);
    /// Upper bound for one write or read, so a wedged service can never block the tray or
    /// the headless CLI forever (KH-022).
    const IO_TIMEOUT_MS: u32 = 5_000;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Real named-pipe transport, overlapped so every operation has a deadline.
    pub struct WindowsPipeTransport {
        handle: OwnedHandle,
        event: OwnedHandle,
    }

    impl WindowsPipeTransport {
        /// Connects to `\\.\pipe\BlackWallIPC`, waiting briefly if every instance is busy.
        pub fn connect() -> Result<Self, TransportError> {
            let mut wide: Vec<u16> = PIPE_NAME.encode_utf16().collect();
            wide.push(0);

            let mut last_error = String::from("no attempt was made");

            for attempt in 0..CONNECT_ATTEMPTS {
                // SAFETY: NUL-terminated name and plain Win32 arguments.
                let handle = unsafe {
                    CreateFileW(
                        PCWSTR(wide.as_ptr()),
                        (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                        FILE_SHARE_NONE,
                        None,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                        None,
                    )
                };

                match handle {
                    Ok(handle) => {
                        // One manual-reset event, reused by every operation of this
                        // connection; each operation resets it first.
                        // SAFETY: no name, no attributes; the handle is owned here.
                        let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                            .map_err(|err| TransportError::Io(format!("CreateEventW: {err}")))?;
                        return Ok(Self {
                            handle: OwnedHandle(handle),
                            event: OwnedHandle(event),
                        });
                    }
                    Err(err) => {
                        last_error = format!("{err}");
                        if attempt + 1 == CONNECT_ATTEMPTS {
                            break;
                        }
                        // Waits for a busy instance to free up; returns immediately when the
                        // service is between instances, hence the short sleep afterwards.
                        // SAFETY: name is NUL-terminated; the wait is bounded.
                        let _ = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), CONNECT_WAIT_MS) };
                        std::thread::sleep(CONNECT_RETRY_SLEEP);
                    }
                }
            }

            Err(TransportError::Unavailable(format!(
                "{PIPE_NAME}: {last_error} (after {CONNECT_ATTEMPTS} attempts)"
            )))
        }

        /// Waits for the event after an overlapped call and reports the transferred bytes.
        fn complete(
            &self,
            overlapped: &mut OVERLAPPED,
            what: &'static str,
        ) -> Result<usize, TransportError> {
            // SAFETY: our own event handle.
            let waited = unsafe { WaitForSingleObject(self.event.0, IO_TIMEOUT_MS) };
            if waited == WAIT_TIMEOUT {
                return Err(TransportError::Io(format!(
                    "{what}: the service did not answer within {IO_TIMEOUT_MS} ms"
                )));
            }
            if waited != WAIT_OBJECT_0 {
                return Err(TransportError::Io(format!(
                    "{what}: WaitForSingleObject returned {waited:?}"
                )));
            }

            let mut transferred: u32 = 0;
            // SAFETY: the overlapped structure belongs to the completed operation.
            unsafe {
                GetOverlappedResult(self.handle.0, overlapped, &mut transferred, false)
                    .map_err(|err| TransportError::Io(format!("{what}: {err}")))?;
            }
            Ok(transferred as usize)
        }
    }

    impl PipeTransport for WindowsPipeTransport {
        fn round_trip(&mut self, request: &IpcMessage) -> Result<IpcMessage, TransportError> {
            let frame = request
                .to_frame()
                .map_err(|err| TransportError::Protocol(err.to_string()))?;

            let mut overlapped = OVERLAPPED {
                hEvent: self.event.0,
                ..Default::default()
            };
            // The event is manual-reset and reused: clear the previous completion first,
            // otherwise the wait would return before this operation has finished.
            // SAFETY: our own event handle.
            unsafe {
                let _ = ResetEvent(self.event.0);
            }
            // SAFETY: our own frame buffer, a valid overlapped structure with our event.
            let started =
                unsafe { WriteFile(self.handle.0, Some(&frame), None, Some(&mut overlapped)) };
            if let Err(err) = &started {
                // ERROR_IO_PENDING is the normal answer for an overlapped operation: the
                // HRESULT is HRESULT_FROM_WIN32(997), not the raw 997 (KH-022).
                if err.code() != ERROR_IO_PENDING.to_hresult() {
                    return Err(TransportError::Io(format!("WriteFile: {err}")));
                }
            }
            let written = self.complete(&mut overlapped, "WriteFile")?;
            if written != frame.len() {
                return Err(TransportError::Io(format!(
                    "short write: {written} of {} bytes",
                    frame.len()
                )));
            }

            let mut buffer = Vec::with_capacity(4096);
            read_reply(&mut buffer, |chunk| {
                let mut read_overlapped = OVERLAPPED {
                    hEvent: self.event.0,
                    ..Default::default()
                };
                // SAFETY: our own event handle; see the write path above.
                unsafe {
                    let _ = ResetEvent(self.event.0);
                }
                // SAFETY: chunk is a live buffer and the overlapped structure owns our event.
                let started = unsafe {
                    ReadFile(self.handle.0, Some(chunk), None, Some(&mut read_overlapped))
                };
                if let Err(err) = &started {
                    if err.code() != ERROR_IO_PENDING.to_hresult() {
                        return Err(TransportError::Io(format!("ReadFile: {err}")));
                    }
                }
                self.complete(&mut read_overlapped, "ReadFile")
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::ipc::{FrozenProcess, IpcMessage, StatusSnapshot};

    #[derive(Default)]
    struct ScriptedTransport {
        requests: Vec<IpcMessage>,
        reply: Option<IpcMessage>,
        error: Option<TransportError>,
    }

    impl PipeTransport for ScriptedTransport {
        fn round_trip(&mut self, request: &IpcMessage) -> Result<IpcMessage, TransportError> {
            self.requests.push(request.clone());
            if let Some(error) = self.error.clone() {
                return Err(error);
            }
            self.reply
                .clone()
                .ok_or_else(|| TransportError::Unavailable("no scripted reply".into()))
        }
    }

    fn status() -> StatusSnapshot {
        StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated: false,
            uptime_secs: 3,
            frozen_processes: vec![FrozenProcess {
                pid: 4242,
                group_id: 4242,
                image_path: r"C:\BlackWallSandbox\sim.exe".to_string(),
                score: 100,
                frozen_at_ms: 2,
                dump_path: None,
            }],
            active_alerts: 1,
            watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
            captured_at_ms: 9,
        }
    }

    #[test]
    fn status_request_is_answered_by_the_service_snapshot() {
        let transport = ScriptedTransport {
            reply: Some(IpcMessage::Status(status())),
            ..ScriptedTransport::default()
        };
        let mut client = PipeClient::new(transport);
        let snapshot = client.status().expect("status");
        assert_eq!(snapshot.frozen_processes.len(), 1);
        assert_eq!(
            snapshot.protocol_version,
            blackwall_core::ipc::PROTOCOL_VERSION
        );
    }

    #[test]
    fn an_action_is_sent_as_user_action_and_the_result_decoded() {
        let action = UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: None,
        };
        let transport = ScriptedTransport {
            reply: Some(IpcMessage::ActionResult(ActionResult::new(
                &action,
                Some(4242),
                true,
                "resume:4242:ok",
                5,
            ))),
            ..ScriptedTransport::default()
        };
        let mut client = PipeClient::new(transport);
        let reply = client.action(&action).expect("action");
        match reply {
            ActionReply::Confirmed(result) => {
                assert!(result.accepted);
                assert_eq!(result.detail, "resume:4242:ok");
            }
            other => panic!("unexpected reply {other:?}"),
        }
    }

    #[test]
    fn a_status_only_reply_from_an_old_service_is_reported_as_unconfirmed() {
        let transport = ScriptedTransport {
            reply: Some(IpcMessage::Status(status())),
            ..ScriptedTransport::default()
        };
        let mut client = PipeClient::new(transport);
        let reply = client.action(&UserAction::HostUnisolate).expect("action");
        assert!(matches!(reply, ActionReply::Unconfirmed(_)));
    }

    #[test]
    fn transport_errors_are_propagated() {
        let transport = ScriptedTransport {
            error: Some(TransportError::Unavailable("no service".to_string())),
            ..ScriptedTransport::default()
        };
        let mut client = PipeClient::new(transport);
        let error = client.status().expect_err("must fail");
        assert!(error.to_string().contains("no service"));
    }

    #[test]
    fn a_wrong_reply_kind_is_a_protocol_error() {
        let transport = ScriptedTransport {
            reply: Some(IpcMessage::UserAction(UserAction::HostUnisolate)),
            ..ScriptedTransport::default()
        };
        let mut client = PipeClient::new(transport);
        assert!(matches!(client.status(), Err(TransportError::Protocol(_))));
    }

    #[test]
    fn read_reply_handles_frames_split_across_reads() {
        let message = IpcMessage::Status(status());
        let frame = message.to_frame().expect("frame");
        let mut buffer = Vec::new();
        let mut sent = 0usize;

        let parsed = read_reply(&mut buffer, |chunk| {
            // Deliver at most 3 bytes per read: every read splits the header/body.
            let remaining = frame.len() - sent;
            let take = remaining.min(3).min(chunk.len());
            chunk[..take].copy_from_slice(&frame[sent..sent + take]);
            sent += take;
            Ok(take)
        })
        .expect("reply");

        assert_eq!(parsed, message);
        assert!(buffer.is_empty(), "the consumed frame must be drained");
    }

    #[test]
    fn an_end_of_stream_before_a_frame_is_an_error() {
        let mut buffer = Vec::new();
        let error = read_reply(&mut buffer, |_chunk| Ok(0)).expect_err("must fail");
        assert!(error.to_string().contains("closed the pipe"));
    }
}
