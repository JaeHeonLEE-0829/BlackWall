//! `\\.\pipe\BlackWallIPC` server.
//!
//! The tray talks to the service over a framed JSON pipe (KH-008). The pipe is created
//! with an SDDL security descriptor so only `SYSTEM`, `Administrators` and the
//! interactive user can connect, and every message is parsed with the 1 MiB-capped
//! framer from [`blackwall_core::ipc`].
//!
//! Two request kinds are answered:
//!
//! * **status query** — read-only, allowed for the interactive user; answers with a
//!   [`StatusSnapshot`],
//! * **user action** — resume / terminate / host isolate; the client's token must be
//!   elevated (TDD 3.4.A), and the reply is an [`ActionResult`](blackwall_core::ipc::ActionResult)
//!   saying whether the decision was executed or refused.
//!
//! The whole request path (`parse_request` → [`crate::authz`] → [`ActionDispatcher`] →
//! reply frame) lives in platform-independent functions, so it is exercised on Linux with
//! a mock dispatcher; the Windows section below only adds the pipe itself.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use blackwall_core::ipc::{IpcMessage, StatusSnapshot, UserAction};

use crate::action_service::ActionDispatcher;
use crate::authz::ClientPrivilege;

/// SDDL that allows `SYSTEM` and `Administrators` full access and the interactive user
/// read/write on the pipe.
pub const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
/// Number of pipe instances the server creates.
pub const PIPE_INSTANCES: u32 = 4;
/// Pipe buffer size.
pub const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// A request decoded from one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Read the status snapshot.
    Status,
    /// Execute an explicit user decision.
    Action(UserAction),
}

/// Why a frame could not be turned into a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// The frame did not hold a complete message.
    Incomplete,
    /// The frame was not valid JSON for the schema.
    Malformed(String),
    /// The message kind is only sent service → tray.
    Unexpected,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::Incomplete => write!(f, "incomplete frame"),
            RequestError::Malformed(detail) => write!(f, "malformed frame: {detail}"),
            RequestError::Unexpected => write!(f, "message kind is not a request"),
        }
    }
}

/// Decodes one frame into a [`Request`].
pub fn parse_request(frame: &[u8]) -> Result<Request, RequestError> {
    match IpcMessage::from_frame(frame) {
        Ok(Some((IpcMessage::UserAction(action), _))) => Ok(Request::Action(action)),
        Ok(Some((IpcMessage::Status(_), _))) => Ok(Request::Status),
        Ok(Some(_)) => Err(RequestError::Unexpected),
        Ok(None) => Err(RequestError::Incomplete),
        Err(err) => Err(RequestError::Malformed(err.to_string())),
    }
}

/// Produces the reply frame for one request.
///
/// Never fails: a frame that cannot be decoded still gets a status snapshot back, because
/// the tray's polling loop uses "write a status query, read a status reply" as its only
/// health check, and a silent connection would look like a dead service.
pub fn reply_for(
    frame: &[u8],
    dispatcher: &dyn ActionDispatcher,
    privilege: ClientPrivilege,
    now_ms: u64,
) -> Vec<u8> {
    let message = match parse_request(frame) {
        Ok(Request::Action(action)) => {
            IpcMessage::ActionResult(dispatcher.dispatch(&action, privilege, now_ms))
        }
        Ok(Request::Status) | Err(_) => IpcMessage::Status(dispatcher.status(now_ms)),
    };

    message
        .to_frame()
        .unwrap_or_else(|_| status_fallback(now_ms))
}

/// Minimal status frame used only if serialisation of a real snapshot fails.
fn status_fallback(now_ms: u64) -> Vec<u8> {
    let snapshot = StatusSnapshot {
        protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
        service_version: env!("CARGO_PKG_VERSION").to_string(),
        protected: false,
        host_isolated: false,
        uptime_secs: 0,
        frozen_processes: Vec::new(),
        active_alerts: 0,
        watched_directories: Vec::new(),
        captured_at_ms: now_ms,
    };
    IpcMessage::Status(snapshot)
        .to_frame()
        .unwrap_or_else(|_| vec![0, 0, 0, 0])
}

/// Handle to a running pipe server.
#[derive(Debug)]
pub struct PipeServer {
    #[cfg(windows)]
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl PipeServer {
    /// Stops accepting new connections (the process exit closes the pipe).
    pub fn stop(&self) {
        #[cfg(windows)]
        {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Starts the pipe server thread.
///
/// `dispatcher` is shared with the detection loop: it answers status queries itself and
/// performs user actions under the authorization rule.
pub fn start(
    dispatcher: Arc<dyn ActionDispatcher>,
    logger: Arc<crate::logging::Logger>,
) -> std::io::Result<PipeServer> {
    #[cfg(windows)]
    {
        imp::start(dispatcher, logger)
    }

    #[cfg(not(windows))]
    {
        let _ = (dispatcher, logger);
        Ok(PipeServer {})
    }
}

/// `true` when this platform implements the named pipe server.
pub const fn available() -> bool {
    cfg!(windows)
}

/// Current wall-clock milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use blackwall_core::ipc::PIPE_NAME;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    use crate::action_service::ActionDispatcher;
    use crate::authz;
    use crate::logging::Logger;

    use super::{now_ms, reply_for, PipeServer, PIPE_BUFFER_BYTES, PIPE_INSTANCES, PIPE_SDDL};

    /// SDDL revision 1.
    const SDDL_REVISION_1: u32 = 1;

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

    struct OwnedLocal(HLOCAL);

    impl Drop for OwnedLocal {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: allocation returned by the SDDL converter and owned here.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    pub fn start(
        dispatcher: Arc<dyn ActionDispatcher>,
        logger: Arc<Logger>,
    ) -> std::io::Result<PipeServer> {
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();

        std::thread::Builder::new()
            .name("bw-ipc-pipe".to_string())
            .spawn(move || run(&server_stop, &dispatcher, &logger))
            .map_err(std::io::Error::other)?;

        Ok(PipeServer { stop })
    }

    fn run(stop: &AtomicBool, dispatcher: &Arc<dyn ActionDispatcher>, logger: &Arc<Logger>) {
        let mut wide: Vec<u16> = PIPE_NAME.encode_utf16().collect();
        wide.push(0);

        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut attributes = SECURITY_ATTRIBUTES::default();

        // SAFETY: SDDL is static and NUL-terminated; the descriptor is freed by the guard.
        let sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        };

        let descriptor_guard = if converted.is_ok() {
            attributes.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
            attributes.lpSecurityDescriptor = descriptor.0;
            attributes.bInheritHandle = false.into();
            Some(OwnedLocal(HLOCAL(descriptor.0)))
        } else {
            logger.warn(
                "pipe_sddl_failed",
                &[("detail", "using default ACL".to_string())],
            );
            None
        };

        // Keep one instance listening at all times: the next instance is created
        // *before* the current client is served, so a client that connects in the gap
        // between two requests never finds the pipe name missing (KH-018).
        let Some(mut listening) =
            arm_instance(&wide, &attributes, descriptor_guard.is_some(), stop, logger)
        else {
            return;
        };

        while !stop.load(Ordering::SeqCst) {
            if !wait_for_client(listening.0, logger) {
                // This instance is unusable (the name was closed or the wait failed):
                // replace it instead of spinning on it.
                match arm_instance(&wide, &attributes, descriptor_guard.is_some(), stop, logger) {
                    Some(next) => listening = next,
                    None => return,
                }
                continue;
            }

            // Best effort: arm the next instance first, so there is no gap while this
            // client is being served.
            let next = create_instance(&wide, &attributes, descriptor_guard.is_some())
                .ok()
                .map(OwnedHandle);

            serve_client(listening.0, dispatcher);

            // SAFETY: disconnects this instance before the guard closes it.
            unsafe {
                let _ = DisconnectNamedPipe(listening.0);
            }

            let next = match next {
                Some(next) => Some(next),
                None => arm_instance(&wide, &attributes, descriptor_guard.is_some(), stop, logger),
            };
            match next {
                Some(next) => listening = next,
                None => return,
            }
        }
    }

    /// Creates a pipe instance, retrying (and logging) until it succeeds or the service
    /// is asked to stop. Returns `None` only when stopping.
    fn arm_instance(
        wide: &[u16],
        attributes: &SECURITY_ATTRIBUTES,
        secured: bool,
        stop: &AtomicBool,
        logger: &Arc<Logger>,
    ) -> Option<OwnedHandle> {
        loop {
            match create_instance(wide, attributes, secured) {
                Ok(handle) => return Some(OwnedHandle(handle)),
                Err(err) => {
                    logger.warn(
                        "pipe_create_failed",
                        &[("detail", format!("CreateNamedPipeW: {err}"))],
                    );
                    if stop.load(Ordering::SeqCst) {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        }
    }

    /// Creates one instance of the service pipe.
    fn create_instance(
        wide: &[u16],
        attributes: &SECURITY_ATTRIBUTES,
        secured: bool,
    ) -> windows::core::Result<HANDLE> {
        // SAFETY: name is NUL-terminated; the security attributes outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0),
                NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0),
                PIPE_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                1_000,
                if secured { Some(attributes) } else { None },
            )
        };
        if handle.is_invalid() {
            return Err(windows::core::Error::from_win32());
        }
        Ok(handle)
    }

    /// Blocks until a client connects; `false` when the instance must be replaced.
    fn wait_for_client(handle: HANDLE, logger: &Arc<Logger>) -> bool {
        // SAFETY: `handle` is a named pipe instance created above.
        let connected = unsafe { ConnectNamedPipe(handle, None) };
        if connected.is_ok() {
            return true;
        }
        // SAFETY: reads the thread-local last error.
        let error = unsafe { GetLastError() };
        if error == ERROR_PIPE_CONNECTED {
            return true;
        }
        logger.warn(
            "pipe_connect_failed",
            &[("detail", format!("ConnectNamedPipe: {error:?}"))],
        );
        false
    }

    fn serve_client(handle: HANDLE, dispatcher: &Arc<dyn ActionDispatcher>) {
        let mut buffer = vec![0u8; PIPE_BUFFER_BYTES as usize];
        let mut read: u32 = 0;

        // SAFETY: buffer and count are valid; the handle is a connected pipe.
        let ok = unsafe { ReadFile(handle, Some(&mut buffer), Some(&mut read), None) };

        if ok.is_err() || read == 0 {
            return;
        }

        // The client's own token decides whether a control action may run. This is read
        // per request: an unelevated tray cannot gain rights by reusing a connection.
        let privilege = authz::privilege(handle);
        let frame = reply_for(
            &buffer[..read as usize],
            dispatcher.as_ref(),
            privilege,
            now_ms(),
        );

        // SAFETY: our own frame buffer, written into the connected pipe.
        let mut written: u32 = 0;
        let wrote = unsafe { WriteFile(handle, Some(&frame), Some(&mut written), None) };
        if wrote.is_err() {
            return;
        }

        // Deliver before the instance is torn down. `DisconnectNamedPipe` (in the accept
        // loop) discards data the client has not read yet, and the client reads the reply
        // *after* its write completes — a few microseconds that a busy machine can stretch.
        // A lost reply after a *successful* action is the worst outcome this protocol can
        // produce: the user presses [프로세스 종료] again and is told "Access is denied",
        // or believes the isolation was not lifted. On a blocking pipe `FlushFileBuffers`
        // waits until the client has drained the buffer, which is exactly the guarantee
        // needed here (KH-066). The client always reads and has its own 5 s deadline, so
        // this cannot wait forever on one of our own clients.
        // SAFETY: the handle is a connected pipe owned by this loop.
        unsafe {
            let _ = FlushFileBuffers(handle);
        }
    }

    /// Keeps the unused import warning away when the pipe server compiles without clients.
    #[allow(dead_code)]
    fn action_name(action: &blackwall_core::ipc::UserAction) -> &'static str {
        action.name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use blackwall_core::ipc::{ActionResult, FrozenProcess, SignalHit};
    use blackwall_core::scorer::Severity;

    struct RecordingDispatcher {
        calls: Mutex<Vec<(String, ClientPrivilege)>>,
        accepted: bool,
    }

    impl RecordingDispatcher {
        fn new(accepted: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                accepted,
            }
        }
    }

    impl ActionDispatcher for RecordingDispatcher {
        fn status(&self, now_ms: u64) -> StatusSnapshot {
            StatusSnapshot {
                protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
                service_version: "0.1.0".to_string(),
                protected: true,
                host_isolated: false,
                uptime_secs: 5,
                frozen_processes: vec![FrozenProcess {
                    pid: 4242,
                    group_id: 4242,
                    image_path: r"C:\BlackWallSandbox\sim.exe".to_string(),
                    score: 100,
                    frozen_at_ms: 1,
                    dump_path: None,
                }],
                active_alerts: 1,
                watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
                captured_at_ms: now_ms,
            }
        }

        fn dispatch(
            &self,
            action: &UserAction,
            privilege: ClientPrivilege,
            now_ms: u64,
        ) -> ActionResult {
            self.calls
                .lock()
                .expect("lock")
                .push((action.name().to_string(), privilege));
            let pid = action.target_pid();
            if self.accepted {
                ActionResult::new(action, pid, true, "resume:4242:ok", now_ms)
            } else {
                ActionResult::new(action, pid, false, "elevation_required", now_ms)
            }
        }
    }

    fn frame_of(action: UserAction) -> Vec<u8> {
        IpcMessage::UserAction(action).to_frame().expect("frame")
    }

    #[test]
    fn a_status_query_is_answered_with_a_snapshot() {
        let dispatcher = RecordingDispatcher::new(true);
        let query = IpcMessage::Status(dispatcher.status(1))
            .to_frame()
            .expect("frame");

        let reply = reply_for(&query, &dispatcher, ClientPrivilege::StandardUser, 9);
        let (message, _) = IpcMessage::from_frame(&reply)
            .expect("parse")
            .expect("complete");

        match message {
            IpcMessage::Status(status) => {
                assert_eq!(status.frozen_processes.len(), 1);
                assert_eq!(status.captured_at_ms, 9);
            }
            other => panic!("expected status, got {other:?}"),
        }
        assert!(
            dispatcher.calls.lock().expect("lock").is_empty(),
            "a status query must not execute anything"
        );
    }

    #[test]
    fn a_false_positive_resume_is_executed_and_reported() {
        let dispatcher = RecordingDispatcher::new(true);
        let frame = frame_of(UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: None,
        });

        let reply = reply_for(&frame, &dispatcher, ClientPrivilege::Elevated, 11);
        let (message, _) = IpcMessage::from_frame(&reply)
            .expect("parse")
            .expect("complete");

        match message {
            IpcMessage::ActionResult(result) => {
                assert!(result.accepted);
                assert_eq!(result.action, "false_positive_resume");
                assert_eq!(result.pid, Some(4242));
                assert_eq!(result.completed_at_ms, 11);
            }
            other => panic!("expected an action result, got {other:?}"),
        }

        let calls = dispatcher.calls.lock().expect("lock").clone();
        assert_eq!(
            calls,
            vec![(
                "false_positive_resume".to_string(),
                ClientPrivilege::Elevated
            )]
        );
    }

    #[test]
    fn a_refused_action_comes_back_as_not_accepted() {
        let dispatcher = RecordingDispatcher::new(false);
        let frame = frame_of(UserAction::Terminate {
            pid: 7,
            group_id: None,
        });

        let reply = reply_for(&frame, &dispatcher, ClientPrivilege::StandardUser, 3);
        let (message, _) = IpcMessage::from_frame(&reply)
            .expect("parse")
            .expect("complete");
        match message {
            IpcMessage::ActionResult(result) => {
                assert!(!result.accepted);
                assert_eq!(result.detail, "elevation_required");
            }
            other => panic!("expected an action result, got {other:?}"),
        }
    }

    #[test]
    fn parse_request_classifies_frames() {
        assert_eq!(
            parse_request(&frame_of(UserAction::HostUnisolate)),
            Ok(Request::Action(UserAction::HostUnisolate))
        );

        let status = IpcMessage::Status(RecordingDispatcher::new(true).status(1))
            .to_frame()
            .expect("frame");
        assert_eq!(parse_request(&status), Ok(Request::Status));

        assert_eq!(parse_request(&[1, 0, 0, 0]), Err(RequestError::Incomplete));

        let alert = IpcMessage::Alert(blackwall_core::ipc::AlertEvent {
            event_id: "x".to_string(),
            pid: 1,
            group_id: 1,
            image_path: "x".to_string(),
            command_line: None,
            sha256: None,
            score: 100,
            severity: Severity::Critical,
            signals: vec![SignalHit::new(
                blackwall_core::scorer::Signal::CanaryModify,
                1,
                1,
            )],
            detected_at_ms: 1,
            quarantine_dir: None,
            frozen: true,
        })
        .to_frame()
        .expect("frame");
        assert_eq!(parse_request(&alert), Err(RequestError::Unexpected));
    }

    #[test]
    fn an_undecodable_frame_still_gets_a_status_reply() {
        let dispatcher = RecordingDispatcher::new(true);
        let reply = reply_for(
            &[0xff, 0x00, 0x00, 0x00, 0x7b],
            &dispatcher,
            ClientPrivilege::Unknown,
            4,
        );
        let (message, _) = IpcMessage::from_frame(&reply)
            .expect("parse")
            .expect("complete");
        assert!(matches!(message, IpcMessage::Status(_)));
        assert!(dispatcher.calls.lock().expect("lock").is_empty());
    }

    #[test]
    fn sddl_restricts_the_pipe_to_system_admin_and_interactive_user() {
        assert!(PIPE_SDDL.contains(";;;SY"));
        assert!(PIPE_SDDL.contains(";;;BA"));
        assert!(PIPE_SDDL.contains(";;;IU"));
        assert!(!PIPE_SDDL.contains(";;;WD"), "everyone must not be allowed");
    }

    #[test]
    fn pipe_name_matches_the_ipc_contract() {
        assert_eq!(blackwall_core::ipc::PIPE_NAME, r"\\.\pipe\BlackWallIPC");
    }

    #[test]
    fn stop_is_idempotent() {
        if available() {
            return;
        }
        #[cfg(windows)]
        let server = PipeServer {
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        #[cfg(not(windows))]
        let server = PipeServer {};
        server.stop();
        server.stop();
    }

    #[test]
    fn now_ms_is_plausible() {
        assert!(now_ms() > 1_600_000_000_000);
    }
}
