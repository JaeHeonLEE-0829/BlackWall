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

/// First pause between two status reads, in milliseconds.
const INITIAL_BACKOFF_MS: u64 = 80;
/// Longest pause between two status reads, in milliseconds.
const MAX_BACKOFF_MS: u64 = 640;

/// Transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No pipe lane could be opened: the service is stopped, restarting, being updated or busy
    /// (the client cannot tell which).
    Unavailable(String),
    /// The service is running but this process may not talk to it.
    ///
    /// `CreateFileW` answers `ERROR_ACCESS_DENIED` (5) when the pipe's security descriptor
    /// refuses the caller — a background service hardened against a standard user token, or
    /// a tray started as a different account. It is *not* the same failure as "the service
    /// is stopped", and telling the two apart is what lets the UI say "관리자 권한으로
    /// 실행하십시오" instead of "서비스가 꺼져 있습니다".
    AccessDenied(String),
    /// The OS call failed.
    Io(String),
    /// The reply was not a frame this client understands.
    Protocol(String),
    /// The pipe name is served by a process that is not this installation's service
    /// (hardening wave 17).
    ///
    /// A named pipe is created by whoever asks for the name first, and the same name accepts
    /// more than one server. An unelevated program can therefore hold
    /// `\\.\pipe\BlackWallIPCControl` and answer a status request with a snapshot that says
    /// **protected** — the tray would paint a green shield over a machine nobody is guarding,
    /// and a `[오탐: 재개]` would be "accepted" by a process that resumes nothing.
    Impostor(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Unavailable(detail) => write!(f, "pipe unavailable: {detail}"),
            TransportError::AccessDenied(detail) => write!(f, "pipe access denied: {detail}"),
            TransportError::Io(detail) => write!(f, "pipe I/O failed: {detail}"),
            TransportError::Protocol(detail) => write!(f, "unexpected reply: {detail}"),
            TransportError::Impostor(detail) => {
                write!(f, "the pipe is served by somebody else: {detail}")
            }
        }
    }
}

impl TransportError {
    /// The user-facing Korean sentence the tray shows for this failure.
    ///
    /// Written as instructions, not as an error code: during an incident the user needs to
    /// know what to do next without reading the log.
    pub fn remediation(&self) -> &'static str {
        match self {
            TransportError::Unavailable(_) => {
                "BlackWall 서비스에 연결할 수 없습니다. 서비스가 멈췄을 수도 있고, 다시 시작·업데이트 중이거나 바쁠 수도 있습니다. 잠시 후에도 같으면 관리자 명령 창에서 `sc query BlackWall`로 상태를 확인하고, 멈춰 있으면 `sc start BlackWall`로 시작하십시오. 인터넷이 막혀 있다면(격리 중 서비스가 멈춘 경우) `blackwall-svc --unisolate`를 관리자 권한으로 실행하면 남은 네트워크 필터가 제거됩니다."
            }
            TransportError::AccessDenied(_) => {
                "서비스는 실행 중이나 이 계정에는 연결 권한이 없습니다. 관리자 권한으로 실행하거나 서비스 DACL을 확인하십시오."
            }
            TransportError::Io(detail) if detail.contains("did not answer") => {
                "서비스가 응답하지 않습니다. 잠시 후 다시 시도하고, 계속되면 `sc query BlackWall`로 상태를 확인하십시오."
            }
            TransportError::Io(_) => {
                "통신 중 오류가 발생했습니다. 서비스 로그(%ProgramData%\\BlackWall\\logs)를 확인하십시오."
            }
            TransportError::Protocol(_) => {
                "서비스와 트레이의 버전이 맞지 않습니다. 설치 프로그램으로 같은 버전을 다시 설치하십시오."
            }
            TransportError::Impostor(_) => {
                "BlackWall 파이프를 다른 프로그램이 대신 열고 있습니다. 이 상태는 보호 상태가 아니므로 표시하지 않았습니다. 관리자 명령 창에서 `sc query BlackWall`로 서비스 상태를 확인하고, 계속되면 `--support-bundle`을 보낸 뒤 PC를 다시 시작하십시오."
            }
        }
    }

    /// `true` when trying again later can succeed.
    pub fn retryable(&self) -> bool {
        match self {
            TransportError::Unavailable(_)
            | TransportError::Io(_)
            | TransportError::Protocol(_) => true,
            // Trying again only asks the same stranger the same question.
            TransportError::AccessDenied(_) | TransportError::Impostor(_) => false,
        }
    }

    /// `true` when the failure is about permissions, not availability.
    pub fn is_access_denied(&self) -> bool {
        matches!(self, TransportError::AccessDenied(_))
    }

    /// `true` when somebody else is holding the pipe name.
    pub fn is_impostor(&self) -> bool {
        matches!(self, TransportError::Impostor(_))
    }
}

impl std::error::Error for TransportError {}

/// A bidirectional, one-request-at-a-time pipe.
pub trait PipeTransport {
    /// Sends `request` and returns the reply frame body (without the length prefix).
    fn round_trip(&mut self, request: &IpcMessage) -> Result<IpcMessage, TransportError>;

    /// Which lane answered (`control`, `main`, `scripted`, `none`).
    ///
    /// Reported by `--status-latency` so a smoke assertion can say *which* pipe answered a
    /// measurement instead of assuming the one it flooded (hardening wave 16).
    fn lane(&self) -> &'static str {
        "unknown"
    }

    /// What the process on the other end is, as far as the OS would say (wave 17).
    ///
    /// Required rather than defaulted on purpose: a transport that forgets to answer this is a
    /// transport whose report silently claims `unverified`, and the first CI run of this check
    /// did exactly that for the real service (the trait default answered while the Windows
    /// implementation's field was ignored). `unverified` is a legitimate answer for a platform
    /// without the query — it just has to be given on purpose.
    fn server(&self) -> &'static str;

    /// Why `server()` says `unverified`, when it does.
    fn server_note(&self) -> Option<String> {
        None
    }
}

/// Which IPC lane a headless command talks to (hardening wave 16).
///
/// The service serves the same requests on two pipe names: the reserved control lane
/// (`\\.\pipe\BlackWallIPCControl`) and the shared lane (`\\.\pipe\BlackWallIPC`). `Auto`
/// — what the tray itself uses — tries the reserved lane first, so a flood of the documented
/// pipe cannot delay the user's own status read or resume decision. `Main` and `Control`
/// exist so the Windows smoke can measure each lane on its own, which is how "the flood hit
/// the shared lane and the control lane still answered" becomes an observation instead of a
/// claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeChoice {
    /// Reserved lane first, shared lane second.
    Auto,
    /// Only the reserved lane (`--pipe control`).
    Control,
    /// Only the shared lane (`--pipe main`).
    Main,
}

impl PipeChoice {
    /// Parses `auto`, `control` or `main` (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "control" => Some(Self::Control),
            "main" => Some(Self::Main),
            _ => None,
        }
    }

    /// The choice as the CLI spells it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Control => "control",
            Self::Main => "main",
        }
    }

    /// The pipe names to try, in order.
    pub fn lanes(self) -> &'static [&'static str] {
        const CONTROL_ONLY: [&str; 1] = [blackwall_core::ipc::CONTROL_PIPE_NAME];
        const MAIN_ONLY: [&str; 1] = [blackwall_core::ipc::PIPE_NAME];
        match self {
            Self::Auto => &blackwall_core::ipc::CONNECT_ORDER,
            Self::Control => &CONTROL_ONLY,
            Self::Main => &MAIN_ONLY,
        }
    }
}

/// The lane a pipe name belongs to, as the report spells it.
pub fn lane_of(name: &str) -> &'static str {
    if name == blackwall_core::ipc::CONTROL_PIPE_NAME {
        "control"
    } else if name == blackwall_core::ipc::PIPE_NAME {
        "main"
    } else {
        "unknown"
    }
}

/// What the tray could learn about the process serving a pipe (hardening wave 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    /// Process id of the server, when the OS answered.
    pub pid: u32,
    /// Image path of that process, when it could be read.
    pub image: Option<std::path::PathBuf>,
    /// Whether that process's token is elevated (`None` when the token could not be read).
    pub elevated: Option<bool>,
    /// Why a field is empty, when it is (the Win32 call and its error). Never shown to a user;
    /// it is what a report says to explain `unverified` instead of shrugging.
    pub detail: Option<String>,
}

impl ServerIdentity {
    /// An identity nothing could be learned about.
    pub fn unknown(pid: u32) -> Self {
        Self {
            pid,
            image: None,
            elevated: None,
            detail: None,
        }
    }

    /// `<image> (pid <n>)` for a message, or `pid <n>` when the image is unknown.
    pub fn describe(&self) -> String {
        match &self.image {
            Some(image) => format!("{} (pid {})", image.display(), self.pid),
            None => format!("pid {}", self.pid),
        }
    }
}

/// How the tray appraises the process on the other end of the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerVerdict {
    /// The image is the `blackwall-svc.exe` that sits beside this tray: an installed pair.
    Installed,
    /// The image is called `blackwall-svc.exe` and runs elevated: a portable layout, where the
    /// two binaries were not installed side by side (program files and data folder moved).
    ServiceImage,
    /// The identity could not be read. The answers are used and the report says `unverified` —
    /// refusing here would take the tray offline on a platform that cannot answer the query.
    Unverified,
    /// Somebody else is serving the pipe name.
    Impostor,
}

impl ServerVerdict {
    /// The word the report uses (`--status-latency`'s `server=` field, logs, tests).
    pub const fn name(self) -> &'static str {
        match self {
            ServerVerdict::Installed => "installed",
            ServerVerdict::ServiceImage => "service-image",
            ServerVerdict::Unverified => "unverified",
            ServerVerdict::Impostor => "impostor",
        }
    }
}

/// The service binary this tray expects beside itself.
///
/// Both binaries are installed into the same folder (`%ProgramFiles%\BlackWall`), and the CI
/// smoke runs both out of one build directory, so the tray's own directory is the answer that
/// needs no registry read and no assumption about where the product was installed. `None`
/// when the tray cannot name its own executable (the check then falls back to the image name).
pub fn expected_service_image() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    Some(parent.join("blackwall-svc.exe"))
}

/// Appraises `server` against the service this tray belongs to.
///
/// The rule is deliberately about **who can do this without administrator rights**:
///
/// * the same image path as the installed service → trusted (only an administrator can write
///   to `%ProgramFiles%`),
/// * `blackwall-svc.exe` running elevated → trusted (a portable or moved install; replacing
///   that binary or starting it needs the same rights the service already has),
/// * anything else — including a user-space copy of `blackwall-svc.exe` started by the user —
///   is somebody else, because the service never runs unelevated.
///
/// An unreadable identity is [`ServerVerdict::Unverified`] rather than a refusal: the query
/// can fail for a protected process, and a tray that refused to read its own service on such a
/// machine would be worse than one that says it could not check.
pub fn judge_server(expected: Option<&std::path::Path>, server: &ServerIdentity) -> ServerVerdict {
    let Some(image) = server.image.as_deref() else {
        return ServerVerdict::Unverified;
    };
    if let Some(expected) = expected {
        if blackwall_core::links::path_key(expected) == blackwall_core::links::path_key(image) {
            return ServerVerdict::Installed;
        }
    }
    // The name is taken by splitting on both separators rather than with `file_name()`: the
    // tests (and a copied report) name Windows paths while running on Linux, and a path that
    // is not split there would look like an unknown program.
    let named_service = image
        .to_string_lossy()
        .rsplit(['\\', '/'])
        .next()
        .map(|name| name.eq_ignore_ascii_case("blackwall-svc.exe"))
        .unwrap_or(false);
    if named_service && server.elevated == Some(true) {
        return ServerVerdict::ServiceImage;
    }
    ServerVerdict::Impostor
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

    /// Which lane this client is connected to (`control`, `main`, ...).
    pub fn lane(&self) -> &'static str {
        self.transport.lane()
    }

    /// How the server that answered was appraised (`installed`, `unverified`, ...).
    pub fn server(&self) -> &'static str {
        self.transport.server()
    }

    /// Why that appraisal is `unverified`, when it is.
    pub fn server_note(&self) -> Option<String> {
        self.transport.server_note()
    }

    /// Reads the current status snapshot, retrying a **read** up to `attempts` times.
    ///
    /// A read is safe to repeat (unlike a user action, which is never retried
    /// automatically): the service arms one pipe instance at a time (KH-018), so a read can
    /// land in the swap window and see the pipe close before the reply. Backoff doubles per
    /// attempt and stops at [`MAX_BACKOFF_MS`], and an access-denied answer is returned at
    /// once — waiting cannot grant a permission.
    pub fn status_with_retry(&mut self, attempts: usize) -> Result<StatusSnapshot, TransportError> {
        let attempts = attempts.max(1);
        let mut backoff = INITIAL_BACKOFF_MS;
        let mut last = None;
        for attempt in 0..attempts {
            match self.status() {
                Ok(status) => return Ok(status),
                Err(err) => {
                    let retry = err.retryable() && attempt + 1 < attempts;
                    last = Some(err);
                    if !retry {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(backoff));
                    backoff = (backoff * 2).min(MAX_BACKOFF_MS);
                }
            }
        }
        Err(last.unwrap_or_else(|| TransportError::Unavailable("no attempt was made".to_string())))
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
            frozen_truncated: 0,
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

/// Reads one complete framed reply from a byte stream.
///
/// `read` is called for more bytes; it returns `Ok(0)` at end of stream. `buffer` holds
/// bytes that were read before this call and is empty afterwards: one connection carries
/// exactly one request and one reply, so anything past the frame is not a second message.
///
/// The assembly is [`blackwall_core::ipc::FrameReader`], the same state machine the service
/// uses, which gives the tray three guarantees the old grow-a-`Vec` loop did not (hardening
/// wave 13):
///
/// * a **declared** reply length over [`MAX_REPLY_BYTES`] is refused from the four header
///   bytes alone, before a single body byte is buffered;
/// * the buffer can never grow past one maximum frame, whatever the peer writes;
/// * a frame split across any number of reads is assembled, and a frame whose body is not
///   the expected JSON is a [`TransportError::Protocol`] rather than a panic or a hang.
pub fn read_reply(
    buffer: &mut Vec<u8>,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, TransportError>,
) -> Result<IpcMessage, TransportError> {
    let mut reader = blackwall_core::ipc::FrameReader::new();
    reader
        .push(buffer)
        .map_err(|err| TransportError::Protocol(err.to_string()))?;
    buffer.clear();

    let mut chunk = [0u8; 4096];
    loop {
        match reader.try_decode() {
            Ok(Some(message)) => return Ok(message),
            Ok(None) => {}
            Err(err) => {
                return Err(TransportError::Protocol(format!(
                    "reply is not a frame this build understands: {err}"
                )))
            }
        }
        let count = read(&mut chunk)?;
        if count == 0 {
            return Err(TransportError::Protocol(
                "service closed the pipe before replying".to_string(),
            ));
        }
        reader
            .push(&chunk[..count])
            .map_err(|err| TransportError::Protocol(err.to_string()))?;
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

    fn lane(&self) -> &'static str {
        "none"
    }

    fn server(&self) -> &'static str {
        // There is no pipe on this platform, so there is nobody to appraise. `none` says that;
        // `unverified` would suggest a connection that was never made.
        "none"
    }
}

#[cfg(windows)]
pub use windows_impl::WindowsPipeTransport;

#[cfg(windows)]
mod windows_impl {
    use blackwall_core::ipc::IpcMessage;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
    use windows::Win32::System::Threading::{
        CreateEventW, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, ResetEvent,
        WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use super::{
        judge_server, read_reply, PipeTransport, ServerIdentity, ServerVerdict, TransportError,
    };

    /// How many times a client retries before calling the service unreachable.
    ///
    /// The service arms its pipe instances one at a time, so between serving a client and
    /// creating the next instance there is a sub-millisecond window in which the pipe name
    /// does not exist at all (`ERROR_FILE_NOT_FOUND`, not `ERROR_PIPE_BUSY`). A single
    /// `CreateFileW` inside that window would otherwise be reported as "the service is
    /// gone" — exactly the one flake a CI run saw (KH-018).
    const CONNECT_ATTEMPTS: usize = 12;
    /// Attempts spent on the **reserved** lane before the shared lane is tried (`auto`).
    ///
    /// The reserved lane answers in microseconds when the service is running, because only
    /// the tray and the headless CLI use it — a few attempts distinguish "not there" from
    /// "there but busy" without spending the whole budget before the fallback
    /// (hardening wave 16).
    const CONNECT_LANE_ATTEMPTS: usize = 4;
    /// Upper bound of one `WaitNamedPipeW`, in milliseconds.
    const CONNECT_WAIT_MS: u32 = 100;
    /// Extra pause between attempts: `WaitNamedPipeW` returns immediately when the pipe
    /// does not exist yet, so there is nothing to wait for.
    const CONNECT_RETRY_SLEEP: std::time::Duration = std::time::Duration::from_millis(25);
    /// Upper bound for one write or read, so a wedged service can never block the tray or
    /// the headless CLI forever (KH-022).
    const IO_TIMEOUT_MS: u32 = 5_000;
    /// `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)` without pulling another Win32 macro in.
    const ACCESS_DENIED_HRESULT: i32 = 0x8007_0005_u32 as i32;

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
        lane: &'static str,
        /// How the server was appraised when this connection was made (wave 17).
        server: &'static str,
        /// Why the appraisal needed `unverified`, when it did.
        note: Option<String>,
    }

    impl WindowsPipeTransport {
        /// Connects to the reserved control lane first, then the shared lane (wave 16).
        pub fn connect() -> Result<Self, TransportError> {
            Self::connect_via(super::PipeChoice::Auto)
        }

        /// Connects to the lanes `choice` names, in the order it names them.
        ///
        /// A lane that refuses the token (`ERROR_ACCESS_DENIED`) is a verdict and stops the
        /// search: both lanes carry the same SDDL, so the second one would refuse as well.
        /// Any other failure — one busy lane (`ERROR_PIPE_BUSY`), or the name missing entirely
        /// because an older service build has no control lane — moves on to the next name.
        pub fn connect_via(choice: super::PipeChoice) -> Result<Self, TransportError> {
            let mut last: Option<TransportError> = None;
            for name in choice.lanes() {
                let attempts = if choice == super::PipeChoice::Auto {
                    CONNECT_LANE_ATTEMPTS
                } else {
                    CONNECT_ATTEMPTS
                };
                match Self::connect_one(name, attempts) {
                    Ok(transport) => return Ok(transport),
                    Err(err @ TransportError::AccessDenied(_)) => return Err(err),
                    Err(err) => last = Some(err),
                }
            }
            Err(last.unwrap_or_else(|| {
                TransportError::Unavailable("no pipe lane was tried".to_string())
            }))
        }

        /// Which lane this connection came up on (`control`, `main`).
        pub fn lane(&self) -> &'static str {
            self.lane
        }

        /// How the server was appraised (`installed`, `service-image`, `unverified`).
        pub fn server(&self) -> &'static str {
            self.server
        }

        /// Tries one pipe name up to `attempts` times.
        fn connect_one(name: &'static str, attempts: usize) -> Result<Self, TransportError> {
            let mut wide: Vec<u16> = name.encode_utf16().collect();
            wide.push(0);

            let mut last_error = format!("{name}: no attempt was made");

            for attempt in 0..attempts.max(1) {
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
                        // Wave 17: ask the OS who answered before a single byte of its reply is
                        // used. A named pipe's name is first-come and multi-instance, so a
                        // program that is not the service can be on the other end.
                        let identity = unsafe { Self::query_server_identity(handle) };
                        let verdict =
                            judge_server(super::expected_service_image().as_deref(), &identity);
                        if verdict == ServerVerdict::Impostor {
                            drop(OwnedHandle(handle));
                            return Err(TransportError::Impostor(format!(
                                "{} is served by {}, not by this installation's blackwall-svc.exe",
                                name,
                                identity.describe()
                            )));
                        }
                        // One manual-reset event, reused by every operation of this
                        // connection; each operation resets it first.
                        // SAFETY: no name, no attributes; the handle is owned here.
                        let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) };
                        let event = match event {
                            Ok(event) => event,
                            Err(err) => {
                                // The handle is closed by `OwnedHandle` as it is dropped
                                // here: a connection we cannot use is not left open.
                                drop(OwnedHandle(handle));
                                return Err(TransportError::Io(format!("CreateEventW: {err}")));
                            }
                        };
                        return Ok(Self {
                            handle: OwnedHandle(handle),
                            event: OwnedHandle(event),
                            lane: super::lane_of(name),
                            server: verdict.name(),
                            note: identity.detail.clone(),
                        });
                    }
                    Err(err) => {
                        // ERROR_ACCESS_DENIED is a verdict, not a hiccup: the pipe exists and
                        // its DACL refused this token. Retrying would only delay the real
                        // message ("start the tray as an administrator").
                        let code = err.code().0;
                        if code == ACCESS_DENIED_HRESULT
                            || code == ERROR_ACCESS_DENIED.to_hresult().0
                        {
                            return Err(TransportError::AccessDenied(format!("{name}: {err}")));
                        }
                        last_error = format!("{name}: {err}");
                        if attempt + 1 == attempts {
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
                "{last_error} (after {attempts} attempts)"
            )))
        }

        /// Who is on the other end of `handle` (hardening wave 17).
        ///
        /// Every step is best effort: the process id comes from the pipe itself, the image path
        /// from `QueryFullProcessImageNameW`, and the elevation from the process token. A step
        /// that fails leaves that field `None`, which [`judge_server`] reads as "unverified"
        /// rather than inventing a verdict — the one thing worse than not checking a pipe would
        /// be refusing the user's own service on a machine where the query is blocked.
        ///
        /// # Safety
        ///
        /// `handle` must be a connected named-pipe handle; everything else is created and
        /// closed here.
        unsafe fn query_server_identity(handle: HANDLE) -> ServerIdentity {
            let mut pid = 0u32;
            // A client handle can be connected before the server thread has returned from
            // `ConnectNamedPipe`; the API answers `ERROR_PIPE_NOT_CONNECTED` in that window,
            // and a millisecond is several orders of magnitude more than the window is wide.
            let mut last: Option<windows::core::Error> = None;
            for _ in 0..5 {
                match GetNamedPipeServerProcessId(handle, &mut pid) {
                    Ok(()) => {
                        last = None;
                        break;
                    }
                    Err(err) => {
                        last = Some(err);
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
            }
            if let Some(err) = last {
                // No pid means no identity at all: say why instead of guessing.
                let mut identity = ServerIdentity::unknown(0);
                identity.detail = Some(format!("GetNamedPipeServerProcessId: {err}"));
                return identity;
            }
            let mut identity = ServerIdentity::unknown(pid);

            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                let error = windows::core::Error::from_win32();
                identity.detail = Some(format!("OpenProcess({pid}): {error}"));
                return identity;
            };
            let process = OwnedHandle(process);

            let mut buffer = [0u16; 1024];
            let mut size = buffer.len() as u32;
            match QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut size,
            ) {
                Ok(()) => {
                    identity.image = Some(std::path::PathBuf::from(String::from_utf16_lossy(
                        &buffer[..size as usize],
                    )));
                }
                Err(err) => identity.detail = Some(format!("QueryFullProcessImageNameW: {err}")),
            }

            identity.elevated = Self::token_is_elevated(process.0);
            identity
        }

        /// Whether `process`'s token is elevated, or `None` when the token cannot be read.
        ///
        /// The same query `blackwall-svc` runs on its clients (`authz::privilege`), asked in
        /// the other direction: the service always runs elevated, so a `blackwall-svc.exe` that
        /// does **not** is a copy somebody started as themselves.
        ///
        /// # Safety
        ///
        /// `process` must be a handle opened with at least `PROCESS_QUERY_LIMITED_INFORMATION`.
        unsafe fn token_is_elevated(process: HANDLE) -> Option<bool> {
            let mut token = HANDLE::default();
            if OpenProcessToken(process, TOKEN_QUERY, &mut token).is_err() {
                return None;
            }
            let token = OwnedHandle(token);
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
            if GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                size,
                &mut returned,
            )
            .is_err()
            {
                return None;
            }
            Some(elevation.TokenIsElevated != 0)
        }

        /// Waits for the event after an overlapped call and reports the transferred bytes.
        fn complete(
            &self,
            overlapped: &mut OVERLAPPED,
            what: &'static str,
        ) -> Result<usize, TransportError> {
            // SAFETY: our own event handle.
            let waited = unsafe { WaitForSingleObject(self.event.0, IO_TIMEOUT_MS) };
            if waited != WAIT_OBJECT_0 {
                // Still pending: the kernel keeps pointing at `overlapped` and at the caller's
                // buffer, and both die when this returns. Cancel, then wait for the cancel to
                // land, so a late reply cannot be written into freed memory.
                let pending: *const OVERLAPPED = overlapped;
                let mut ignored: u32 = 0;
                // SAFETY: our own handle; `pending` is the structure of the operation in flight.
                let _ = unsafe { CancelIoEx(self.handle.0, Some(pending)) };
                // SAFETY: as above; waits on our own event until the cancelled operation ends.
                let _ =
                    unsafe { GetOverlappedResult(self.handle.0, overlapped, &mut ignored, true) };
            }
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
        fn lane(&self) -> &'static str {
            self.lane
        }

        /// The appraisal made at connect time (wave 17). Without this override the trait's
        /// `unverified` default would be reported for every connection — which is exactly how
        /// the first CI run managed to say `server=unverified` about its own service while the
        /// impostor was being identified correctly.
        fn server(&self) -> &'static str {
            self.server
        }

        fn server_note(&self) -> Option<String> {
            self.note.clone()
        }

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

    // -----------------------------------------------------------------------------------
    // Hardening wave 16: which lane a read uses
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_pipe_choice_lists_the_names_it_will_try_in_order() {
        // `auto` is the tray's own order: reserved lane, then the shared one. The two
        // single-lane choices exist so a smoke assertion can name the lane it measured.
        assert_eq!(
            PipeChoice::Auto.lanes().to_vec(),
            vec![
                blackwall_core::ipc::CONTROL_PIPE_NAME,
                blackwall_core::ipc::PIPE_NAME
            ]
        );
        assert_eq!(
            PipeChoice::Control.lanes().to_vec(),
            vec![blackwall_core::ipc::CONTROL_PIPE_NAME]
        );
        assert_eq!(
            PipeChoice::Main.lanes().to_vec(),
            vec![blackwall_core::ipc::PIPE_NAME]
        );

        // A lane name that could be confused for the other would silently make the fallback
        // a second attempt at the same pipe.
        assert_ne!(PipeChoice::Control.lanes()[0], PipeChoice::Main.lanes()[0]);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 17: who is allowed to answer that pipe
    // -----------------------------------------------------------------------------------

    fn identity(image: &str, elevated: Option<bool>) -> ServerIdentity {
        ServerIdentity {
            pid: 4242,
            image: Some(std::path::PathBuf::from(image)),
            elevated,
            detail: None,
        }
    }

    #[test]
    fn the_service_beside_this_tray_is_the_one_it_trusts() {
        let expected = std::path::Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe");
        // The same install, spelled the way the OS spells it (a verbatim prefix, another case).
        let installed = identity(
            r"\\?\c:\program files\blackwall\blackwall-svc.exe",
            Some(true),
        );
        assert_eq!(
            judge_server(Some(expected), &installed),
            ServerVerdict::Installed
        );
        assert_eq!(ServerVerdict::Installed.name(), "installed");
    }

    #[test]
    fn a_moved_or_portable_service_still_counts_when_it_runs_elevated() {
        let expected = std::path::Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe");
        let portable = identity(r"D:\Tools\BlackWall\blackwall-svc.exe", Some(true));
        assert_eq!(
            judge_server(Some(expected), &portable),
            ServerVerdict::ServiceImage
        );
    }

    #[test]
    fn a_user_space_copy_of_the_service_binary_is_not_the_service() {
        // The cheap attack this check exists for: an unelevated program called
        // `blackwall-svc.exe` (or anything else) holding the pipe name and answering
        // "protected". The service itself never runs unelevated.
        let expected = std::path::Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe");
        let squatter = identity(
            r"C:\Users\me\AppData\Local\Temp\blackwall-svc.exe",
            Some(false),
        );
        assert_eq!(
            judge_server(Some(expected), &squatter),
            ServerVerdict::Impostor
        );
        assert_eq!(ServerVerdict::Impostor.name(), "impostor");

        let stranger = identity(r"C:\Users\me\fake-status.exe", Some(true));
        let expected = std::path::Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe");
        assert_eq!(
            judge_server(Some(expected), &stranger),
            ServerVerdict::Impostor,
            "an elevated program that is not called blackwall-svc.exe is still somebody else"
        );
    }

    #[test]
    fn an_unreadable_identity_is_reported_not_treated_as_success() {
        let expected = std::path::Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe");
        let unknown = ServerIdentity::unknown(9001);
        assert_eq!(
            judge_server(Some(expected), &unknown),
            ServerVerdict::Unverified
        );
        assert_eq!(ServerVerdict::Unverified.name(), "unverified");
        assert!(unknown.describe().contains("pid 9001"));
        assert!(identity(r"C:\x\blackwall-svc.exe", Some(true))
            .describe()
            .contains("blackwall-svc.exe (pid 4242)"));
    }

    #[test]
    fn the_pipe_choice_parses_the_cli_spelling_and_reports_a_lane() {
        assert_eq!(PipeChoice::parse("auto"), Some(PipeChoice::Auto));
        assert_eq!(PipeChoice::parse(" Control "), Some(PipeChoice::Control));
        assert_eq!(PipeChoice::parse("MAIN"), Some(PipeChoice::Main));
        assert_eq!(PipeChoice::parse("both"), None);
        assert_eq!(PipeChoice::parse(""), None);

        for choice in [PipeChoice::Auto, PipeChoice::Control, PipeChoice::Main] {
            assert_eq!(PipeChoice::parse(choice.name()), Some(choice));
        }

        assert_eq!(lane_of(blackwall_core::ipc::CONTROL_PIPE_NAME), "control");
        assert_eq!(lane_of(blackwall_core::ipc::PIPE_NAME), "main");
        assert_eq!(lane_of(r"\\.\pipe\SomethingElse"), "unknown");
    }

    #[test]
    #[cfg(not(windows))]
    fn a_transport_that_was_never_usable_names_no_lane() {
        // `--status` on Linux prints `lane=none`; a missing lane must not read as "control".
        // (`UnavailableTransport` only exists where the pipe does not, so this test does too.)
        assert_eq!(UnavailableTransport.lane(), "none");
    }

    #[derive(Default)]
    struct ScriptedTransport {
        requests: Vec<IpcMessage>,
        reply: Option<IpcMessage>,
        error: Option<TransportError>,
    }

    impl PipeTransport for ScriptedTransport {
        fn server(&self) -> &'static str {
            "installed"
        }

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
                quarantine_dir: None,
                suspended: true,
            }],
            active_alerts: 1,
            watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
            captured_at_ms: 9,
            frozen_truncated: 0,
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

    #[test]
    fn read_reply_ignores_bytes_past_the_frame_instead_of_keeping_them() {
        let message = IpcMessage::Status(status());
        let mut frame = message.to_frame().expect("frame");
        frame.extend_from_slice(b"trailing garbage that is not a frame");
        let mut buffer = Vec::new();
        let mut sent = 0usize;

        let parsed = read_reply(&mut buffer, |chunk| {
            let remaining = frame.len() - sent;
            let take = remaining.min(chunk.len());
            chunk[..take].copy_from_slice(&frame[sent..sent + take]);
            sent += take;
            Ok(take)
        })
        .expect("reply");
        assert_eq!(parsed, message);
        assert!(buffer.is_empty(), "the caller's buffer is consumed");
    }

    #[test]
    fn a_reply_that_declares_an_oversized_frame_is_refused_before_it_is_read() {
        let mut buffer = 0xFFFF_FFFFu32.to_le_bytes().to_vec();
        let mut reads = 0usize;
        let error = read_reply(&mut buffer, |_chunk| {
            reads += 1;
            Ok(0)
        })
        .expect_err("must refuse");
        assert!(
            error.to_string().contains("exceeds limit") || error.to_string().contains("frame"),
            "{error}"
        );
        assert_eq!(reads, 0, "the body is never read: the header was enough");
    }

    #[test]
    fn a_reply_body_that_is_not_json_is_a_protocol_error() {
        let body = b"not a message";
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        let mut buffer = Vec::new();
        let mut sent = 0usize;
        let error = read_reply(&mut buffer, |chunk| {
            let take = chunk.len().min(frame.len() - sent);
            chunk[..take].copy_from_slice(&frame[sent..sent + take]);
            sent += take;
            Ok(take)
        })
        .expect_err("must fail");
        assert!(matches!(error, TransportError::Protocol(_)), "{error}");
        assert!(error.to_string().contains("not a frame"), "{error}");
    }

    #[test]
    fn read_reply_uses_bytes_the_caller_already_holds() {
        // The Windows transport may have read a partial frame before handing it over; the
        // reader must consume those bytes instead of asking for them again.
        let message = IpcMessage::Status(status());
        let frame = message.to_frame().expect("frame");
        let mut buffer = frame[..3].to_vec();
        let mut sent = 0usize;
        let parsed = read_reply(&mut buffer, |chunk| {
            let start = 3 + sent;
            if start >= frame.len() {
                return Ok(0);
            }
            let take = chunk.len().min(frame.len() - start);
            chunk[..take].copy_from_slice(&frame[start..start + take]);
            sent += take;
            Ok(take)
        })
        .expect("reply");
        assert_eq!(parsed, message);
        assert!(buffer.is_empty());
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 1: retry policy and permission failures
    // -----------------------------------------------------------------------------------

    /// A transport that fails `failures` times before answering.
    struct FlakyTransport {
        remaining_failures: std::cell::Cell<usize>,
        error: TransportError,
        calls: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl FlakyTransport {
        fn new(
            failures: usize,
            error: TransportError,
        ) -> (Self, std::rc::Rc<std::cell::Cell<usize>>) {
            let calls = std::rc::Rc::new(std::cell::Cell::new(0));
            (
                Self {
                    remaining_failures: std::cell::Cell::new(failures),
                    error,
                    calls: std::rc::Rc::clone(&calls),
                },
                calls,
            )
        }
    }

    impl PipeTransport for FlakyTransport {
        fn server(&self) -> &'static str {
            "installed"
        }

        fn round_trip(&mut self, _request: &IpcMessage) -> Result<IpcMessage, TransportError> {
            self.calls.set(self.calls.get() + 1);
            let remaining = self.remaining_failures.get();
            if remaining > 0 {
                self.remaining_failures.set(remaining - 1);
                return Err(self.error.clone());
            }
            Ok(IpcMessage::Status(status()))
        }
    }

    #[test]
    fn a_status_read_retries_a_transient_failure_and_then_succeeds() {
        let (transport, calls) = FlakyTransport::new(
            2,
            TransportError::Unavailable("pipe is being re-armed".to_string()),
        );
        let mut client = PipeClient::new(transport);
        let snapshot = client.status_with_retry(3).expect("third attempt works");
        assert_eq!(snapshot.frozen_processes.len(), 1);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn a_status_read_stops_after_the_attempt_budget() {
        let (transport, calls) =
            FlakyTransport::new(9, TransportError::Unavailable("gone".to_string()));
        let mut client = PipeClient::new(transport);
        let error = client.status_with_retry(3).expect_err("still down");
        assert!(error.retryable());
        assert_eq!(calls.get(), 3, "no unbounded retry loop");
        assert!(
            error.remediation().contains("sc start BlackWall"),
            "{error}"
        );
    }

    #[test]
    fn an_access_denied_answer_is_not_retried() {
        let (transport, calls) = FlakyTransport::new(
            9,
            TransportError::AccessDenied("CreateFileW: access denied".to_string()),
        );
        let mut client = PipeClient::new(transport);
        let error = client.status_with_retry(5).expect_err("refused");
        assert!(error.is_access_denied());
        assert_eq!(calls.get(), 1, "permission cannot arrive by waiting");
        assert!(error.remediation().contains("권한"));
    }

    #[test]
    fn every_failure_carries_a_korean_instruction() {
        for error in [
            TransportError::Unavailable("x".to_string()),
            TransportError::AccessDenied("x".to_string()),
            TransportError::Io("the service did not answer within 5000 ms".to_string()),
            TransportError::Io("WriteFile: broken pipe".to_string()),
            TransportError::Protocol("unexpected reply".to_string()),
        ] {
            let hint = error.remediation();
            assert!(!hint.is_empty(), "{error}");
            assert!(
                hint.chars()
                    .any(|character| ('\u{AC00}'..='\u{D7A3}').contains(&character)),
                "the hint must be Korean: {hint}"
            );
        }
    }
}
