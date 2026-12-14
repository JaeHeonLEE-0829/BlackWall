//! Who holds a pipe name — asked from the **serving** side (hardening wave 18).
//!
//! Hardening wave 17 taught the tray to ask the OS which process answered its connection
//! and to refuse anything that is not this installation's `blackwall-svc.exe` (KH-132). That
//! protects the *client*. It leaves two questions the service itself has to answer:
//!
//! 1. **Did somebody else already take our name?** A named pipe is created by whoever calls
//!    `CreateNamedPipeW` first, and one name accepts instances from more than one process.
//!    An unelevated program can therefore hold `\\.\pipe\BlackWallIPC` when the service is
//!    stopped (or at start-up, before the service creates its first instance) and collect
//!    clients. The tray refuses to *trust* it, but nobody notices it exists: no log line, no
//!    doctor check, nothing a user could send to support.
//! 2. **Is the name we are about to serve really free?** "Free" is not something the service
//!    can decide by trying and hoping: only one of the two possible answers is safe to act on.
//!
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` answers both, in one kernel call: the instance is created
//! **only if no instance of that name exists**. A success is proof the name was free, and
//! `ERROR_ACCESS_DENIED` is proof it was not — the documented answer for "this name already
//! has an instance" (there is no other reason `CreateNamedPipeW` refuses a first instance
//! with 5 once the name is a valid pipe name).
//!
//! So the claim in [`claim`] is not a check that runs beside the real work: the first
//! instance of every lane **is** the check (the service keeps the returned handle and serves
//! it), and a refusal moves on to [`identify`], which asks the OS who is holding the name the
//! same way the tray asks who answered it.
//!
//! Everything here that can be decided without a pipe is a plain function, so the verdict
//! table is exercised on Linux (`classify`) while the Win32 half stays thin.

use std::path::{Path, PathBuf};

/// What the OS said about the process holding a pipe name.
///
/// Every field except `pid` is best effort: a service process protected from query, a token
/// that refuses `PROCESS_QUERY_LIMITED_INFORMATION`, a machine where the query is blocked. A
/// missing field is *reported* rather than guessed ([`LaneState::Unknown`]), because the one
/// verdict worse than "I could not check" is "I checked and it is fine".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeHolder {
    /// Process id of the server that accepted the probe connection.
    pub pid: u32,
    /// Image path of that process, when the OS answered.
    pub image: Option<PathBuf>,
    /// Whether that process's token is elevated (`None` when it could not be read).
    pub elevated: Option<bool>,
    /// Why a field is empty, in the Win32 call's own words.
    pub detail: Option<String>,
}

impl PipeHolder {
    /// An identity nothing could be learned about beyond the process id.
    pub fn unknown(pid: u32) -> Self {
        Self {
            pid,
            image: None,
            elevated: None,
            detail: None,
        }
    }

    /// Image path, or `#<pid>` when it could not be read (never an empty string: an empty
    /// image would look like a *matching* one to a comparison that only trims).
    pub fn image_label(&self) -> String {
        self.image
            .as_ref()
            .map(|image| image.display().to_string())
            .unwrap_or_else(|| format!("#{}", self.pid))
    }

    /// `C:\Program Files\BlackWall\blackwall-svc.exe (pid 1234)` for a message.
    pub fn describe(&self) -> String {
        format!("{} (pid {})", self.image_label(), self.pid)
    }
}

/// What the serving side learned about one pipe name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneState {
    /// Nobody held the name: the first instance was ours.
    Clear,
    /// This very process already holds an instance of the name.
    Ours,
    /// Another process serves the name and it is a service image (this product).
    ///
    /// Two services on one name is a degraded machine, not an attack: a portable copy next to
    /// the installed one, or a restart whose predecessor has not exited yet. The tray's own
    /// identity check (KH-132) accepts both, so this must not read like a break-in.
    Service,
    /// Somebody else serves the name: not this image, not an elevated `blackwall-svc.exe`.
    Impostor,
    /// The name is held, but the holder could not be identified.
    Unknown,
}

impl LaneState {
    /// Stable word used in log fields, `--pipe-selfcheck` and the doctor report.
    pub const fn name(self) -> &'static str {
        match self {
            LaneState::Clear => "clear",
            LaneState::Ours => "ours",
            LaneState::Service => "service",
            LaneState::Impostor => "impostor",
            LaneState::Unknown => "unknown",
        }
    }

    /// `true` when somebody else is serving the name.
    ///
    /// Only [`LaneState::Impostor`]: `Service` is another copy of this product, which is a
    /// different problem with a different answer.
    pub const fn is_impostor(self) -> bool {
        matches!(self, LaneState::Impostor)
    }

    /// `true` when the name is served by this product (this process or another copy).
    pub const fn is_service(self) -> bool {
        matches!(self, LaneState::Ours | LaneState::Service)
    }

    /// How bad this state is, for picking the worst lane of a pair (0 = fine).
    pub const fn severity(self) -> u8 {
        match self {
            LaneState::Clear | LaneState::Ours | LaneState::Service => 0,
            LaneState::Unknown => 1,
            LaneState::Impostor => 2,
        }
    }
}

/// Appraises a holder against the service that is asking.
///
/// The rule is the same one the tray's `judge_server` uses (`blackwall-tray`, KH-132), read
/// from the other end: what could this process be **without administrator rights**?
///
/// * its pid is ours → this process already serves the name,
/// * its image is our image path → another copy of the same binary,
/// * it is called `blackwall-svc.exe` **and** runs elevated → a portable or moved install
///   (the service never runs unelevated),
/// * anything else — including a user-space copy of `blackwall-svc.exe` somebody started
///   themselves — is an impostor,
/// * an image nobody could read is [`LaneState::Unknown`], never a refusal: the query fails
///   for a protected process, and a service that treated its own predecessor that way would
///   log a security event on every upgrade.
pub fn classify(our_pid: u32, our_image: Option<&Path>, holder: &PipeHolder) -> LaneState {
    if holder.pid == our_pid {
        return LaneState::Ours;
    }
    let Some(image) = holder.image.as_deref() else {
        return LaneState::Unknown;
    };
    if let Some(our_image) = our_image {
        // Compare by the links module's path key: `C:\…` written with a different case or
        // separator reaches the same file.
        if blackwall_core::links::path_key(our_image) == blackwall_core::links::path_key(image) {
            return LaneState::Service;
        }
    }
    // The name is taken by splitting on both separators rather than with `file_name()`: the
    // tests (and a copied report) name Windows paths while running on Linux.
    let named_service = image
        .to_string_lossy()
        .rsplit(['\\', '/'])
        .next()
        .map(|name| name.eq_ignore_ascii_case("blackwall-svc.exe"))
        .unwrap_or(false);
    if named_service && holder.elevated == Some(true) {
        return LaneState::Service;
    }
    LaneState::Impostor
}

/// What one client connection to a lane learned (hardening wave 20).
///
/// This is the *client's* question, asked from inside the service once a minute: not "is the
/// name still mine" (that is [`claim`], asked once at start-up) but "when somebody knocks,
/// who answers, and does the answer come". The three failures it can see are the three ways a
/// running service loses its IPC without noticing:
///
/// * [`Sample::Vacant`] — nobody holds the name (the pool stopped arming instances, and the
///   next program to ask can be the tray's only server),
/// * [`Sample::Answered`] with a holder that is not this product — a second server on a name
///   that already has one, which the kernel may hand a connection to at any time,
/// * [`Sample::Silent`] — an instance accepted the connection and never replied, which from
///   the tray's side is a service that has stopped answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sample {
    /// The lane answered with a complete status reply, and this is who answered.
    Answered(PipeHolder),
    /// A pipe existed and accepted the connection, but no complete reply arrived in the budget.
    Silent(PipeHolder),
    /// No instance of the name existed: nobody serves this lane.
    Vacant,
    /// Every instance was connected to somebody else.
    Busy,
    /// The probe itself could not run (not Windows, or a create that failed for another
    /// reason).
    Failed(String),
}

impl Sample {
    /// The holder, when the sample learned one.
    pub fn holder(&self) -> Option<&PipeHolder> {
        match self {
            Sample::Answered(holder) | Sample::Silent(holder) => Some(holder),
            _ => None,
        }
    }

    /// Stable word used by `--ipc-lane-audit` and the smoke test.
    pub fn word(&self) -> &'static str {
        match self {
            Sample::Answered(_) => "answered",
            Sample::Silent(_) => "silent",
            Sample::Vacant => "vacant",
            Sample::Busy => "busy",
            Sample::Failed(_) => "failed",
        }
    }
}

/// One client's attempt to be answered by `name` (hardening wave 20).
///
/// `budget` is the whole cost of a lane that accepts but does not answer: the audit runs on the
/// service's own detection loop, so an unreachable lane must not stall it for seconds. Off
/// Windows there are no named pipes and the answer is [`Sample::Failed`] — never a silent
/// "fine".
pub fn sample(name: &str, budget: std::time::Duration) -> Sample {
    #[cfg(windows)]
    {
        imp::sample(name, budget)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, budget);
        Sample::Failed("named pipes are a Windows feature; nothing was sampled".to_string())
    }
}

/// The result of asking the kernel whether a name is still free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The name had no instance: this is its first, owned by the caller.
    ///
    /// The value is the raw `HANDLE` as an integer. It travels as a number because the caller
    /// hands it to a worker thread, and a raw pointer is not `Send`; the caller is the only
    /// owner and closes it exactly once.
    Free(u64),
    /// Somebody already had an instance of the name.
    Taken {
        /// What the holder turned out to be.
        state: LaneState,
        /// The holder, when the OS could name it.
        holder: Option<PipeHolder>,
        /// One sentence about how the answer was reached (empty when the holder is known).
        detail: String,
    },
    /// The claim was not attempted: this platform has no named pipes, or the call failed for
    /// a reason that is not "the name exists".
    Failed(String),
}

/// This process's own executable path, for [`classify`].
pub fn our_image() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// One lane's answer, as `--pipe-selfcheck` and the doctor report print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneProbe {
    /// `main` or `control`.
    pub lane: &'static str,
    /// The pipe name that was probed.
    pub pipe: String,
    /// The verdict.
    pub state: LaneState,
    /// Who held it, when it was held and the holder could be named.
    pub holder: Option<PipeHolder>,
    /// Why the verdict is `unknown`, or how it was reached.
    pub detail: String,
}

impl LaneProbe {
    /// `main=service pid 4242` — one field's worth of the report.
    pub fn summary(&self) -> String {
        match &self.holder {
            Some(holder) if self.state.is_service() || self.state.is_impostor() => {
                format!(
                    "{}={} {} (pid {})",
                    self.lane,
                    self.state.name(),
                    holder.image_label(),
                    holder.pid
                )
            }
            Some(holder) => format!("{}={} (pid {})", self.lane, self.state.name(), holder.pid),
            None => format!("{}={}", self.lane, self.state.name()),
        }
    }
}

/// Tiny JSON writer for `--pipe-selfcheck --json` (no serde derive on a private struct).
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The document `--pipe-selfcheck --json` prints.
///
/// Shape (schema 1):
///
/// ```json
/// {"schema_version":1,"our_pid":4242,"our_image":"…\\blackwall-svc.exe",
///  "lanes":[{"lane":"main","pipe":"\\\\.\\pipe\\BlackWallIPC","state":"clear",…}],
///  "squatted":0,"unknown":0}
/// ```
pub fn json_document(probes: &[LaneProbe]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{{\"schema_version\":1,\"our_pid\":{},\"our_image\":{}",
        std::process::id(),
        our_image()
            .map(|image| json_string(&image.display().to_string()))
            .unwrap_or_else(|| "null".to_string())
    ));
    out.push_str(",\"lanes\":[");
    for (index, probe) in probes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"lane\":{},\"pipe\":{},\"state\":{},\"holder_pid\":{},\"holder_image\":{},\"holder_elevated\":{},\"detail\":{}}}",
            json_string(probe.lane),
            json_string(&probe.pipe),
            json_string(probe.state.name()),
            probe
                .holder
                .as_ref()
                .map(|holder| holder.pid.to_string())
                .unwrap_or_else(|| "null".to_string()),
            probe
                .holder
                .as_ref()
                .and_then(|holder| holder.image.as_ref())
                .map(|image| json_string(&image.display().to_string()))
                .unwrap_or_else(|| "null".to_string()),
            match probe.holder.as_ref().and_then(|holder| holder.elevated) {
                Some(true) => "true",
                Some(false) => "false",
                None => "null",
            },
            json_string(&probe.detail)
        ));
    }
    out.push_str("],");
    out.push_str(&format!(
        "\"squatted\":{},\"unknown\":{}}}",
        probes.iter().filter(|p| p.state.is_impostor()).count(),
        probes
            .iter()
            .filter(|p| p.state == LaneState::Unknown)
            .count()
    ));
    out
}

/// The lanes the service serves, in the order it creates them.
///
/// The shared lane first, exactly as [`crate::pipe_server`] creates them: a squatted shared
/// lane is the one that affects every existing client, so it should be the first line a
/// reader sees.
pub fn lanes() -> [(&'static str, &'static str); 2] {
    [
        ("main", blackwall_core::ipc::PIPE_NAME),
        ("control", blackwall_core::ipc::CONTROL_PIPE_NAME),
    ]
}

/// Probes every lane without serving it: claim, identify the refuser, close.
///
/// This is what `--pipe-selfcheck` prints and what the doctor's `ipc-pipe` check reads. It is
/// deliberately the *same* [`claim`] the service start-up uses, so the one-shot tool cannot
/// pass while the service fails.
pub fn probe_lanes() -> Vec<LaneProbe> {
    let mut probes = Vec::new();
    for (lane, name) in lanes() {
        let instances = match lane {
            "control" => crate::pipe_server::CONTROL_INSTANCES as u32,
            _ => crate::pipe_server::PIPE_INSTANCES,
        };
        probes.push(probe_lane(lane, name, instances));
    }
    probes
}

/// Probes one lane (see [`probe_lanes`]).
pub fn probe_lane(lane: &'static str, name: &str, instances: u32) -> LaneProbe {
    match claim(name, instances, None) {
        // The name was free; that instance is closed at once — the probe is read-only.
        Claim::Free(handle) => {
            close_probe_handle(handle);
            LaneProbe {
                lane,
                pipe: name.to_string(),
                state: LaneState::Clear,
                holder: None,
                detail: "no instance of this name existed".to_string(),
            }
        }
        Claim::Taken {
            state,
            holder,
            detail,
        } => LaneProbe {
            lane,
            pipe: name.to_string(),
            state,
            holder,
            detail,
        },
        Claim::Failed(detail) => LaneProbe {
            lane,
            pipe: name.to_string(),
            state: LaneState::Unknown,
            holder: None,
            detail,
        },
    }
}

/// Closes a handle returned by a probe claim (a no-op where there are no pipes).
pub fn close_probe_handle(handle: u64) {
    #[cfg(windows)]
    imp::close_raw(handle);
    #[cfg(not(windows))]
    let _ = handle;
}

/// Claims the first instance of `name`, or reports who holds it.
///
/// `sddl`, when given, is applied to the created instance exactly as the service applies it to
/// its serving instances — the claim's handle **becomes** the service's first serving instance
/// (hardening wave 18), so it must carry the same ACL as every other instance of the lane. A
/// probe passes `None`: it closes the handle immediately and never serves anybody.
pub fn claim(name: &str, instances: u32, sddl: Option<&str>) -> Claim {
    #[cfg(windows)]
    {
        imp::claim(name, instances, sddl)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, instances, sddl);
        Claim::Failed("named pipes are a Windows feature; nothing was probed".to_string())
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
        ERROR_PIPE_BUSY, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, GetNamedPipeServerProcessId, PeekNamedPipe, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{classify, our_image, Claim, LaneState, PipeHolder, Sample};
    use crate::pipe_server::PIPE_BUFFER_BYTES;

    /// SDDL revision 1.
    const SDDL_REVISION_1: u32 = 1;
    /// How many times the probe asks for the server's pid before calling it unreadable.
    ///
    /// A client handle can be connected before the server thread returns from
    /// `ConnectNamedPipe`; the API answers `ERROR_PIPE_NOT_CONNECTED` in that window, and a
    /// millisecond is orders of magnitude wider than the window.
    const IDENTITY_ATTEMPTS: usize = 5;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: the handle is owned by this guard.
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

    struct Attributes {
        value: SECURITY_ATTRIBUTES,
        /// Kept alive for as long as `value.lpSecurityDescriptor` points into it.
        _descriptor: OwnedLocal,
    }

    fn attributes_from_sddl(sddl: &str) -> Option<Attributes> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is a NUL-terminated SDDL string; the descriptor is owned locally.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        };
        if converted.is_err() {
            return None;
        }
        let value = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        Some(Attributes {
            value,
            _descriptor: OwnedLocal(HLOCAL(descriptor.0)),
        })
    }

    pub fn claim(name: &str, instances: u32, sddl: Option<&str>) -> Claim {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let attributes = match sddl {
            Some(sddl) => match attributes_from_sddl(sddl) {
                Some(attributes) => Some(attributes),
                // A claim with no ACL would create an instance any token could connect to;
                // refusing to claim is the safe answer, and the caller falls back to its
                // ordinary create loop (which logs `pipe_sddl_failed`).
                None => {
                    return Claim::Failed(
                        "the pipe security descriptor could not be built".to_string(),
                    )
                }
            },
            None => None,
        };
        let attributes_ptr = attributes
            .as_ref()
            .map(|attributes| &attributes.value as *const SECURITY_ATTRIBUTES);

        // SAFETY: the name is NUL-terminated, the attributes (when present) outlive the call,
        // and `FILE_FLAG_FIRST_PIPE_INSTANCE` makes the kernel refuse the name if it exists.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0),
                NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0),
                instances.max(1),
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                1_000,
                attributes_ptr,
            )
        };
        if !handle.is_invalid() {
            return Claim::Free(handle.0 as usize as u64);
        }

        // SAFETY: reads the thread-local last error immediately after the failed call.
        let error = unsafe { GetLastError() };
        // Two codes mean the same thing — "this name already has an instance": 5
        // (`ERROR_ACCESS_DENIED`, the documented answer) and 231 (`ERROR_PIPE_BUSY`, what the
        // kernel actually answers when every existing instance is connected or busy; measured
        // on `windows-latest`, CI run 49173806238). Treating 231 as a generic failure made the
        // probe report `unknown` for the service's *own* running pipe, which is the one case
        // this check must read correctly.
        if error != ERROR_ACCESS_DENIED && error != ERROR_PIPE_BUSY {
            return Claim::Failed(format!("CreateNamedPipeW (first instance): {error:?}"));
        }

        // The name exists. Fall through to "who is it?", which is the whole point of the
        // claim failing.
        match identify(name) {
            Ok(Some(holder)) => {
                let state = classify(std::process::id(), our_image().as_deref(), &holder);
                Claim::Taken {
                    state,
                    detail: String::new(),
                    holder: Some(holder),
                }
            }
            Ok(None) => Claim::Taken {
                state: LaneState::Unknown,
                holder: None,
                detail: "the name was taken but became free before it could be identified \
                         (another server exited between the claim and the probe)"
                    .to_string(),
            },
            Err(detail) => Claim::Taken {
                state: LaneState::Unknown,
                holder: None,
                detail,
            },
        }
    }

    /// Asks the OS which process serves `name`, by connecting to it as a client.
    ///    /// `Ok(None)` means the name is not held (any more). `Err` means the name *is* held and
    /// the identity could not be read — which is an answer, not a failure: refusing to report
    /// it would leave the user with no line in the log at all.
    pub fn identify(name: &str) -> Result<Option<PipeHolder>, String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // A few attempts, because `ERROR_PIPE_BUSY` means every instance is serving somebody:
        // one millisecond of patience turns a saturated lane into a named holder.
        let mut last = String::from("no attempt was made");
        for attempt in 0..10 {
            // SAFETY: NUL-terminated name, plain Win32 arguments, no attribute structure.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            };
            match handle {
                Ok(handle) => {
                    let handle = OwnedHandle(handle);
                    let holder = unsafe { identify_handle(handle.0) };
                    return Ok(Some(holder));
                }
                Err(err) => {
                    // SAFETY: reads the thread-local last error for the failed call.
                    let code = unsafe { GetLastError() };
                    if code == ERROR_FILE_NOT_FOUND {
                        return Ok(None);
                    }
                    last = format!("CreateFileW({name}): {err}");
                    if code != ERROR_PIPE_BUSY || attempt == 9 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
        Err(last)
    }

    /// One sample: connect, learn who answers, ask for the status, read the reply.
    ///
    /// The order matters. The identity is read **before** the request is written, because a
    /// sample whose answer is discarded (a stranger's snapshot) must still leave the evidence
    /// that names the stranger. And a lane that was entered but never replied is [`Sample::Silent`]
    /// rather than [`Sample::Vacant`]: something is there, and the tray's own read would hang.
    pub fn sample(name: &str, budget: std::time::Duration) -> Sample {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut last = String::from("no attempt was made");
        let mut busy = false;
        let mut opened: Option<OwnedHandle> = None;
        for attempt in 0..10 {
            // SAFETY: NUL-terminated name, plain Win32 arguments, no attribute structure.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            };
            match handle {
                Ok(handle) => {
                    opened = Some(OwnedHandle(handle));
                    break;
                }
                Err(err) => {
                    // SAFETY: reads the thread-local last error for the failed call.
                    let code = unsafe { GetLastError() };
                    if code == ERROR_FILE_NOT_FOUND {
                        return Sample::Vacant;
                    }
                    busy = code == ERROR_PIPE_BUSY;
                    last = format!("CreateFileW({name}): {err}");
                    if !busy || attempt == 9 {
                        break;
                    }
                    // Every instance is serving somebody. A few milliseconds is enough for a
                    // pool that is merely busy, and short enough not to stall the loop.
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
        let Some(handle) = opened else {
            return if busy {
                Sample::Busy
            } else {
                Sample::Failed(last)
            };
        };

        // SAFETY: `handle` is a connected client handle owned by this scope.
        let holder = unsafe { identify_handle(handle.0) };
        if ask_status(handle.0, budget) {
            Sample::Answered(holder)
        } else {
            Sample::Silent(holder)
        }
    }

    /// Writes one status query and waits, **bounded**, for a complete status reply.
    ///
    /// The question is the tray's own health check ("any well-formed status request works as a
    /// read"), so a lane that answers this answers the tray. A partial frame, a malformed one
    /// or a different message kind is *not* an answer: the audit must not report a lane as
    /// healthy because something wrote bytes into it.
    fn ask_status(handle: HANDLE, budget: std::time::Duration) -> bool {
        use blackwall_core::ipc::{IpcMessage, StatusSnapshot};

        let query = IpcMessage::Status(StatusSnapshot {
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
        let Ok(frame) = query.to_frame() else {
            return false;
        };
        let mut written: u32 = 0;
        // SAFETY: our own frame buffer, written into the connected pipe.
        if unsafe { WriteFile(handle, Some(&frame), Some(&mut written), None) }.is_err() {
            return false;
        }
        if written as usize != frame.len() {
            return false;
        }

        let mut reader = blackwall_core::ipc::FrameReader::new();
        let mut chunk = vec![0u8; 8 * 1024];
        let deadline = std::time::Instant::now() + budget;
        loop {
            match reader.try_decode() {
                Ok(Some(IpcMessage::Status(_))) => return true,
                Ok(Some(_)) => return false,
                Ok(None) => {}
                Err(_) => return false,
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            let mut available: u32 = 0;
            // SAFETY: the handle is a connected pipe; `available` is a valid out-parameter.
            if unsafe { PeekNamedPipe(handle, None, 0, None, Some(&mut available), None) }.is_err()
            {
                return false;
            }
            if available == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
                continue;
            }
            let wanted = reader
                .missing()
                .min(chunk.len())
                .max(1)
                .min(available as usize);
            let mut read: u32 = 0;
            // SAFETY: the slice is inside `chunk` and `read` is a valid out-parameter.
            match unsafe { ReadFile(handle, Some(&mut chunk[..wanted]), Some(&mut read), None) } {
                Ok(()) => {}
                Err(_) => return false,
            }
            if read == 0 {
                return false;
            }
            if reader.push(&chunk[..read as usize]).is_err() {
                return false;
            }
        }
    }

    /// The identity of the server behind a connected client handle.
    ///
    /// # Safety
    ///
    /// `handle` must be a connected named-pipe handle owned by the caller.
    unsafe fn identify_handle(handle: HANDLE) -> PipeHolder {
        let mut pid = 0u32;
        let mut last: Option<String> = None;
        for _ in 0..IDENTITY_ATTEMPTS {
            match GetNamedPipeServerProcessId(handle, &mut pid) {
                Ok(()) => {
                    last = None;
                    break;
                }
                Err(err) => {
                    last = Some(format!("GetNamedPipeServerProcessId: {err}"));
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
        if let Some(detail) = last {
            let mut holder = PipeHolder::unknown(0);
            holder.detail = Some(detail);
            return holder;
        }
        let mut holder = PipeHolder::unknown(pid);
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            let error = windows::core::Error::from_win32();
            holder.detail = Some(format!("OpenProcess({pid}): {error}"));
            return holder;
        };
        let process = OwnedHandle(process);

        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        match QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        ) {
            Ok(()) => {
                holder.image = Some(std::path::PathBuf::from(String::from_utf16_lossy(
                    &buffer[..size as usize],
                )));
            }
            Err(err) => holder.detail = Some(format!("QueryFullProcessImageNameW: {err}")),
        }
        holder.elevated = token_is_elevated(process.0);
        holder
    }

    /// Whether `process`'s token is elevated, or `None` when the token cannot be read.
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
            Some(&mut elevation as *mut _ as *mut c_void),
            size,
            &mut returned,
        )
        .is_err()
        {
            return None;
        }
        Some(elevation.TokenIsElevated != 0)
    }

    /// Closes a handle a probe claim returned.
    pub fn close_raw(raw: u64) {
        let handle = HANDLE(raw as usize as *mut c_void);
        if !handle.is_invalid() {
            // SAFETY: the handle came from `claim` and is closed exactly once here.
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(pid: u32, image: Option<&str>, elevated: Option<bool>) -> PipeHolder {
        PipeHolder {
            pid,
            image: image.map(PathBuf::from),
            elevated,
            detail: None,
        }
    }

    #[test]
    fn our_own_process_holding_the_name_is_not_an_impostor() {
        assert_eq!(
            classify(
                4242,
                Some(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
                &holder(4242, Some(r"C:\Other\thing.exe"), Some(true))
            ),
            LaneState::Ours
        );
    }

    #[test]
    fn another_copy_of_the_same_image_is_a_second_service_not_an_attack() {
        assert_eq!(
            classify(
                10,
                Some(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
                &holder(
                    4242,
                    Some(r"c:/program files/blackwall/BLACKWALL-SVC.EXE"),
                    None
                )
            ),
            LaneState::Service
        );
    }

    #[test]
    fn a_moved_or_portable_service_is_recognised_by_its_name_and_its_token() {
        assert_eq!(
            classify(
                10,
                Some(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
                &holder(
                    4242,
                    Some(r"D:\Tools\BlackWall\blackwall-svc.exe"),
                    Some(true)
                )
            ),
            LaneState::Service
        );
    }

    #[test]
    fn a_user_space_copy_of_the_service_binary_is_somebody_else() {
        // The service never runs unelevated, so a copy at a user-writable path that is not
        // elevated is not the service — it is the exact case that painted a green shield.
        assert_eq!(
            classify(
                10,
                Some(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
                &holder(
                    4242,
                    Some(r"C:\Users\me\Downloads\blackwall-svc.exe"),
                    Some(false)
                )
            ),
            LaneState::Impostor
        );
        assert_eq!(
            classify(
                10,
                Some(Path::new(r"C:\Program Files\BlackWall\blackwall-svc.exe")),
                &holder(4242, Some(r"C:\Users\me\Downloads\blackwall-svc.exe"), None)
            ),
            LaneState::Impostor,
            "an elevation nobody could read is not evidence of being the service"
        );
    }

    #[test]
    fn anything_else_holding_our_name_is_an_impostor() {
        assert_eq!(
            classify(
                10,
                Some(Path::new("svc")),
                &holder(4242, Some(r"C:\Temp\powershell.exe"), Some(true))
            ),
            LaneState::Impostor
        );
    }

    #[test]
    fn an_identity_nobody_could_read_is_unknown_not_a_refusal() {
        assert_eq!(
            classify(10, Some(Path::new("svc")), &holder(4242, None, None)),
            LaneState::Unknown
        );
        let mut unreadable = holder(4242, None, None);
        unreadable.detail = Some("OpenProcess(4242): Access is denied.".to_string());
        assert_eq!(unreadable.image_label(), "#4242");
        assert!(!unreadable.describe().contains("Access is denied"));
        assert!(unreadable.describe().contains("pid 4242"));
    }

    #[test]
    fn severity_orders_the_lanes_for_the_worst_one() {
        assert_eq!(LaneState::Clear.severity(), 0);
        assert_eq!(LaneState::Ours.severity(), 0);
        assert_eq!(LaneState::Service.severity(), 0);
        assert_eq!(LaneState::Unknown.severity(), 1);
        assert_eq!(LaneState::Impostor.severity(), 2);
        assert!(LaneState::Unknown.severity() < LaneState::Impostor.severity());
    }

    #[test]
    fn only_an_impostor_counts_as_squatting() {
        for state in [
            LaneState::Clear,
            LaneState::Ours,
            LaneState::Service,
            LaneState::Unknown,
        ] {
            assert!(!state.is_impostor(), "{state:?}");
        }
        assert!(LaneState::Impostor.is_impostor());
        assert!(LaneState::Ours.is_service());
        assert!(LaneState::Service.is_service());
        assert!(!LaneState::Clear.is_service());
    }

    #[test]
    fn the_state_words_are_stable() {
        // These words are log fields and JSON values; a reader (and the smoke) matches them.
        assert_eq!(LaneState::Clear.name(), "clear");
        assert_eq!(LaneState::Ours.name(), "ours");
        assert_eq!(LaneState::Service.name(), "service");
        assert_eq!(LaneState::Impostor.name(), "impostor");
        assert_eq!(LaneState::Unknown.name(), "unknown");
    }

    fn probe(lane: &'static str, state: LaneState, holder: Option<PipeHolder>) -> LaneProbe {
        LaneProbe {
            lane,
            pipe: format!(r"\\.\pipe\BlackWall{}", lane),
            state,
            holder,
            detail: String::new(),
        }
    }

    #[test]
    fn the_json_document_names_every_lane_and_counts_squatting() {
        let probes = vec![
            probe(
                "main",
                LaneState::Service,
                Some(holder(4242, Some(r"C:\x\blackwall-svc.exe"), Some(true))),
            ),
            probe(
                "control",
                LaneState::Impostor,
                Some(holder(5151, Some(r"C:\Temp\fake.exe"), Some(false))),
            ),
        ];
        let document = json_document(&probes);
        assert!(document.starts_with("{\"schema_version\":1,"), "{document}");
        assert!(document.contains("\"lane\":\"main\""), "{document}");
        assert!(document.contains("\"state\":\"service\""), "{document}");
        assert!(document.contains("\"holder_pid\":5151"), "{document}");
        assert!(document.contains("\"holder_elevated\":false"), "{document}");
        assert!(document.contains("\"squatted\":1"), "{document}");
        assert!(document.contains("\"unknown\":0"), "{document}");
    }

    #[test]
    fn the_json_document_escapes_a_windows_image_path() {
        let probes = vec![probe(
            "main",
            LaneState::Impostor,
            Some(holder(
                7,
                Some(r#"C:\Temp\new folder\evil "quoted".exe"#),
                None,
            )),
        )];
        let document = json_document(&probes);
        assert!(
            document.contains(r#"C:\\Temp\\new folder\\evil \"quoted\".exe"#),
            "{document}"
        );
        // Braces balance: one key per lane plus the summary keys.
        assert_eq!(
            document.matches('{').count(),
            document.matches('}').count(),
            "{document}"
        );
        assert!(document.contains("\"holder_elevated\":null"), "{document}");
    }

    #[test]
    fn a_lane_summary_reads_as_one_line() {
        let clear = probe("main", LaneState::Clear, None);
        assert_eq!(clear.summary(), "main=clear");
        let service = probe(
            "control",
            LaneState::Service,
            Some(holder(
                4242,
                Some(r"C:\Program Files\BlackWall\blackwall-svc.exe"),
                Some(true),
            )),
        );
        assert_eq!(
            service.summary(),
            r"control=service C:\Program Files\BlackWall\blackwall-svc.exe (pid 4242)"
        );
        let unknown = probe("main", LaneState::Unknown, Some(holder(9, None, None)));
        assert_eq!(unknown.summary(), "main=unknown (pid 9)");
    }

    #[test]
    fn the_lane_list_is_the_two_names_the_service_serves() {
        let lanes = lanes();
        assert_eq!(lanes[0], ("main", blackwall_core::ipc::PIPE_NAME));
        assert_eq!(
            lanes[1],
            ("control", blackwall_core::ipc::CONTROL_PIPE_NAME)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_a_probe_says_it_was_not_evaluated() {
        let probe = probe_lane("main", blackwall_core::ipc::PIPE_NAME, 8);
        assert_eq!(probe.state, LaneState::Unknown);
        assert!(probe.detail.contains("Windows feature"), "{}", probe.detail);
        assert!(matches!(
            claim(blackwall_core::ipc::PIPE_NAME, 8, None),
            Claim::Failed(_)
        ));
        // Closing a probe handle off Windows is a no-op, not a crash.
        close_probe_handle(0);
    }
}
