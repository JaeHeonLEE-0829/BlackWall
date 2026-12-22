//! `\\.\pipe\BlackWallIPC` server, in two lanes.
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
//! Since hardening wave 16 the same two requests are answered on **two pipe names**: the
//! shared lane ([`blackwall_core::ipc::PIPE_NAME`]) with [`IPC_MAX_CONCURRENT`] instances, and
//! the reserved **control lane** ([`blackwall_core::ipc::CONTROL_PIPE_NAME`]) with
//! [`CONTROL_INSTANCES`] of its own. The tray prefers the control lane. The reason is a race
//! that no budget can win: an unelevated process may connect to the shared pipe as often as it
//! likes, and when a worker frees an instance the kernel gives it to whoever calls
//! `CreateFileW` first — a client reconnecting in a tight loop beats a tray that has to be
//! scheduled. Two pools that do not compete is the answer that does not depend on winning that
//! race; the silence penalties below are the second line of defence for a flood aimed at one
//! lane on purpose.
//!
//! The whole request path (`parse_request` → [`crate::authz`] → [`ActionDispatcher`] →
//! reply frame) lives in platform-independent functions, so it is exercised on Linux with
//! a mock dispatcher; the Windows section below only adds the pipes.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use blackwall_core::ipc::{IpcMessage, StatusSnapshot, UserAction};

use crate::action_service::ActionDispatcher;
use crate::authz::ClientPrivilege;

/// SDDL that allows `SYSTEM` and `Administrators` full access and the interactive user
/// read/write on the pipe.
pub const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
/// How many clients the service serves **at the same time** (hardening wave 14).
///
/// Until wave 14 the server was one thread serving one instance at a time: while it read a
/// request from client A, client B waited — and during an active ransomware freeze the tray's
/// `[오탐: 재개]`, `[프로세스 종료]` or `--status` would wait behind whoever got there first.
/// A *silent* client (the pipe's DACL lets any interactive user connect) held that thread for
/// its full idle budget, and a client that never read its reply held it forever (the flush had
/// no deadline). Eight is the bound: enough that the tray, a second tray instance and a
/// handful of stale connections never queue behind each other, small enough that a flood
/// cannot spawn threads or buffers without limit.
pub const IPC_MAX_CONCURRENT: usize = 8;
/// Number of pipe instances the server creates = the number of serving threads.
pub const PIPE_INSTANCES: u32 = IPC_MAX_CONCURRENT as u32;
/// Kernel pipe buffer per instance (unchanged from wave 13).
///
/// It is also the largest single `WriteFile` a reply can be copied into without blocking, so a
/// status snapshot of a few kilobytes never waits on the client.
pub const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
/// Largest request body one connection may assemble, **independent of the protocol cap**.
///
/// A real request is a status query (~1 KiB) or a user action (a few hundred bytes); 64 KiB is
/// dozens of times the largest one. Multiplied by [`IPC_MAX_CONCURRENT`] it bounds the request
/// memory a flood of connections can make the service hold to 512 KiB, whatever the protocol's
/// 1 MiB frame cap allows.
pub const IPC_MAX_REQUEST_BYTES: usize = 64 * 1024;
/// How much of a request is read per `ReadFile` (the user-space buffer per connection).
const IPC_READ_CHUNK_BYTES: usize = 16 * 1024;
/// How long one reply may wait for the client to take it before the instance is dropped.
///
/// `FlushFileBuffers` is the only call that proves delivery and it has no deadline, so the
/// server no longer calls it: it watches for the client to close the pipe instead (which our
/// own client does immediately after reading one frame). 1.5 s is ten times what a loaded
/// machine needs, and when it runs out only *that* connection is lost — the worker moves on.
pub const IPC_REPLY_DRAIN_MS: u64 = 1_500;
/// How often the reply wait looks at the connection (and at the clock).
const IPC_REPLY_POLL_MS: u64 = 10;
/// How long one connected client may stay **silent** before the instance is dropped.
///
/// The pipe's DACL lets any interactive user connect, so a client that connects and writes
/// nothing is not hypothetical — it is the cheapest way to occupy the one thread that serves
/// the tray. Two seconds is far longer than a real client needs (the tray writes its frame
/// immediately after `CreateFileW`) and short enough that a status read still lands inside
/// the tray's own retry budget.
pub const IPC_IDLE_TIMEOUT_MS: u64 = 2_000;
/// How long one **started** frame may take to arrive (a slow writer cannot hold forever).
pub const IPC_FRAME_TIMEOUT_MS: u64 = 4_000;
/// Slots kept free as headroom for the tray (hardening wave 15).
///
/// Eight workers is enough that the tray, a second tray instance and a few stale connections
/// never queue behind each other — but **eight silent peers are enough to occupy all eight**,
/// and the tray's `--status` / `[오탐: 재개]` then waits for whichever stranger's idle budget runs
/// out first. Two slots of headroom is the rule that keeps a control request from ever having to
/// wait behind a silent connection: once six of eight are in use, every silent client's budget
/// collapses to [`IPC_IDLE_TIMEOUT_PRESSURE_MS`].
pub const IPC_HEADROOM_RESERVE: usize = 2;
/// The pre-first-byte silence budget **under pressure** (active >= [`idle_budget_for`]'s
/// threshold).
///
/// A real client writes its frame immediately after `CreateFileW`; 300 ms is an order of
/// magnitude more than that needs even on a loaded runner, and short enough that a flood of
/// silent peers loses its grip on the pool in a fraction of a second. The point is not to be
/// generous — it is that an unelevated stranger must never be able to make the user's own
/// `[오탐: 재개]` wait.
pub const IPC_IDLE_TIMEOUT_PRESSURE_MS: u64 = 300;
/// How often the receive loop looks for bytes (and at the clock).
const IPC_POLL_MS: u64 = 10;
/// Workers on the **reserved control lane** (hardening wave 16).
///
/// The tray and the headless CLI are its only clients, so four instances is already more than
/// the number of processes that legitimately ask at once (the tray, a dashboard action, a
/// `--status` from a script). It is a separate pool, not extra capacity for the shared lane:
/// a flood of [`blackwall_core::ipc::PIPE_NAME`] cannot take one of these.
pub const CONTROL_INSTANCES: usize = 4;
/// Probation for a client whose earlier connection was dropped for silence.
///
/// A real client writes its frame within microseconds of connecting (the tray, `--status`, the
/// recovery wizard); 150 ms is generous for that and short enough that a client that
/// reconnects in a loop spends most of its time being evicted rather than occupying a worker.
pub const SILENCE_PENALTY_FIRST_MS: u64 = 150;
/// Probation for a client that has now been dropped twice (or more).
///
/// Repeating the offence is the signature of a reconnect loop rather than a slow start, so the
/// budget halves again. It is a *budget*, not a ban: a client that starts speaking is served
/// normally on the very next attempt, which is what keeps a mistaken penalty harmless.
pub const SILENCE_PENALTY_REPEAT_MS: u64 = 75;
/// How many offending process ids the ledger keeps.
///
/// A flood that respawns a process per connection would otherwise grow this map without
/// bound; 256 ids is far more than the interactive session has processes worth penalising.
pub const SILENCE_LEDGER_MAX: usize = 256;
/// How long an offence is remembered.
///
/// A minute is long enough to cover a reconnect loop and short enough that a program that was
/// once dropped (a slow `--status` during a freeze) is not treated as hostile afterwards.
pub const SILENCE_LEDGER_TTL_MS: u64 = 60_000;

/// The probation a client gets before its first byte.
///
/// `base_ms` is the pool's rule ([`idle_budget_for`]); `penalty_ms` is the client's own history
/// ([`SilenceLedger::penalty_ms`]). The penalty can only shorten a budget, never extend it: a
/// recorded offence must never make a stranger *harder* to evict than the pool already makes
/// it.
pub fn probation_ms(base_ms: u64, penalty_ms: Option<u64>) -> u64 {
    match penalty_ms {
        Some(penalty) => base_ms.min(penalty),
        None => base_ms,
    }
}

/// How long a client may stay silent before its instance is dropped, given how full the pool is.
///
/// This is the anti-starvation rule of hardening wave 15 as one testable function: with
/// [`IPC_HEADROOM_RESERVE`] slots still free, a silent client gets the full
/// [`IPC_IDLE_TIMEOUT_MS`] (a slow machine, a paused debugger, a client that starts writing
/// late — all legitimate); once the pool is within its reserve, the budget collapses to
/// [`IPC_IDLE_TIMEOUT_PRESSURE_MS`], so **no silent client can make a control request wait for
/// the full idle budget**. It is consulted on every tick of every connection, not only when the
/// connection opened: a peer that connected while the pool was empty must also lose its grip
/// when seven others arrive behind it.
pub fn idle_budget_for(active: usize, limit: usize) -> u64 {
    let limit = limit.max(1);
    // Never reserve the whole pool: a one-slot pool is always "under pressure".
    let reserve = IPC_HEADROOM_RESERVE.min(limit.saturating_sub(1));
    let threshold = limit.saturating_sub(reserve).max(1);
    if active >= threshold {
        IPC_IDLE_TIMEOUT_PRESSURE_MS.min(IPC_IDLE_TIMEOUT_MS)
    } else {
        IPC_IDLE_TIMEOUT_MS
    }
}

/// One client's recent silence, keyed by process id (hardening wave 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SilenceEntry {
    pid: u32,
    offences: u32,
    last_ms: u64,
}

/// What the service remembers about clients it had to drop for silence.
///
/// This is the *second* line of defence (the first is the reserved lane). It exists because a
/// flood aimed at one lane on purpose would still meet the same race: the sender reconnects the
/// instant its connection is dropped. Shortening its probation each time does not win that race
/// either — but it bounds how long an unelevated process can hold a worker, and it leaves a
/// trail (`offences=`) that tells a reconnect storm apart from one slow client.
///
/// The ledger is shared by both lanes: a process that floods the shared pipe and then tries the
/// control lane is the same client, and its history should follow it. A poisoned lock is read
/// through rather than panicking: losing a penalty must never take the IPC down (KH-125).
#[derive(Debug, Default)]
pub struct SilenceLedger {
    entries: std::sync::Mutex<Vec<SilenceEntry>>,
}

impl SilenceLedger {
    /// An empty ledger.
    pub fn new() -> Self {
        Self {
            entries: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<SilenceEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records one silence eviction and returns how many this pid now has on record.
    pub fn record(&self, pid: u32, now_ms: u64) -> u32 {
        let mut entries = self.lock();
        Self::prune(&mut entries, now_ms);
        if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
            entry.offences = entry.offences.saturating_add(1);
            entry.last_ms = now_ms;
            return entry.offences;
        }
        entries.push(SilenceEntry {
            pid,
            offences: 1,
            last_ms: now_ms,
        });
        if entries.len() > SILENCE_LEDGER_MAX {
            // The oldest id is the one least likely to come back; the newest keeps its record.
            entries.sort_by_key(|entry| entry.last_ms);
            entries.remove(0);
        }
        1
    }

    /// The probation this pid's next connection gets, when it has a history.
    pub fn penalty_ms(&self, pid: u32, now_ms: u64) -> Option<u64> {
        let mut entries = self.lock();
        Self::prune(&mut entries, now_ms);
        entries.iter().find(|entry| entry.pid == pid).map(|entry| {
            if entry.offences >= 2 {
                SILENCE_PENALTY_REPEAT_MS
            } else {
                SILENCE_PENALTY_FIRST_MS
            }
        })
    }

    /// How many silence evictions this pid has on record right now.
    pub fn offences(&self, pid: u32, now_ms: u64) -> u32 {
        let mut entries = self.lock();
        Self::prune(&mut entries, now_ms);
        entries
            .iter()
            .find(|entry| entry.pid == pid)
            .map(|entry| entry.offences)
            .unwrap_or(0)
    }

    /// Ids currently on record (expired entries are pruned by the next timed lookup).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// `true` when nothing is on record.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn prune(entries: &mut Vec<SilenceEntry>, now_ms: u64) {
        entries.retain(|entry| now_ms.saturating_sub(entry.last_ms) <= SILENCE_LEDGER_TTL_MS);
    }
}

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

/// What one tick of a receive loop should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveAction {
    /// Keep reading.
    Continue,
    /// Nothing arrived in time (the client is silent, or stopped half-way).
    TimedOut,
}

/// The deadline rule of one client connection, as a pure state machine.
///
/// The clock is an argument, not `Instant::now()`, so the whole table (silent client,
/// slow writer, a frame that arrives in one burst) is tested on Linux — the Windows loop
/// only has to obey the answer. The two budgets are separate on purpose: a silent client
/// gets [`IPC_IDLE_TIMEOUT_MS`], while a client that has started a frame gets the longer
/// [`IPC_FRAME_TIMEOUT_MS`] (a 1 MiB body over a busy machine is still legitimate).
#[derive(Debug)]
pub struct ReceiveWatch {
    idle: std::time::Duration,
    total: std::time::Duration,
    opened_at: std::time::Instant,
    first_byte_at: Option<std::time::Instant>,
}

impl ReceiveWatch {
    /// A watch that starts now.
    pub fn new(now: std::time::Instant) -> Self {
        Self {
            idle: std::time::Duration::from_millis(IPC_IDLE_TIMEOUT_MS),
            total: std::time::Duration::from_millis(IPC_FRAME_TIMEOUT_MS),
            opened_at: now,
            first_byte_at: None,
        }
    }

    /// A watch with explicit budgets (tests use milliseconds).
    pub fn with_budgets(
        now: std::time::Instant,
        idle: std::time::Duration,
        total: std::time::Duration,
    ) -> Self {
        Self {
            idle,
            total,
            opened_at: now,
            first_byte_at: None,
        }
    }

    /// Feeds one tick: `has_bytes` is whether anything has arrived yet.
    pub fn tick(&mut self, now: std::time::Instant, has_bytes: bool) -> ReceiveAction {
        let idle = self.idle;
        self.tick_with(now, has_bytes, idle)
    }

    /// Feeds one tick with the silence budget the caller decided for **this** moment.
    ///
    /// Hardening wave 15: the budget is no longer fixed when the connection opens. The worker
    /// asks [`idle_budget_for`] how full the pool is on every tick, so a peer that connected
    /// into an empty pool loses its 2 s grip the moment the pool fills up — which is the only
    /// way a flood can be stopped from holding the tray's own request behind it.
    pub fn tick_with(
        &mut self,
        now: std::time::Instant,
        has_bytes: bool,
        idle: std::time::Duration,
    ) -> ReceiveAction {
        if has_bytes && self.first_byte_at.is_none() {
            self.first_byte_at = Some(now);
        }
        match self.first_byte_at {
            None => {
                if now.duration_since(self.opened_at) >= idle {
                    ReceiveAction::TimedOut
                } else {
                    ReceiveAction::Continue
                }
            }
            Some(first) => {
                if now.duration_since(first) >= self.total {
                    ReceiveAction::TimedOut
                } else {
                    ReceiveAction::Continue
                }
            }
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
    reply_for_noted(frame, dispatcher, privilege, now_ms).0
}

/// [`reply_for`], plus how many frozen entries the reply had to leave out to fit one frame.
///
/// The count is not a curiosity: `fit_status_frame` only drops records when the whole list
/// would exceed [`blackwall_core::ipc::MAX_FRAME_BYTES`], and a reply that silently showed
/// four of twelve frozen processes would be a quieter version of the same lie wave 18 removes
/// (hardening wave 18, KH-133).
pub fn reply_for_noted(
    frame: &[u8],
    dispatcher: &dyn ActionDispatcher,
    privilege: ClientPrivilege,
    now_ms: u64,
) -> (Vec<u8>, u32) {
    match parse_request(frame) {
        Ok(request) => reply_for_request_noted(request, dispatcher, privilege, now_ms),
        // An undecodable frame still gets a status snapshot: the tray's polling loop uses
        // "write a status query, read a status reply" as its only health check, and a silent
        // connection would look like a dead service. It never executes anything.
        Err(_) => frame_for_message(IpcMessage::Status(dispatcher.status(now_ms)), now_ms),
    }
}

/// Produces the reply frame for one decoded request.
///
/// Split out of [`reply_for`] so the Windows receive loop can decode a frame it assembled
/// itself (hardening wave 13) and still take the exact same decision path the unit tests
/// cover on Linux.
pub fn reply_for_request(
    request: Request,
    dispatcher: &dyn ActionDispatcher,
    privilege: ClientPrivilege,
    now_ms: u64,
) -> Vec<u8> {
    reply_for_request_noted(request, dispatcher, privilege, now_ms).0
}

/// [`reply_for_request`], plus the number of frozen entries the reply left out (see
/// [`reply_for_noted`]).
pub fn reply_for_request_noted(
    request: Request,
    dispatcher: &dyn ActionDispatcher,
    privilege: ClientPrivilege,
    now_ms: u64,
) -> (Vec<u8>, u32) {
    let message = match request {
        Request::Action(action) => {
            IpcMessage::ActionResult(dispatcher.dispatch(&action, privilege, now_ms))
        }
        Request::Status => IpcMessage::Status(dispatcher.status(now_ms)),
    };

    frame_for_message(message, now_ms)
}

/// Serialises one reply, fitting a status snapshot into the frame budget honestly.
///
/// A status reply that does not fit used to fall back to [`status_fallback`], which says
/// `protected: false` — so a mass freeze with unusually long image paths would have told the
/// user, in the middle of a ransomware event, that nothing was protected. `fit_status_frame`
/// removes detail instead (paths, then the oldest records, then watched folders) and keeps
/// every field the tray turns into the shield (hardening wave 18).
fn frame_for_message(message: IpcMessage, now_ms: u64) -> (Vec<u8>, u32) {
    if let IpcMessage::Status(snapshot) = &message {
        if let Ok(fitted) = blackwall_core::ipc::fit_status_frame(snapshot) {
            return fitted;
        }
    }
    match message.to_frame() {
        Ok(frame) => (frame, 0),
        // Unreachable for a status reply that went through `fit_status_frame`; kept so a
        // future message kind can never leave the client with no answer at all.
        Err(_) => (status_fallback(now_ms), 0),
    }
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
        frozen_truncated: 0,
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

/// `true` when an assembled request has already outgrown [`IPC_MAX_REQUEST_BYTES`].
///
/// Checked after every read, so a client that keeps writing can make the server buffer at most
/// one chunk past the budget before the connection is refused.
pub fn request_over_budget(buffered: usize) -> bool {
    buffered > IPC_MAX_REQUEST_BYTES
}

/// What the reply wait saw when it last looked at the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientState {
    /// The pipe is still open: the client has not closed its handle yet.
    Connected,
    /// The client closed (it read the frame, or gave up and went away).
    Closed,
    /// The pipe answered an error that says nothing about the client: stop waiting.
    Unreadable(String),
}

/// How one reply ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The client closed the pipe — the frame was taken (or deliberately dropped by it).
    Taken,
    /// The budget ran out with the connection still open: the reply is discarded.
    GivenUp,
    /// Waiting was impossible (`peek` failed); the reply is discarded.
    Failed(String),
}

/// Waits, **bounded**, for the client to close after a reply was written.
///
/// The clock and the probe are arguments so the whole table is exercised on Linux; the Windows
/// loop only supplies `PeekNamedPipe`. This is what replaces the unbounded
/// `FlushFileBuffers` of wave 13: proof of delivery without the ability to hang forever.
pub fn wait_for_client_close(
    mut peek: impl FnMut() -> ClientState,
    budget: std::time::Duration,
    poll: std::time::Duration,
) -> Delivery {
    let started = std::time::Instant::now();
    loop {
        match peek() {
            ClientState::Closed => return Delivery::Taken,
            ClientState::Unreadable(reason) => return Delivery::Failed(reason),
            ClientState::Connected => {}
        }
        if started.elapsed() >= budget {
            return Delivery::GivenUp;
        }
        std::thread::sleep(poll);
    }
}

/// The serving threads' shared budget: how many connections are being served right now.
///
/// It is also where the anti-starvation rule reads its inputs from (hardening wave 15): the
/// silence budget a worker applies to its client is [`Connections::idle_budget_ms`], which is
/// [`idle_budget_for(active, limit)`] — the same numbers the unit tests pin down.
///
/// The pool itself is the limit (there are [`IPC_MAX_CONCURRENT`] workers, and the pipe refuses
/// a ninth instance), so this counter is the *same rule stated where it can be tested* — and it
/// is what a worker consults before serving, so raising the thread count later cannot quietly
/// raise the cap. A worker that finds no slot closes the connection instead of serving past it.
#[derive(Debug)]
pub struct Connections {
    limit: usize,
    active: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
    refused: std::sync::atomic::AtomicU64,
    evicted: std::sync::atomic::AtomicU64,
    evicted_under_pressure: std::sync::atomic::AtomicU64,
}

impl Connections {
    /// A budget of `limit` simultaneous connections.
    pub fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            limit,
            active: std::sync::atomic::AtomicUsize::new(0),
            peak: std::sync::atomic::AtomicUsize::new(0),
            refused: std::sync::atomic::AtomicU64::new(0),
            evicted: std::sync::atomic::AtomicU64::new(0),
            evicted_under_pressure: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The first `active` value at which the pool is treated as under pressure.
    pub fn pressure_threshold(&self) -> usize {
        let reserve = IPC_HEADROOM_RESERVE.min(self.limit.saturating_sub(1));
        self.limit.saturating_sub(reserve).max(1)
    }

    /// The silence budget a worker should apply to its client right now.
    pub fn idle_budget_ms(&self) -> u64 {
        idle_budget_for(self.active(), self.limit)
    }

    /// `true` when the pool is within its reserve (the tray has nowhere to go).
    pub fn under_pressure(&self) -> bool {
        self.active() >= self.pressure_threshold()
    }

    /// Records one silent connection dropped on its idle deadline.
    pub fn record_eviction(&self, under_pressure: bool) {
        use std::sync::atomic::Ordering;
        self.evicted.fetch_add(1, Ordering::SeqCst);
        if under_pressure {
            self.evicted_under_pressure.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Silent connections dropped since start.
    pub fn evicted(&self) -> u64 {
        self.evicted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many of those were dropped because of the pressure budget.
    pub fn evicted_under_pressure(&self) -> u64 {
        self.evicted_under_pressure
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The documented cap.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Connections being served right now.
    pub fn active(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The highest number served at once since start.
    pub fn peak(&self) -> usize {
        self.peak.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many connections were refused because the budget was full.
    pub fn refused(&self) -> u64 {
        self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Takes a slot; `None` when the budget is full (and the refusal is counted).
    ///
    /// Returns `true` from [`Slot::raises_peak`] when this entry set a new high-water mark, so
    /// the caller can log it once instead of on every connection.
    pub fn try_enter(&self) -> Option<Slot<'_>> {
        use std::sync::atomic::Ordering;
        let mut current = self.active.load(Ordering::SeqCst);
        loop {
            if current >= self.limit {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    let now = current + 1;
                    let previous = self.peak.fetch_max(now, Ordering::SeqCst);
                    return Some(Slot {
                        connections: self,
                        raises_peak: now > previous,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

/// One connection's place in the budget; released when dropped.
#[derive(Debug)]
pub struct Slot<'a> {
    connections: &'a Connections,
    raises_peak: bool,
}

impl Slot<'_> {
    /// `true` when this slot is a new high-water mark (log it once).
    pub fn raises_peak(&self) -> bool {
        self.raises_peak
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.connections
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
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

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    use crate::action_service::ActionDispatcher;
    use crate::authz;
    use crate::logging::Logger;

    use super::{
        now_ms, reply_for_noted, reply_for_request_noted, Connections, PipeServer, SilenceLedger,
        CONTROL_INSTANCES, IPC_MAX_CONCURRENT, PIPE_BUFFER_BYTES, PIPE_SDDL,
    };

    /// SDDL revision 1.
    const SDDL_REVISION_1: u32 = 1;

    /// One pipe name and the pool that serves it.
    #[derive(Debug, Clone, Copy)]
    struct Lane {
        name: &'static str,
        label: &'static str,
        instances: usize,
    }

    /// The lanes, shared lane first so the documented pipe is up as early as possible.
    const LANES: [Lane; 2] = [
        Lane {
            name: blackwall_core::ipc::PIPE_NAME,
            label: "main",
            instances: IPC_MAX_CONCURRENT,
        },
        Lane {
            name: blackwall_core::ipc::CONTROL_PIPE_NAME,
            label: "control",
            instances: CONTROL_INSTANCES,
        },
    ];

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
            .name("bw-ipc-pool".to_string())
            .spawn(move || run(server_stop, dispatcher, logger))
            .map_err(std::io::Error::other)?;

        Ok(PipeServer { stop })
    }

    /// Owns both serving pools (hardening waves 14 and 16).
    ///
    /// Each lane spawns its own worker threads, and every worker runs its own
    /// create → accept → serve → close loop. That is the whole concurrency design: a worker
    /// blocked on a client is not a worker accepting clients, and `CreateNamedPipeW` is told the
    /// same number as its instance cap, so a connection past the cap is refused by the kernel
    /// (the tray retries a read) instead of queueing behind someone else's request.
    ///
    /// Wave 14 gave the shared lane eight workers, which made six silent peers harmless. Wave 15
    /// collapsed every silent client's budget once six of the eight were in use, so a full pool
    /// drained in 300 ms. Wave 16 adds the second pool: eight is also the number an unelevated
    /// stranger can occupy by reconnecting, and a reconnect loop wins the race for a freed
    /// instance against any client that is merely scheduled. The control lane is not shared with
    /// that stranger, so the tray's own `--status` / `[오탐: 재개]` does not depend on winning it.
    fn run(stop: Arc<AtomicBool>, dispatcher: Arc<dyn ActionDispatcher>, logger: Arc<Logger>) {
        // One ledger for both lanes: a client that floods one pipe and tries the other is the
        // same process, and its history should follow it.
        let ledger = Arc::new(SilenceLedger::new());
        let mut workers = Vec::new();

        for lane in LANES {
            let connections = Arc::new(Connections::new(lane.instances));
            // Hardening wave 18: the first instance of a lane **is** the question "is this name
            // still ours?". `FILE_FLAG_FIRST_PIPE_INSTANCE` makes the kernel create the
            // instance only when the name has none, so a success is proof nobody took it and a
            // refusal is proof somebody did. The claimed handle becomes worker 0's first
            // instance, so the check costs no window in which the name is absent (KH-018).
            let claimed = claim_lane(lane, &logger);
            logger.info(
                if lane.label == "control" {
                    "ipc_control_lane_started"
                } else {
                    "ipc_server_started"
                },
                &[
                    ("lane", lane.label.to_string()),
                    ("pipe", lane.name.to_string()),
                    ("instances", connections.limit().to_string()),
                    ("request_cap", super::IPC_MAX_REQUEST_BYTES.to_string()),
                ],
            );

            let spawned_before = workers.len();
            let mut claimed = claimed;
            for index in 0..connections.limit() {
                let stop = stop.clone();
                let dispatcher = dispatcher.clone();
                let worker_logger = logger.clone();
                let connections = connections.clone();
                let ledger = ledger.clone();
                // Only the first worker gets the claimed instance; the rest create their own.
                let initial = if index == 0 { claimed.take() } else { None };
                match std::thread::Builder::new()
                    .name(format!("bw-ipc-{}-{index}", lane.label))
                    .spawn(move || {
                        worker(
                            stop,
                            dispatcher,
                            worker_logger,
                            connections,
                            lane,
                            ledger,
                            initial,
                        )
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(err) => logger.warn(
                        "ipc_worker_spawn_failed",
                        &[
                            ("lane", lane.label.to_string()),
                            ("index", index.to_string()),
                            ("detail", err.to_string()),
                        ],
                    ),
                }
            }

            // A claimed instance nobody serves would hold one of the lane's instances for the
            // life of the process (and, with `FILE_FLAG_FIRST_PIPE_INSTANCE`, prove the name is
            // taken when the question is asked again). Close it rather than leak it.
            if let Some(raw) = claimed.take() {
                crate::pipe_probe::close_probe_handle(raw);
                logger.warn(
                    "ipc_pipe_unserved",
                    &[
                        ("lane", lane.label.to_string()),
                        (
                            "detail",
                            "no worker took the claimed instance; the name is not served by \
                             this lane until a worker starts"
                                .to_string(),
                        ),
                    ],
                );
            }

            if workers.len() == spawned_before {
                // A lane with no worker keeps its name but answers nobody. That is worth an
                // error line per lane: the control lane failing is a degraded tray, and the
                // shared lane failing is a tray that cannot ask anything at all.
                logger.error(
                    "ipc_lane_failed",
                    &[
                        ("lane", lane.label.to_string()),
                        (
                            "detail",
                            "no serving thread could be created for this lane".to_string(),
                        ),
                    ],
                );
            }
        }

        if workers.is_empty() {
            logger.error(
                "ipc_server_failed",
                &[(
                    "detail",
                    "no serving thread could be created; the tray will report the service as \
                     unreachable while protection keeps running"
                        .to_string(),
                )],
            );
            return;
        }

        // A worker returns only when the service is stopping (or when the pipe name cannot be
        // created at all), so joining them keeps this thread — and the `PipeServer` handle's
        // lifetime — honest without any polling loop.
        for handle in workers {
            let _ = handle.join();
        }
    }

    /// Claims the first instance of `lane`, and says in the log who else holds the name.
    ///
    /// Hardening wave 18. The claim is the kernel's own answer to "does this name already
    /// exist?" (`FILE_FLAG_FIRST_PIPE_INSTANCE`), so the service cannot mistake a squatted
    /// name for a free one. Four outcomes get four markers, because they need four different
    /// reactions from whoever reads the log:
    ///
    /// | verdict | marker | what it means |
    /// | :--- | :--- | :--- |
    /// | free | `ipc_pipe_claimed` | the name was ours, as it should be |
    /// | impostor | `ipc_pipe_squatted` | another program held the name before the service started |
    /// | service | `ipc_pipe_dual_service` | a second copy of this product serves the name |
    /// | unknown | `ipc_pipe_holder_unknown` | held, and the holder could not be identified |
    ///
    /// A squatted lane does **not** stop the service: protection runs without IPC, the tray's
    /// identity check refuses the stranger's answers (KH-132), and the other lane is unaffected.
    /// Refusing to start would hand an unelevated program the power to keep BlackWall down.
    fn claim_lane(lane: Lane, logger: &Arc<Logger>) -> Option<u64> {
        use crate::pipe_probe::{Claim, LaneState};

        match crate::pipe_probe::claim(lane.name, lane.instances as u32, Some(super::PIPE_SDDL)) {
            Claim::Free(handle) => {
                logger.info(
                    "ipc_pipe_claimed",
                    &[
                        ("lane", lane.label.to_string()),
                        ("pipe", lane.name.to_string()),
                        ("instances", lane.instances.to_string()),
                    ],
                );
                Some(handle)
            }
            Claim::Taken {
                state,
                holder,
                detail,
            } => {
                let mut fields: Vec<(&str, String)> = vec![
                    ("lane", lane.label.to_string()),
                    ("pipe", lane.name.to_string()),
                    ("holder", state.name().to_string()),
                ];
                if let Some(holder) = &holder {
                    fields.push(("holder_pid", holder.pid.to_string()));
                    fields.push(("holder_image", holder.image_label()));
                    fields.push((
                        "holder_elevated",
                        match holder.elevated {
                            Some(true) => "true".to_string(),
                            Some(false) => "false".to_string(),
                            None => "unknown".to_string(),
                        },
                    ));
                }
                // A `detail` that is already present (the claim's own reason) is never
                // replaced: the next sentence is appended as `note=`, so one line carries
                // both why the identity is missing and what the service did about it.
                if !detail.is_empty() {
                    fields.push(("detail", detail));
                }
                match state {
                    LaneState::Impostor => {
                        fields.push((
                            "action",
                            "serving anyway: detection and freezing do not need IPC, the tray \
                             refuses this name's answers and falls back to the other lane"
                                .to_string(),
                        ));
                        logger.warn("ipc_pipe_squatted", &fields);
                    }
                    LaneState::Service => {
                        fields.push((
                            "action",
                            "a second copy of blackwall-svc.exe serves this name (a portable \
                             install or a restart whose predecessor has not exited)"
                                .to_string(),
                        ));
                        logger.warn("ipc_pipe_dual_service", &fields);
                    }
                    LaneState::Ours => logger.info("ipc_pipe_already_ours", &fields),
                    LaneState::Clear | LaneState::Unknown => {
                        logger.warn("ipc_pipe_holder_unknown", &fields)
                    }
                }
                None
            }
            Claim::Failed(detail) => {
                logger.warn(
                    "ipc_pipe_claim_failed",
                    &[
                        ("lane", lane.label.to_string()),
                        ("pipe", lane.name.to_string()),
                        ("detail", detail),
                        (
                            "action",
                            "creating instances the ordinary way; this lane is served but \
                             nobody asked whether the name was already taken"
                                .to_string(),
                        ),
                    ],
                );
                None
            }
        }
    }

    /// One serving thread: create an instance, wait for a client, serve it, start over.
    ///
    /// The instance is **not** pre-armed before serving (wave 13 did that with a single
    /// thread to keep the pipe name from disappearing, KH-018); with a pool the other workers
    /// are the ones that keep the name available, and holding two instances per worker would
    /// double the kernel buffer of a bounded pool for no gain.
    ///
    /// `initial` is the instance the start-up claim already created (hardening wave 18). Worker
    /// 0 of every lane receives it, so the first instance is created exactly once and the claim
    /// leaves no moment in which the name does not exist.
    #[allow(clippy::too_many_arguments)]
    fn worker(
        stop: Arc<AtomicBool>,
        dispatcher: Arc<dyn ActionDispatcher>,
        logger: Arc<Logger>,
        connections: Arc<Connections>,
        lane: Lane,
        ledger: Arc<SilenceLedger>,
        initial: Option<u64>,
    ) {
        let mut wide: Vec<u16> = lane.name.encode_utf16().collect();
        wide.push(0);

        // Each worker converts the SDDL itself: `SECURITY_ATTRIBUTES` holds a raw pointer and
        // is not `Send`, and converting a static string costs microseconds.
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
        let secured = descriptor_guard.is_some();

        let mut pending =
            initial.map(|raw| OwnedHandle(HANDLE(raw as usize as *mut std::ffi::c_void)));

        while !stop.load(Ordering::SeqCst) {
            let Some(listening) = pending.take().or_else(|| {
                arm_instance(
                    &wide,
                    &attributes,
                    secured,
                    lane.instances as u32,
                    &stop,
                    &logger,
                )
            }) else {
                break;
            };

            if !wait_for_client(listening.0, &logger) {
                // The instance is unusable (the name was closed or the wait failed): drop it
                // and build a fresh one instead of spinning on this handle.
                continue;
            }

            // The pool is the limit; this is the same rule where it can be tested, and it is
            // what keeps a later change to the thread count from raising the cap.
            let Some(slot) = connections.try_enter() else {
                logger.warn(
                    "ipc_over_capacity",
                    &[
                        ("lane", lane.label.to_string()),
                        ("limit", connections.limit().to_string()),
                        ("refused", connections.refused().to_string()),
                    ],
                );
                continue;
            };
            if slot.raises_peak() {
                logger.info(
                    "ipc_concurrency_peak",
                    &[
                        ("active", connections.active().to_string()),
                        ("limit", connections.limit().to_string()),
                        ("lane", lane.label.to_string()),
                    ],
                );
            }

            serve_client(
                listening.0,
                dispatcher.as_ref(),
                &logger,
                connections.as_ref(),
                ledger.as_ref(),
                lane.label,
            );

            // SAFETY: disconnects this instance before the guard closes it.
            unsafe {
                let _ = DisconnectNamedPipe(listening.0);
            }
            drop(slot);
            // `listening` is dropped here: the worker starts its next iteration with a fresh
            // instance, and the pool's other workers were accepting while this one served.
        }
    }

    /// Creates a pipe instance, retrying (and logging) until it succeeds or the service
    /// is asked to stop. Returns `None` only when stopping.
    fn arm_instance(
        wide: &[u16],
        attributes: &SECURITY_ATTRIBUTES,
        secured: bool,
        instances: u32,
        stop: &AtomicBool,
        logger: &Arc<Logger>,
    ) -> Option<OwnedHandle> {
        loop {
            match create_instance(wide, attributes, secured, instances) {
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

    /// Creates one instance of one lane's pipe.
    ///
    /// `instances` is the lane's own cap. Every instance of the same pipe name must declare the
    /// same maximum — mixing them makes `CreateNamedPipeW` fail — which is why the number travels
    /// with the lane rather than being one global constant.
    fn create_instance(
        wide: &[u16],
        attributes: &SECURITY_ATTRIBUTES,
        secured: bool,
        instances: u32,
    ) -> windows::core::Result<HANDLE> {
        // SAFETY: name is NUL-terminated; the security attributes outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0),
                NAMED_PIPE_MODE(
                    PIPE_TYPE_BYTE.0
                        | PIPE_READMODE_BYTE.0
                        | PIPE_WAIT.0
                        | PIPE_REJECT_REMOTE_CLIENTS.0,
                ),
                instances.max(1),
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

    fn serve_client(
        handle: HANDLE,
        dispatcher: &dyn ActionDispatcher,
        logger: &Arc<Logger>,
        connections: &super::Connections,
        ledger: &super::SilenceLedger,
        lane: &'static str,
    ) {
        // The client's own history decides how long its silence is tolerated, not who it is.
        let client = authz::client_pid(handle);

        let outcome = receive_request(handle, logger, connections, ledger, client, lane);
        // The token this connection carries decides whether a control action may run. It is
        // read per request and only after the request: Windows refuses to impersonate a pipe
        // nothing was read from, and a silent connection is never impersonated at all.
        let (frame, trimmed) = match outcome {
            Received::Request(request) => {
                reply_for_request_noted(request, dispatcher, authz::privilege(handle), now_ms())
            }
            // A whole frame whose body was not valid JSON: answer the health check instead
            // of going silent (the client reports a protocol mismatch).
            Received::Malformed(detail) => {
                logger.warn(
                    "ipc_frame_malformed",
                    &[("detail", detail), ("lane", lane.to_string())],
                );
                reply_for_noted(&[], dispatcher, authz::privilege(handle), now_ms())
            }
            // A silent, half-written, oversized or closed connection: nothing to answer.
            Received::Rejected(detail) => {
                logger.warn(
                    "ipc_frame_rejected",
                    &[("detail", detail), ("lane", lane.to_string())],
                );
                return;
            }
        };

        if trimmed > 0 {
            // The client is told how many it did not get (`frozen_truncated`); the log says it
            // too, because this only happens when a reply reached the 1 MiB frame budget.
            logger.warn(
                "ipc_status_trimmed",
                &[
                    ("lane", lane.to_string()),
                    ("dropped", trimmed.to_string()),
                    (
                        "detail",
                        "the frozen list exceeded the frame budget; the newest records were \
                         kept and the count is reported as frozen_truncated"
                            .to_string(),
                    ),
                ],
            );
        }
        deliver(handle, &frame, logger);
    }

    /// Writes one reply and waits, **bounded**, for the client to take it (hardening wave 14).
    ///
    /// `WriteFile` on a blocking pipe returns as soon as the bytes are in the pipe buffer, and
    /// `FlushFileBuffers` — the only call that proves the client drained them — has no
    /// deadline. Wave 13 called it after every reply, so **one** client that connected, asked
    /// a question and never read the answer held the serving thread for the life of the
    /// process. With a single thread that was a complete denial of IPC from an unelevated
    /// account (the pipe's DACL lets any interactive user connect).
    ///
    /// Delivery is therefore *observed* instead of waited for: our client closes the pipe
    /// immediately after reading one frame, and a closed pipe is visible from the server side
    /// as `ERROR_BROKEN_PIPE`/`ERROR_PIPE_NOT_CONNECTED` on `PeekNamedPipe`. The wait is bounded
    /// by [`super::IPC_REPLY_DRAIN_MS`]; when it runs out the reply is discarded and the worker
    /// takes the next client, which is the whole point of a bounded pool.
    fn deliver(handle: HANDLE, frame: &[u8], logger: &Arc<Logger>) {
        let mut written: u32 = 0;
        // SAFETY: our own frame buffer, written into the connected pipe.
        if let Err(err) = unsafe { WriteFile(handle, Some(frame), Some(&mut written), None) } {
            logger.warn(
                "ipc_reply_write_failed",
                &[("detail", format!("WriteFile: {err}"))],
            );
            return;
        }

        let outcome = super::wait_for_client_close(
            || client_state(handle),
            std::time::Duration::from_millis(super::IPC_REPLY_DRAIN_MS),
            std::time::Duration::from_millis(super::IPC_REPLY_POLL_MS),
        );
        match outcome {
            super::Delivery::Taken => {}
            super::Delivery::GivenUp => logger.warn(
                "ipc_reply_undelivered",
                &[(
                    "detail",
                    format!(
                        "the client did not take {written} bytes within {} ms",
                        super::IPC_REPLY_DRAIN_MS
                    ),
                )],
            ),
            super::Delivery::Failed(reason) => {
                logger.warn("ipc_reply_undelivered", &[("detail", reason)])
            }
        }
    }

    /// Whether the client is still there, as `PeekNamedPipe` reports it.
    ///
    /// Nothing is read: the wait only needs to know whether the pipe is still connected. The
    /// three "gone" codes are all the ways a closed client shows up on this side.
    fn client_state(handle: HANDLE) -> super::ClientState {
        let mut available: u32 = 0;
        // SAFETY: `available` is a valid out-parameter; no buffer is passed because we only
        // ask whether the pipe is alive.
        match unsafe { PeekNamedPipe(handle, None, 0, None, Some(&mut available), None) } {
            Ok(()) => super::ClientState::Connected,
            Err(err) => {
                let code = err.code();
                if code == ERROR_BROKEN_PIPE.to_hresult()
                    || code == ERROR_PIPE_NOT_CONNECTED.to_hresult()
                    || code == ERROR_NO_DATA.to_hresult()
                {
                    super::ClientState::Closed
                } else {
                    super::ClientState::Unreadable(format!("PeekNamedPipe: {err}"))
                }
            }
        }
    }

    /// What one connection produced.
    enum Received {
        /// A complete, decodable request.
        Request(super::Request),
        /// A complete frame whose body was not a message this build understands.
        Malformed(String),
        /// No usable frame: the client was silent, stopped half-way, sent an oversized
        /// length prefix, or closed the pipe.
        Rejected(String),
    }

    /// Reads one framed request with **two deadlines and a hard size cap**.
    ///
    /// The pipe is byte-mode and its DACL lets any interactive user connect, so nothing here
    /// may trust the client: not that it sends anything, not that it finishes, and certainly
    /// not the 4-byte length prefix it sends first. Before hardening wave 13 the server did
    /// one blocking `ReadFile` into a 64 KiB buffer, which meant:
    ///
    /// * a silent client blocked the single serving thread **forever** (no deadline),
    /// * a frame larger than 64 KiB arrived truncated and was answered as a status query,
    /// * a body split across two writes was answered as a status query as well.
    ///
    /// Now the length is read first and checked ([`FrameReader`] refuses anything over
    /// `MAX_FRAME_BYTES` before a body byte is buffered), the body is read in as many chunks
    /// as it needs, and the clock decides when to give up ([`ReceiveWatch`]). A **request**
    /// budget ([`super::IPC_MAX_REQUEST_BYTES`]) sits under the protocol cap as well: eight
    /// connections may exist at once since wave 14, and eight times 64 KiB is the most a flood
    /// of half-written requests can make the service hold.
    fn receive_request(
        handle: HANDLE,
        logger: &Arc<Logger>,
        connections: &super::Connections,
        ledger: &super::SilenceLedger,
        client: Option<u32>,
        lane: &'static str,
    ) -> Received {
        let mut reader = blackwall_core::ipc::FrameReader::new();
        let mut watch = super::ReceiveWatch::new(std::time::Instant::now());
        let mut chunk = vec![0u8; super::IPC_READ_CHUNK_BYTES];
        // The budget this connection is currently being held to. Logged when it shrinks, so a
        // flood leaves an explained trail instead of a mystery (hardening waves 15 and 16).
        let mut applied_budget_ms = super::IPC_IDLE_TIMEOUT_MS;
        let client_text = client.map(|pid| pid.to_string()).unwrap_or_default();

        loop {
            match reader.try_decode() {
                Ok(Some(message)) => {
                    let request = match message {
                        blackwall_core::ipc::IpcMessage::UserAction(action) => {
                            super::Request::Action(action)
                        }
                        blackwall_core::ipc::IpcMessage::Status(_) => super::Request::Status,
                        // `Alert` and `ActionResult` are service → tray only. A client that
                        // sends one is not asking anything, so the health check answers.
                        // The body is not logged: `{other:?}` put up to 64 KiB of text chosen by
                        // any interactive user into the service log on every connection.
                        _ => {
                            return Received::Malformed(
                                "message kind is not a request (alert/action_result)".to_string(),
                            )
                        }
                    };
                    return Received::Request(request);
                }
                Ok(None) => {}
                Err(err) => return Received::Malformed(err.to_string()),
            }

            // Anti-starvation (wave 15): the silence budget is decided per tick from how full
            // the pool is, not once when the client connected. Reconnect probation (wave 16)
            // sits on top: a process that has already been dropped for silence gets a much
            // shorter budget than the pool would give a stranger.
            let base_ms = connections.idle_budget_ms();
            let penalty_ms = client.and_then(|pid| ledger.penalty_ms(pid, super::now_ms()));
            let budget_ms = super::probation_ms(base_ms, penalty_ms);
            if budget_ms != applied_budget_ms {
                applied_budget_ms = budget_ms;
                logger.info(
                    "ipc_idle_budget",
                    &[
                        ("budget_ms", budget_ms.to_string()),
                        ("base_ms", super::IPC_IDLE_TIMEOUT_MS.to_string()),
                        ("active", connections.active().to_string()),
                        ("limit", connections.limit().to_string()),
                        ("pool_ms", base_ms.to_string()),
                        ("lane", lane.to_string()),
                        ("pid", client_text.clone()),
                    ],
                );
            }

            if watch.tick_with(
                std::time::Instant::now(),
                reader.buffered() > 0,
                std::time::Duration::from_millis(budget_ms),
            ) == super::ReceiveAction::TimedOut
            {
                let under_pressure = connections.under_pressure();
                if reader.buffered() == 0 {
                    // A client that connected and said nothing: the cheapest way to occupy a
                    // worker, and therefore the one this budget exists for.
                    connections.record_eviction(under_pressure);
                    // Remember it: if this process comes back silent again, its next
                    // connection is dropped in a fraction of this budget.
                    let offences = match client {
                        Some(pid) => ledger.record(pid, super::now_ms()),
                        None => 0,
                    };
                    logger.warn(
                        "ipc_silent_evicted",
                        &[
                            ("budget_ms", budget_ms.to_string()),
                            ("pressure", under_pressure.to_string()),
                            ("active", connections.active().to_string()),
                            ("evicted", connections.evicted().to_string()),
                            (
                                "evicted_under_pressure",
                                connections.evicted_under_pressure().to_string(),
                            ),
                            ("lane", lane.to_string()),
                            ("pid", client_text.clone()),
                            ("offences", offences.to_string()),
                        ],
                    );
                    if offences >= 2 {
                        // The signature of a reconnect loop rather than a slow start.
                        logger.warn(
                            "ipc_reconnect_penalty",
                            &[
                                ("lane", lane.to_string()),
                                ("pid", client_text.clone()),
                                ("offences", offences.to_string()),
                                ("budget_ms", super::SILENCE_PENALTY_REPEAT_MS.to_string()),
                            ],
                        );
                    }
                }
                logger.warn(
                    "ipc_client_timeout",
                    &[
                        ("buffered", reader.buffered().to_string()),
                        ("budget_ms", budget_ms.to_string()),
                        ("lane", lane.to_string()),
                    ],
                );
                return Received::Rejected(format!(
                    "the client sent {} of a frame and stopped",
                    reader.buffered()
                ));
            }

            let mut available: u32 = 0;
            // SAFETY: the handle is a connected pipe; `available` is a valid out-parameter and
            // no buffer is passed (we only ask how much there is).
            if let Err(err) =
                unsafe { PeekNamedPipe(handle, None, 0, None, Some(&mut available), None) }
            {
                return Received::Rejected(format!("PeekNamedPipe: {err}"));
            }
            if available == 0 {
                std::thread::sleep(std::time::Duration::from_millis(super::IPC_POLL_MS));
                continue;
            }

            let wanted = reader.missing().min(chunk.len()).max(1);
            let wanted = wanted.min(available as usize);
            let mut read: u32 = 0;
            // SAFETY: the slice is inside `chunk` and `read` is a valid out-parameter.
            match unsafe { ReadFile(handle, Some(&mut chunk[..wanted]), Some(&mut read), None) } {
                Ok(()) => {}
                Err(err) => return Received::Rejected(format!("ReadFile: {err}")),
            }
            if read == 0 {
                return Received::Rejected(
                    "the client closed the pipe before sending a frame".to_string(),
                );
            }
            if let Err(err) = reader.push(&chunk[..read as usize]) {
                // The declared length is over the cap: do not read the body at all.
                return Received::Rejected(err.to_string());
            }
            if super::request_over_budget(reader.buffered()) {
                // A frame that is legitimately this large is not a request; the protocol's
                // own 1 MiB cap is for replies, and the in-flight memory bound depends on
                // this one.
                return Received::Rejected(format!(
                    "a request grew to {} bytes (limit {}); refused before the rest was read",
                    reader.buffered(),
                    super::IPC_MAX_REQUEST_BYTES
                ));
            }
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
                    quarantine_dir: None,
                    suspended: true,
                }],
                active_alerts: 1,
                watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
                captured_at_ms: now_ms,
                frozen_truncated: 0,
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

    /// A dispatcher whose snapshot is larger than one frame, with `protected: true`.
    struct HugeDispatcher {
        records: usize,
        path_len: usize,
    }

    impl ActionDispatcher for HugeDispatcher {
        fn status(&self, now_ms: u64) -> StatusSnapshot {
            StatusSnapshot {
                protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
                service_version: "0.1.0".to_string(),
                protected: true,
                host_isolated: false,
                uptime_secs: 42,
                frozen_processes: (0..self.records)
                    .map(|pid| FrozenProcess {
                        pid: pid as u32,
                        group_id: pid as u64,
                        image_path: format!("C:\\{}\\sim.exe", "x".repeat(self.path_len)),
                        score: 100,
                        frozen_at_ms: 1,
                        dump_path: None,
                        quarantine_dir: None,
                        suspended: true,
                    })
                    .collect(),
                active_alerts: self.records as u32,
                watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
                captured_at_ms: now_ms,
                frozen_truncated: 0,
            }
        }

        fn dispatch(
            &self,
            _action: &UserAction,
            _privilege: ClientPrivilege,
            _now_ms: u64,
        ) -> ActionResult {
            ActionResult {
                action: "status".to_string(),
                pid: None,
                accepted: false,
                detail: "not used".to_string(),
                completed_at_ms: 0,
            }
        }
    }

    #[test]
    fn a_status_reply_over_the_frame_budget_never_tells_the_tray_it_is_unprotected() {
        // 5,000 records with 200-character paths: the snapshot the old code answered with
        // `status_fallback` -- `protected: false`, "nothing is protected" -- in the middle of
        // a mass freeze (hardening wave 18).
        let dispatcher = HugeDispatcher {
            records: 5_000,
            path_len: 200,
        };
        // The query is what a client sends (a status probe), not the answer.
        let query = IpcMessage::Status(StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: String::new(),
            protected: false,
            host_isolated: false,
            uptime_secs: 0,
            frozen_processes: Vec::new(),
            active_alerts: 0,
            watched_directories: Vec::new(),
            captured_at_ms: 0,
            frozen_truncated: 0,
        })
        .to_frame()
        .expect("a query frame");
        let (reply, dropped) =
            reply_for_noted(&query, &dispatcher, ClientPrivilege::StandardUser, 9);

        assert!(dropped > 0, "the fixture must exceed the budget");
        assert!(
            reply.len()
                <= blackwall_core::ipc::FRAME_HEADER_LEN + blackwall_core::ipc::MAX_FRAME_BYTES
        );
        let (message, _) = IpcMessage::from_frame(&reply)
            .expect("parse")
            .expect("complete");
        match message {
            IpcMessage::Status(status) => {
                assert!(
                    status.protected,
                    "protection is still true, and now it is said"
                );
                assert_eq!(status.frozen_truncated, dropped);
                assert_eq!(status.frozen_processes.len() + dropped as usize, 5_000);
                assert_eq!(status.uptime_secs, 42);
            }
            other => panic!("expected a status snapshot, got {other:?}"),
        }
    }

    #[test]
    fn a_normal_status_reply_reports_no_trimming() {
        let dispatcher = RecordingDispatcher::new(true);
        let query = IpcMessage::Status(dispatcher.status(1))
            .to_frame()
            .expect("frame");
        let (_, dropped) = reply_for_noted(&query, &dispatcher, ClientPrivilege::StandardUser, 9);
        assert_eq!(dropped, 0);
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

    // -----------------------------------------------------------------------------------
    // Hardening wave 13: a pipe message that is silent, partial, oversized or corrupt
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_silent_client_is_dropped_after_the_idle_budget() {
        let t0 = std::time::Instant::now();
        let mut watch = ReceiveWatch::with_budgets(
            t0,
            std::time::Duration::from_millis(2_000),
            std::time::Duration::from_millis(4_000),
        );
        assert_eq!(watch.tick(t0, false), ReceiveAction::Continue);
        assert_eq!(
            watch.tick(t0 + std::time::Duration::from_millis(1_999), false),
            ReceiveAction::Continue
        );
        assert_eq!(
            watch.tick(t0 + std::time::Duration::from_millis(2_000), false),
            ReceiveAction::TimedOut,
            "a client that connects and says nothing must not hold the thread"
        );
    }

    #[test]
    fn a_frame_that_started_gets_the_longer_budget() {
        let t0 = std::time::Instant::now();
        let mut watch = ReceiveWatch::with_budgets(
            t0,
            std::time::Duration::from_millis(2_000),
            std::time::Duration::from_millis(4_000),
        );
        // The first bytes arrive just before the idle budget would have expired.
        let first = t0 + std::time::Duration::from_millis(1_500);
        assert_eq!(watch.tick(first, true), ReceiveAction::Continue);
        assert_eq!(
            watch.tick(first + std::time::Duration::from_millis(3_000), true),
            ReceiveAction::Continue,
            "a started frame has its own budget, not the idle one"
        );
        assert_eq!(
            watch.tick(first + std::time::Duration::from_millis(4_000), true),
            ReceiveAction::TimedOut
        );
    }

    #[test]
    fn the_budgets_are_the_documented_ones() {
        assert_eq!(IPC_IDLE_TIMEOUT_MS, 2_000);
        assert_eq!(IPC_FRAME_TIMEOUT_MS, 4_000);
        // Compile-time invariants: a silent client is dropped sooner than a slow writer, and
        // the loop wakes often enough that a stop request is noticed promptly.
        const {
            assert!(IPC_IDLE_TIMEOUT_MS < IPC_FRAME_TIMEOUT_MS);
            assert!(IPC_POLL_MS <= 50);
        }
    }

    #[test]
    fn a_decoded_action_takes_the_same_path_as_a_raw_frame() {
        let dispatcher = RecordingDispatcher::new(true);
        let action = UserAction::Terminate {
            pid: 11,
            group_id: None,
        };
        let raw = reply_for(
            &frame_of(action.clone()),
            &dispatcher,
            ClientPrivilege::Elevated,
            5,
        );
        let decoded = reply_for_request(
            Request::Action(action),
            &dispatcher,
            ClientPrivilege::Elevated,
            5,
        );
        assert_eq!(
            raw, decoded,
            "assembling a frame must not change the decision"
        );
    }

    #[test]
    fn a_partial_frame_never_executes_anything() {
        // A header that declares a 100-byte body and a body of three bytes: the old server
        // answered this with a status snapshot and *dropped* the rest. What matters is that
        // nothing ran and the answer is still a valid frame.
        let dispatcher = RecordingDispatcher::new(true);
        let mut partial = 100u32.to_le_bytes().to_vec();
        partial.extend_from_slice(b"{\"t");
        let reply = reply_for(&partial, &dispatcher, ClientPrivilege::Elevated, 2);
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

    // -----------------------------------------------------------------------------------
    // Hardening wave 14: bounded concurrency, a request budget of its own, and a reply wait
    // that cannot outlive the connection
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_pool_is_as_large_as_the_documented_cap_and_the_buffers_add_up() {
        assert_eq!(IPC_MAX_CONCURRENT, 8, "the documented pool size");
        assert_eq!(PIPE_INSTANCES, IPC_MAX_CONCURRENT as u32);
        assert_eq!(IPC_MAX_REQUEST_BYTES, 64 * 1024);
        assert_eq!(IPC_REPLY_DRAIN_MS, 1_500);
        // Compile-time invariants: the request budget is far below the protocol's frame cap
        // (which exists for replies), a read chunk always fits in it, and eight in-flight
        // requests cannot make the service hold more than 1 MiB of client data.
        const {
            assert!(IPC_MAX_REQUEST_BYTES < blackwall_core::ipc::MAX_FRAME_BYTES);
            assert!(IPC_READ_CHUNK_BYTES <= IPC_MAX_REQUEST_BYTES);
            assert!(IPC_MAX_REQUEST_BYTES * IPC_MAX_CONCURRENT <= 1024 * 1024);
            assert!(IPC_REPLY_POLL_MS < IPC_REPLY_DRAIN_MS);
            assert!(IPC_IDLE_TIMEOUT_MS < IPC_FRAME_TIMEOUT_MS);
        }
    }

    #[test]
    fn a_request_over_the_budget_is_refused_and_the_budget_is_inclusive() {
        assert!(!request_over_budget(0));
        assert!(!request_over_budget(IPC_MAX_REQUEST_BYTES));
        assert!(request_over_budget(IPC_MAX_REQUEST_BYTES + 1));
    }

    #[test]
    fn the_cap_refuses_the_connection_after_the_last_slot_and_frees_it_on_drop() {
        let connections = Connections::new(3);
        assert_eq!(connections.limit(), 3);

        let first = connections.try_enter().expect("slot 1");
        let _second = connections.try_enter().expect("slot 2");
        let _third = connections.try_enter().expect("slot 3");
        assert_eq!(connections.active(), 3);
        assert_eq!(connections.peak(), 3);

        assert!(
            connections.try_enter().is_none(),
            "a fourth connection must not be served past the cap"
        );
        assert_eq!(connections.refused(), 1);
        assert_eq!(
            connections.active(),
            3,
            "a refusal must not change the count"
        );

        drop(first);
        assert_eq!(connections.active(), 2);
        let again = connections.try_enter().expect("the freed slot is reusable");
        drop(again);
        assert_eq!(connections.active(), 2);
        assert_eq!(connections.peak(), 3, "the peak is a high-water mark");
    }

    #[test]
    fn a_new_high_water_mark_is_reported_only_when_it_is_one() {
        let connections = Connections::new(4);
        let first = connections.try_enter().expect("slot");
        assert!(first.raises_peak(), "1 is a new peak");
        let second = connections.try_enter().expect("slot");
        assert!(second.raises_peak(), "2 is a new peak");
        drop(second);
        let third = connections.try_enter().expect("slot");
        assert!(
            !third.raises_peak(),
            "re-entering at 2 after a peak of 2 is not news"
        );
        drop(first);
        drop(third);
        assert_eq!(connections.active(), 0);
    }

    #[test]
    fn a_storm_of_threads_never_serves_more_than_the_cap() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let connections = std::sync::Arc::new(Connections::new(IPC_MAX_CONCURRENT));
        let served = std::sync::Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..24 {
            let connections = connections.clone();
            let served = served.clone();
            threads.push(std::thread::spawn(move || {
                if let Some(slot) = connections.try_enter() {
                    // Hold long enough that the attempts really overlap.
                    served.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    drop(slot);
                }
            }));
        }
        for thread in threads {
            thread.join().expect("thread");
        }

        let capped = connections.peak() <= IPC_MAX_CONCURRENT;
        let accounted = connections.active() == 0;
        let total = served.load(Ordering::SeqCst) as u64 + connections.refused();
        assert!(capped, "peak {} exceeded the cap", connections.peak());
        assert!(accounted, "every slot must be released");
        assert_eq!(total, 24, "every attempt is either served or refused");
    }

    #[test]
    fn a_reply_wait_ends_as_soon_as_the_client_closes() {
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let outcome = wait_for_client_close(
            || {
                let seen = looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if seen < 2 {
                    ClientState::Connected
                } else {
                    ClientState::Closed
                }
            },
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(1),
        );
        assert_eq!(outcome, Delivery::Taken);
        assert_eq!(looks.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn a_reply_wait_gives_up_on_a_client_that_never_closes() {
        // This is the case that used to be unbounded: `FlushFileBuffers` never returned.
        let started = std::time::Instant::now();
        let outcome = wait_for_client_close(
            || ClientState::Connected,
            std::time::Duration::from_millis(30),
            std::time::Duration::from_millis(5),
        );
        assert_eq!(outcome, Delivery::GivenUp);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the wait must be bounded by its budget, not by the client"
        );
    }

    #[test]
    fn a_reply_wait_stops_on_a_pipe_it_cannot_interrogate() {
        let outcome = wait_for_client_close(
            || ClientState::Unreadable("PeekNamedPipe: access denied".to_string()),
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(1),
        );
        match outcome {
            Delivery::Failed(reason) => assert!(reason.contains("access denied")),
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn eight_replies_are_built_at_once_without_sharing_state() {
        // The pool serves several connections in parallel now, so the answer path itself must
        // be re-entrant: each thread has its own dispatcher and must see its own numbers.
        let mut threads = Vec::new();
        for pid in 1..=8u32 {
            threads.push(std::thread::spawn(move || {
                let dispatcher = RecordingDispatcher::new(true);
                let reply = reply_for_request(
                    Request::Action(UserAction::Terminate {
                        pid,
                        group_id: None,
                    }),
                    &dispatcher,
                    ClientPrivilege::Elevated,
                    u64::from(pid),
                );
                let (message, _) = IpcMessage::from_frame(&reply)
                    .expect("parse")
                    .expect("complete");
                match message {
                    IpcMessage::ActionResult(result) => (result.pid, result.completed_at_ms),
                    other => panic!("expected an action result, got {other:?}"),
                }
            }));
        }
        let mut seen = Vec::new();
        for thread in threads {
            seen.push(thread.join().expect("thread"));
        }
        seen.sort_unstable();
        assert_eq!(
            seen,
            (1..=8u32)
                .map(|pid| (Some(pid), u64::from(pid)))
                .collect::<Vec<_>>()
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 15: an occupied pool must not starve the tray's control requests
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_silence_budget_collapses_once_the_pool_is_within_its_reserve() {
        // Full budget while there is headroom: a slow machine, a paused debugger or a client
        // that writes late are all legitimate.
        for active in 0..6 {
            assert_eq!(
                idle_budget_for(active, IPC_MAX_CONCURRENT),
                IPC_IDLE_TIMEOUT_MS,
                "{active} of {IPC_MAX_CONCURRENT} in use still leaves room for the tray"
            );
        }
        // Six of eight is the line: from here on a stranger's silence costs 300 ms, not 2 s.
        for active in 6..=IPC_MAX_CONCURRENT {
            assert_eq!(
                idle_budget_for(active, IPC_MAX_CONCURRENT),
                IPC_IDLE_TIMEOUT_PRESSURE_MS,
                "{active} of {IPC_MAX_CONCURRENT} in use is pressure"
            );
        }
        const {
            assert!(IPC_IDLE_TIMEOUT_PRESSURE_MS < IPC_IDLE_TIMEOUT_MS);
        }
    }

    #[test]
    fn the_pressure_rule_is_six_of_eight_and_scales_down_safely() {
        assert_eq!(idle_budget_for(0, IPC_MAX_CONCURRENT), IPC_IDLE_TIMEOUT_MS);
        let connections = Connections::new(IPC_MAX_CONCURRENT);
        assert_eq!(connections.pressure_threshold(), 6);
        assert!(
            !connections.under_pressure(),
            "an idle pool is not pressure"
        );

        // A tiny pool (tests, a future smaller build) must not reserve a slot it does not have:
        // the reserve is capped at `limit - 1`, so an empty pool always gets the full budget and
        // a one-slot pool is "under pressure" as soon as its only slot is in use.
        assert_eq!(idle_budget_for(0, 1), IPC_IDLE_TIMEOUT_MS);
        assert_eq!(idle_budget_for(1, 1), IPC_IDLE_TIMEOUT_PRESSURE_MS);
        assert_eq!(idle_budget_for(0, 2), IPC_IDLE_TIMEOUT_MS);
        assert_eq!(idle_budget_for(1, 2), IPC_IDLE_TIMEOUT_PRESSURE_MS);
        assert_eq!(
            idle_budget_for(0, 0),
            IPC_IDLE_TIMEOUT_MS,
            "zero is read as one"
        );
    }

    #[test]
    fn a_peer_that_connected_into_an_empty_pool_loses_its_grip_when_the_pool_fills() {
        // The case a fixed budget at connect time cannot cover: the stranger arrived first and
        // the flood came after it. The watcher must obey the budget of *this* tick.
        let t0 = std::time::Instant::now();
        let mut watch = ReceiveWatch::with_budgets(
            t0,
            std::time::Duration::from_millis(IPC_IDLE_TIMEOUT_MS),
            std::time::Duration::from_millis(IPC_FRAME_TIMEOUT_MS),
        );
        let base = std::time::Duration::from_millis(idle_budget_for(0, IPC_MAX_CONCURRENT));
        assert_eq!(watch.tick_with(t0, false, base), ReceiveAction::Continue);
        assert_eq!(
            watch.tick_with(t0 + std::time::Duration::from_millis(200), false, base),
            ReceiveAction::Continue
        );

        let pressure = std::time::Duration::from_millis(idle_budget_for(7, IPC_MAX_CONCURRENT));
        assert_eq!(
            watch.tick_with(t0 + std::time::Duration::from_millis(250), false, pressure),
            ReceiveAction::Continue,
            "300 ms has not passed yet"
        );
        assert_eq!(
            watch.tick_with(t0 + std::time::Duration::from_millis(300), false, pressure),
            ReceiveAction::TimedOut,
            "under pressure a silent peer is dropped in a third of a second"
        );
    }

    #[test]
    fn a_frame_that_already_started_keeps_the_longer_budget_under_pressure() {
        // Pressure must not cut a legitimate half-sent request short: the 4 s frame budget is
        // the client's, not the pool's.
        let t0 = std::time::Instant::now();
        let mut watch = ReceiveWatch::with_budgets(
            t0,
            std::time::Duration::from_millis(IPC_IDLE_TIMEOUT_MS),
            std::time::Duration::from_millis(IPC_FRAME_TIMEOUT_MS),
        );
        let pressure = std::time::Duration::from_millis(IPC_IDLE_TIMEOUT_PRESSURE_MS);
        let first = t0 + std::time::Duration::from_millis(20);
        assert_eq!(
            watch.tick_with(first, true, pressure),
            ReceiveAction::Continue
        );
        assert_eq!(
            watch.tick_with(
                first + std::time::Duration::from_millis(1_000),
                true,
                pressure
            ),
            ReceiveAction::Continue,
            "a started frame is not a silent peer"
        );
        assert_eq!(
            watch.tick_with(
                first + std::time::Duration::from_millis(IPC_FRAME_TIMEOUT_MS),
                true,
                pressure
            ),
            ReceiveAction::TimedOut
        );
    }

    #[test]
    fn silent_evictions_are_counted_and_split_by_pressure() {
        let connections = Connections::new(IPC_MAX_CONCURRENT);
        assert_eq!(connections.evicted(), 0);
        connections.record_eviction(true);
        connections.record_eviction(true);
        connections.record_eviction(false);
        assert_eq!(connections.evicted(), 3);
        assert_eq!(
            connections.evicted_under_pressure(),
            2,
            "the operator needs to tell a flood apart from one slow client"
        );
    }

    #[test]
    fn an_occupied_pool_reports_pressure_from_the_slots_actually_in_use() {
        let connections = Connections::new(IPC_MAX_CONCURRENT);
        let mut slots = Vec::new();
        for _ in 0..5 {
            slots.push(connections.try_enter().expect("slot"));
        }
        assert!(!connections.under_pressure());
        assert_eq!(connections.idle_budget_ms(), IPC_IDLE_TIMEOUT_MS);
        slots.push(connections.try_enter().expect("slot"));
        assert!(connections.under_pressure(), "six of eight is the line");
        assert_eq!(connections.idle_budget_ms(), IPC_IDLE_TIMEOUT_PRESSURE_MS);
        drop(slots.pop());
        assert!(
            !connections.under_pressure(),
            "pressure follows the live count, not a past peak"
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 16: a reserved lane, and a probation for clients that keep reconnecting
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_control_lane_is_a_pool_of_its_own_and_stays_small() {
        // The lane exists so a flood of the shared pipe cannot take it. Two properties make
        // that true and neither is obvious from the call site: it has its own instances (a
        // separate pool), and it is small (every instance is a 64 KiB kernel buffer and a
        // thread, so "reserve" must not turn into "double").
        assert_eq!(CONTROL_INSTANCES, 4, "the documented size of the reserve");
        const {
            // One instance would make a single stuck client a denial of the lane, and a
            // reserve larger than the lane it protects is not a reserve.
            assert!(CONTROL_INSTANCES >= 2);
            assert!(CONTROL_INSTANCES < IPC_MAX_CONCURRENT);
            assert!(CONTROL_INSTANCES * 64 * 1024 <= 1024 * 1024);
        }
    }

    #[test]
    fn a_penalty_can_only_shorten_the_pool_budget() {
        assert_eq!(probation_ms(IPC_IDLE_TIMEOUT_MS, None), IPC_IDLE_TIMEOUT_MS);
        assert_eq!(
            probation_ms(IPC_IDLE_TIMEOUT_PRESSURE_MS, None),
            IPC_IDLE_TIMEOUT_PRESSURE_MS
        );
        assert_eq!(
            probation_ms(IPC_IDLE_TIMEOUT_MS, Some(SILENCE_PENALTY_FIRST_MS)),
            SILENCE_PENALTY_FIRST_MS
        );
        // A penalty larger than the pool's own budget must not extend it: a recorded offence
        // may never make a client harder to evict than the pool already makes it.
        assert_eq!(
            probation_ms(IPC_IDLE_TIMEOUT_PRESSURE_MS, Some(IPC_IDLE_TIMEOUT_MS)),
            IPC_IDLE_TIMEOUT_PRESSURE_MS
        );
        const {
            assert!(SILENCE_PENALTY_REPEAT_MS < SILENCE_PENALTY_FIRST_MS);
            assert!(SILENCE_PENALTY_FIRST_MS < IPC_IDLE_TIMEOUT_PRESSURE_MS);
            assert!(SILENCE_PENALTY_FIRST_MS > 0);
        }
    }

    #[test]
    fn the_ledger_shortens_the_budget_of_a_client_that_keeps_coming_back_silent() {
        let ledger = SilenceLedger::new();
        let t0 = 1_000_000u64;
        assert!(ledger.is_empty());
        assert_eq!(
            ledger.penalty_ms(4242, t0),
            None,
            "a first visit is not an offence"
        );

        assert_eq!(ledger.record(4242, t0), 1);
        assert_eq!(
            ledger.penalty_ms(4242, t0),
            Some(SILENCE_PENALTY_FIRST_MS),
            "the first offence shortens the next connection"
        );
        assert_eq!(ledger.record(4242, t0 + 10), 2);
        assert_eq!(
            ledger.penalty_ms(4242, t0 + 10),
            Some(SILENCE_PENALTY_REPEAT_MS),
            "a second offence in the same minute is a loop, not a slow start"
        );
        assert_eq!(ledger.record(4242, t0 + 20), 3);
        assert_eq!(
            ledger.penalty_ms(4242, t0 + 20),
            Some(SILENCE_PENALTY_REPEAT_MS),
            "the penalty does not shrink to zero: it stays at the repeat budget"
        );

        // Another client is unaffected: the ledger is per process id, not global.
        assert_eq!(ledger.penalty_ms(99, t0 + 20), None);
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn an_offence_is_forgotten_after_a_minute() {
        // A program that was dropped once during a freeze must not be treated as hostile for
        // the rest of the session.
        let ledger = SilenceLedger::new();
        let t0 = 5_000_000u64;
        ledger.record(7, t0);
        assert!(ledger.penalty_ms(7, t0 + SILENCE_LEDGER_TTL_MS).is_some());
        assert_eq!(ledger.penalty_ms(7, t0 + SILENCE_LEDGER_TTL_MS + 1), None);
        assert!(
            ledger.is_empty(),
            "the expired entry is pruned on the next look"
        );

        // A clock that steps backwards must not panic or resurrect an entry.
        assert_eq!(ledger.penalty_ms(7, t0.saturating_sub(1_000)), None);
    }

    #[test]
    fn the_ledger_keeps_at_most_the_documented_number_of_ids() {
        // A flood that spawns a process per connection must not grow this map without bound.
        let ledger = SilenceLedger::new();
        let t0 = 9_000_000u64;
        for index in 0..(SILENCE_LEDGER_MAX as u32 + 20) {
            ledger.record(index + 1, t0 + u64::from(index));
        }
        assert_eq!(ledger.len(), SILENCE_LEDGER_MAX);
        // The newest ids are the ones that survive; the oldest is the least likely to return.
        assert!(ledger
            .penalty_ms(SILENCE_LEDGER_MAX as u32 + 20, t0 + 300)
            .is_some());
        assert_eq!(ledger.penalty_ms(1, t0 + 300), None);
    }

    #[test]
    fn the_ledger_survives_a_flood_from_several_threads() {
        // The ledger is consulted and written from every worker of both lanes at once, so its
        // counter arithmetic has to be right under contention — a lost update would mean a
        // reconnect loop keeps its full budget forever.
        let ledger = std::sync::Arc::new(SilenceLedger::new());
        let t0 = 12_000_000u64;
        let mut threads = Vec::new();
        for _ in 0..8 {
            let ledger = ledger.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    ledger.record(4242, t0);
                }
            }));
        }
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(ledger.offences(4242, t0), 200);
        assert_eq!(ledger.penalty_ms(4242, t0), Some(SILENCE_PENALTY_REPEAT_MS));
    }
}
