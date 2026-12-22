//! ETW kernel telemetry — exact PIDs for file writes and recovery-tampering command lines.
//!
//! Phase 1 attributed a directory notification to a process by *guessing*: Restart Manager
//! handle ownership, then I/O counter deltas, then "the only recently started process"
//! (KH-002, KH-009, KH-023). That guess is what froze a CI runner worker once, so the weak
//! paths are gated behind [`crate::watcher::WeakAttributionGate`].
//!
//! Phase 2 replaces the guess with the PID the kernel itself attaches to every event. This
//! module consumes two providers:
//!
//! | Provider | Event | What it gives BlackWall |
//! | :--- | :--- | :--- |
//! | `Microsoft-Windows-Kernel-Process` | `ProcessStart` (1) | the new PID, image path and **command line** |
//! | `Microsoft-Windows-Kernel-File` | `Create` (12), `Write` (16), `RenamePath` (27), `DeletePath` (26), `NameDelete` (11) | the issuing **PID** (event header) and the file object / name |
//!
//! ## Why there are two layers
//!
//! Everything above [`EtwQueue`] is platform independent and unit tested on Linux: record
//! decoding, the `FileObject → path` tracker (the `Write` event has **no** file name, only a
//! `FileObject`), the 50 ms attribution cache the watcher consults, and the command-line
//! matcher. The only Windows-specific piece is the ferrisetw session in [`windows_impl`],
//! which does nothing but turn an `EventRecord` into a [`EtwRecord`] and push it into the
//! queue. That keeps the risky part small and the decision logic testable.
//!
//! ## Event ids
//!
//! The ids below come from the provider manifests (`Microsoft-Windows-Kernel-File` analytic
//! events 10–30, `Microsoft-Windows-Kernel-Process` 1–4). They are stable across Windows 10
//! and 11, but a released manifest change would show up as "no events" rather than an error,
//! so `scripts/ci-smoke-windows.ps1` asserts that the service actually received
//! `kernel-process`/`kernel-file` events, and the service logs `etw_events` on shutdown.
//!
//! See docs/KNOWHOW.md `KH-027`.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use blackwall_core::canary;

/// Stats ticks (10 s each) without one new record before the session is started again.
pub const STALL_TICKS: u32 = 12;

/// Notices a kernel session that stopped delivering.
///
/// Another tool can stop a real-time session by name (`logman stop … -ets`, a profiler), and
/// a start can fail at boot; neither is an error the consumer ever hears about. A machine
/// that is up produces process and file events all the time, so "nothing for two minutes"
/// is the signal, and starting the session again is cheap when the signal was wrong.
#[derive(Debug, Default)]
pub struct StallWatch {
    last_pushed: u64,
    flat_ticks: u32,
}

impl StallWatch {
    /// One stats tick; `true` means "start the session (again) now".
    pub fn tick(&mut self, pushed: u64, running: bool) -> bool {
        if running && pushed != self.last_pushed {
            self.flat_ticks = 0;
        } else {
            self.flat_ticks += 1;
        }
        self.last_pushed = pushed;
        if self.flat_ticks >= STALL_TICKS {
            self.flat_ticks = 0;
            return true;
        }
        false
    }
}

/// `Microsoft-Windows-Kernel-Process` provider GUID.
pub const KERNEL_PROCESS_PROVIDER: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
/// `Microsoft-Windows-Kernel-File` provider GUID.
pub const KERNEL_FILE_PROVIDER: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";

/// `ProcessStart` — payload carries `ProcessID`, `ImageName`, `CommandLine`.
pub const PROCESS_START_ID: u16 = 1;
/// `ProcessStop`.
pub const PROCESS_STOP_ID: u16 = 2;
/// `NameCreate` — payload carries `FileKey` + `FileName`.
pub const FILE_NAME_CREATE_ID: u16 = 10;
/// `NameDelete` — payload carries `FileKey` + `FileName`.
pub const FILE_NAME_DELETE_ID: u16 = 11;
/// `Create` — payload carries `FileObject` + `FileName` (the name is known only here).
pub const FILE_CREATE_ID: u16 = 12;
/// `Write` — payload carries `FileObject` but **no** file name.
pub const FILE_WRITE_ID: u16 = 16;
/// `SetInformation` — rename/delete metadata; `InfoClass` says which.
pub const FILE_SET_INFORMATION_ID: u16 = 17;
/// `Cleanup` — the last handle of a file object was closed; carries `FileObject`.
///
/// Consumed so the `FileObjectTracker` entry can be evicted: Windows recycles a freed
/// `FILE_OBJECT` address for the next open, and a stale entry would resolve another
/// process's `Write` to the old name (issue #35). The event itself produces no outcome.
/// `Kernel-File` logs a `Write` when the thread issues it (`NtWriteFile`), while handles are
/// still open, so a write that really happened has already been seen by the time its handle
/// is cleaned up; the cache-manager paging writes that follow a close (pid 4) are not the
/// writer and were only noise. The `FILE_OBJECT` address itself is not reusable until the
/// last reference drops and `Close` (14) runs, which is consumed too — whichever of the two
/// arrives first evicts the entry and the other is a no-op (PerfView does the same on its
/// real-time session).
pub const FILE_CLEANUP_ID: u16 = 13;
/// `Close` — the last reference to a file object is gone; carries `FileObject`.
///
/// Second eviction point for the `FileObjectTracker` (issue #35). `Cleanup` normally arrives
/// first and does the eviction; `Close` still covers an object whose `Cleanup` record was lost
/// (queue overflow, or a session that started while the handle was already open).
pub const FILE_CLOSE_ID: u16 = 14;
/// `DeletePath`.
pub const FILE_DELETE_PATH_ID: u16 = 26;
/// `RenamePath`.
pub const FILE_RENAME_PATH_ID: u16 = 27;

/// Real `Microsoft-Windows-Kernel-File` keyword masks (from the provider manifest; the
/// earlier 0x2/0x4/0x10 guesses in this file matched nothing except FILENAME, so `Create`
/// and `Write` records were never delivered — only `NameCreate`/`NameDelete` were).
pub const KEYWORD_FILENAME: u64 = 0x10;
/// `KERNEL_FILE_KEYWORD_FILEIO` (Close/Cleanup/SetInformation/…).
pub const KEYWORD_FILEIO: u64 = 0x20;
/// `KERNEL_FILE_KEYWORD_CREATE` (event 12: carries FileObject + FileName + CreateOptions).
pub const KEYWORD_CREATE: u64 = 0x80;
/// `KERNEL_FILE_KEYWORD_WRITE` (event 16; note READ is 0x100).
pub const KEYWORD_WRITE: u64 = 0x200;
/// `KERNEL_FILE_KEYWORD_DELETE_PATH` (event 26).
pub const KEYWORD_DELETE_PATH: u64 = 0x400;
/// `KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH` (event 27).
pub const KEYWORD_RENAME_SETLINK_PATH: u64 = 0x800;

/// Keywords requested from `Microsoft-Windows-Kernel-File`: names, creates, writes and path
/// teardown. The READ keyword (0x100) is not requested — the open itself is already a
/// `Create` (0x80) — but `KEYWORD_FILEIO` still delivers `Cleanup`/`Close` (consumed, issue
/// #35) and every other record tagged FileIo; the callback drops those by event id.
pub const KERNEL_FILE_KEYWORDS: u64 = KEYWORD_FILENAME
    | KEYWORD_FILEIO
    | KEYWORD_CREATE
    | KEYWORD_WRITE
    | KEYWORD_DELETE_PATH
    | KEYWORD_RENAME_SETLINK_PATH;

/// `GENERIC_WRITE`: in a mock/legacy `CreateOptions` field this marks a write open. A real
/// Kernel-File `Create` record never carries it: its `CreateOptions` is the ZwCreateFile
/// options word (low 24 bits: options, high 8 bits: disposition), with **no** `DesiredAccess`
/// at all (e.g. `0x01000060` = FILE_OPEN | SYNCHRONOUS_IO_NONALERT | NON_DIRECTORY_FILE).
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_DIRECTORY_FILE` in the ZwCreateFile options (low 24 bits).
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `FILE_OPEN` in the ZwCreateFile `CreateDisposition` field (high 8 bits of ETW
/// `CreateOptions`). Creation/overwrite dispositions (`FILE_SUPERSEDE=0`, `FILE_CREATE=2`,
/// `FILE_OPEN_IF=3`, `FILE_OVERWRITE=4`, `FILE_OVERWRITE_IF=5`) create or replace a file rather
/// than reading an existing document, so they must not count toward `MassUniqueRead`.
pub const FILE_OPEN_DISPOSITION: u32 = 1;
/// `FILE_NON_DIRECTORY_FILE` in the ZwCreateFile options (low 24 bits): set by normal
/// Win32 data-read `CreateFileW` (`File::open` = `0x0100_0060`), omitted by metadata/rename
/// opens such as `MoveFileExW`.
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// `FILE_DELETE_ON_CLOSE` in the ZwCreateFile options (low 24 bits).
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
/// `FILE_OPEN_REPARSE_POINT` in the ZwCreateFile options (low 24 bits): set by
/// `MoveFileExW` (rename), `DeleteFileW` (delete), and symlink metadata probes, never by
/// ordinary data-read `File::open`.
pub const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Bits that mark a *write* open in a mock/legacy `CreateOptions` field. Only `GENERIC_WRITE`
/// is used: the low access bits collide with real create options (`FILE_WRITE_DATA` 0x2 is
/// FILE_WRITE_THROUGH, `FILE_APPEND_DATA` 0x4 is FILE_SEQUENTIAL_ONLY).
pub const WRITE_ACCESS_MASK: u32 = GENERIC_WRITE;

/// How long a kernel-provided PID stays usable for a directory notification (TDD: `< 50 ms`).
pub const ATTRIBUTION_WINDOW_MS: u64 = 50;
/// Upper bound on remembered `FileObject → path` pairs (a busy machine opens thousands).
pub const MAX_FILE_OBJECTS: usize = 4096;
/// A file object entry lives this long; handles may legitimately stay open for minutes.
pub const FILE_OBJECT_TTL_MS: u64 = 300_000;
/// Upper bound on entries in the attribution cache.
pub const MAX_ATTRIBUTIONS: usize = 512;
/// Upper bound on records buffered between the ETW callback and the service loop.
pub const ETW_QUEUE_CAPACITY: usize = 8192;

/// One of the two providers BlackWall subscribes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtwProvider {
    /// `Microsoft-Windows-Kernel-Process`.
    KernelProcess,
    /// `Microsoft-Windows-Kernel-File`.
    KernelFile,
    /// Anything else (enabled in the same session, ignored).
    Other,
}

impl EtwProvider {
    /// Classifies a provider GUID string (case-insensitive, braces optional).
    pub fn from_guid(guid: &str) -> Self {
        let trimmed = guid.trim().trim_matches(|c| c == '{' || c == '}');
        if trimmed.eq_ignore_ascii_case(KERNEL_PROCESS_PROVIDER) {
            Self::KernelProcess
        } else if trimmed.eq_ignore_ascii_case(KERNEL_FILE_PROVIDER) {
            Self::KernelFile
        } else {
            Self::Other
        }
    }

    /// Stable name used in logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::KernelProcess => "kernel-process",
            Self::KernelFile => "kernel-file",
            Self::Other => "other",
        }
    }
}

/// The file operation a Kernel-File event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileOp {
    /// The file was opened/created (`Create`).
    Create,
    /// Bytes were written (`Write`).
    Write,
    /// The file or directory was renamed (`RenamePath`, or `SetInformation` rename).
    Rename,
    /// The file or directory was deleted (`DeletePath`, `NameDelete` except from System).
    Delete,
}

impl FileOp {
    /// `true` when the operation modifies the file (what a canary cares about).
    pub const fn is_modification(self) -> bool {
        matches!(self, Self::Write | Self::Rename | Self::Delete)
    }

    /// Stable name used in logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Delete => "delete",
        }
    }
}

/// Fields pulled out of one ETW record. Which ones are filled depends on the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawFields {
    /// Payload `ProcessID` (Kernel-Process); otherwise the event header PID is used.
    pub process_id: Option<u32>,
    /// `CommandLine` of a newly started process.
    pub command_line: Option<String>,
    /// `ImageName` of a newly started process.
    pub image_name: Option<String>,
    /// `FileName` of a `Create` / `NameCreate` / `NameDelete` record.
    pub file_name: Option<String>,
    /// `FilePath` of a `RenamePath` / `DeletePath` record.
    pub file_path: Option<String>,
    /// `FileObject` pointer, the only link between a `Write` and its name.
    pub file_object: Option<u64>,
    /// `CreateOptions` of a `Create` record: tells a write open from a read open.
    pub create_options: Option<u32>,
}

/// One decoded ETW record, as the platform layer hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwRecord {
    /// Provider the record came from.
    pub provider: EtwProvider,
    /// Provider event id.
    pub event_id: u16,
    /// `EventHeader.ProcessId` — for Kernel-File this is the process that issued the I/O,
    /// which is exactly the attribution Phase 1 had to guess.
    pub header_pid: u32,
    /// Wall-clock milliseconds at which the record was received.
    pub at_ms: u64,
    /// Fields that were present in the payload.
    pub fields: RawFields,
}

/// A kernel event BlackWall acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// A process started; `command_line` is what the recovery-disable matcher reads.
    ProcessStart {
        /// New process.
        pid: u32,
        /// Executable path from the payload, when present.
        image: Option<PathBuf>,
        /// Full command line.
        command_line: String,
    },
    /// A process exited (used to forget it from the recent-process table).
    ProcessStop {
        /// Exiting process.
        pid: u32,
    },
    /// The last handle (`Cleanup`) or last reference (`Close`) of a file object is gone.
    ///
    /// Evicts the `FileObjectTracker` entry: Windows returns the `FILE_OBJECT` address to the
    /// pool and hands it to a later open, and without eviction that later process's `Write`
    /// resolves to the old path — which is how a canary got attributed to DwarfAxe.exe
    /// (issue #35).
    FileObjectReleased {
        /// `FileObject` pointer the release carries.
        file_object: Option<u64>,
    },
    /// A file operation issued by `pid`.
    File {
        /// Issuing process — from the event header, not a heuristic.
        pid: u32,
        /// Operation.
        op: FileOp,
        /// Path when the event carries one (`Write` does not).
        path: Option<PathBuf>,
        /// `FileObject` pointer when the event carries one.
        file_object: Option<u64>,
        /// `CreateOptions` of a `Create` record (write access ⇒ a writer).
        create_options: Option<u32>,
    },
}

/// `true` when the record's provider event id is one BlackWall consumes.
///
/// Real-time kernel traces are extremely noisy (a busy machine produces thousands of
/// `Close`/`Read`/`SetInformation` records per second), so the id is checked *before* the
/// schema is looked up. This also keeps the log honest: an unmapped id is silently dropped
/// rather than reported once per event.
pub fn is_consumed_event(provider: EtwProvider, event_id: u16) -> bool {
    match provider {
        EtwProvider::KernelProcess => matches!(event_id, PROCESS_START_ID | PROCESS_STOP_ID),
        EtwProvider::KernelFile => matches!(
            event_id,
            FILE_CREATE_ID
                | FILE_WRITE_ID
                | FILE_NAME_CREATE_ID
                | FILE_NAME_DELETE_ID
                | FILE_DELETE_PATH_ID
                | FILE_RENAME_PATH_ID
                | FILE_CLEANUP_ID
                | FILE_CLOSE_ID
        ),
        EtwProvider::Other => false,
    }
}

/// Turns one [`EtwRecord`] into a [`KernelEvent`].
///
/// Returns `None` for records BlackWall does not use (reads, closes, other providers). The
/// mapping is intentionally explicit: a wrong id would silently disable detection, so every
/// consumed id is a named constant above.
pub fn decode_record(record: &EtwRecord) -> Option<KernelEvent> {
    if !is_consumed_event(record.provider, record.event_id) {
        return None;
    }
    match (record.provider, record.event_id) {
        (EtwProvider::KernelProcess, PROCESS_START_ID) => {
            let command_line = record.fields.command_line.clone().unwrap_or_default();
            let image = record
                .fields
                .image_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .map(PathBuf::from);
            Some(KernelEvent::ProcessStart {
                pid: record.fields.process_id.unwrap_or(record.header_pid),
                image,
                command_line,
            })
        }
        (EtwProvider::KernelProcess, PROCESS_STOP_ID) => Some(KernelEvent::ProcessStop {
            pid: record.fields.process_id.unwrap_or(record.header_pid),
        }),
        (EtwProvider::KernelFile, FILE_CREATE_ID) => Some(KernelEvent::File {
            pid: record.header_pid,
            op: FileOp::Create,
            path: record.fields.file_name.clone().map(PathBuf::from),
            file_object: record.fields.file_object,
            create_options: record.fields.create_options,
        }),
        (EtwProvider::KernelFile, FILE_WRITE_ID) => Some(KernelEvent::File {
            pid: record.header_pid,
            op: FileOp::Write,
            path: None,
            file_object: record.fields.file_object,
            create_options: None,
        }),
        // `NameDelete` from System (pid 4) is the cache tearing down a name, not a delete: the
        // file stays (648 of 661 decoy "deletes" on the dev PC, 2026-12-20). A real delete by
        // anyone still arrives as `DeletePath`.
        (EtwProvider::KernelFile, FILE_NAME_DELETE_ID) if record.header_pid == 4 => None,
        // `NameCreate`/`NameDelete` name a **file name**, not an open file: their payload
        // carries only a `FileKey` (a handle for the name), which is a different value from
        // the `FileObject` a `Create`/`Write` carries (issue #35). Passing it on as
        // `file_object` would have put a FileKey into the FileObjectTracker, where a recycled
        // `FILE_OBJECT` address could later collide with it and resolve to this name.
        (EtwProvider::KernelFile, FILE_NAME_CREATE_ID)
        | (EtwProvider::KernelFile, FILE_NAME_DELETE_ID) => Some(KernelEvent::File {
            pid: record.header_pid,
            op: if record.event_id == FILE_NAME_DELETE_ID {
                FileOp::Delete
            } else {
                FileOp::Create
            },
            path: record.fields.file_name.clone().map(PathBuf::from),
            file_object: None,
            create_options: None,
        }),
        // A file object's last handle/reference went away: the tracker entry is evicted so
        // the address Windows hands to the next open cannot be read back as this name.
        (EtwProvider::KernelFile, FILE_CLEANUP_ID) | (EtwProvider::KernelFile, FILE_CLOSE_ID) => {
            Some(KernelEvent::FileObjectReleased {
                file_object: record.fields.file_object,
            })
        }
        (EtwProvider::KernelFile, FILE_RENAME_PATH_ID) => Some(KernelEvent::File {
            pid: record.header_pid,
            op: FileOp::Rename,
            path: record
                .fields
                .file_path
                .clone()
                .or_else(|| record.fields.file_name.clone())
                .map(PathBuf::from),
            file_object: record.fields.file_object,
            create_options: None,
        }),
        (EtwProvider::KernelFile, FILE_DELETE_PATH_ID) => Some(KernelEvent::File {
            pid: record.header_pid,
            op: FileOp::Delete,
            path: record
                .fields
                .file_path
                .clone()
                .or_else(|| record.fields.file_name.clone())
                .map(PathBuf::from),
            file_object: record.fields.file_object,
            create_options: None,
        }),
        // `SetInformation` carries no name and only tells us a rename/delete *may* have
        // happened; the watcher and the path events already cover it.
        _ => None,
    }
}

/// Remembers `FileObject → path` so a `Write` (which has no name) can be resolved.
///
/// The mapping is filled by `Create` events and pruned by age and size, so a long run cannot
/// grow without bound.
#[derive(Debug, Default)]
pub struct FileObjectTracker {
    entries: HashMap<u64, (PathBuf, u32, u64)>,
    order: VecDeque<u64>,
    capacity: usize,
}

impl FileObjectTracker {
    /// Tracker with the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(MAX_FILE_OBJECTS)
    }

    /// Tracker with an explicit capacity (tests).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records the name a file object was opened with (PID unknown / wildcard).
    ///
    /// A recycled address is a new entry; refreshing the timestamp of a live one keeps a
    /// single order slot (see [`Self::remove`]).
    pub fn insert(&mut self, file_object: u64, path: PathBuf, at_ms: u64) {
        self.insert_for_pid(file_object, 0, path, at_ms);
    }

    /// Records the name and opening PID for a file object so a recycled kernel address
    /// used by a different PID before `Close` arrives cannot inherit the old path.
    pub fn insert_for_pid(&mut self, file_object: u64, opener_pid: u32, path: PathBuf, at_ms: u64) {
        if self
            .entries
            .insert(file_object, (path, opener_pid, at_ms))
            .is_none()
        {
            self.order.push_back(file_object);
        }
        while self.entries.len() > self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
    }

    /// Forgets the name of a file object whose handle/reference is gone.
    ///
    /// Also drops the key from the FIFO order: a recycled address is inserted again as a
    /// *new* entry, and a leftover order slot would let a later eviction remove the live one
    /// (the bug a borrowed bounded-index review found in another implementation).
    pub fn remove(&mut self, file_object: u64) -> bool {
        let removed = self.entries.remove(&file_object).is_some();
        if removed {
            self.order.retain(|key| *key != file_object);
        }
        removed
    }

    /// Path a file object was opened with, if it is still remembered and fresh.
    pub fn resolve(&self, file_object: u64, now_ms: u64) -> Option<&PathBuf> {
        self.resolve_for_pid(file_object, 0, now_ms)
    }

    /// Path a file object was opened with when it is fresh and opened by `pid` (or when
    /// either side is unknown / `0`).
    pub fn resolve_for_pid(&self, file_object: u64, pid: u32, now_ms: u64) -> Option<&PathBuf> {
        self.entries
            .get(&file_object)
            .filter(|(_, opener_pid, at_ms)| {
                now_ms.saturating_sub(*at_ms) <= FILE_OBJECT_TTL_MS
                    && (*opener_pid == 0 || pid == 0 || *opener_pid == pid)
            })
            .map(|(path, _, _)| path)
    }

    /// Drops entries older than [`FILE_OBJECT_TTL_MS`].
    pub fn prune(&mut self, now_ms: u64) {
        let before = self.entries.len();
        self.entries
            .retain(|_, (_, _, at_ms)| now_ms.saturating_sub(*at_ms) <= FILE_OBJECT_TTL_MS);
        if self.entries.len() != before {
            self.order.retain(|key| self.entries.contains_key(key));
        }
    }
}

/// Upper bound on `FileObject` addresses remembered as "a canary is open here".
///
/// Only canary opens are tracked (a handful at a time in normal life); the cap only bounds
/// a machine where a program keeps canary handles open without ever closing them.
pub const MAX_CANARY_OBJECTS: usize = 1024;

/// `FILE_OBJECT` addresses whose `Create` named a canary path.
///
/// The ETW callback sees every `Cleanup`/`Close` on the machine — thousands per second — and
/// the queue must stay reserved for records BlackWall uses. Only the release of a file object
/// that was opened on a canary is worth a queue slot, so the callback remembers those
/// addresses from the `Create` it already decodes and lets `Cleanup`/`Close` through only for
/// them (issue #35). Bounded and FIFO like the tracker itself.
#[derive(Debug, Default)]
pub struct CanaryFileObjects {
    inner: Mutex<CanaryObjectState>,
}

#[derive(Debug, Default)]
struct CanaryObjectState {
    entries: std::collections::HashSet<u64>,
    order: VecDeque<u64>,
}

impl CanaryFileObjects {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers a file object opened on a canary.
    pub fn note(&self, file_object: u64) {
        let mut state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.entries.insert(file_object) {
            state.order.push_back(file_object);
        }
        while state.entries.len() > MAX_CANARY_OBJECTS {
            match state.order.pop_front() {
                Some(oldest) => {
                    state.entries.remove(&oldest);
                }
                None => break,
            }
        }
    }

    /// `true` when `file_object` was a tracked canary and this is its first release.
    ///
    /// The entry is removed either way: `Cleanup` and `Close` both arrive for one object and
    /// only the first needs to reach the queue.
    pub fn claim(&self, file_object: u64) -> bool {
        let mut state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let known = state.entries.remove(&file_object);
        if known {
            state.order.retain(|key| *key != file_object);
        }
        known
    }

    /// `true` while `file_object` is a remembered canary open.
    pub fn contains(&self, file_object: u64) -> bool {
        let state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.entries.contains(&file_object)
    }

    /// Number of remembered canary file objects (diagnostics).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|state| state.entries.len())
            .unwrap_or(0)
    }

    /// `true` when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The callback-side queue filter for issue #35.
///
/// * A `Create` (12) that names a canary records its `FileObject` in `canaries` and passes.
/// * `Cleanup` (13) / `Close` (14) pass **only** when they release an address in `canaries`
///   (and only the first of the two), so the queue does not carry the machine's ordinary
///   close traffic.
/// * Everything else passes unchanged.
///
pub fn admit_to_queue(record: &EtwRecord, canaries: &CanaryFileObjects) -> bool {
    if record.provider != EtwProvider::KernelFile {
        return true;
    }
    match record.event_id {
        FILE_CREATE_ID => {
            if let (Some(object), Some(name)) = (
                record.fields.file_object,
                record.fields.file_name.as_deref(),
            ) {
                if canary::is_canary_path(Path::new(name))
                    || blackwall_core::read_canary::is_read_canary_path(Path::new(name))
                {
                    canaries.note(object);
                }
            }
            true
        }
        FILE_CLEANUP_ID | FILE_CLOSE_ID => record
            .fields
            .file_object
            .is_some_and(|object| canaries.claim(object)),
        _ => true,
    }
}

/// `true` for a record the queue must not drop to make room: a process record (the command
/// line the recovery matcher reads) or anything on a canary. Asked after [`admit_to_queue`],
/// which is what remembers a canary `Create`.
pub fn must_keep(record: &EtwRecord, canaries: &CanaryFileObjects) -> bool {
    if record.provider != EtwProvider::KernelFile {
        return true;
    }
    // A release is admitted only for a canary file object, so one that got here is one.
    matches!(record.event_id, FILE_CLEANUP_ID | FILE_CLOSE_ID)
        || record
            .fields
            .file_object
            .is_some_and(|object| canaries.contains(object))
        || record.fields.file_name.as_deref().is_some_and(|name| {
            canary::is_canary_path(Path::new(name))
                || blackwall_core::read_canary::is_read_canary_path(Path::new(name))
        })
}

/// One recent kernel attribution: "this PID wrote this path at this time".
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attribution {
    path: String,
    file_name: String,
    pid: u32,
    at_ms: u64,
}

/// Short-lived cache the directory watcher consults before it falls back to heuristics.
///
/// Paths from `ReadDirectoryChangesW` are DOS paths (`C:\Users\…\!00_bw_canary_01.docx`)
/// while Kernel-File reports device paths (`\Device\HarddiskVolume3\Users\…`), so a lookup
/// first compares the normalised full path and then the lower-cased file name. Only entries
/// inside [`ATTRIBUTION_WINDOW_MS`] count, which is what makes the answer conclusive.
#[derive(Debug, Default)]
pub struct FileAttributor {
    inner: Mutex<AttributorState>,
}

#[derive(Debug, Default)]
struct AttributorState {
    entries: VecDeque<Attribution>,
}

impl FileAttributor {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `pid` touched `path` at `at_ms`.
    pub fn record(&self, path: &Path, pid: u32, at_ms: u64) {
        let Some((path, file_name)) = normalise(path) else {
            return;
        };
        let mut state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.entries.retain(|entry| {
            at_ms.saturating_sub(entry.at_ms) <= ATTRIBUTION_WINDOW_MS
                && !(entry.path == path && entry.pid == pid)
        });
        state.entries.push_back(Attribution {
            path,
            file_name,
            pid,
            at_ms,
        });
        while state.entries.len() > MAX_ATTRIBUTIONS {
            state.entries.pop_front();
        }
    }

    /// PID that wrote `path` within the attribution window, newest first.
    pub fn lookup(&self, path: &Path, now_ms: u64) -> Option<u32> {
        let (needle_path, needle_name) = normalise(path)?;
        let state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let fresh = |entry: &&Attribution| {
            now_ms.saturating_sub(entry.at_ms) <= ATTRIBUTION_WINDOW_MS && entry.at_ms <= now_ms
        };
        state
            .entries
            .iter()
            .rev()
            .filter(fresh)
            .find(|entry| entry.path == needle_path)
            .or_else(|| {
                state
                    .entries
                    .iter()
                    .rev()
                    .filter(fresh)
                    .find(|entry| entry.file_name == needle_name)
            })
            .map(|entry| entry.pid)
    }

    /// Number of live entries (diagnostics).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|state| state.entries.len())
            .unwrap_or(0)
    }

    /// `true` when the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lower-cases a path and splits off the file name; `None` for an empty path.
fn normalise(path: &Path) -> Option<(String, String)> {
    let full = path.to_string_lossy().to_lowercase();
    if full.is_empty() {
        return None;
    }
    let file_name = full
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(full.as_str())
        .to_string();
    Some((full, file_name))
}

/// A process seen through `ProcessStart`, with the moment it appeared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentProcess {
    /// PID.
    pub pid: u32,
    /// Executable path (may be empty when the payload had none).
    pub image: PathBuf,
    /// Wall-clock milliseconds.
    pub started_at_ms: u64,
}

/// Bounded list of processes that started recently.
///
/// The decoy watchdog uses it to name a suspect: a decoy that dies right after one process
/// appeared is that process (if it is the only one). More than one candidate means "do not
/// guess" — the lesson of KH-023.
#[derive(Debug)]
pub struct RecentProcessTable {
    inner: Mutex<VecDeque<RecentProcess>>,
    capacity: usize,
}

impl Default for RecentProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentProcessTable {
    /// Empty table with the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    /// Empty table with an explicit capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
        }
    }

    /// Records a process start.
    pub fn record(&self, pid: u32, image: PathBuf, started_at_ms: u64) {
        let mut entries = match self.inner.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        entries.retain(|entry| entry.pid != pid);
        entries.push_back(RecentProcess {
            pid,
            image,
            started_at_ms,
        });
        while entries.len() > self.capacity {
            entries.pop_front();
        }
    }

    /// Forgets a process (it exited).
    pub fn forget(&self, pid: u32) {
        if let Ok(mut entries) = self.inner.lock() {
            entries.retain(|entry| entry.pid != pid);
        }
    }

    /// Processes that started in `[since_ms, now_ms]`, newest last.
    pub fn candidates(&self, since_ms: u64, now_ms: u64) -> Vec<RecentProcess> {
        let Ok(entries) = self.inner.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|entry| entry.started_at_ms >= since_ms && entry.started_at_ms <= now_ms)
            .cloned()
            .collect()
    }

    /// Number of remembered processes.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|entries| entries.len()).unwrap_or(0)
    }

    /// `true` when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Buffer between the ETW callback thread and the service loop.
///
/// A real-time `Microsoft-Windows-Kernel-File` session on a busy machine delivers thousands
/// of events per second. The callback must never block, so a full queue drops the oldest
/// records and counts them; the count is reported at shutdown so a lossy session is visible.
#[derive(Debug)]
pub struct EtwQueue {
    inner: Mutex<VecDeque<(EtwRecord, bool)>>,
    capacity: usize,
    full_drops: std::sync::atomic::AtomicU64,
    lock_drops: std::sync::atomic::AtomicU64,
    kept_drops: std::sync::atomic::AtomicU64,
    pushed: std::sync::atomic::AtomicU64,
}

impl Default for EtwQueue {
    fn default() -> Self {
        Self::new(ETW_QUEUE_CAPACITY)
    }
}

impl EtwQueue {
    /// Queue with an explicit capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            full_drops: std::sync::atomic::AtomicU64::new(0),
            lock_drops: std::sync::atomic::AtomicU64::new(0),
            kept_drops: std::sync::atomic::AtomicU64::new(0),
            pushed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Appends an ordinary record. A full queue drops its oldest ordinary record; a queue the
    /// consumer is emptying at that instant drops this one (the callback never waits for bulk
    /// traffic).
    pub fn push(&self, record: EtwRecord) {
        match self.inner.try_lock() {
            Ok(mut queue) => self.insert(&mut queue, record, false),
            Err(_) => {
                self.lock_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// Appends a record the service must not lose (see [`must_keep`]): it waits for the lock —
    /// the consumer holds it only while it moves records out — and a full queue makes room by
    /// dropping an ordinary record instead of this one.
    pub fn push_kept(&self, record: EtwRecord) {
        let mut queue = match self.inner.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.insert(&mut queue, record, true);
    }

    fn insert(&self, queue: &mut VecDeque<(EtwRecord, bool)>, record: EtwRecord, kept: bool) {
        if queue.len() >= self.capacity {
            // The oldest ordinary record goes first. The search is bounded: kept records are
            // rare, so when none of the oldest 256 is ordinary the queue is being flooded with
            // kept ones and the oldest of those has to go.
            let ordinary = queue.iter().take(256).position(|(_, is_kept)| !*is_kept);
            if ordinary.is_none() {
                self.kept_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            queue.remove(ordinary.unwrap_or(0));
            self.full_drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        queue.push_back((record, kept));
        self.pushed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Moves up to `limit` records into `out`.
    pub fn drain(&self, out: &mut Vec<EtwRecord>, limit: usize) {
        let Ok(mut queue) = self.inner.lock() else {
            return;
        };
        let take = queue.len().min(limit);
        out.extend(queue.drain(..take).map(|(record, _)| record));
    }

    /// Records pushed by the provider callback.
    pub fn pushed(&self) -> u64 {
        self.pushed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records dropped because the queue was full or locked.
    pub fn dropped(&self) -> u64 {
        self.dropped_full() + self.dropped_locked()
    }

    /// Oldest records dropped because the consumer fell a whole queue behind.
    pub fn dropped_full(&self) -> u64 {
        self.full_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records dropped because the consumer held the lock at that instant.
    pub fn dropped_locked(&self) -> u64 {
        self.lock_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Kept records dropped because the queue held nothing else to drop (part of
    /// [`Self::dropped_full`]).
    pub fn dropped_kept(&self) -> u64 {
        self.kept_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records waiting to be drained.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|queue| queue.len()).unwrap_or(0)
    }

    /// `true` when nothing is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The recovery-disable commands of TDD 3.1.B (weight +80).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDisable {
    /// `vssadmin delete shadows` — deletes the volume shadow copies Windows restores from.
    VssadminDeleteShadows,
    /// `wmic shadowcopy delete` — same effect through WMI.
    WmicShadowCopyDelete,
    /// `wbadmin delete catalog` — destroys the Windows Backup catalogue.
    WbadminDeleteCatalog,
    /// `bcdedit /set {default} recoveryenabled No` — disables recovery mode.
    BcdeditRecoveryDisabled,
    /// `bcdedit /set {default} bootstatuspolicy ignoreallfailures` (Phase 4, Task 4-4).
    BcdeditBootStatusPolicy,
    /// `wbadmin delete systemstatebackup` / `wbadmin delete backup` (Phase 4, Task 4-4).
    WbadminDeleteBackup,
    /// PowerShell WMI/CIM shadow copy delete:
    /// `Get-CimInstance Win32_ShadowCopy | Remove-CimInstance` and the `gwmi`/`gcim` forms.
    CimShadowCopyDelete,
}

impl RecoveryDisable {
    /// Stable name used in logs and incident reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::VssadminDeleteShadows => "vssadmin_delete_shadows",
            Self::WmicShadowCopyDelete => "wmic_shadowcopy_delete",
            Self::WbadminDeleteCatalog => "wbadmin_delete_catalog",
            Self::BcdeditRecoveryDisabled => "bcdedit_recovery_disabled",
            Self::BcdeditBootStatusPolicy => "bcdedit_bootstatuspolicy_ignoreallfailures",
            Self::WbadminDeleteBackup => "wbadmin_delete_backup",
            Self::CimShadowCopyDelete => "cim_shadowcopy_delete",
        }
    }
}

/// Detects a recovery-disable command inside a process command line.
///
/// The matcher is token based after normalisation (lower-case, quotes and shell separators
/// turned into spaces, whitespace collapsed), so it also catches the common wrappers:
///
/// ```text
/// vssadmin delete shadows /all /quiet
/// "%SystemRoot%\System32\vssadmin.exe" delete shadows /all
/// cmd.exe /c "vssadmin delete shadows /all"
/// powershell -NoProfile -Command "vssadmin delete shadows /all"
/// wmic shadowcopy delete
/// wbadmin delete catalog -quiet
/// bcdedit /set {default} recoveryenabled No
/// ```
///
/// and rejects the harmless neighbours (`vssadmin list shadows`, `vssadmin resize
/// shadowstorage`, `bcdedit /enum`, `bcdedit /set {default} recoveryenabled Yes`,
/// `wbadmin start backup`).
/// CLI tools, searchers, build tools, and editors whose arguments routinely *quote*
/// recovery-disable strings without executing them (e.g. `git commit -m "..."`, `rg "..."`).
const NON_EXEC_COMMAND_HOSTS: &[&str] = &[
    "git",
    "git.exe",
    "gh",
    "gh.exe",
    "rg",
    "rg.exe",
    "ripgrep",
    "grep",
    "grep.exe",
    "egrep",
    "fgrep",
    "findstr",
    "findstr.exe",
    "cargo",
    "cargo.exe",
    "rustc",
    "rustc.exe",
    "rustfmt",
    "rustfmt.exe",
    "clippy-driver",
    "clippy-driver.exe",
    "notepad",
    "notepad.exe",
    "notepad++",
    "notepad++.exe",
    "code",
    "code.exe",
    "cursor",
    "cursor.exe",
    "antigravity",
    "antigravity.exe",
    "less",
    "more",
    "head",
    "tail",
    "diff",
    "fc",
    "sort",
    "wc",
];

fn is_suspicious_non_exec_invocation(tokens: &[String]) -> bool {
    let head = tokens[0].replace('/', "\\").to_ascii_lowercase();
    if head.contains(r"\temp\")
        || head.contains(r"\tmp\")
        || head.contains(r"\downloads\")
        || head.contains(r"\users\public\")
    {
        return true;
    }
    tokens[1..].iter().any(|token| {
        matches!(
            token.to_ascii_lowercase().as_str(),
            "/c" | "/k"
                | "-command"
                | "/command"
                | "-encodedcommand"
                | "/encodedcommand"
                | "-enc"
                | "/enc"
        )
    })
}

pub fn detect_recovery_disable(command_line: &str) -> Option<RecoveryDisable> {
    let tokens = tokenize(command_line);
    if tokens.is_empty() {
        return None;
    }
    if let Some(host) = binary_name(&tokens[0]) {
        if NON_EXEC_COMMAND_HOSTS.contains(&host) && !is_suspicious_non_exec_invocation(&tokens) {
            return None;
        }
    }

    for (index, token) in tokens.iter().enumerate() {
        match binary_name(token) {
            Some("vssadmin") | Some("vssadmin.exe") => {
                if follows(&tokens, index, &["delete", "shadows"]) {
                    return Some(RecoveryDisable::VssadminDeleteShadows);
                }
            }
            Some("wmic") | Some("wmic.exe") => {
                // `wmic shadowcopy delete` and `wmic shadowcopy call delete`.
                if follows(&tokens, index, &["shadowcopy", "delete"])
                    || follows(&tokens, index, &["shadowcopy", "call", "delete"])
                {
                    return Some(RecoveryDisable::WmicShadowCopyDelete);
                }
            }
            Some("wbadmin") | Some("wbadmin.exe") => {
                if follows(&tokens, index, &["delete", "catalog"]) {
                    return Some(RecoveryDisable::WbadminDeleteCatalog);
                }
                if follows(&tokens, index, &["delete", "systemstatebackup"])
                    || follows(&tokens, index, &["delete", "backup"])
                {
                    return Some(RecoveryDisable::WbadminDeleteBackup);
                }
            }
            Some("bcdedit") | Some("bcdedit.exe") => {
                if bcdedit_bootstatuspolicy_ignores_failures(&tokens, index) {
                    return Some(RecoveryDisable::BcdeditBootStatusPolicy);
                }
                if bcdedit_disables_recovery(&tokens, index) {
                    return Some(RecoveryDisable::BcdeditRecoveryDisabled);
                }
            }
            _ => {}
        }
    }

    // PowerShell WMI/CIM shadow copy deletion (Phase 4): the getter and the remover can be
    // either side of `Win32_ShadowCopy`.
    for (index, token) in tokens.iter().enumerate() {
        if (token == "win32_shadowcopy" || token == "win32_shadowcopy.device")
            && cim_shadow_copy_delete(&tokens, index)
        {
            return Some(RecoveryDisable::CimShadowCopyDelete);
        }
    }

    None
}

/// Lower-cases, strips quotes and shell punctuation, drops cmd/PowerShell caret escapes and
/// collapses whitespace.
fn tokenize(command_line: &str) -> Vec<String> {
    let mut normalised = String::with_capacity(command_line.len());
    for ch in command_line.chars() {
        match ch {
            // `^` is both the cmd.exe escape (`vs^sadmin`) and PowerShell's line continuation.
            '^' => {}
            '"' | '\'' | '`' | ',' | ';' | '&' | '|' | '(' | ')' | '\r' | '\n' | '\t' => {
                normalised.push(' ');
            }
            other => normalised.push(other.to_ascii_lowercase()),
        }
    }
    normalised
        .split_whitespace()
        .map(|token| token.to_string())
        .filter(|token| !token.is_empty())
        .collect()
}

/// Last component of a possibly absolute or quoted binary path.
fn binary_name(token: &str) -> Option<&str> {
    if token.is_empty() {
        return None;
    }
    let name = token.rsplit(['\\', '/']).next().unwrap_or(token);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// `true` when `words` appear immediately after `index`.
fn follows(tokens: &[String], index: usize, words: &[&str]) -> bool {
    words
        .iter()
        .enumerate()
        .all(|(offset, word)| tokens.get(index + 1 + offset).map(String::as_str) == Some(*word))
}

/// `bcdedit [/set|-set] {default|current} recoveryenabled no|off` anywhere after `index`.
fn bcdedit_disables_recovery(tokens: &[String], index: usize) -> bool {
    let mut cursor = index + 1;
    // Optional command switch; `bcdedit /enum` stops here.
    if let Some(next) = tokens.get(cursor) {
        if next == "/set" || next == "-set" {
            cursor += 1;
        }
    }
    // The store identifier is optional in practice (`bcdedit /set recoveryenabled no` uses
    // the current store). Skip it when it looks like `{default}`/`{current}`.
    if let Some(next) = tokens.get(cursor) {
        if next.starts_with('{') && next.ends_with('}') {
            cursor += 1;
        }
    }
    let Some(setting) = tokens.get(cursor) else {
        return false;
    };
    if setting != "recoveryenabled" {
        return false;
    }
    matches!(
        tokens.get(cursor + 1).map(String::as_str),
        Some("no") | Some("off")
    )
}

/// `bcdedit [/set|-set] {default|current} bootstatuspolicy ignoreallfailures` (Phase 4).
fn bcdedit_bootstatuspolicy_ignores_failures(tokens: &[String], index: usize) -> bool {
    let mut cursor = index + 1;
    if let Some(next) = tokens.get(cursor) {
        if next == "/set" || next == "-set" {
            cursor += 1;
        }
    }
    if let Some(next) = tokens.get(cursor) {
        if next.starts_with('{') && next.ends_with('}') {
            cursor += 1;
        }
    }
    let Some(setting) = tokens.get(cursor) else {
        return false;
    };
    setting == "bootstatuspolicy"
        && tokens.get(cursor + 1).map(String::as_str) == Some("ignoreallfailures")
}

/// PowerShell WMI/CIM shadow copy deletion around `win32_shadowcopy` at `class_index` (Phase 4).
///
/// `Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`, `gcim Win32_ShadowCopy | rcim`,
/// `Get-WmiObject Win32_ShadowCopy | % { $_.Delete() }`, `gwmi ... | rwmi` and the
/// `(Get-WmiObject -Class Win32_ShadowCopy).Delete()` form all tokenise to a getter before the
/// class and a delete verb after it.
fn cim_shadow_copy_delete(tokens: &[String], class_index: usize) -> bool {
    const GETTERS: [&str; 4] = ["get-ciminstance", "gcim", "get-wmiobject", "gwmi"];
    const REMOVERS: [&str; 5] = [
        "remove-ciminstance",
        "rcim",
        "remove-wmiobject",
        "rwmi",
        "delete",
    ];
    let has_getter = tokens[..class_index]
        .iter()
        .any(|token| GETTERS.contains(&token.as_str()));
    let has_remover = tokens[class_index + 1..]
        .iter()
        .any(|token| REMOVERS.contains(&token.as_str()) || token.ends_with(".delete"));
    has_getter && has_remover
}

/// What one kernel event means for the detection runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwOutcome {
    /// A process started; `recovery` is set when its command line disables recovery.
    ProcessStarted {
        /// New process.
        pid: u32,
        /// Image path when the payload had one.
        image: Option<PathBuf>,
        /// Command line.
        command_line: String,
        /// Matched recovery-disable command.
        recovery: Option<RecoveryDisable>,
    },
    /// A process exited (used to forget it from the recent-process table and the lineage
    /// table).
    ProcessStopped {
        /// Exiting process.
        pid: u32,
    },
    /// A canary was modified by `pid` — the exact-PID detection path.
    CanaryTouched {
        /// Issuing process.
        pid: u32,
        /// Canary path.
        path: PathBuf,
        /// Operation.
        op: FileOp,
    },
    /// A non-canary write was attributed and cached for the directory watcher.
    Attributed {
        /// Issuing process.
        pid: u32,
        /// Touched path.
        path: PathBuf,
    },
    /// Phase 4 (Task 4-3): a data-read open (no write bits) of a file inside a protected folder
    /// — the input of the distinct-read tracker. Never touches the write attribution cache.
    FileRead {
        /// Issuing process.
        pid: u32,
        /// Opened path.
        path: PathBuf,
    },
    /// Nothing to do, with a stable reason.
    Ignored(&'static str),
}

/// Turns kernel events into decisions. Platform independent and fully unit tested.
pub struct EtwProcessor {
    tracker: FileObjectTracker,
    attributor: Arc<FileAttributor>,
    recent: Arc<RecentProcessTable>,
}

impl EtwProcessor {
    /// Builds a processor sharing the attribution cache with the directory watcher.
    pub fn new(attributor: Arc<FileAttributor>, recent: Arc<RecentProcessTable>) -> Self {
        Self {
            tracker: FileObjectTracker::new(),
            attributor,
            recent,
        }
    }

    /// Number of remembered `FileObject → path` pairs (diagnostics).
    pub fn tracked_objects(&self) -> usize {
        self.tracker.len()
    }

    /// Processes one decoded record. Records are expected in kernel order.
    pub fn on_record(&mut self, record: &EtwRecord, now_ms: u64) -> EtwOutcome {
        let Some(event) = decode_record(record) else {
            return EtwOutcome::Ignored("provider_event_not_used");
        };
        self.on_event(&event, now_ms)
    }

    /// Processes one kernel event.
    pub fn on_event(&mut self, event: &KernelEvent, now_ms: u64) -> EtwOutcome {
        match event {
            KernelEvent::ProcessStart {
                pid,
                image,
                command_line,
            } => {
                let image_path = image.clone().unwrap_or_default();
                self.recent.record(*pid, image_path.clone(), now_ms);
                EtwOutcome::ProcessStarted {
                    pid: *pid,
                    image: image.clone(),
                    command_line: command_line.clone(),
                    recovery: detect_recovery_disable(command_line),
                }
            }
            KernelEvent::ProcessStop { pid } => {
                self.recent.forget(*pid);
                EtwOutcome::ProcessStopped { pid: *pid }
            }
            KernelEvent::FileObjectReleased { file_object } => {
                // The handle/reference is gone: forget the name so the address, once Windows
                // recycles it for another open, cannot resolve a stranger's `Write` to it
                // (issue #35). `Cleanup` and `Close` both arrive; the second is a no-op.
                if let Some(object) = file_object {
                    self.tracker.remove(*object);
                }
                EtwOutcome::Ignored("file_object_released")
            }
            KernelEvent::File {
                pid,
                op,
                path,
                file_object,
                create_options,
            } => {
                // Keep the object table fresh; it is the only link from `Write` to a name.
                if *op == FileOp::Create {
                    if let (Some(object), Some(path)) = (file_object, path) {
                        self.tracker
                            .insert_for_pid(*object, *pid, path.clone(), now_ms);
                        // A mock/legacy field that asks for write access is the moment a
                        // writer announces itself (KH-197: a real Create's `CreateOptions`
                        // has no DesiredAccess bits, so on Windows this comes from `Write`
                        // modification records instead).
                        if create_options.is_some_and(|options| options & WRITE_ACCESS_MASK != 0) {
                            if *pid > 4 {
                                self.attributor.record(path, *pid, now_ms);
                            }
                            return EtwOutcome::Attributed {
                                pid: *pid,
                                path: path.clone(),
                            };
                        }
                    }
                }
                let resolved = path.clone().or_else(|| {
                    file_object.and_then(|object| {
                        self.tracker.resolve_for_pid(object, *pid, now_ms).cloned()
                    })
                });
                let Some(resolved) = resolved else {
                    return EtwOutcome::Ignored("unnamed_file_event");
                };
                // Phase 4 Gate 1: a real `Create` carries no DesiredAccess, so a data read
                // cannot be told from an attribute-only open here. Only a non-directory open
                // with disposition `FILE_OPEN` (opening an *existing* file) is a read candidate;
                // creation/overwrite dispositions (`FILE_CREATE`, `FILE_OVERWRITE_IF`, ...) must
                // not trigger `MassUniqueRead` when a user extracts archives, saves temp files,
                // or builds code. The runtime checks protected roots and exclusions before
                // counting it. The write-attribution cache is left untouched.
                if *op == FileOp::Create {
                    if let Some(options) = create_options {
                        let disposition = options >> 24;
                        let non_read_flags =
                            FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT;
                        if options & non_read_flags == 0
                            && options & FILE_NON_DIRECTORY_FILE != 0
                            && disposition == FILE_OPEN_DISPOSITION
                        {
                            return EtwOutcome::FileRead {
                                pid: *pid,
                                path: resolved,
                            };
                        }
                    }
                }
                if !op.is_modification() {
                    return EtwOutcome::Ignored("file_open");
                }
                if *pid > 4 {
                    self.attributor.record(&resolved, *pid, now_ms);
                }
                if canary::is_canary_path(&resolved) {
                    EtwOutcome::CanaryTouched {
                        pid: *pid,
                        path: resolved,
                        op: *op,
                    }
                } else {
                    EtwOutcome::Attributed {
                        pid: *pid,
                        path: resolved,
                    }
                }
            }
        }
    }

    /// Prunes stale `FileObject` entries; call once per service tick.
    pub fn prune(&mut self, now_ms: u64) {
        self.tracker.prune(now_ms);
    }
}

/// `true` when this build can actually open an ETW session.
pub const fn available() -> bool {
    cfg!(windows)
}

/// Why one attempt to open the trace session failed.
///
/// Split out of `ferrisetw`'s error type so that the recovery rule below is a plain function
/// the Linux tests can drive: the crate's own error is only constructible on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartFailure {
    /// A session with this name already exists. A consumer that was killed without closing its
    /// trace leaves exactly this behind, and `StartTraceW` answers `ERROR_ALREADY_EXISTS`
    /// (KH-175).
    AlreadyExists,
    /// Anything else, already formatted for the log line.
    Other(String),
}

/// Opens the trace session, taking over a stale session with the same name once.
///
/// `StartTraceW` refuses a name that is still in use, and a session outlives the process that
/// created it when that process is killed instead of shut down (KH-175). Without this step a
/// service that is force-killed once runs without kernel telemetry until the next reboot: the
/// first `start` sees `AlreadyExists` and so does every retry.
///
/// The rule is deliberately narrow, because stopping a trace is a real side effect: only
/// `AlreadyExists` triggers it (any other failure is returned exactly as it came), it happens
/// once, and a session that survives the stop is reported rather than attacked again in a loop.
/// The name is BlackWall's own, so the only session being stopped is one of ours.
///
/// Returns the started session and whether a stale session had to be stopped first, which the
/// caller logs: a takeover in the log says the previous consumer died badly.
pub fn start_recovering_stale<Session, Start, Stop>(
    mut start: Start,
    mut stop: Stop,
) -> Result<(Session, bool), String>
where
    Start: FnMut() -> Result<Session, StartFailure>,
    Stop: FnMut() -> Result<(), String>,
{
    match start() {
        Ok(session) => return Ok((session, false)),
        Err(StartFailure::Other(why)) => return Err(why),
        Err(StartFailure::AlreadyExists) => {}
    }
    stop().map_err(|why| format!("stale session could not be stopped: {why}"))?;
    match start() {
        Ok(session) => Ok((session, true)),
        Err(StartFailure::AlreadyExists) => {
            Err("a session with our name survived the stop; the trace needs a reboot".to_string())
        }
        Err(StartFailure::Other(why)) => Err(why),
    }
}

#[cfg(windows)]
pub mod windows_impl {
    //! ferrisetw session: the only Windows-specific part of this module.
    //!
    //! `start_and_process` runs the provider callbacks on its own thread, so the service loop
    //! only ever touches [`EtwQueue`]. A panic must never unwind into the ETW callback
    //! (undefined behaviour across the FFI boundary), hence the `catch_unwind` wrapper.

    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::Arc;
    use std::time::Duration;

    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::{stop_trace_by_name, TraceError, UserTrace};
    use ferrisetw::EventRecord;

    use super::{
        start_recovering_stale, EtwProvider, EtwQueue, EtwRecord, RawFields, StartFailure,
        KERNEL_FILE_KEYWORDS, KERNEL_FILE_PROVIDER, KERNEL_PROCESS_PROVIDER,
    };

    /// Trace session name. A stale session with this name (its consumer was killed, KH-175) is
    /// stopped at start-up by [`KernelEtwSession::start`].
    pub const TRACE_NAME: &str = "BlackWall-KernelTelemetry";

    /// A running real-time session. Dropping it stops the trace.
    pub struct KernelEtwSession {
        trace: Option<UserTrace>,
        took_over_stale: bool,
    }

    impl KernelEtwSession {
        /// Starts the session for both providers and feeds `queue`.
        ///
        /// A session with our name that outlived its consumer is stopped and the start is tried
        /// once more ([`start_recovering_stale`]); the event is reported through
        /// [`Self::took_over_stale`] so the log says the previous consumer died badly.
        pub fn start(
            queue: Arc<EtwQueue>,
            canaries: Arc<super::CanaryFileObjects>,
        ) -> Result<Self, String> {
            let start = || -> Result<UserTrace, StartFailure> {
                let process_queue = queue.clone();
                let process_canaries = canaries.clone();
                let process_provider = Provider::by_guid(KERNEL_PROCESS_PROVIDER)
                    .add_callback(move |record: &EventRecord, schema: &SchemaLocator| {
                        let _ = catch_unwind(AssertUnwindSafe(|| {
                            if let Some(decoded) = decode(
                                record,
                                schema,
                                EtwProvider::KernelProcess,
                                &process_canaries,
                            ) {
                                process_queue.push_kept(decoded);
                            }
                        }));
                    })
                    .build();

                let file_queue = queue.clone();
                let file_canaries = canaries.clone();
                let file_provider = Provider::by_guid(KERNEL_FILE_PROVIDER)
                    .any(KERNEL_FILE_KEYWORDS)
                    .add_callback(move |record: &EventRecord, schema: &SchemaLocator| {
                        let _ = catch_unwind(AssertUnwindSafe(|| {
                            if let Some(decoded) =
                                decode(record, schema, EtwProvider::KernelFile, &file_canaries)
                            {
                                if super::must_keep(&decoded, &file_canaries) {
                                    file_queue.push_kept(decoded);
                                } else {
                                    file_queue.push(decoded);
                                }
                            }
                        }));
                    })
                    .build();

                UserTrace::new()
                    .named(TRACE_NAME.to_string())
                    .enable(process_provider)
                    .enable(file_provider)
                    .start_and_process()
                    .map_err(classify_start_failure)
            };

            let stop = || -> Result<(), String> {
                stop_trace_by_name(TRACE_NAME).map_err(|err| format!("{err:?}"))?;
                // The stop flushes the stale session's buffers before it returns, but ETW releases
                // the name from its own worker: a start issued in the same microsecond can still
                // answer ERROR_ALREADY_EXISTS, so the retry waits one scheduler tick.
                std::thread::sleep(Duration::from_millis(50));
                Ok(())
            };

            let (trace, took_over_stale) = start_recovering_stale(start, stop)?;
            Ok(Self {
                trace: Some(trace),
                took_over_stale,
            })
        }

        /// `true` when a stale session with our name had to be stopped before this one started:
        /// the previous consumer did not shut down, and its kernel telemetry was gone until now.
        pub fn took_over_stale(&self) -> bool {
            self.took_over_stale
        }

        /// Stops the session (also happens on drop).
        pub fn stop(&mut self) {
            if let Some(trace) = self.trace.take() {
                let _ = trace.stop();
            }
        }
    }

    impl Drop for KernelEtwSession {
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// Maps `ferrisetw`'s error onto the two cases the recovery rule distinguishes.
    ///
    /// `AlreadyExist` is the only outcome that means "our own session is still there"; every
    /// other error is a reason to give up, formatted exactly as it was before this fix so the
    /// `etw_unavailable detail=` line on the VM keeps reading the same way.
    fn classify_start_failure(err: TraceError) -> StartFailure {
        match err {
            TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist) => {
                StartFailure::AlreadyExists
            }
            other => StartFailure::Other(format!("{other:?}")),
        }
    }

    /// Formats a provider GUID as `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
    ///
    /// `windows-core` 0.57 (which `ferrisetw` re-exports) has no `Display` for `GUID`, so the
    /// provider is stringified by hand and classified by [`EtwProvider::from_guid`].
    fn guid_string(guid: &ferrisetw::GUID) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7]
        )
    }

    /// Reads the fields BlackWall needs out of one record.
    fn decode(
        record: &EventRecord,
        schema_locator: &SchemaLocator,
        expected: EtwProvider,
        canaries: &super::CanaryFileObjects,
    ) -> Option<EtwRecord> {
        // Drop the thousands of Read/SetInformation records *before* paying for anything
        // (KH-027). The id gate comes first because the GUID check below formats a `String`
        // per record; a record from another provider fails that check either way.
        let event_id = record.event_id();
        if !super::is_consumed_event(expected, event_id) {
            return None;
        }
        // `Cleanup`/`Close` (13/14) are consumed for the `FileObjectTracker` eviction of
        // issue #35, but `admit_to_queue` passes them only for a file object opened on a
        // canary. With none open (the usual state) nothing can be claimed, so the machine's
        // close traffic skips the GUID, schema and parse work as well.
        if expected == EtwProvider::KernelFile
            && matches!(event_id, super::FILE_CLEANUP_ID | super::FILE_CLOSE_ID)
            && canaries.is_empty()
        {
            return None;
        }
        // The callback is registered per provider, but the GUID is checked anyway so a
        // mis-wired session cannot feed Kernel-File records into the process decoder.
        let provider = EtwProvider::from_guid(&guid_string(&record.provider_id()));
        if provider != expected {
            return None;
        }

        let schema = match schema_locator.event_schema(record) {
            Ok(schema) => schema,
            Err(_) => return None,
        };
        let parser = Parser::create(record, &schema);

        let fields = match provider {
            EtwProvider::KernelProcess => RawFields {
                process_id: parser.try_parse::<u32>("ProcessID").ok(),
                command_line: parser.try_parse::<String>("CommandLine").ok(),
                image_name: parser.try_parse::<String>("ImageName").ok(),
                ..RawFields::default()
            },
            EtwProvider::KernelFile
                if matches!(
                    record.event_id(),
                    super::FILE_CLEANUP_ID | super::FILE_CLOSE_ID
                ) =>
            {
                RawFields {
                    file_object: parser.try_parse::<u64>("FileObject").ok(),
                    ..RawFields::default()
                }
            }
            EtwProvider::KernelFile => RawFields {
                create_options: parser.try_parse::<u32>("CreateOptions").ok(),
                file_name: parser.try_parse::<String>("FileName").ok(),
                file_path: parser
                    .try_parse::<String>("FilePath")
                    .ok()
                    .or_else(|| parser.try_parse::<String>("FileName").ok()),
                file_object: parser
                    .try_parse::<u64>("FileObject")
                    .ok()
                    .or_else(|| parser.try_parse::<u64>("FileKey").ok()),
                ..RawFields::default()
            },
            EtwProvider::Other => return None,
        };

        let record = EtwRecord {
            provider,
            event_id: record.event_id(),
            header_pid: record.process_id(),
            at_ms: super::now_ms(),
            fields,
        };
        if !super::admit_to_queue(&record, canaries) {
            return None;
        }
        Some(record)
    }
}

/// Wall-clock milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod stall_tests {
    use super::{StallWatch, STALL_TICKS};

    #[test]
    fn a_session_is_started_again_only_after_a_long_silence_or_while_it_is_down() {
        let mut watch = StallWatch::default();
        // Records keep coming: never.
        for pushed in 1..=(u64::from(STALL_TICKS) * 2) {
            assert!(!watch.tick(pushed, true));
        }
        // Silence: on the STALL_TICKS-th flat tick, then the count starts over.
        let flat = u64::from(STALL_TICKS) * 2;
        for _ in 1..STALL_TICKS {
            assert!(!watch.tick(flat, true));
        }
        assert!(watch.tick(flat, true));
        assert!(!watch.tick(flat, true));
        // A session that never started is retried on the same clock, records or not.
        let mut down = StallWatch::default();
        let fired = (1..=u64::from(STALL_TICKS))
            .filter(|n| down.tick(*n, false))
            .count();
        assert_eq!(fired, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn etw_record(
        provider: EtwProvider,
        event_id: u16,
        header_pid: u32,
        fields: RawFields,
    ) -> EtwRecord {
        EtwRecord {
            provider,
            event_id,
            header_pid,
            at_ms: 1_000,
            fields,
        }
    }

    // ---------------------------------------------------------------- command lines

    #[test]
    fn the_four_recovery_disable_commands_are_detected() {
        let cases = [
            (
                "vssadmin delete shadows /all /quiet",
                RecoveryDisable::VssadminDeleteShadows,
            ),
            (
                "VSSADMIN.EXE  DELETE  SHADOWS",
                RecoveryDisable::VssadminDeleteShadows,
            ),
            (
                r"C:\Windows\System32\vssadmin.exe delete shadows /all",
                RecoveryDisable::VssadminDeleteShadows,
            ),
            (
                "wmic shadowcopy delete",
                RecoveryDisable::WmicShadowCopyDelete,
            ),
            (
                "wmic.exe shadowcopy call delete",
                RecoveryDisable::WmicShadowCopyDelete,
            ),
            (
                "wbadmin delete catalog -quiet",
                RecoveryDisable::WbadminDeleteCatalog,
            ),
            (
                r"C:\Windows\System32\wbadmin.exe delete catalog -quiet",
                RecoveryDisable::WbadminDeleteCatalog,
            ),
            (
                "bcdedit /set {default} recoveryenabled No",
                RecoveryDisable::BcdeditRecoveryDisabled,
            ),
            (
                "bcdedit -set {current} recoveryenabled off",
                RecoveryDisable::BcdeditRecoveryDisabled,
            ),
            (
                "BCDEDIT /SET RECOVERYENABLED NO",
                RecoveryDisable::BcdeditRecoveryDisabled,
            ),
        ];

        for (command, expected) in cases {
            assert_eq!(
                detect_recovery_disable(command),
                Some(expected),
                "command: {command}"
            );
        }
    }

    #[test]
    fn shell_wrappers_do_not_hide_the_command() {
        assert_eq!(
            detect_recovery_disable(r#"cmd.exe /c "vssadmin delete shadows /all /quiet""#),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
        assert_eq!(
            detect_recovery_disable(
                r#"powershell -NoProfile -Command "& vssadmin delete shadows /all""#
            ),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
        assert_eq!(
            detect_recovery_disable(r#"cmd /c wbadmin delete catalog && exit"#),
            Some(RecoveryDisable::WbadminDeleteCatalog)
        );
    }

    #[test]
    fn harmless_neighbours_are_not_flagged() {
        let cases = [
            "",
            "vssadmin list shadows",
            "vssadmin resize shadowstorage /for=C: /on=C: /maxsize=10%",
            "vssadmin delete catalog",
            "wmic process list brief",
            "wmic shadowcopy list",
            "wbadmin start backup -backupTarget:E:",
            "bcdedit /enum",
            "bcdedit /set {default} recoveryenabled Yes",
            "bcdedit /set {default} bootmenupolicy legacy",
            "get-ciminstance win32_shadowcopy",
            "gcim win32_operatingsystem",
            "notepad.exe vssadmin.txt",
            // The binary name must be the first token of a command, not an argument path.
            "explorer.exe C:\\tools\\vssadmin_delete_shadows.txt",
        ];

        for command in cases {
            assert_eq!(detect_recovery_disable(command), None, "command: {command}");
        }
    }

    #[test]
    fn a_binary_name_is_matched_only_at_a_token_boundary() {
        assert_eq!(detect_recovery_disable("vssadminx delete shadows"), None);
        assert_eq!(detect_recovery_disable("myvssadmin delete shadows"), None);
        assert_eq!(
            detect_recovery_disable("/usr/bin/vssadmin delete shadows"),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
    }

    #[test]
    fn phase4_wiper_variants_are_detected_through_quotes_spaces_and_carets() {
        let cases = [
            (
                "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
                RecoveryDisable::BcdeditBootStatusPolicy,
            ),
            (
                "BCDEDIT.EXE -set {current} BootStatusPolicy IgnoreAllFailures",
                RecoveryDisable::BcdeditBootStatusPolicy,
            ),
            (
                "wbadmin delete systemstatebackup -quiet",
                RecoveryDisable::WbadminDeleteBackup,
            ),
            ("wbadmin   delete   backup", RecoveryDisable::WbadminDeleteBackup),
            (
                "powershell -NoProfile -Command \"Get-CimInstance -ClassName Win32_ShadowCopy | Remove-CimInstance\"",
                RecoveryDisable::CimShadowCopyDelete,
            ),
            (
                "powershell -c \"gcim Win32_ShadowCopy | rcim\"",
                RecoveryDisable::CimShadowCopyDelete,
            ),
            (
                "powershell -c \"Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }\"",
                RecoveryDisable::CimShadowCopyDelete,
            ),
            (
                "powershell -c \"gwmi Win32_ShadowCopy | rwmi\"",
                RecoveryDisable::CimShadowCopyDelete,
            ),
            (
                "powershell -c \"(Get-WmiObject -Class Win32_ShadowCopy).Delete()\"",
                RecoveryDisable::CimShadowCopyDelete,
            ),
            // cmd.exe caret escapes inside the binary name and arguments.
            (
                "vs^sadmin de^lete sha^dows /all /quiet",
                RecoveryDisable::VssadminDeleteShadows,
            ),
            (
                "bcd^edit /set {default} boot^statuspolicy ignore^allfailures",
                RecoveryDisable::BcdeditBootStatusPolicy,
            ),
        ];
        for (command, expected) in cases {
            assert_eq!(
                detect_recovery_disable(command),
                Some(expected),
                "command: {command}"
            );
        }
        // A shadow copy *query* is not a delete.
        assert_eq!(
            detect_recovery_disable("gwmi Win32_ShadowCopy | Select-Object DeviceObject"),
            None
        );
        assert_eq!(
            detect_recovery_disable("bcdedit /enum bootstatuspolicy"),
            None
        );
    }

    // ---------------------------------------------------------------- decoding

    #[test]
    fn provider_guids_are_classified() {
        assert_eq!(
            EtwProvider::from_guid("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"),
            EtwProvider::KernelProcess
        );
        assert_eq!(
            EtwProvider::from_guid("edd08927-9cc4-4e65-b970-c2560fb5c289"),
            EtwProvider::KernelFile
        );
        assert_eq!(
            EtwProvider::from_guid("9e814aad-3204-11d2-9a82-006008a86939"),
            EtwProvider::Other
        );
    }

    #[test]
    fn a_process_start_carries_the_command_line() {
        let record = etw_record(
            EtwProvider::KernelProcess,
            PROCESS_START_ID,
            4242,
            RawFields {
                process_id: Some(4242),
                image_name: Some(r"C:\Windows\System32\vssadmin.exe".to_string()),
                command_line: Some("vssadmin delete shadows /all /quiet".to_string()),
                ..RawFields::default()
            },
        );
        let Some(KernelEvent::ProcessStart {
            pid,
            image,
            command_line,
        }) = decode_record(&record)
        else {
            panic!("expected a process start");
        };
        assert_eq!(pid, 4242);
        assert_eq!(
            image.as_deref(),
            Some(Path::new(r"C:\Windows\System32\vssadmin.exe"))
        );
        assert_eq!(command_line, "vssadmin delete shadows /all /quiet");
    }

    #[test]
    fn file_events_are_decoded_with_their_operation() {
        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            77,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\sandbox\!00_bw_canary_01.docx".to_string(),
                ),
                file_object: Some(0x1234),
                create_options: Some(GENERIC_WRITE),
                ..RawFields::default()
            },
        );
        assert_eq!(
            decode_record(&create),
            Some(KernelEvent::File {
                pid: 77,
                op: FileOp::Create,
                path: Some(PathBuf::from(
                    r"\Device\HarddiskVolume3\sandbox\!00_bw_canary_01.docx"
                )),
                file_object: Some(0x1234),
                create_options: Some(GENERIC_WRITE),
            })
        );

        let write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            77,
            RawFields {
                file_object: Some(0x1234),
                ..RawFields::default()
            },
        );
        assert_eq!(
            decode_record(&write),
            Some(KernelEvent::File {
                pid: 77,
                op: FileOp::Write,
                path: None,
                file_object: Some(0x1234),
                create_options: None,
            })
        );

        let rename = etw_record(
            EtwProvider::KernelFile,
            FILE_RENAME_PATH_ID,
            88,
            RawFields {
                file_path: Some(r"\Device\HarddiskVolume3\sandbox\report.docx.locked".to_string()),
                ..RawFields::default()
            },
        );
        assert!(matches!(
            decode_record(&rename),
            Some(KernelEvent::File {
                op: FileOp::Rename,
                ..
            })
        ));
    }

    #[test]
    fn unused_records_are_ignored() {
        for event_id in [15u16, 17, 18, 25, 30] {
            let record = etw_record(EtwProvider::KernelFile, event_id, 1, RawFields::default());
            assert_eq!(decode_record(&record), None, "event id {event_id}");
        }
        let other = etw_record(EtwProvider::Other, 1, 1, RawFields::default());
        assert_eq!(decode_record(&other), None);
    }

    #[test]
    fn cleanup_and_close_decode_to_a_file_object_release() {
        // Issue #35: both carry the FileObject and evict the tracker entry. Before the fix
        // they were dropped at the event-id gate and a recycled address kept resolving to the
        // old name for up to five minutes.
        for event_id in [FILE_CLEANUP_ID, FILE_CLOSE_ID] {
            let record = etw_record(
                EtwProvider::KernelFile,
                event_id,
                4242,
                RawFields {
                    file_object: Some(0xFEED),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                decode_record(&record),
                Some(KernelEvent::FileObjectReleased {
                    file_object: Some(0xFEED)
                }),
                "event id {event_id}"
            );
        }
    }

    #[test]
    fn a_recycled_file_object_does_not_resolve_to_a_canary_after_close() {
        // The incident: a canary was opened and closed; Windows handed the same FILE_OBJECT
        // address to another process's write, which was scored as a canary modification
        // (DwarfAxe.exe, issue #35). After Close/Cleanup the address must resolve to nothing.
        for release_id in [FILE_CLOSE_ID, FILE_CLEANUP_ID] {
            let attributor = Arc::new(FileAttributor::new());
            let recent = Arc::new(RecentProcessTable::new());
            let mut processor = EtwProcessor::new(attributor.clone(), recent);

            let create = etw_record(
                EtwProvider::KernelFile,
                FILE_CREATE_ID,
                100,
                RawFields {
                    file_name: Some(
                        r"\Device\HarddiskVolume3\ProgramData\BlackWall\Protected\zzz_bw_canary_03.pdf"
                            .to_string(),
                    ),
                    file_object: Some(0x9000),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                processor.on_record(&create, 1_000),
                EtwOutcome::Ignored("file_open")
            );
            assert_eq!(processor.tracked_objects(), 1);

            // While the handle is open the address resolves (the real detection path).
            let first_write = etw_record(
                EtwProvider::KernelFile,
                FILE_WRITE_ID,
                100,
                RawFields {
                    file_object: Some(0x9000),
                    ..RawFields::default()
                },
            );
            assert!(
                matches!(
                    processor.on_record(&first_write, 1_010),
                    EtwOutcome::CanaryTouched { .. }
                ),
                "a write by the opener while the handle is open is the canary touch"
            );

            let release = etw_record(
                EtwProvider::KernelFile,
                release_id,
                100,
                RawFields {
                    file_object: Some(0x9000),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                processor.on_record(&release, 1_020),
                EtwOutcome::Ignored("file_object_released")
            );
            assert_eq!(
                processor.tracked_objects(),
                0,
                "event {release_id} evicted the entry"
            );

            // The address is recycled for an unrelated process's write.
            let reused_write = etw_record(
                EtwProvider::KernelFile,
                FILE_WRITE_ID,
                200,
                RawFields {
                    file_object: Some(0x9000),
                    ..RawFields::default()
                },
            );
            let outcome = processor.on_record(&reused_write, 1_030);
            assert_eq!(
                outcome,
                EtwOutcome::Ignored("unnamed_file_event"),
                "event {release_id}: a recycled address must not resolve to the canary"
            );
        }
    }

    #[test]
    fn only_the_close_of_a_canary_file_object_reaches_the_queue() {
        // Cleanup/Close arrive thousands of times a second for the whole machine. The callback
        // lets one through only when it releases a file object whose Create named a canary,
        // and only once (Cleanup then Close would otherwise queue two records for one open).
        let canaries = CanaryFileObjects::new();

        let create_canary = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            100,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\Protected\!00_bw_canary_01.docx".to_string(),
                ),
                file_object: Some(0x10),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&create_canary, &canaries));
        assert!(!canaries.is_empty());

        // An ordinary file's Create passes but is not remembered: its Close is dropped.
        let create_other = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            100,
            RawFields {
                file_name: Some(r"C:\Windows\notepad.exe".to_string()),
                file_object: Some(0x20),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&create_other, &canaries));
        let close_other = etw_record(
            EtwProvider::KernelFile,
            FILE_CLOSE_ID,
            100,
            RawFields {
                file_object: Some(0x20),
                ..RawFields::default()
            },
        );
        assert!(!admit_to_queue(&close_other, &canaries));

        // The canary object's release gets through once, on whichever event comes first.
        let cleanup = etw_record(
            EtwProvider::KernelFile,
            FILE_CLEANUP_ID,
            100,
            RawFields {
                file_object: Some(0x10),
                ..RawFields::default()
            },
        );
        let close = etw_record(
            EtwProvider::KernelFile,
            FILE_CLOSE_ID,
            100,
            RawFields {
                file_object: Some(0x10),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&cleanup, &canaries));
        assert!(
            !admit_to_queue(&close, &canaries),
            "the second release of the same object is a duplicate"
        );
        // Other events are untouched.
        let write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            100,
            RawFields {
                file_object: Some(0x10),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&write, &canaries));
    }

    #[test]
    fn an_evicted_file_object_can_be_tracked_again_without_duplicating_its_order_slot() {
        let mut tracker = FileObjectTracker::with_capacity(2);
        tracker.insert(1, PathBuf::from(r"C:\a\one.txt"), 0);
        tracker.insert(2, PathBuf::from(r"C:\a\two.txt"), 0);
        assert!(tracker.remove(1));
        assert!(!tracker.remove(1), "removing twice is a no-op");
        // The recycled address is a fresh entry and must keep its place in the FIFO order.
        tracker.insert(1, PathBuf::from(r"C:\a\other.txt"), 10);
        tracker.insert(3, PathBuf::from(r"C:\a\three.txt"), 20);
        assert_eq!(tracker.len(), 2);
        assert!(
            tracker.resolve(1, 30).is_some(),
            "the live recycled entry must not be evicted by its own old order slot"
        );
        assert!(
            tracker.resolve(2, 30).is_none(),
            "the oldest live entry is the one evicted"
        );
        assert_eq!(
            tracker.resolve(1, 30).map(PathBuf::as_path),
            Some(Path::new(r"C:\a\other.txt"))
        );
    }

    // ---------------------------------------------------------------- tracker

    #[test]
    fn a_write_is_resolved_through_its_file_object() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            4242,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\BlackWallSandbox\!00_bw_canary_01.docx".to_string(),
                ),
                file_object: Some(0xABCD),
                ..RawFields::default()
            },
        );
        // An open alone is not a modification.
        assert_eq!(
            processor.on_record(&create, 1_000),
            EtwOutcome::Ignored("file_open")
        );

        let write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            4242,
            RawFields {
                file_object: Some(0xABCD),
                ..RawFields::default()
            },
        );
        let outcome = processor.on_record(&write, 1_010);
        let EtwOutcome::CanaryTouched { pid, path, op } = outcome else {
            panic!("expected the canary write, got {outcome:?}");
        };
        assert_eq!(pid, 4242);
        assert_eq!(op, FileOp::Write);
        assert!(path.to_string_lossy().ends_with("!00_bw_canary_01.docx"));
        assert_eq!(processor.tracked_objects(), 1);
    }

    #[test]
    fn an_unnamed_write_without_a_create_is_ignored() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        let write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            9,
            RawFields {
                file_object: Some(0x1),
                ..RawFields::default()
            },
        );
        assert_eq!(
            processor.on_record(&write, 1_000),
            EtwOutcome::Ignored("unnamed_file_event")
        );
        assert!(attributor.is_empty());
    }

    #[test]
    fn a_non_canary_write_is_only_cached_for_the_watcher() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            5,
            RawFields {
                file_name: Some(r"C:\Users\me\Documents\report.docx".to_string()),
                file_object: Some(0x55),
                ..RawFields::default()
            },
        );
        processor.on_record(&create, 1_000);

        let write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            5,
            RawFields {
                file_object: Some(0x55),
                ..RawFields::default()
            },
        );
        let outcome = processor.on_record(&write, 1_005);
        assert!(matches!(outcome, EtwOutcome::Attributed { pid: 5, .. }));

        // The directory watcher sees a DOS path; the file name is what links them.
        assert_eq!(
            attributor.lookup(Path::new(r"C:\Users\me\Documents\report.docx"), 1_020),
            Some(5)
        );
    }

    #[test]
    fn a_write_open_attributes_the_writer_immediately() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            4242,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\BlackWallSandbox\!00_bw_canary_01.docx".to_string(),
                ),
                file_object: Some(0x77),
                create_options: Some(GENERIC_WRITE),
                ..RawFields::default()
            },
        );
        let outcome = processor.on_record(&create, 1_000);
        assert!(
            matches!(outcome, EtwOutcome::Attributed { pid: 4242, .. }),
            "a write open must be attributed, got {outcome:?}"
        );
        assert_eq!(
            attributor.lookup(
                Path::new(r"C:\BlackWallSandbox\!00_bw_canary_01.docx"),
                1_010
            ),
            Some(4242)
        );
        // The open itself is still not scored as a modification (TDD 3.1.A): the caller
        // only records the attribution, so a write open alone never freezes anyone.
    }

    #[test]
    fn a_read_open_is_not_attributed() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        // A real Kernel-File Create: CreateOptions is the ZwCreateFile options word
        // (FILE_OPEN << 24 | SYNCHRONOUS_IO_NONALERT | NON_DIRECTORY_FILE) and carries no
        // DesiredAccess, so every non-directory create is a read candidate for Gate 1.
        let open = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            77,
            RawFields {
                file_name: Some(r"\Device\HarddiskVolume3\docs\report.docx".to_string()),
                file_object: Some(0x88),
                create_options: Some(0x0100_0060),
                ..RawFields::default()
            },
        );
        assert_eq!(
            processor.on_record(&open, 1_000),
            EtwOutcome::FileRead {
                pid: 77,
                path: PathBuf::from(r"\Device\HarddiskVolume3\docs\report.docx"),
            },
            "Phase 4: a data-read open is reported to the exfil gate, never attributed as a write"
        );
        assert!(
            attributor.is_empty(),
            "an indexer reading a decoy must never be attributed"
        );

        // A directory open (FILE_DIRECTORY_FILE in the low 24 bits) is not a file read.
        let directory = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            78,
            RawFields {
                file_name: Some(r"\Device\HarddiskVolume3\docs".to_string()),
                file_object: Some(0x89),
                create_options: Some(0x0100_0001),
                ..RawFields::default()
            },
        );
        assert_eq!(
            processor.on_record(&directory, 1_100),
            EtwOutcome::Ignored("file_open")
        );

        // Creating/overwriting new files (dispositions other than FILE_OPEN = 1) must not count
        // toward `MassUniqueRead` (caught live by `benign-workloads` on CI run 50847241745).
        for (idx, disposition) in [0u32, 2, 3, 4, 5].into_iter().enumerate() {
            let create = etw_record(
                EtwProvider::KernelFile,
                FILE_CREATE_ID,
                79,
                RawFields {
                    file_name: Some(format!(r"\Device\HarddiskVolume3\docs\new_{idx}.tmp")),
                    file_object: Some(0x90 + idx as u64),
                    create_options: Some((disposition << 24) | 0x0000_0060),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                processor.on_record(&create, 1_200 + idx as u64),
                EtwOutcome::Ignored("file_open"),
                "disposition={disposition} must not emit FileRead"
            );
        }

        // Rename/delete/metadata opens use FILE_OPEN too, but carry reparse/delete-on-close
        // flags or omit FILE_NON_DIRECTORY_FILE (caught live on CI run 50850824769).
        for (idx, options) in [
            0x0120_0020u32, // MoveFileExW: FILE_OPEN | FILE_OPEN_REPARSE_POINT | SYNCHRONOUS_IO_NONALERT
            0x0120_0060u32, // DeleteFileW: FILE_OPEN | FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE
            0x0100_1060u32, // FILE_DELETE_ON_CLOSE
            0x0100_0020u32, // Metadata-only open without FILE_NON_DIRECTORY_FILE
        ]
        .into_iter()
        .enumerate()
        {
            let meta_open = etw_record(
                EtwProvider::KernelFile,
                FILE_CREATE_ID,
                80,
                RawFields {
                    file_name: Some(format!(r"\Device\HarddiskVolume3\docs\meta_{idx}.txt")),
                    file_object: Some(0xA0 + idx as u64),
                    create_options: Some(options),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                processor.on_record(&meta_open, 1_300 + idx as u64),
                EtwOutcome::Ignored("file_open"),
                "options=0x{options:08x} must not emit FileRead"
            );
        }

        // Both sync (0x0100_0060) and async (0x0100_0040) File::open still emit FileRead.
        for (idx, options) in [0x0100_0060u32, 0x0100_0040u32].into_iter().enumerate() {
            let path = format!(r"\Device\HarddiskVolume3\docs\read_{idx}.docx");
            let read_open = etw_record(
                EtwProvider::KernelFile,
                FILE_CREATE_ID,
                81,
                RawFields {
                    file_name: Some(path.clone()),
                    file_object: Some(0xB0 + idx as u64),
                    create_options: Some(options),
                    ..RawFields::default()
                },
            );
            assert_eq!(
                processor.on_record(&read_open, 1_400 + idx as u64),
                EtwOutcome::FileRead {
                    pid: 81,
                    path: PathBuf::from(path),
                },
                "options=0x{options:08x} must emit FileRead"
            );
        }
    }

    #[test]
    fn a_name_create_carries_no_file_object() {
        // Issue #35: NameCreate/NameDelete carry a FileKey (a handle for the *name*, not an
        // open file). Passing it on as `file_object` put a FileKey into the FileObjectTracker.
        let record = etw_record(
            EtwProvider::KernelFile,
            FILE_NAME_CREATE_ID,
            77,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\Protected\zzz_bw_canary_03.pdf".to_string(),
                ),
                file_object: Some(0xABC_DEF),
                ..RawFields::default()
            },
        );
        let Some(KernelEvent::File {
            op, file_object, ..
        }) = decode_record(&record)
        else {
            panic!("expected a file event");
        };
        assert_eq!(op, FileOp::Create);
        assert_eq!(file_object, None, "a FileKey is not a FILE_OBJECT");

        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor, recent);
        assert_eq!(
            processor.on_record(&record, 1_000),
            EtwOutcome::Ignored("file_open")
        );
        assert_eq!(
            processor.tracked_objects(),
            0,
            "NameCreate must not create a tracker entry"
        );
    }

    #[test]
    fn a_name_teardown_by_system_is_not_a_delete() {
        let fields = || RawFields {
            file_name: Some(r"C:\Users\u\Documents\zzz_bw_canary_04.txt".to_string()),
            ..RawFields::default()
        };
        let by_system = etw_record(EtwProvider::KernelFile, FILE_NAME_DELETE_ID, 4, fields());
        assert!(decode_record(&by_system).is_none());
        let by_user = etw_record(EtwProvider::KernelFile, FILE_NAME_DELETE_ID, 4242, fields());
        assert!(matches!(
            decode_record(&by_user),
            Some(KernelEvent::File {
                op: FileOp::Delete,
                ..
            })
        ));
        let real = etw_record(EtwProvider::KernelFile, FILE_DELETE_PATH_ID, 4, fields());
        assert!(decode_record(&real).is_some(), "DeletePath keeps every pid");
    }

    #[test]
    fn only_consumed_event_ids_pass_the_gate() {
        assert!(is_consumed_event(
            EtwProvider::KernelProcess,
            PROCESS_START_ID
        ));
        assert!(is_consumed_event(
            EtwProvider::KernelProcess,
            PROCESS_STOP_ID
        ));
        for id in [
            FILE_CREATE_ID,
            FILE_WRITE_ID,
            FILE_NAME_CREATE_ID,
            FILE_NAME_DELETE_ID,
            FILE_DELETE_PATH_ID,
            FILE_RENAME_PATH_ID,
            FILE_CLEANUP_ID,
            FILE_CLOSE_ID,
        ] {
            assert!(is_consumed_event(EtwProvider::KernelFile, id), "id {id}");
        }
        for id in [15u16, 17, 18, 25, 30] {
            assert!(!is_consumed_event(EtwProvider::KernelFile, id), "id {id}");
        }
        assert!(!is_consumed_event(EtwProvider::Other, 1));
    }

    #[test]
    fn the_file_object_table_is_bounded() {
        let mut tracker = FileObjectTracker::with_capacity(2);
        tracker.insert(1, PathBuf::from(r"C:\a\one.txt"), 0);
        tracker.insert(2, PathBuf::from(r"C:\a\two.txt"), 0);
        tracker.insert(3, PathBuf::from(r"C:\a\three.txt"), 0);
        assert_eq!(tracker.len(), 2);
        assert!(tracker.resolve(1, 10).is_none(), "oldest entry was evicted");
        assert!(tracker.resolve(3, 10).is_some());
    }

    #[test]
    fn file_object_entries_expire() {
        let mut tracker = FileObjectTracker::new();
        tracker.insert(7, PathBuf::from(r"C:\a\one.txt"), 1_000);
        assert!(tracker.resolve(7, 1_000 + FILE_OBJECT_TTL_MS).is_some());
        assert!(tracker.resolve(7, 1_001 + FILE_OBJECT_TTL_MS + 1).is_none());
        tracker.prune(1_000 + FILE_OBJECT_TTL_MS + 10);
        assert!(tracker.is_empty());
    }

    // ---------------------------------------------------------------- attribution cache

    #[test]
    fn attribution_inside_fifty_milliseconds_is_conclusive() {
        let attributor = FileAttributor::new();
        attributor.record(
            Path::new(r"\Device\HarddiskVolume3\sandbox\report.docx"),
            4242,
            1_000,
        );
        assert_eq!(
            attributor.lookup(Path::new(r"C:\BlackWallSandbox\report.docx"), 1_020),
            Some(4242)
        );
    }

    #[test]
    fn an_attribution_older_than_the_window_is_not_used() {
        let attributor = FileAttributor::new();
        attributor.record(Path::new(r"C:\sandbox\report.docx"), 4242, 1_000);
        assert_eq!(
            attributor.lookup(
                Path::new(r"C:\sandbox\report.docx"),
                1_000 + ATTRIBUTION_WINDOW_MS
            ),
            Some(4242)
        );
        assert_eq!(
            attributor.lookup(
                Path::new(r"C:\sandbox\report.docx"),
                1_001 + ATTRIBUTION_WINDOW_MS
            ),
            None
        );
    }

    #[test]
    fn the_newest_attribution_wins() {
        let attributor = FileAttributor::new();
        attributor.record(Path::new(r"C:\sandbox\report.docx"), 111, 1_000);
        attributor.record(Path::new(r"C:\sandbox\report.docx"), 222, 1_010);
        assert_eq!(
            attributor.lookup(Path::new(r"C:\sandbox\report.docx"), 1_015),
            Some(222)
        );
    }

    #[test]
    fn the_attribution_cache_is_bounded_and_forgets_stale_entries() {
        let attributor = FileAttributor::new();
        for index in 0..(MAX_ATTRIBUTIONS + 20) {
            attributor.record(
                Path::new(&format!(r"C:\sandbox\file{index}.bin")),
                index as u32 + 1,
                1_000,
            );
        }
        assert!(attributor.len() <= MAX_ATTRIBUTIONS);

        // Recording later entries drops everything outside the window.
        attributor.record(Path::new(r"C:\sandbox\new.bin"), 7, 5_000);
        assert_eq!(attributor.len(), 1);
        assert!(attributor
            .lookup(Path::new(r"C:\sandbox\file0.bin"), 5_000)
            .is_none());
    }

    #[test]
    fn an_empty_path_is_never_cached() {
        let attributor = FileAttributor::new();
        attributor.record(Path::new(""), 1, 1_000);
        assert!(attributor.is_empty());
    }

    // ---------------------------------------------------------------- recent processes

    #[test]
    fn recent_processes_are_ordered_and_bounded() {
        let recent = RecentProcessTable::with_capacity(2);
        recent.record(1, PathBuf::from("a.exe"), 1_000);
        recent.record(2, PathBuf::from("b.exe"), 1_100);
        recent.record(3, PathBuf::from("c.exe"), 1_200);
        assert_eq!(recent.len(), 2);
        let candidates = recent.candidates(0, 2_000);
        assert_eq!(
            candidates.iter().map(|entry| entry.pid).collect::<Vec<_>>(),
            vec![2, 3]
        );
        recent.forget(3);
        assert_eq!(recent.len(), 1);
    }

    #[test]
    fn recent_process_candidates_respect_the_window() {
        let recent = RecentProcessTable::new();
        recent.record(11, PathBuf::from("a.exe"), 1_000);
        recent.record(12, PathBuf::from("b.exe"), 5_000);
        assert_eq!(
            recent
                .candidates(4_000, 6_000)
                .iter()
                .map(|entry| entry.pid)
                .collect::<Vec<_>>(),
            vec![12]
        );
    }

    // ---------------------------------------------------------------- queue

    #[test]
    fn a_full_queue_drops_ordinary_records_before_kept_ones() {
        // A burst overflows the queue; what it must not push out is the record of a process
        // start or of anything on a canary.
        let record = |pid| {
            etw_record(
                EtwProvider::KernelFile,
                FILE_WRITE_ID,
                pid,
                RawFields::default(),
            )
        };
        let queue = EtwQueue::new(3);
        queue.push_kept(record(1));
        for pid in 2..=5 {
            queue.push(record(pid));
        }
        let mut drained = Vec::new();
        queue.drain(&mut drained, usize::MAX);
        let pids: Vec<u32> = drained.iter().map(|record| record.header_pid).collect();
        assert_eq!(pids, vec![1, 4, 5]);
        assert_eq!((queue.dropped_full(), queue.dropped_locked()), (2, 0));
        assert_eq!(queue.dropped_kept(), 0);

        // A queue full of kept records still stays bounded: the oldest of them goes.
        let queue = EtwQueue::new(2);
        for pid in 1..=3 {
            queue.push_kept(record(pid));
        }
        let mut drained = Vec::new();
        queue.drain(&mut drained, usize::MAX);
        let pids: Vec<u32> = drained.iter().map(|record| record.header_pid).collect();
        assert_eq!(pids, vec![2, 3]);
        assert_eq!(queue.dropped_kept(), 1);
    }

    #[test]
    fn process_records_and_anything_on_a_canary_must_be_kept() {
        let canaries = CanaryFileObjects::new();
        let file = |event_id, fields| etw_record(EtwProvider::KernelFile, event_id, 100, fields);
        let on_object = |object| RawFields {
            file_object: Some(object),
            ..RawFields::default()
        };

        let start = etw_record(
            EtwProvider::KernelProcess,
            PROCESS_START_ID,
            100,
            RawFields::default(),
        );
        assert!(must_keep(&start, &canaries));

        // An ordinary file's traffic may be dropped under a burst.
        let create_other = file(
            FILE_CREATE_ID,
            RawFields {
                file_name: Some(r"C:\Windows\notepad.exe".to_string()),
                file_object: Some(0x20),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&create_other, &canaries));
        assert!(!must_keep(&create_other, &canaries));
        assert!(!must_keep(&file(FILE_WRITE_ID, on_object(0x20)), &canaries));

        // The Create that names a canary, and a later write through the same file object.
        let create_canary = file(
            FILE_CREATE_ID,
            RawFields {
                file_name: Some(
                    r"\Device\HarddiskVolume3\Protected\!00_bw_canary_01.docx".to_string(),
                ),
                file_object: Some(0x10),
                ..RawFields::default()
            },
        );
        assert!(admit_to_queue(&create_canary, &canaries));
        assert!(must_keep(&create_canary, &canaries));
        assert!(must_keep(&file(FILE_WRITE_ID, on_object(0x10)), &canaries));

        // Its release is admitted once, and that record is kept as well.
        let cleanup = file(FILE_CLEANUP_ID, on_object(0x10));
        assert!(admit_to_queue(&cleanup, &canaries));
        assert!(must_keep(&cleanup, &canaries));
    }

    #[test]
    fn the_queue_counts_full_and_locked_drops_apart() {
        let queue = EtwQueue::new(1);
        for pid in 1..=2 {
            queue.push(etw_record(
                EtwProvider::KernelProcess,
                PROCESS_START_ID,
                pid,
                RawFields::default(),
            ));
        }
        assert_eq!((queue.dropped_full(), queue.dropped_locked()), (1, 0));

        {
            // The consumer is mid-drain: the callback does not wait, the record is lost.
            let _held = queue.inner.lock();
            queue.push(etw_record(
                EtwProvider::KernelProcess,
                PROCESS_START_ID,
                3,
                RawFields::default(),
            ));
        }
        assert_eq!((queue.dropped_full(), queue.dropped_locked()), (1, 1));
        assert_eq!(queue.dropped(), 2);
        assert_eq!(queue.pushed(), 2);
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn the_queue_drops_the_oldest_record_when_full() {
        let queue = EtwQueue::new(2);
        for pid in 1..=3 {
            queue.push(etw_record(
                EtwProvider::KernelProcess,
                PROCESS_START_ID,
                pid,
                RawFields::default(),
            ));
        }
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.pushed(), 3);

        let mut out = Vec::new();
        queue.drain(&mut out, 10);
        assert_eq!(
            out.iter().map(|entry| entry.header_pid).collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert!(queue.is_empty());
    }

    // ---------------------------------------------------------------- integration

    #[test]
    fn a_recovery_disable_process_start_reaches_the_signal_path() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor, recent.clone());

        let record = etw_record(
            EtwProvider::KernelProcess,
            PROCESS_START_ID,
            31337,
            RawFields {
                process_id: Some(31337),
                image_name: Some(r"C:\Windows\System32\vssadmin.exe".to_string()),
                command_line: Some("vssadmin delete shadows /all /quiet".to_string()),
                ..RawFields::default()
            },
        );
        let outcome = processor.on_record(&record, 2_000);
        let EtwOutcome::ProcessStarted {
            pid,
            image,
            recovery,
            ..
        } = outcome
        else {
            panic!("expected a process start, got {outcome:?}");
        };
        assert_eq!(pid, 31337);
        assert_eq!(
            image.as_deref(),
            Some(Path::new(r"C:\Windows\System32\vssadmin.exe"))
        );
        assert_eq!(recovery, Some(RecoveryDisable::VssadminDeleteShadows));

        // The process is now a candidate for a decoy-kill attribution.
        let candidates = recent.candidates(0, 3_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, 31337);

        // A clean process start reports no recovery command but is still recorded.
        let clean = etw_record(
            EtwProvider::KernelProcess,
            PROCESS_START_ID,
            4,
            RawFields {
                process_id: Some(4),
                command_line: Some("notepad.exe".to_string()),
                ..RawFields::default()
            },
        );
        let outcome = processor.on_record(&clean, 2_100);
        assert!(matches!(
            outcome,
            EtwOutcome::ProcessStarted { recovery: None, .. }
        ));
        assert_eq!(recent.len(), 2);

        // A process stop forgets it again.
        let stop = etw_record(
            EtwProvider::KernelProcess,
            PROCESS_STOP_ID,
            4,
            RawFields {
                process_id: Some(4),
                ..RawFields::default()
            },
        );
        assert_eq!(
            processor.on_record(&stop, 2_200),
            EtwOutcome::ProcessStopped { pid: 4 }
        );
        assert_eq!(recent.len(), 1);
    }

    #[test]
    fn available_matches_the_platform() {
        assert_eq!(available(), cfg!(windows));
    }

    // ---------------------------------------------------------------- the stale-session takeover

    /// Drives `start_recovering_stale` with a scripted sequence of outcomes.
    ///
    /// The real path only exists on Windows (`StartTraceW`), so the rule is tested with the two
    /// calls injected: `starts` yields one outcome per attempt and `stops` records that a stale
    /// session was stopped. `(started, took_over, stops, attempts)` is the whole observable
    /// behaviour.
    fn run_recovery(
        starts: Vec<Result<(), StartFailure>>,
        stop: Result<(), String>,
    ) -> (Result<(), String>, bool, usize, usize) {
        let mut queue = starts.into_iter();
        let mut attempts = 0usize;
        let mut stops = 0usize;
        let outcome = start_recovering_stale(
            || {
                attempts += 1;
                queue
                    .next()
                    .expect("the recovery rule asked for more attempts than scripted")
            },
            || {
                stops += 1;
                stop.clone()
            },
        );
        let took_over = matches!(outcome, Ok(((), true)));
        (outcome.map(|_| ()), took_over, stops, attempts)
    }

    #[test]
    fn a_free_name_starts_without_touching_anything() {
        let (outcome, took_over, stops, attempts) = run_recovery(vec![Ok(())], Ok(()));
        assert_eq!(outcome, Ok(()));
        assert!(!took_over);
        assert_eq!(stops, 0, "a successful start must not stop a trace");
        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_stale_session_is_stopped_and_the_start_is_retried_once() {
        // The VM's shape: a killed consumer left `BlackWall-KernelTelemetry` behind.
        let (outcome, took_over, stops, attempts) =
            run_recovery(vec![Err(StartFailure::AlreadyExists), Ok(())], Ok(()));
        assert_eq!(outcome, Ok(()));
        assert!(took_over, "the log has to say the previous consumer died");
        assert_eq!(stops, 1);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn any_other_failure_is_returned_without_stopping_a_trace() {
        let (outcome, took_over, stops, attempts) = run_recovery(
            vec![Err(StartFailure::Other(
                "EtwNativeError(IoError(Os { code: 5 }))".to_string(),
            ))],
            Ok(()),
        );
        assert_eq!(
            outcome,
            Err("EtwNativeError(IoError(Os { code: 5 }))".to_string()),
            "the reason reaches `etw_unavailable detail=` unchanged"
        );
        assert!(!took_over);
        assert_eq!(stops, 0, "only AlreadyExists may stop a session");
        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_stale_session_that_cannot_be_stopped_says_why() {
        let (outcome, took_over, stops, attempts) = run_recovery(
            vec![Err(StartFailure::AlreadyExists)],
            Err("EtwNativeError(InvalidHandle)".to_string()),
        );
        let why = outcome.expect_err("the start cannot succeed if the stale session stays");
        assert!(
            why.starts_with("stale session could not be stopped:"),
            "the detail has to name the failed step: {why}"
        );
        assert!(why.contains("InvalidHandle"), "{why}");
        assert!(!took_over);
        assert_eq!(stops, 1);
        assert_eq!(attempts, 1, "no second start once the stop failed");
    }

    #[test]
    fn a_session_that_survives_the_takeover_is_reported_and_not_fought_over() {
        let (outcome, took_over, stops, attempts) = run_recovery(
            vec![
                Err(StartFailure::AlreadyExists),
                Err(StartFailure::AlreadyExists),
            ],
            Ok(()),
        );
        let why = outcome.expect_err("the second refusal is the answer");
        assert!(why.contains("survived the stop"), "{why}");
        assert!(
            why.contains("reboot"),
            "the message has to say what to do: {why}"
        );
        assert!(!took_over);
        assert_eq!(stops, 1, "one takeover attempt per start, never a loop");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn cross_pid_recycled_file_object_is_rejected_without_close() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor, recent);

        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            1001,
            RawFields {
                file_name: Some(r"C:\Users\me\Documents\!00_bw_canary_01.docx".to_string()),
                file_object: Some(0xDEAD_BEEF),
                ..RawFields::default()
            },
        );
        processor.on_record(&create, 1_000);

        // A different PID reuses the same FileObject address before Close arrives.
        let cross_write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            2002,
            RawFields {
                file_object: Some(0xDEAD_BEEF),
                ..RawFields::default()
            },
        );
        assert_eq!(
            processor.on_record(&cross_write, 1_005),
            EtwOutcome::Ignored("unnamed_file_event")
        );

        // The original opener PID still resolves.
        let own_write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            1001,
            RawFields {
                file_object: Some(0xDEAD_BEEF),
                ..RawFields::default()
            },
        );
        assert!(matches!(
            processor.on_record(&own_write, 1_010),
            EtwOutcome::CanaryTouched { pid: 1001, .. }
        ));
    }

    #[test]
    fn non_exec_cli_hosts_quoting_recovery_strings_are_not_flagged() {
        for benign in [
            r#"git commit -m "fix vssadmin delete shadows /all false positive""#,
            r#"git -c user.name=dev commit -m "vssadmin delete shadows /all""#,
            r#"rg "wbadmin delete catalog" crates/"#,
            r#"findstr "bcdedit /set {default} recoveryenabled no" docs\PROGRESS.md"#,
            r#"findstr.exe /I "/C:vssadmin delete shadows /all" probe.txt"#,
            r#"cargo test -- "wmic shadowcopy delete""#,
            r#"code.exe notes.md"#,
        ] {
            assert_eq!(detect_recovery_disable(benign), None, "{benign}");
        }
        assert_eq!(
            detect_recovery_disable(r#"C:\Temp\notepad.exe /c vssadmin delete shadows /all"#),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
        assert_eq!(
            detect_recovery_disable(r#"notepad.exe -Command "vssadmin delete shadows /all""#),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
        assert_eq!(
            detect_recovery_disable(r#"cmd.exe /c "vssadmin delete shadows /all /quiet""#),
            Some(RecoveryDisable::VssadminDeleteShadows)
        );
        assert_eq!(
            detect_recovery_disable(r#"powershell.exe -Command "wbadmin delete catalog -quiet""#),
            Some(RecoveryDisable::WbadminDeleteCatalog)
        );
    }

    #[test]
    fn system_pid_four_write_does_not_clobber_real_writer_attribution() {
        let attributor = Arc::new(FileAttributor::new());
        let recent = Arc::new(RecentProcessTable::new());
        let mut processor = EtwProcessor::new(attributor.clone(), recent);

        let create = etw_record(
            EtwProvider::KernelFile,
            FILE_CREATE_ID,
            4242,
            RawFields {
                file_name: Some(r"C:\BlackWallSandbox\report.docx".to_string()),
                file_object: Some(0x9001),
                ..RawFields::default()
            },
        );
        processor.on_record(&create, 1_000);
        let real_write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            4242,
            RawFields {
                file_object: Some(0x9001),
                ..RawFields::default()
            },
        );
        processor.on_record(&real_write, 1_010);
        assert_eq!(
            attributor.lookup(Path::new(r"C:\BlackWallSandbox\report.docx"), 1_015),
            Some(4242)
        );

        let sys_write = etw_record(
            EtwProvider::KernelFile,
            FILE_WRITE_ID,
            4,
            RawFields {
                file_name: Some(r"C:\BlackWallSandbox\report.docx".to_string()),
                ..RawFields::default()
            },
        );
        processor.on_record(&sys_write, 1_020);
        assert_eq!(
            attributor.lookup(Path::new(r"C:\BlackWallSandbox\report.docx"), 1_025),
            Some(4242),
            "System PID 4 paging flush must not replace real writer PID"
        );
    }
}
