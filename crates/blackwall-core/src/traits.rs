//! OS-abstracted traits and platform-independent value types.
//!
//! Windows-only APIs (`NtSuspendProcess`, `ReadProcessMemory`, WFP,
//! `ReadDirectoryChangesW`) are wrapped by `blackwall-svc` under
//! `#[cfg(windows)]`. The rest of the crate — and the whole test suite on Linux —
//! talks only to these traits, so the detect → freeze → isolate → dump pipeline can
//! be verified with in-memory mocks that also record call order ([`CallLog`]).

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Windows process identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcessId(pub u32);

impl ProcessId {
    /// Raw PID value.
    pub fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid:{}", self.0)
    }
}

/// Root PID of a process tree.
///
/// Multi-process ransomware spreads encryption across children, so scores are summed
/// per group rather than per process (TDD 3.1.B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcessGroupId(pub u64);

impl ProcessGroupId {
    /// Treat a process as its own group root.
    pub fn for_pid(pid: u32) -> Self {
        Self(u64::from(pid))
    }

    /// Raw group value.
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Minimal error type used across the OS abstraction boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsError {
    /// Operation that failed, e.g. `"NtSuspendProcess"`.
    pub operation: &'static str,
    /// Human-readable detail from the OS or the mock.
    pub message: String,
}

impl OsError {
    /// Builds an error from an operation name and a message.
    pub fn new(operation: &'static str, message: impl Into<String>) -> Self {
        Self {
            operation,
            message: message.into(),
        }
    }
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed: {}", self.operation, self.message)
    }
}

impl std::error::Error for OsError {}

/// Snapshot of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Process identifier.
    pub pid: ProcessId,
    /// Parent process, when known.
    pub parent: Option<ProcessId>,
    /// Group this process is scored under.
    pub group: ProcessGroupId,
    /// Full path of the executable.
    pub image_path: PathBuf,
    /// Command line, when readable.
    pub command_line: Option<String>,
    /// Process start time, Unix epoch milliseconds.
    pub start_time_ms: u64,
    /// Authenticode verification result, when already known.
    pub signed: Option<bool>,
}

impl ProcessInfo {
    /// Synthetic info for a process that is its own group root.
    pub fn root(pid: u32, image_path: impl Into<PathBuf>, start_time_ms: u64) -> Self {
        Self {
            pid: ProcessId(pid),
            parent: None,
            group: ProcessGroupId::for_pid(pid),
            image_path: image_path.into(),
            command_line: None,
            start_time_ms,
            signed: None,
        }
    }
}

/// Result of a fast private read/write memory dump (`fast_rw_dump.bin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpReport {
    /// Process that was dumped.
    pub pid: ProcessId,
    /// Path of the dump file on disk.
    pub path: PathBuf,
    /// Bytes written.
    pub bytes_written: u64,
    /// Number of `MEM_PRIVATE | PAGE_READWRITE` regions captured.
    pub regions: u32,
    /// Wall-clock cost of the dump.
    pub elapsed_ms: u64,
    /// Whether this was the optional full `MiniDumpWriteDump` pass.
    pub full_dump: bool,
}

/// Observation made by the file-system watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileAction {
    /// File created.
    Created,
    /// File written / overwritten.
    Modified,
    /// File renamed (including extension changes).
    Renamed,
    /// File deleted.
    Deleted,
}

/// One file-system event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEvent {
    /// Current path of the file.
    pub path: PathBuf,
    /// What happened.
    pub action: FileAction,
    /// Event time, Unix epoch milliseconds.
    pub at_ms: u64,
    /// Requesting process, when the OS layer could attribute it.
    pub pid: Option<ProcessId>,
    /// Previous path for [`FileAction::Renamed`].
    pub old_path: Option<PathBuf>,
}

/// Network isolation state reported by [`NetworkIsolator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IsolationState {
    /// No filters installed.
    #[default]
    Normal,
    /// Per-process outbound block active for these PIDs.
    ProcessBlocked(Vec<u32>),
    /// Host-wide emergency isolation active.
    HostIsolated,
}

/// Freeze / inspect / dump operations for processes.
pub trait ProcessControl {
    /// Returns the process tree rooted at `root` (root first).
    fn process_tree(&self, root: ProcessId, max_depth: u8) -> Result<Vec<ProcessInfo>, OsError>;
    /// Suspends every thread of the process (`NtSuspendProcess`), never terminating it.
    fn suspend(&self, pid: ProcessId) -> Result<(), OsError>;
    /// Resumes a previously suspended process (`NtResumeProcess`).
    fn resume(&self, pid: ProcessId) -> Result<(), OsError>;
    /// Terminates a process — only ever on an explicit user action, never automatically.
    fn terminate(&self, pid: ProcessId) -> Result<(), OsError>;
    /// Writes `fast_rw_dump.bin` for the given process into `out_dir`.
    fn dump_private_readwrite(&self, pid: ProcessId, out_dir: &Path)
        -> Result<DumpReport, OsError>;
}

/// Network control (WFP on Windows).
pub trait NetworkIsolator {
    /// Blocks outbound connections for a process image.
    fn block_process(&self, pid: ProcessId, image_path: &Path) -> Result<(), OsError>;
    /// Phase 4 (Task 4-3): blocks outbound connections to one remote IP (all layers on that
    /// family; an extra image-only block when the caller asks for it).
    ///
    /// Default: no-op, so existing isolators and mocks stay valid.
    fn block_remote_endpoint(
        &self,
        _pid: ProcessId,
        _remote: IpAddr,
        _image_path: Option<&Path>,
    ) -> Result<(), OsError> {
        Ok(())
    }
    /// Removes a per-process block.
    fn unblock_process(&self, pid: ProcessId) -> Result<(), OsError>;
    /// Blocks all traffic except loopback / DHCP / updates.
    fn isolate_host(&self) -> Result<(), OsError>;
    /// Removes host-wide isolation.
    fn unisolate_host(&self) -> Result<(), OsError>;
    /// Current state of the filters this isolator owns.
    fn isolation_state(&self) -> IsolationState;
}

/// Directory watcher (`ReadDirectoryChangesW` / USN in Phase 1, ETW in Phase 2).
pub trait FsWatcher {
    /// Adds a directory to the watch set.
    fn watch(&mut self, directory: &Path) -> Result<(), OsError>;
    /// Directories currently watched.
    fn watched_directories(&self) -> &[PathBuf];
    /// Drains buffered events into `out`, returning how many were appended.
    fn poll_events(&mut self, out: &mut Vec<FileEvent>) -> Result<usize, OsError>;
    /// Stops watching and releases OS handles.
    fn stop(&mut self);
}

/// Ordered record of platform calls, shared by mocks so tests can assert the exact
/// `detect → suspend → isolate → dump` sequence.
#[derive(Debug, Clone, Default)]
pub struct CallLog(Arc<Mutex<Vec<PlatformCall>>>);

impl CallLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one call.
    pub fn record(&self, call: PlatformCall) {
        if let Ok(mut calls) = self.0.lock() {
            calls.push(call);
        }
    }

    /// Copy of the recorded calls, in order.
    pub fn calls(&self) -> Vec<PlatformCall> {
        self.0.lock().map(|calls| calls.clone()).unwrap_or_default()
    }

    /// Number of recorded calls.
    pub fn len(&self) -> usize {
        self.0.lock().map(|calls| calls.len()).unwrap_or(0)
    }

    /// `true` when nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One call into the OS layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformCall {
    /// `ProcessControl::suspend`
    Suspend(ProcessId),
    /// `ProcessControl::resume`
    Resume(ProcessId),
    /// `ProcessControl::terminate`
    Terminate(ProcessId),
    /// `ProcessControl::dump_private_readwrite`
    Dump(ProcessId),
    /// `NetworkIsolator::block_process`
    BlockProcess(ProcessId),
    /// `NetworkIsolator::block_remote_endpoint`
    BlockRemote(IpAddr),
    /// `NetworkIsolator::unblock_process`
    UnblockProcess(ProcessId),
    /// `NetworkIsolator::isolate_host`
    IsolateHost,
    /// `NetworkIsolator::unisolate_host`
    UnisolateHost,
}

/// In-memory [`ProcessControl`] for Linux tests and for `blackwall-sim` dry runs.
#[derive(Debug, Clone)]
pub struct MockProcessControl {
    /// Shared call log.
    pub log: CallLog,
    /// Tree returned by [`ProcessControl::process_tree`]; empty means "root only".
    pub tree: RefCell<Vec<ProcessInfo>>,
    /// PIDs whose suspend must fail.
    pub fail_suspend: RefCell<HashSet<u32>>,
    /// PIDs whose resume must fail (a process that already exited, for example).
    pub fail_resume: RefCell<HashSet<u32>>,
    /// PIDs whose memory dump must fail (a protected process, one killed while suspended).
    pub fail_dump: RefCell<HashSet<u32>>,
    /// Byte count reported by the dump.
    pub dump_bytes: u64,
    /// How long each `suspend` call pretends to take.
    ///
    /// Zero everywhere except in the test that proves the freeze stage is timed apart from the
    /// stages that follow it (issue #17): on a mock that returns instantly every field would be
    /// 0 and a swapped `Instant` would not show up.
    pub suspend_delay: std::cell::Cell<std::time::Duration>,
    /// Currently suspended PIDs.
    pub suspended: RefCell<HashSet<u32>>,
}

impl Default for MockProcessControl {
    fn default() -> Self {
        Self {
            log: CallLog::new(),
            tree: RefCell::new(Vec::new()),
            fail_suspend: RefCell::new(HashSet::new()),
            fail_resume: RefCell::new(HashSet::new()),
            fail_dump: RefCell::new(HashSet::new()),
            dump_bytes: 64 * 1024,
            suspend_delay: std::cell::Cell::new(std::time::Duration::ZERO),
            suspended: RefCell::new(HashSet::new()),
        }
    }
}

impl MockProcessControl {
    /// Creates a mock that records into `log`.
    pub fn with_log(log: CallLog) -> Self {
        Self {
            log,
            ..Self::default()
        }
    }

    /// Sets the tree returned by [`ProcessControl::process_tree`].
    pub fn set_tree(&self, tree: Vec<ProcessInfo>) {
        *self.tree.borrow_mut() = tree;
    }

    /// Marks `pid` so that suspend returns an error.
    pub fn fail_suspend_for(&self, pid: u32) {
        self.fail_suspend.borrow_mut().insert(pid);
    }

    /// Marks `pid` so that resume returns an error.
    pub fn fail_resume_for(&self, pid: u32) {
        self.fail_resume.borrow_mut().insert(pid);
    }

    /// Marks `pid` so that its memory dump returns an error.
    pub fn fail_dump_for(&self, pid: u32) {
        self.fail_dump.borrow_mut().insert(pid);
    }

    /// Makes every `suspend` call sleep for `delay` first.
    pub fn set_suspend_delay(&self, delay: std::time::Duration) {
        self.suspend_delay.set(delay);
    }

    /// PIDs currently suspended.
    pub fn suspended_pids(&self) -> Vec<u32> {
        let mut pids: Vec<u32> = self.suspended.borrow().iter().copied().collect();
        pids.sort_unstable();
        pids
    }
}

impl ProcessControl for MockProcessControl {
    fn process_tree(&self, root: ProcessId, _max_depth: u8) -> Result<Vec<ProcessInfo>, OsError> {
        let tree = self.tree.borrow();
        if tree.is_empty() {
            Ok(vec![ProcessInfo::root(root.0, "C:\\Mock\\sample.exe", 0)])
        } else {
            Ok(tree.clone())
        }
    }

    fn suspend(&self, pid: ProcessId) -> Result<(), OsError> {
        self.log.record(PlatformCall::Suspend(pid));
        let delay = self.suspend_delay.get();
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        if self.fail_suspend.borrow().contains(&pid.0) {
            return Err(OsError::new(
                "NtSuspendProcess",
                format!("{pid} is protected"),
            ));
        }
        self.suspended.borrow_mut().insert(pid.0);
        Ok(())
    }

    fn resume(&self, pid: ProcessId) -> Result<(), OsError> {
        self.log.record(PlatformCall::Resume(pid));
        if self.fail_resume.borrow().contains(&pid.0) {
            return Err(OsError::new("NtResumeProcess", format!("{pid} is gone")));
        }
        self.suspended.borrow_mut().remove(&pid.0);
        Ok(())
    }

    fn terminate(&self, pid: ProcessId) -> Result<(), OsError> {
        self.log.record(PlatformCall::Terminate(pid));
        self.suspended.borrow_mut().remove(&pid.0);
        Ok(())
    }

    fn dump_private_readwrite(
        &self,
        pid: ProcessId,
        out_dir: &Path,
    ) -> Result<DumpReport, OsError> {
        self.log.record(PlatformCall::Dump(pid));
        if self.fail_dump.borrow().contains(&pid.0) {
            return Err(OsError::new(
                "ReadProcessMemory",
                format!("{pid} memory is no longer readable"),
            ));
        }
        Ok(DumpReport {
            pid,
            path: out_dir.join("fast_rw_dump.bin"),
            bytes_written: self.dump_bytes,
            regions: 1,
            elapsed_ms: 1,
            full_dump: false,
        })
    }
}

/// In-memory [`NetworkIsolator`].
#[derive(Debug, Clone, Default)]
pub struct MockNetworkIsolator {
    /// Shared call log.
    pub log: CallLog,
    /// Current isolation state.
    pub state: RefCell<IsolationState>,
}

impl MockNetworkIsolator {
    /// State after construction: [`IsolationState::Normal`].
    pub fn with_log(log: CallLog) -> Self {
        Self {
            log,
            state: RefCell::new(IsolationState::Normal),
        }
    }
}

impl NetworkIsolator for MockNetworkIsolator {
    fn block_process(&self, pid: ProcessId, _image_path: &Path) -> Result<(), OsError> {
        self.log.record(PlatformCall::BlockProcess(pid));
        let mut state = self.state.borrow_mut();
        if let IsolationState::ProcessBlocked(pids) = &mut *state {
            if !pids.contains(&pid.0) {
                pids.push(pid.0);
            }
        } else {
            *state = IsolationState::ProcessBlocked(vec![pid.0]);
        }
        Ok(())
    }

    fn block_remote_endpoint(
        &self,
        _pid: ProcessId,
        remote: IpAddr,
        _image_path: Option<&Path>,
    ) -> Result<(), OsError> {
        self.log.record(PlatformCall::BlockRemote(remote));
        Ok(())
    }

    fn unblock_process(&self, pid: ProcessId) -> Result<(), OsError> {
        self.log.record(PlatformCall::UnblockProcess(pid));
        let mut state = self.state.borrow_mut();
        if let IsolationState::ProcessBlocked(pids) = &mut *state {
            pids.retain(|blocked| *blocked != pid.0);
            if pids.is_empty() {
                *state = IsolationState::Normal;
            }
        }
        Ok(())
    }

    fn isolate_host(&self) -> Result<(), OsError> {
        self.log.record(PlatformCall::IsolateHost);
        *self.state.borrow_mut() = IsolationState::HostIsolated;
        Ok(())
    }

    fn unisolate_host(&self) -> Result<(), OsError> {
        self.log.record(PlatformCall::UnisolateHost);
        *self.state.borrow_mut() = IsolationState::Normal;
        Ok(())
    }

    fn isolation_state(&self) -> IsolationState {
        self.state.borrow().clone()
    }
}

/// In-memory [`FsWatcher`].
#[derive(Debug, Clone, Default)]
pub struct MockFsWatcher {
    directories: Vec<PathBuf>,
    queued: Vec<FileEvent>,
}

impl MockFsWatcher {
    /// Queues an event to be returned by the next [`FsWatcher::poll_events`].
    pub fn push_event(&mut self, event: FileEvent) {
        self.queued.push(event);
    }
}

impl FsWatcher for MockFsWatcher {
    fn watch(&mut self, directory: &Path) -> Result<(), OsError> {
        if !self.directories.iter().any(|dir| dir == directory) {
            self.directories.push(directory.to_path_buf());
        }
        Ok(())
    }

    fn watched_directories(&self) -> &[PathBuf] {
        &self.directories
    }

    fn poll_events(&mut self, out: &mut Vec<FileEvent>) -> Result<usize, OsError> {
        let count = self.queued.len();
        out.append(&mut self.queued);
        Ok(count)
    }

    fn stop(&mut self) {
        self.directories.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_process_control_records_suspend_and_resume() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let pid = ProcessId(4242);

        control.suspend(pid).expect("suspend");
        assert_eq!(control.suspended_pids(), vec![4242]);
        control.resume(pid).expect("resume");

        assert_eq!(
            log.calls(),
            vec![PlatformCall::Suspend(pid), PlatformCall::Resume(pid)]
        );
        assert!(control.suspended_pids().is_empty());
    }

    #[test]
    fn suspend_failure_is_reported_and_not_suspended() {
        let control = MockProcessControl::default();
        control.fail_suspend_for(7);
        let err = control.suspend(ProcessId(7)).expect_err("must fail");
        assert_eq!(err.operation, "NtSuspendProcess");
        assert!(control.suspended_pids().is_empty());
    }

    #[test]
    fn dump_uses_fast_rw_dump_filename() {
        let control = MockProcessControl::default();
        let report = control
            .dump_private_readwrite(ProcessId(10), Path::new("C:\\Quarantine\\run"))
            .expect("dump");
        assert_eq!(
            report.path,
            Path::new("C:\\Quarantine\\run").join("fast_rw_dump.bin")
        );
        assert_eq!(report.pid, ProcessId(10));
        assert_eq!(report.bytes_written, 64 * 1024);
    }

    #[test]
    fn mock_isolator_tracks_host_and_process_state() {
        let log = CallLog::new();
        let isolator = MockNetworkIsolator::with_log(log.clone());
        assert_eq!(isolator.isolation_state(), IsolationState::Normal);

        isolator
            .block_process(ProcessId(1), Path::new("C:\\x.exe"))
            .expect("block");
        assert_eq!(
            isolator.isolation_state(),
            IsolationState::ProcessBlocked(vec![1])
        );
        isolator.unblock_process(ProcessId(1)).expect("unblock");
        assert_eq!(isolator.isolation_state(), IsolationState::Normal);

        isolator.isolate_host().expect("isolate");
        assert_eq!(isolator.isolation_state(), IsolationState::HostIsolated);
        isolator.unisolate_host().expect("unisolate");
        assert_eq!(isolator.isolation_state(), IsolationState::Normal);

        assert_eq!(
            log.calls(),
            vec![
                PlatformCall::BlockProcess(ProcessId(1)),
                PlatformCall::UnblockProcess(ProcessId(1)),
                PlatformCall::IsolateHost,
                PlatformCall::UnisolateHost,
            ]
        );
    }

    #[test]
    fn mock_fs_watcher_drains_queued_events() {
        let mut watcher = MockFsWatcher::default();
        watcher.watch(Path::new("sandbox")).expect("watch");
        watcher.push_event(FileEvent {
            path: PathBuf::from("sandbox\\a.docx"),
            action: FileAction::Modified,
            at_ms: 5,
            pid: Some(ProcessId(9)),
            old_path: None,
        });

        let mut events = Vec::new();
        let count = watcher.poll_events(&mut events).expect("poll");
        assert_eq!(count, 1);
        assert_eq!(events.len(), 1);
        assert_eq!(watcher.watched_directories(), &[PathBuf::from("sandbox")]);

        watcher.stop();
        assert!(watcher.watched_directories().is_empty());
    }

    #[test]
    fn process_group_for_pid_round_trips() {
        assert_eq!(ProcessGroupId::for_pid(1234).as_u64(), 1234);
        assert_eq!(ProcessId(1234).as_u32(), 1234);
    }
}
