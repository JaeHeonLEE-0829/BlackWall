//! Canary file watcher with PID correlation.
//!
//! `ReadDirectoryChangesW` reports *what* changed but never *who* changed it. Phase 1
//! therefore correlates the subject after the fact (KH-002), with three increasingly
//! permissive methods, all logged with the attribution that was used:
//!
//! 1. **`restart_manager`** — Restart Manager (`RmRegisterResources` / `RmGetList`) lists
//!    the processes that currently hold a handle on the canary. The simulator keeps its
//!    handle open between writes, so this is the exact answer when it succeeds.
//! 2. **`io_counter_delta`** — a background sampler records `GetProcessIoCounters` for
//!    every non-system process every 200 ms. Right after a canary write, the process whose
//!    `WriteTransferCount` grew the most (compared with a baseline taken shortly before
//!    the event) is the writer. The winner must clearly dominate the runner-up.
//! 3. **`recent_process`** — last resort: exactly one non-system process started in the
//!    last three minutes.
//!
//! When none of them can attribute the write the event is reported **without** a PID and
//! the runtime refuses to freeze anything: a wrong freeze is worse than a missed one
//! (KH-002, "재발 방지 주의사항").
//!
//! The watcher thread blocks in `ReadDirectoryChangesW`, so it costs no CPU while idle,
//! which matters for the `< 0.5%` idle budget.

use std::path::{Path, PathBuf};

use blackwall_core::traits::{FileEvent, FsWatcher, OsError};

/// Directory notification buffer (64 KiB, the largest `ReadDirectoryChangesW` accepts).
pub const WATCH_BUFFER_BYTES: usize = 64 * 1024;
/// Interval of the I/O counter sampler.
pub const IO_SAMPLE_INTERVAL_MS: u64 = 200;
/// How many I/O snapshots are retained.
pub const IO_HISTORY_LEN: usize = 12;
/// Minimum write delta that can win the I/O correlation.
pub const IO_DELTA_MIN_BYTES: u64 = 4 * 1024;
/// How old a process may be for the "recent process" fallback.
pub const RECENT_PROCESS_WINDOW_MS: u64 = 180_000;

/// File-system watcher used by the service.
#[derive(Debug)]
pub struct PlatformFsWatcher {
    directories: Vec<PathBuf>,
    #[cfg(windows)]
    receiver: Option<std::sync::mpsc::Receiver<FileEvent>>,
    #[cfg(windows)]
    sender: Option<std::sync::mpsc::Sender<FileEvent>>,
    #[cfg(windows)]
    correlator: Option<std::sync::Arc<imp::Correlator>>,
    #[cfg(windows)]
    logger: Option<std::sync::Arc<crate::logging::Logger>>,
    #[cfg(windows)]
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Default for PlatformFsWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformFsWatcher {
    /// Creates a watcher. The I/O sampler starts with the first watched directory.
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            let (sender, receiver) = std::sync::mpsc::channel();
            Self {
                directories: Vec::new(),
                receiver: Some(receiver),
                sender: Some(sender),
                correlator: None,
                logger: None,
                stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }

        #[cfg(not(windows))]
        {
            Self {
                directories: Vec::new(),
            }
        }
    }

    /// Attaches the service logger (also used to log PID attribution).
    #[cfg(windows)]
    pub fn with_logger(mut self, logger: std::sync::Arc<crate::logging::Logger>) -> Self {
        self.logger = Some(logger);
        self
    }

    /// `true` when this platform can watch directories natively.
    pub const fn available() -> bool {
        cfg!(windows)
    }
}

impl FsWatcher for PlatformFsWatcher {
    fn watch(&mut self, directory: &Path) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            if self.directories.iter().any(|dir| dir == directory) {
                return Ok(());
            }
            imp::start_watching(self, directory)?;
            self.directories.push(directory.to_path_buf());
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = directory;
            Err(OsError::new(
                "ReadDirectoryChangesW",
                "directory watching requires Windows",
            ))
        }
    }

    fn watched_directories(&self) -> &[PathBuf] {
        &self.directories
    }

    fn poll_events(&mut self, out: &mut Vec<FileEvent>) -> Result<usize, OsError> {
        #[cfg(windows)]
        {
            let Some(receiver) = self.receiver.as_ref() else {
                return Ok(0);
            };
            let mut count = 0;
            while let Ok(event) = receiver.try_recv() {
                out.push(event);
                count += 1;
            }
            Ok(count)
        }

        #[cfg(not(windows))]
        {
            let _ = out;
            Ok(0)
        }
    }

    fn stop(&mut self) {
        #[cfg(windows)]
        {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(correlator) = &self.correlator {
                correlator.stop();
            }
            self.directories.clear();
        }
    }
}

#[cfg(windows)]
impl PlatformFsWatcher {
    fn ensure_correlator(&mut self) -> std::sync::Arc<imp::Correlator> {
        if let Some(correlator) = &self.correlator {
            return correlator.clone();
        }
        let correlator = imp::Correlator::start(self.logger.clone());
        self.correlator = Some(correlator.clone());
        correlator
    }
}

#[cfg(windows)]
mod imp {
    use std::collections::{HashMap, VecDeque};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use blackwall_core::canary;
    use blackwall_core::traits::{FileAction, FileEvent, OsError, ProcessId};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, FILETIME, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
        FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        IO_COUNTERS, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::logging::Logger;

    use super::{
        IO_DELTA_MIN_BYTES, IO_HISTORY_LEN, IO_SAMPLE_INTERVAL_MS, RECENT_PROCESS_WINDOW_MS,
        WATCH_BUFFER_BYTES,
    };

    /// Executable names that are never the writer of a canary and would only slow the
    /// I/O sampler down.
    const SYSTEM_IMAGE_NAMES: &[&str] = &[
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "winlogon.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "explorer.exe",
        "wmiprvse.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "ctfmon.exe",
        "sihost.exe",
        "dllhost.exe",
        "audiodg.exe",
        "backgroundtaskhost.exe",
        "textinputhost.exe",
        "systemsettings.exe",
    ];

    struct OwnedHandle(HANDLE);

    // Ownership of a kernel handle is transferred into the watch thread; the handle is
    // process-wide, so moving it between threads is safe.
    unsafe impl Send for OwnedHandle {}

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

    #[derive(Debug, Clone)]
    struct IoSnapshot {
        at: Instant,
        writes: HashMap<u32, u64>,
    }

    /// Attributes a canary write to a process.
    #[derive(Debug)]
    pub struct Correlator {
        history: Mutex<VecDeque<IoSnapshot>>,
        stop: AtomicBool,
        self_pid: u32,
        logger: Option<Arc<Logger>>,
    }

    impl Correlator {
        /// Starts the background I/O sampler.
        pub fn start(logger: Option<Arc<Logger>>) -> Arc<Self> {
            let correlator = Arc::new(Self {
                history: Mutex::new(VecDeque::with_capacity(IO_HISTORY_LEN)),
                stop: AtomicBool::new(false),
                self_pid: std::process::id(),
                logger,
            });

            let worker = correlator.clone();
            std::thread::Builder::new()
                .name("bw-io-sampler".to_string())
                .spawn(move || {
                    while !worker.stop.load(Ordering::SeqCst) {
                        let snapshot = IoSnapshot {
                            at: Instant::now(),
                            writes: sample_writes(worker.self_pid),
                        };
                        if let Ok(mut history) = worker.history.lock() {
                            if history.len() >= IO_HISTORY_LEN {
                                history.pop_front();
                            }
                            history.push_back(snapshot);
                        }
                        std::thread::sleep(Duration::from_millis(IO_SAMPLE_INTERVAL_MS));
                    }
                })
                .ok();

            correlator
        }

        /// Stops the sampler thread.
        pub fn stop(&self) {
            self.stop.store(true, Ordering::SeqCst);
        }

        /// Returns the writer of `path`, if it can be attributed.
        pub fn attribute(&self, path: &Path) -> (Option<u32>, &'static str) {
            for attempt in 0..3 {
                if let Some(pid) = restart_manager_owner(path, self.self_pid) {
                    return (Some(pid), "restart_manager");
                }
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(40));
                }
            }

            if let Some(pid) = self.io_delta_owner() {
                return (Some(pid), "io_counter_delta");
            }

            if let Some(pid) = self.recent_process() {
                return (Some(pid), "recent_process");
            }

            (None, "unattributed")
        }

        fn io_delta_owner(&self) -> Option<u32> {
            let current = sample_writes(self.self_pid);
            let baseline = {
                let history = self.history.lock().ok()?;
                let now = Instant::now();
                history
                    .iter()
                    .filter(|snapshot| {
                        let age = now.duration_since(snapshot.at).as_millis() as u64;
                        (IO_SAMPLE_INTERVAL_MS..=1_500).contains(&age)
                    })
                    .max_by_key(|snapshot| now.duration_since(snapshot.at))
                    .map(|snapshot| snapshot.writes.clone())
            }?;

            let mut deltas: Vec<(u32, u64)> = current
                .iter()
                .filter_map(|(pid, writes)| {
                    let before = baseline.get(pid).copied().unwrap_or(0);
                    let delta = writes.saturating_sub(before);
                    (delta >= IO_DELTA_MIN_BYTES).then_some((*pid, delta))
                })
                .collect();
            deltas.sort_by_key(|entry| std::cmp::Reverse(entry.1));
            deltas.truncate(5);

            if let Some(logger) = &self.logger {
                logger.info(
                    "io_delta_candidates",
                    &[(
                        "candidates",
                        deltas
                            .iter()
                            .map(|(pid, delta)| format!("{pid}:{delta}"))
                            .collect::<Vec<_>>()
                            .join(","),
                    )],
                );
            }

            match deltas.as_slice() {
                [] => None,
                [(pid, _)] => Some(*pid),
                [(pid, top), runner_up, ..] => {
                    if *top >= runner_up.1.saturating_mul(2) {
                        Some(*pid)
                    } else {
                        None
                    }
                }
            }
        }

        fn recent_process(&self) -> Option<u32> {
            let candidates = recent_non_system_processes(self.self_pid, RECENT_PROCESS_WINDOW_MS);
            if candidates.len() == 1 {
                return Some(candidates[0]);
            }
            if let Some(logger) = &self.logger {
                logger.info(
                    "recent_process_candidates",
                    &[(
                        "pids",
                        candidates
                            .iter()
                            .map(|pid| pid.to_string())
                            .collect::<Vec<_>>()
                            .join(","),
                    )],
                );
            }
            None
        }
    }

    /// Enumerates processes and returns their write transfer counters.
    fn sample_writes(self_pid: u32) -> HashMap<u32, u64> {
        let mut writes = HashMap::new();
        let entries = match snapshot_entries() {
            Ok(entries) => entries,
            Err(_) => return writes,
        };

        for entry in entries {
            if entry.pid <= 4
                || entry.pid == self_pid
                || SYSTEM_IMAGE_NAMES.contains(&entry.name.to_ascii_lowercase().as_str())
            {
                continue;
            }

            // SAFETY: plain Win32 call; the handle is closed by the guard.
            let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, entry.pid) })
            else {
                continue;
            };
            let handle = OwnedHandle(handle);

            let mut counters = IO_COUNTERS::default();
            // SAFETY: valid out-parameter.
            if unsafe { GetProcessIoCounters(handle.0, &mut counters) }.is_ok() {
                writes.insert(entry.pid, counters.WriteTransferCount);
            }
        }

        writes
    }

    fn recent_non_system_processes(self_pid: u32, window_ms: u64) -> Vec<u32> {
        let Ok(entries) = snapshot_entries() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.pid <= 4 || entry.pid == self_pid {
                continue;
            }
            let Some((path, started_ms)) = describe_process(entry.pid) else {
                continue;
            };
            let lowered = path.to_string_lossy().to_ascii_lowercase();
            if lowered.is_empty() || lowered.contains("\\windows\\") {
                continue;
            }
            if let Some(started_ms) = started_ms {
                let age = now_ms().saturating_sub(started_ms);
                if age <= window_ms {
                    out.push(entry.pid);
                }
            }
        }
        out
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    struct SnapshotEntry {
        pid: u32,
        name: String,
    }

    fn snapshot_entries() -> Result<Vec<SnapshotEntry>, OsError> {
        // SAFETY: documented call without pointers.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| OsError::new("CreateToolhelp32Snapshot", err.to_string()))?;
        let snapshot = OwnedHandle(snapshot);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut entries = Vec::new();
        // SAFETY: `entry` is a live, correctly sized structure.
        if unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok() {
            loop {
                entries.push(SnapshotEntry {
                    pid: entry.th32ProcessID,
                    name: wide_to_string(&entry.szExeFile),
                });
                // SAFETY: same structure, called until it fails.
                if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(entries)
    }

    fn describe_process(pid: u32) -> Option<(PathBuf, Option<u64>)> {
        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let handle = OwnedHandle(handle);

        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: buffer and length are valid for the call.
        let path = unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        }
        .ok()
        .map(|()| PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize])))?;

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: four valid out-parameters.
        let started =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
                .ok()
                .map(|()| {
                    let ticks = (u64::from(creation.dwHighDateTime) << 32)
                        | u64::from(creation.dwLowDateTime);
                    ticks / 10_000
                });

        Some((path, started))
    }

    // ---------------------------------------------------------------- Restart Manager

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: [u32; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        app_name: [u16; 256],
        service_name: [u16; 64],
        application_type: u32,
        app_status: u32,
        restartable: i32,
        display_name: [u16; 256],
    }

    impl Default for RmProcessInfo {
        fn default() -> Self {
            Self {
                process: RmUniqueProcess {
                    dw_process_id: 0,
                    process_start_time: [0, 0],
                },
                app_name: [0; 256],
                service_name: [0; 64],
                application_type: 0,
                app_status: 0,
                restartable: 0,
                display_name: [0; 256],
            }
        }
    }

    #[link(name = "RstrtMgr")]
    extern "system" {
        fn RmStartSession(
            session_handle: *mut u32,
            session_flags: u32,
            session_key: *mut u16,
        ) -> u32;
        fn RmRegisterResources(
            session_handle: u32,
            n_files: u32,
            file_names: *const *const u16,
            n_applications: u32,
            applications: *const c_void,
            n_services: u32,
            service_names: *const *const u16,
        ) -> u32;
        fn RmGetList(
            session_handle: u32,
            proc_info_needed: *mut u32,
            proc_info: *mut u32,
            affected_apps: *mut RmProcessInfo,
            reboot_reasons: *mut u32,
        ) -> u32;
        fn RmEndSession(session_handle: u32) -> u32;
    }

    /// Asks Restart Manager which process currently holds `path` open.
    fn restart_manager_owner(path: &Path, self_pid: u32) -> Option<u32> {
        let mut session = 0u32;
        let mut key = [0u16; 33];

        // SAFETY: all pointers reference live stack storage.
        let status = unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) };
        if status != 0 {
            return None;
        }

        let owner = restart_manager_lookup(session, path, self_pid);

        // SAFETY: `session` came from RmStartSession.
        unsafe {
            let _ = RmEndSession(session);
        }
        owner
    }

    fn restart_manager_lookup(session: u32, path: &Path, self_pid: u32) -> Option<u32> {
        let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        wide.push(0);
        let files = [wide.as_ptr()];

        // SAFETY: one NUL-terminated path, no application or service arrays.
        let status = unsafe {
            RmRegisterResources(
                session,
                1,
                files.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return None;
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;

        // SAFETY: count is 0, so no array is dereferenced; `needed` receives the size.
        let status = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reasons,
            )
        };
        if status != ERROR_MORE_DATA.0 || needed == 0 {
            return None;
        }

        let mut apps = vec![RmProcessInfo::default(); needed as usize];
        count = needed;
        // SAFETY: the vector holds `count` writable entries.
        let status = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                apps.as_mut_ptr(),
                &mut reasons,
            )
        };
        if status != 0 {
            return None;
        }

        apps.iter()
            .take(count as usize)
            .map(|info| info.process.dw_process_id)
            .find(|pid| *pid != 0 && *pid != self_pid)
    }

    // ---------------------------------------------------------------- watching

    pub fn start_watching(
        watcher: &mut super::PlatformFsWatcher,
        directory: &Path,
    ) -> Result<(), OsError> {
        let sender = watcher
            .sender
            .clone()
            .ok_or_else(|| OsError::new("watch", "watcher already stopped"))?;
        let correlator = watcher.ensure_correlator();
        let logger = watcher.logger.clone();
        let stop = watcher.stop.clone();

        let mut wide: Vec<u16> = directory.to_string_lossy().encode_utf16().collect();
        wide.push(0);

        // SAFETY: NUL-terminated path, no security attributes, no template handle.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|err| OsError::new("CreateFileW", format!("{}: {err}", directory.display())))?;
        let handle = OwnedHandle(handle);

        let watch_dir = directory.to_path_buf();
        std::thread::Builder::new()
            .name("bw-canary-watch".to_string())
            .spawn(move || {
                let _handle = handle;
                let mut buffer = vec![0u8; WATCH_BUFFER_BYTES];
                let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_CREATION
                    | FILE_NOTIFY_CHANGE_ATTRIBUTES;

                if let Some(logger) = &logger {
                    logger.info(
                        "watch_started",
                        &[("directory", watch_dir.display().to_string())],
                    );
                }

                while !stop.load(Ordering::SeqCst) {
                    let mut bytes: u32 = 0;
                    // SAFETY: buffer is valid for its full length and the handle is a
                    // directory opened with FILE_LIST_DIRECTORY.
                    let result = unsafe {
                        ReadDirectoryChangesW(
                            _handle.0,
                            buffer.as_mut_ptr() as *mut c_void,
                            buffer.len() as u32,
                            true,
                            filter,
                            Some(&mut bytes),
                            None,
                            None,
                        )
                    };

                    if result.is_err() || bytes == 0 {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }

                    let events = parse_notifications(&buffer[..bytes as usize], &watch_dir);

                    for mut event in events {
                        if canary::is_canary_path(&event.path)
                            || event
                                .old_path
                                .as_deref()
                                .is_some_and(canary::is_canary_path)
                        {
                            let started = Instant::now();
                            let (pid, method) = correlator.attribute(&event.path);
                            event.pid = pid.map(ProcessId);
                            if let Some(logger) = &logger {
                                logger.info(
                                    "canary_event",
                                    &[
                                        ("path", event.path.display().to_string()),
                                        ("action", action_name(event.action).to_string()),
                                        (
                                            "pid",
                                            pid.map(|pid| pid.to_string())
                                                .unwrap_or_else(|| "-".to_string()),
                                        ),
                                        ("attribution", method.to_string()),
                                        ("correlate_ms", started.elapsed().as_millis().to_string()),
                                    ],
                                );
                            }
                        } else if let Some(logger) = &logger {
                            if logger.is_verbose() {
                                logger.info(
                                    "file_event",
                                    &[
                                        ("path", event.path.display().to_string()),
                                        ("action", action_name(event.action).to_string()),
                                    ],
                                );
                            }
                        }

                        if sender.send(event).is_err() {
                            return;
                        }
                    }
                }
            })
            .map_err(|err| OsError::new("spawn_watch_thread", err.to_string()))?;

        Ok(())
    }

    fn action_name(action: FileAction) -> &'static str {
        match action {
            FileAction::Created => "created",
            FileAction::Modified => "modified",
            FileAction::Renamed => "renamed",
            FileAction::Deleted => "deleted",
        }
    }

    /// Walks the `FILE_NOTIFY_INFORMATION` chain in one notification buffer.
    fn parse_notifications(buffer: &[u8], directory: &Path) -> Vec<FileEvent> {
        let mut events = Vec::new();
        let mut offset = 0usize;
        let mut pending_old_path: Option<PathBuf> = None;
        let at_ms = now_ms();

        while offset + size_of::<FILE_NOTIFY_INFORMATION>() <= buffer.len() {
            // SAFETY: the buffer comes from ReadDirectoryChangesW and is at least one
            // header long at this offset; the struct is read unaligned on purpose.
            let info: FILE_NOTIFY_INFORMATION = unsafe {
                std::ptr::read_unaligned(
                    buffer.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION
                )
            };

            let name_len = info.FileNameLength as usize / 2;
            let name_slice =
                unsafe { std::slice::from_raw_parts(info.FileName.as_ptr(), name_len) };
            let name = String::from_utf16_lossy(name_slice);
            let path = directory.join(&name);

            match info.Action {
                FILE_ACTION_ADDED => events.push(FileEvent {
                    path,
                    action: FileAction::Created,
                    at_ms,
                    pid: None,
                    old_path: None,
                }),
                FILE_ACTION_REMOVED => events.push(FileEvent {
                    path,
                    action: FileAction::Deleted,
                    at_ms,
                    pid: None,
                    old_path: None,
                }),
                FILE_ACTION_MODIFIED => events.push(FileEvent {
                    path,
                    action: FileAction::Modified,
                    at_ms,
                    pid: None,
                    old_path: None,
                }),
                FILE_ACTION_RENAMED_OLD_NAME => pending_old_path = Some(path),
                FILE_ACTION_RENAMED_NEW_NAME => {
                    events.push(FileEvent {
                        path,
                        action: FileAction::Renamed,
                        at_ms,
                        pid: None,
                        old_path: pending_old_path.take(),
                    });
                }
                _ => {}
            }

            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }

        events
    }

    fn wide_to_string(buffer: &[u16]) -> String {
        let end = buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }
}
