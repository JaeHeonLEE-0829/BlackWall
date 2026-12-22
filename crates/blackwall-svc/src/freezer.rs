//! Process control: lineage-resolved tree discovery, `NtSuspendProcess` / `NtResumeProcess`.
//!
//! BlackWall's first invariant is that a critical score **never** calls
//! `TerminateProcess`. The process tree is suspended instead, which keeps the encryption
//! keys (and the chance of recovery) alive in RAM for the dumper:
//!
//! 1. `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` lists every process with its parent,
//! 2. every row is opened for its image path and `GetProcessTimes` creation time, which keys
//!    a [`LineageTable`] (`(pid, create_time_100ns)`) — Windows recycles PIDs, so a parent
//!    link is only valid when the parent was created no later than the child,
//! 3. the tree is resolved **upward first**: the detected PID's highest untrusted ancestor
//!    is the *Attack Root*; a never-suspend trust boundary (OS core/broker, BlackWall
//!    itself, Explorer, Defender, …) stops the walk and is never included,
//! 4. the tree below the Attack Root is walked breadth-first (depth ≤ 8). System LOLBins
//!    such as `cmd.exe`, `powershell.exe` or `curl.exe` **are** included — they are
//!    suspendable inside an attack tree (Phase 4, brief v4.4 Task 4-1),
//! 5. each process is opened with `PROCESS_SUSPEND_RESUME` and frozen through
//!    `ntdll!NtSuspendProcess`; the responder freezes the Attack Root first and runs a
//!    second snapshot sweep to catch children spawned while Pass 1 was running.
//!
//! `terminate` exists only because [`ProcessControl`] requires it: it is reachable from an
//! explicit user decision in the tray, never from the detection path.
//!
//! Safety rail: PIDs 0/4, the service itself, and images classified as a never-suspend
//! trust boundary ([`blackwall_core::lineage::TrustClass`]) are refused. A spoofed
//! `C:\Temp\windows\system32\evil.exe` is **not** a system image any more: the comparison
//! is against the real OS system root, not a substring.

use std::path::{Path, PathBuf};

use blackwall_core::lineage::{classify_image, TrustClass};
use blackwall_core::traits::{DumpReport, OsError, ProcessControl, ProcessId, ProcessInfo};

/// Maximum depth of the process tree walk (matches the responder).
pub const MAX_TREE_DEPTH: u8 = 8;

/// Platform process controller used by the service.
#[derive(Debug, Clone)]
pub struct PlatformProcessControl {
    /// Extra PIDs that must never be suspended.
    pub protected: Vec<u32>,
    /// Per-process dump cap in bytes.
    pub max_dump_bytes: u64,
    /// Real OS system root (`GetSystemWindowsDirectoryW` on Windows) used by the trust
    /// boundary classifier.
    pub system_root: PathBuf,
}

impl Default for PlatformProcessControl {
    fn default() -> Self {
        Self::new(0)
    }
}

impl PlatformProcessControl {
    /// Controller with the default 128 MiB dump cap.
    pub fn new(max_dump_bytes: u64) -> Self {
        Self {
            protected: Vec::new(),
            max_dump_bytes,
            system_root: platform_system_root(),
        }
    }

    /// Adds a PID to the never-suspend set.
    pub fn protect(&mut self, pid: u32) {
        if !self.protected.contains(&pid) {
            self.protected.push(pid);
        }
    }

    /// Replaces the OS system root (tests, or a host whose Windows directory moved).
    pub fn set_system_root(&mut self, root: impl Into<PathBuf>) {
        let root = root.into();
        if !root.as_os_str().is_empty() {
            self.system_root = root;
        }
    }

    /// Classifies an image against this controller's system root.
    pub fn classify(&self, image: &Path) -> TrustClass {
        classify_image(image, &self.system_root)
    }
}

impl ProcessControl for PlatformProcessControl {
    fn process_tree(&self, root: ProcessId, max_depth: u8) -> Result<Vec<ProcessInfo>, OsError> {
        #[cfg(windows)]
        {
            imp::process_tree(&self.protected, &self.system_root, root, max_depth)
        }

        #[cfg(not(windows))]
        {
            let _ = max_depth;
            Ok(vec![ProcessInfo::root(root.as_u32(), String::new(), 0)])
        }
    }

    fn suspend(&self, pid: ProcessId) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            imp::suspend(&self.protected, &self.system_root, pid)
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(OsError::new(
                "NtSuspendProcess",
                "process suspension requires Windows",
            ))
        }
    }

    fn resume(&self, pid: ProcessId) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            imp::resume(pid)
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(OsError::new(
                "NtResumeProcess",
                "process resumption requires Windows",
            ))
        }
    }

    fn terminate(&self, pid: ProcessId) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            imp::terminate(pid)
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(OsError::new("TerminateProcess", "requires Windows"))
        }
    }

    fn dump_private_readwrite(
        &self,
        pid: ProcessId,
        out_dir: &Path,
    ) -> Result<DumpReport, OsError> {
        // The cap was fitted to the volume at start-up; the dump is written days later, so the
        // room is measured again here (the incident folder may not exist yet: ask upwards).
        let free = out_dir
            .ancestors()
            .find(|dir| dir.is_dir())
            .and_then(crate::hygiene::free_space_bytes);
        let allowance = blackwall_core::retention::dump_allowance(
            self.max_dump_bytes,
            free,
            crate::hygiene::policy().disk_reserve_bytes,
        );
        if allowance.skip {
            return Err(OsError::new(
                "dump_skipped",
                allowance.note.unwrap_or("no room for a dump"),
            ));
        }
        crate::dumper::dump_private_readwrite(pid, out_dir, allowance.cap)
    }
}

/// `true` when this platform can actually suspend processes.
pub const fn available() -> bool {
    cfg!(windows)
}

/// The OS system root of this host (`GetSystemWindowsDirectoryW` on Windows).
pub fn platform_system_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = imp::system_windows_directory() {
            return root;
        }
    }
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// `true` when the image path is a never-suspend Windows image (legacy helper).
///
/// Phase 4 replaced the old substring test (`\windows\system32`) with the real-system-root
/// classifier. This function keeps the old call shape for tests and callers that only have a
/// path: it uses the conventional `C:\Windows` root and answers `true` for a trust boundary
/// or BlackWall's own images. `cmd.exe` under `System32` is a **suspendable LOLBin** and is
/// therefore `false` here — the service's `suspend` uses the host's real system root.
pub fn is_system_image(path: &Path) -> bool {
    classify_image(path, Path::new(r"C:\Windows")).is_never_suspend()
}

/// `true` when the PID is one the service must never touch.
pub fn is_protected_pid(protected: &[u32], pid: u32) -> bool {
    pid <= 4 || pid == std::process::id() || protected.contains(&pid)
}

/// Parent PID and creation time (100 ns ticks) of a live process, for lineage fed by ETW.
///
/// Returns `None` off Windows or when the process has already exited.
pub fn process_identity(pid: u32) -> Option<(u32, u64)> {
    #[cfg(windows)]
    {
        imp::process_identity(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

/// Image path of one live process (`QueryFullProcessImageNameW`).
///
/// `None` off Windows or when the process cannot be opened. The ETW canary-write log lines use
/// it so a diagnostic entry (above all `etw_canary_write_unconfirmed`) names the program and not
/// only a PID (issue #35).
pub fn process_image(pid: u32) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        imp::process_image(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::path::{Path, PathBuf};

    use blackwall_core::lineage::{classify_image, LineageTable};
    use blackwall_core::traits::{OsError, ProcessGroupId, ProcessId, ProcessInfo};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    use super::{is_protected_pid, MAX_TREE_DEPTH};

    #[link(name = "ntdll")]
    extern "system" {
        #[link_name = "NtSuspendProcess"]
        fn nt_suspend_process(process_handle: HANDLE) -> i32;
        #[link_name = "NtResumeProcess"]
        fn nt_resume_process(process_handle: HANDLE) -> i32;
    }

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

    /// One row of the Toolhelp snapshot, enriched with what opening the process told us.
    struct SnapshotRow {
        pid: u32,
        parent: u32,
        image: PathBuf,
        /// Process creation time, 100 ns ticks since 1601 (the lineage key).
        created_100ns: u64,
        /// Creation time in Unix epoch milliseconds (the `ProcessInfo` field).
        started_ms: u64,
    }

    /// Real OS Windows directory from `GetSystemWindowsDirectoryW`.
    pub fn system_windows_directory() -> Option<PathBuf> {
        let mut buffer = [0u16; 520];
        // SAFETY: a live buffer and its length; the call returns the number of WCHARs used.
        let length = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) } as usize;
        if length == 0 || length >= buffer.len() {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buffer[..length])))
    }

    pub fn process_tree(
        protected: &[u32],
        system_root: &Path,
        root: ProcessId,
        max_depth: u8,
    ) -> Result<Vec<ProcessInfo>, OsError> {
        let rows = snapshot_rows()?;
        let now = 0u64;
        let mut table = LineageTable::with_limits(system_root, 4_096, 0);
        for row in &rows {
            if row.pid == 0 {
                continue;
            }
            let image = (!row.image.as_os_str().is_empty()).then_some(row.image.as_path());
            table.note_process(row.pid, row.parent, row.created_100ns, image, now);
        }
        // Phase 4: protected PIDs (the service, and harness PIDs passed with --protect-pid)
        // are trust boundaries — the upward walk stops below them instead of freezing the
        // harness / shell that launched the attack simulator.
        for pid in protected {
            table.mark_boundary_pid(*pid);
        }

        let Some(root_key) = table.latest_key_for_pid(root.as_u32(), u64::MAX) else {
            return Err(OsError::new(
                "process_tree",
                format!("process {root} is gone"),
            ));
        };
        let attack = table.resolve_attack_root(root_key);
        let Some(attack_root) = attack.root else {
            return Err(OsError::new(
                "process_tree",
                format!(
                    "process {root} is a never-suspend trust boundary ({})",
                    attack
                        .boundary_class
                        .map(|class| class.name())
                        .unwrap_or("unknown")
                ),
            ));
        };

        let row_of = |key: blackwall_core::lineage::ProcessKey| -> Option<&SnapshotRow> {
            rows.iter()
                .find(|row| row.pid == key.pid && row.created_100ns == key.create_time_100ns)
        };

        let Some(root_row) = row_of(attack_root) else {
            return Err(OsError::new(
                "process_tree",
                format!("attack root {} has no snapshot row", attack_root.pid),
            ));
        };

        let mut tree: Vec<ProcessInfo> = Vec::new();
        let mut info = ProcessInfo::root(root_row.pid, root_row.image.clone(), root_row.started_ms);
        // The real parent (the trust boundary we stopped at, when there was one) is kept in
        // `ProcessInfo::parent` for the incident's `frozen_lineage[].ppid`; the tree order
        // still puts the Attack Root first, which is what the responder freezes first.
        info.parent = (root_row.parent != 0 && root_row.parent != root_row.pid)
            .then_some(ProcessId(root_row.parent));
        info.group = ProcessGroupId::for_pid(attack_root.pid);
        tree.push(info);

        let mut frontier: Vec<blackwall_core::lineage::ProcessKey> = vec![attack_root];
        let mut seen: Vec<blackwall_core::lineage::ProcessKey> = vec![attack_root];
        for depth in 0..max_depth.min(MAX_TREE_DEPTH) {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for current in frontier {
                for row in &rows {
                    if row.parent != current.pid || row.created_100ns < current.create_time_100ns {
                        continue;
                    }
                    let key = blackwall_core::lineage::ProcessKey::new(row.pid, row.created_100ns);
                    if seen.contains(&key) || protected.contains(&row.pid) {
                        continue;
                    }
                    if table.resolve_parent(key) != Some(current) {
                        continue; // PID reuse: the recorded parent is another instance
                    }
                    let class = classify_image(&row.image, system_root);
                    if class.is_never_suspend() {
                        continue; // trust boundary children are never part of the tree
                    }
                    seen.push(key);
                    next.push(key);
                    let mut child = ProcessInfo::root(row.pid, row.image.clone(), row.started_ms);
                    child.parent = Some(ProcessId(row.parent));
                    child.group = ProcessGroupId::for_pid(attack_root.pid);
                    tree.push(child);
                }
            }
            let _ = depth;
            frontier = next;
        }

        Ok(tree)
    }

    fn snapshot_rows() -> Result<Vec<SnapshotRow>, OsError> {
        let entries = snapshot_entries()?;
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            let (image, started_ms, created_100ns) =
                query_process(entry.pid).unwrap_or_else(|| (PathBuf::new(), 0, 0));
            rows.push(SnapshotRow {
                pid: entry.pid,
                parent: entry.parent,
                image,
                created_100ns,
                started_ms,
            });
        }
        Ok(rows)
    }

    struct SnapshotEntry {
        pid: u32,
        parent: u32,
    }

    fn snapshot_entries() -> Result<Vec<SnapshotEntry>, OsError> {
        // SAFETY: documented call, no pointers.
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
                    parent: entry.th32ParentProcessID,
                });
                // SAFETY: same structure, called repeatedly until it fails.
                if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        Ok(entries)
    }

    /// Image path, start time (epoch ms) and creation time (100 ns ticks) of one PID.
    fn query_process(pid: u32) -> Option<(PathBuf, u64, u64)> {
        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let handle = OwnedHandle(handle);

        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: buffer and length are valid for the duration of the call.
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
        let created =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
                .ok()
                .map(|()| filetime_to_ticks(&creation))
                .unwrap_or(0);

        Some((path, created / 10_000, created))
    }

    fn filetime_to_ticks(time: &FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    /// Parent PID (Toolhelp) and creation time (100 ns ticks) for one live process.
    pub fn process_identity(pid: u32) -> Option<(u32, u64)> {
        let entries = snapshot_entries().ok()?;
        let parent = entries
            .iter()
            .filter(|entry| entry.pid == pid)
            .map(|entry| entry.parent)
            .next()?;
        let created = query_process(pid)?.2;
        Some((parent, created))
    }

    /// Image path of one live process (for diagnostic log lines).
    pub fn process_image(pid: u32) -> Option<PathBuf> {
        query_process(pid).map(|(path, _, _)| path)
    }

    pub fn suspend(protected: &[u32], system_root: &Path, pid: ProcessId) -> Result<(), OsError> {
        if is_protected_pid(protected, pid.as_u32()) {
            return Err(OsError::new(
                "NtSuspendProcess",
                format!("{pid} is on the never-suspend list"),
            ));
        }

        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe {
            OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid.as_u32(),
            )
        }
        .map_err(|err| OsError::new("OpenProcess", format!("{pid}: {err}")))?;
        let handle = OwnedHandle(handle);

        if let Some((image, _, _)) = query_process(pid.as_u32()) {
            let class = classify_image(&image, system_root);
            if class.is_never_suspend() {
                return Err(OsError::new(
                    "NtSuspendProcess",
                    format!(
                        "{pid} is a Windows trust boundary ({}, {})",
                        class.name(),
                        image.display()
                    ),
                ));
            }
        }

        // SAFETY: the handle grants PROCESS_SUSPEND_RESUME.
        let status = unsafe { nt_suspend_process(handle.0) };
        if status < 0 {
            return Err(OsError::new(
                "NtSuspendProcess",
                format!("{pid}: NTSTATUS {status:#x}"),
            ));
        }
        Ok(())
    }

    pub fn resume(pid: ProcessId) -> Result<(), OsError> {
        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe {
            OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid.as_u32(),
            )
        }
        .map_err(|err| OsError::new("OpenProcess", format!("{pid}: {err}")))?;
        let handle = OwnedHandle(handle);

        // SAFETY: the handle grants PROCESS_SUSPEND_RESUME.
        let status = unsafe { nt_resume_process(handle.0) };
        if status < 0 {
            return Err(OsError::new(
                "NtResumeProcess",
                format!("{pid}: NTSTATUS {status:#x}"),
            ));
        }
        Ok(())
    }

    /// Only reachable from an explicit user decision, never from detection.
    pub fn terminate(pid: ProcessId) -> Result<(), OsError> {
        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid.as_u32()) }
            .map_err(|err| OsError::new("OpenProcess", format!("{pid}: {err}")))?;
        let handle = OwnedHandle(handle);

        // SAFETY: the handle grants PROCESS_TERMINATE.
        unsafe { TerminateProcess(handle.0, 1) }
            .map_err(|err| OsError::new("TerminateProcess", format!("{pid}: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_pids_cover_idle_system_and_self() {
        assert!(is_protected_pid(&[], 0));
        assert!(is_protected_pid(&[], 4));
        assert!(is_protected_pid(&[], std::process::id()));
        assert!(!is_protected_pid(&[], 4321));
        assert!(is_protected_pid(&[4321], 4321));
    }

    #[test]
    fn system_images_are_recognized() {
        assert!(is_system_image(Path::new(
            r"C:\Windows\System32\svchost.exe"
        )));
        assert!(is_system_image(Path::new(r"C:\Windows\WinSxS\a\b.exe")));
        assert!(!is_system_image(Path::new(
            r"C:\BlackWallSandbox_CI\blackwall-sim.exe"
        )));
    }

    #[test]
    fn child_lolbins_are_suspendable_but_core_system_images_and_spoofs_are_not() {
        let root = Path::new(r"C:\Windows");
        for name in ["cmd.exe", "powershell.exe", "curl.exe", "robocopy.exe"] {
            let path = PathBuf::from(format!(r"C:\Windows\System32\{name}"));
            assert_eq!(
                classify_image(&path, root),
                TrustClass::SuspendableLolbin,
                "{name}"
            );
            assert!(!is_system_image(&path), "{name}");
        }
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\System32\lsass.exe"), root),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Temp\windows\system32\evil.exe"), root),
            TrustClass::Untrusted
        );
        assert!(is_system_image(Path::new(r"C:\Windows\explorer.exe")));
        // BlackWall's own names count only in a folder BlackWall runs from.
        blackwall_core::lineage::register_own_image_dir(Path::new(r"C:\Program Files\BlackWall"));
        assert!(is_system_image(Path::new(
            r"C:\Program Files\BlackWall\blackwall-svc.exe"
        )));
        assert!(!is_system_image(Path::new(r"C:\x\blackwall-wd-1.exe")));
    }

    #[test]
    fn the_system_root_is_configurable_on_the_controller() {
        let mut control = PlatformProcessControl::new(1024);
        control.set_system_root(r"D:\WinNT");
        assert_eq!(
            control.classify(Path::new(r"D:\WinNT\System32\lsass.exe")),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            control.classify(Path::new(r"C:\Windows\System32\lsass.exe")),
            TrustClass::Untrusted
        );
        assert_eq!(
            control.classify(Path::new(r"D:\WinNT\System32\cmd.exe")),
            TrustClass::SuspendableLolbin
        );
    }

    #[test]
    fn process_tree_lists_at_least_the_root() {
        let control = PlatformProcessControl::new(1024);
        let me = std::process::id();
        let tree = control
            .process_tree(ProcessId(me), MAX_TREE_DEPTH)
            .expect("tree");
        assert!(!tree.is_empty());
        // Phase 4 (Task 4-1): the tree is rooted at the Attack Root, which can be an ancestor
        // of the requesting process (the test runner's parent), so index 0 is not necessarily
        // `me`. The requesting process itself is still part of the tree.
        assert!(
            tree.iter().any(|info| info.pid.as_u32() == me),
            "the tree must contain pid {me}: {:?}",
            tree.iter()
                .map(|info| info.pid.as_u32())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn suspend_is_refused_on_the_unsupported_platform() {
        if available() {
            return;
        }
        let control = PlatformProcessControl::new(1024);
        let err = control.suspend(ProcessId(4242)).expect_err("must fail");
        assert_eq!(err.operation, "NtSuspendProcess");
    }

    #[test]
    fn dump_cap_is_carried_by_the_control() {
        let control = PlatformProcessControl::new(4096);
        assert_eq!(control.max_dump_bytes, 4096);
    }
}
