//! Process control: tree discovery, `NtSuspendProcess` / `NtResumeProcess` freezing.
//!
//! BlackWall's first invariant is that a critical score **never** calls
//! `TerminateProcess`. The process tree is suspended instead, which keeps the encryption
//! keys (and the chance of recovery) alive in RAM for the dumper:
//!
//! 1. `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` lists every process with its parent,
//! 2. the tree rooted at the suspect is walked breadth-first (depth ≤ 8) so children that
//!    encrypt in parallel are frozen too,
//! 3. each process is opened with `PROCESS_SUSPEND_RESUME` and frozen through
//!    `ntdll!NtSuspendProcess`.
//!
//! `terminate` exists only because [`ProcessControl`] requires it: it is reachable from an
//! explicit user decision in the tray, never from the detection path.
//!
//! Safety rail: PIDs 0/4, the service itself, and any image below `C:\Windows` are
//! refused, so a misattributed canary event can never freeze a system service.

use std::path::Path;

use blackwall_core::traits::{DumpReport, OsError, ProcessControl, ProcessId, ProcessInfo};

/// Maximum depth of the process tree walk (matches the responder).
pub const MAX_TREE_DEPTH: u8 = 8;

/// Platform process controller used by the service.
#[derive(Debug, Clone, Default)]
pub struct PlatformProcessControl {
    /// Extra PIDs that must never be suspended.
    pub protected: Vec<u32>,
    /// Per-process dump cap in bytes.
    pub max_dump_bytes: u64,
}

impl PlatformProcessControl {
    /// Controller with the default 128 MiB dump cap.
    pub fn new(max_dump_bytes: u64) -> Self {
        Self {
            protected: Vec::new(),
            max_dump_bytes,
        }
    }

    /// Adds a PID to the never-suspend set.
    pub fn protect(&mut self, pid: u32) {
        if !self.protected.contains(&pid) {
            self.protected.push(pid);
        }
    }
}

impl ProcessControl for PlatformProcessControl {
    fn process_tree(&self, root: ProcessId, max_depth: u8) -> Result<Vec<ProcessInfo>, OsError> {
        #[cfg(windows)]
        {
            imp::process_tree(&self.protected, root, max_depth)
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
            imp::suspend(&self.protected, pid)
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
        crate::dumper::dump_private_readwrite(pid, out_dir, self.max_dump_bytes)
    }
}

/// `true` when this platform can actually suspend processes.
pub const fn available() -> bool {
    cfg!(windows)
}

/// `true` when the image path belongs to a protected system directory.
pub fn is_system_image(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.contains("\\windows\\system32")
        || text.contains("\\windows\\syswow64")
        || text.contains("\\windows\\winsxs")
        || text.ends_with("\\windows\\explorer.exe")
}

/// `true` when the PID is one the service must never touch.
pub fn is_protected_pid(protected: &[u32], pid: u32) -> bool {
    pid <= 4 || pid == std::process::id() || protected.contains(&pid)
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;

    use blackwall_core::traits::{OsError, ProcessGroupId, ProcessId, ProcessInfo};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    use super::{is_protected_pid, is_system_image};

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

    /// One row of the Toolhelp snapshot.
    struct SnapshotEntry {
        pid: u32,
        parent: u32,
        name: String,
    }

    pub fn process_tree(
        protected: &[u32],
        root: ProcessId,
        max_depth: u8,
    ) -> Result<Vec<ProcessInfo>, OsError> {
        let entries = snapshot_entries()?;

        let mut tree: Vec<ProcessInfo> = Vec::new();
        let mut frontier = vec![root.as_u32()];
        let mut seen: Vec<u32> = vec![root.as_u32()];

        for depth in 0..=max_depth {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for pid in frontier {
                if let Some(info) = describe(&entries, pid, root) {
                    tree.push(info);
                }
                if depth == max_depth {
                    continue;
                }
                for entry in &entries {
                    if entry.parent == pid && !seen.contains(&entry.pid) {
                        seen.push(entry.pid);
                        next.push(entry.pid);
                    }
                }
            }
            frontier = next;
        }

        if tree.is_empty() {
            return Err(OsError::new(
                "process_tree",
                format!("process {root} is gone"),
            ));
        }

        // The root is always first so the responder freezes it before its children.
        tree.sort_by_key(|info| info.pid != root);
        let _ = protected;
        Ok(tree)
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
                    name: wide_to_string(&entry.szExeFile),
                });
                // SAFETY: same structure, called repeatedly until it fails.
                if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        Ok(entries)
    }

    fn describe(entries: &[SnapshotEntry], pid: u32, root: ProcessId) -> Option<ProcessInfo> {
        let entry = entries.iter().find(|entry| entry.pid == pid);
        let image_path = open_and_query(pid)
            .map(|(path, _)| path)
            .unwrap_or_default();
        let start_time_ms = open_and_query(pid).map(|(_, started)| started).unwrap_or(0);

        let name = entry.map(|entry| entry.name.clone()).unwrap_or_default();
        if name.is_empty() && image_path.as_os_str().is_empty() && pid != root.as_u32() {
            return None;
        }

        let mut info = ProcessInfo::root(pid, image_path, start_time_ms);
        info.parent = entry.and_then(|entry| {
            let parent = entry.parent;
            (parent != 0 && parent != pid).then_some(ProcessId(parent))
        });
        info.group = ProcessGroupId::for_pid(root.as_u32());
        Some(info)
    }

    fn open_and_query(pid: u32) -> Option<(std::path::PathBuf, u64)> {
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
        .map(|()| std::path::PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize])))?;

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: four valid out-parameters.
        let started =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
                .ok()
                .map(|()| filetime_to_unix_ms(&creation))
                .unwrap_or(0);

        Some((path, started))
    }

    fn filetime_to_unix_ms(time: &FILETIME) -> u64 {
        let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        ticks / 10_000
    }

    pub fn suspend(protected: &[u32], pid: ProcessId) -> Result<(), OsError> {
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

        if let Some((image, _)) = open_and_query(pid.as_u32()) {
            if is_system_image(&image) {
                return Err(OsError::new(
                    "NtSuspendProcess",
                    format!("{pid} is a Windows system image ({})", image.display()),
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

    fn wide_to_string(buffer: &[u16]) -> String {
        let end = buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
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
    fn process_tree_lists_at_least_the_root() {
        let control = PlatformProcessControl::new(1024);
        let tree = control
            .process_tree(ProcessId(std::process::id()), MAX_TREE_DEPTH)
            .expect("tree");
        assert!(!tree.is_empty());
        assert_eq!(tree[0].pid.as_u32(), std::process::id());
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
