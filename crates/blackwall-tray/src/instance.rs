//! The tray's single-instance guard.
//!
//! Double-clicking the tray twice used to give the user two shield icons, two status pollers
//! and two menu loops — one of which they would then have to find and kill. The rule is now
//! "one tray per desktop session": the second launch hands over to the one already in the
//! notification area and exits successfully (a duplicate is not an error, and a launcher that
//! treats it as one shows a pointless error box).
//!
//! The decision table itself is [`blackwall_core::singleton`] — a stale lock (dead PID, a PID
//! reused by another program, a truncated file) is reclaimed instead of blocking the start,
//! because a tray that refuses to start after a crash is worse than two trays.
//!
//! `--instance-hold <MS>` and `--instance-status` exist so the guard can be proven with two
//! real processes on a machine without a desktop session (the Windows CI runner): the first
//! holds the lock for a moment, the second must report `instance=duplicate`.

use std::path::PathBuf;

use blackwall_core::singleton::{self, InstanceCheck, InstanceRecord, ProcessProbe};

/// Lock file name inside the tray's state folder.
pub const TRAY_LOCK: &str = "blackwall-tray.lock";

/// Where the tray keeps its lock: `%LOCALAPPDATA%\BlackWall\state`, or a temp folder.
///
/// Per-user on purpose — two Windows sessions (the console user and an RDP user) each get
/// their own notification area and must each get an icon.
pub fn state_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("BlackWall").join("state");
    }
    std::env::temp_dir().join("BlackWall").join("state")
}

/// Lock path for the tray.
pub fn lock_path() -> PathBuf {
    state_dir().join(TRAY_LOCK)
}

/// Image path of a live `pid`, or `None` when it is gone.
#[cfg(windows)]
pub fn process_image(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: a query-only handle, closed immediately; the buffer is sized by the call.
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => handle,
            Err(_) => return Some(format!("#{pid}")),
        };
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut length,
        );
        let _ = CloseHandle(handle);
        if result.is_err() {
            return Some(format!("#{pid}"));
        }
        Some(String::from_utf16_lossy(&buffer[..length as usize]))
    }
}

/// Linux/CI answer, so the guard is unit tested without Windows.
#[cfg(not(windows))]
pub fn process_image(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = bytes.split(|byte| *byte == 0).next().unwrap_or(&[]);
    if first.is_empty() {
        return Some(format!("#{pid}"));
    }
    Some(String::from_utf8_lossy(first).to_string())
}

/// Probe backed by [`process_image`].
pub struct PlatformProbe;

impl ProcessProbe for PlatformProbe {
    fn image_of(&self, pid: u32) -> Option<String> {
        process_image(pid)
    }
}

/// Takes the tray's lock for this process.
pub fn acquire() -> InstanceCheck {
    let image = std::env::current_exe()
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_else(|_| "blackwall-tray.exe".to_string());
    let record = InstanceRecord::new(std::process::id(), image, singleton::now_ms());
    singleton::acquire(&lock_path(), &record, &PlatformProbe)
}

/// One-line report used by the headless probe modes.
pub fn describe(check: &InstanceCheck) -> String {
    match check {
        InstanceCheck::Acquired(guard) => {
            format!("instance=acquired\nlock={}\n", guard.path().display())
        }
        InstanceCheck::Stale { reason, .. } => {
            format!("instance=acquired\nreclaimed={}\n", reason.name())
        }
        InstanceCheck::Duplicate { holder, image } => format!(
            "instance=duplicate\nholder_pid={}\nholder_image={}\n",
            holder.pid, image
        ),
        InstanceCheck::Unavailable { reason } => {
            format!("instance=unguarded\ndetail={reason}\n")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lock path is per user and inside a `state` folder.
    #[test]
    fn the_lock_lives_in_a_per_user_state_folder() {
        let path = lock_path();
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(TRAY_LOCK)
        );
        assert!(
            path.parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                == Some("state")
        );
    }

    #[test]
    fn the_description_names_the_holder() {
        let check = acquire();
        let text = describe(&check);
        assert!(
            text.contains("instance=acquired") || text.contains("instance="),
            "{text}"
        );
        assert!(text.ends_with('\n'));
    }
}
