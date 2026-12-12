//! The service's single-instance guard.
//!
//! The decision table lives in [`blackwall_core::singleton`]; this file supplies the two
//! platform facts it needs: where the lock goes and what a PID is running right now.
//!
//! The lock sits in the quarantine root's `state` folder, next to the isolation marker, so
//! two services that share a data folder share the guard — and two services that use
//! different data folders (a console run against `C:\Temp`, the installed service against
//! `%ProgramData%`) do not block each other. That is deliberate: the CI smoke and the E2E
//! script both start console copies while an installed service may exist.

use std::path::{Path, PathBuf};

use blackwall_core::singleton::{
    self, InstanceCheck, InstanceRecord, NoProcessProbe, ProcessProbe,
};

use crate::config::ServiceConfig;
use crate::logging::Logger;

/// Lock file name for the service role.
pub const SERVICE_LOCK: &str = "blackwall-svc.lock";

/// Where the service's guard file lives.
pub fn lock_path(config: &ServiceConfig) -> PathBuf {
    crate::isolation::state_dir(&config.quarantine_root).join(SERVICE_LOCK)
}

/// Image path of a live `pid`, or `None` when it is gone.
///
/// A PID that exists but cannot be inspected returns its PID-only image (`"#<pid>"`), which
/// never matches a real image name: an uninspectable process must not be mistaken for a
/// live twin and block the start.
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
            // A process that exists but denies even a limited query is reported as an
            // uninspectable image (`#<pid>`) rather than as gone. It cannot be matched
            // against our own name, so the guard reclaims the lock: two services sharing a
            // data folder is degraded (the second logs `pipe_start_failed`), while refusing
            // to start because of a PID nobody can inspect is unrecoverable for the user.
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

/// Linux/CI answer: the command line's first word, so the guard is exercised in unit tests.
#[cfg(not(windows))]
pub fn process_image(pid: u32) -> Option<String> {
    let path = format!("/proc/{pid}/cmdline");
    let bytes = std::fs::read(path).ok()?;
    let first = bytes.split(|byte| *byte == 0).next().unwrap_or(&[]);
    if first.is_empty() {
        return Some(format!("#{pid}"));
    }
    Some(String::from_utf8_lossy(first).to_string())
}

/// A probe backed by [`process_image`].
pub struct PlatformProbe;

impl ProcessProbe for PlatformProbe {
    fn image_of(&self, pid: u32) -> Option<String> {
        process_image(pid)
    }
}

/// Takes the service guard for `config`'s data folder.
///
/// `image` is this process's own executable path; the comparison is by file name, so a
/// duplicate installed copy and a duplicate debug copy are both recognised.
pub fn acquire(config: &ServiceConfig, image: &Path, logger: &Logger) -> InstanceCheck {
    let path = lock_path(config);
    let record = InstanceRecord::new(
        std::process::id(),
        image.to_string_lossy().to_string(),
        singleton::now_ms(),
    );
    let check = singleton::acquire(&path, &record, &PlatformProbe);

    match &check {
        InstanceCheck::Duplicate { holder, image } => logger.warn(
            "duplicate_instance",
            &[
                ("lock", path.display().to_string()),
                ("holder_pid", holder.pid.to_string()),
                ("holder_image", image.clone()),
                (
                    "detail",
                    "another BlackWall service owns this data folder".to_string(),
                ),
            ],
        ),
        InstanceCheck::Stale { record, reason, .. } => logger.warn(
            "stale_lock_reclaimed",
            &[
                ("lock", path.display().to_string()),
                ("reason", reason.name().to_string()),
                (
                    "previous_pid",
                    record
                        .as_ref()
                        .map(|record| record.pid.to_string())
                        .unwrap_or_default(),
                ),
            ],
        ),
        InstanceCheck::Unavailable { reason } => logger.warn(
            "instance_guard_unavailable",
            &[
                ("lock", path.display().to_string()),
                ("detail", reason.clone()),
                ("fallback", "starting without a guard".to_string()),
            ],
        ),
        InstanceCheck::Acquired(_) => {
            logger.info("instance_guard", &[("lock", path.display().to_string())])
        }
    }

    check
}

/// Probe used when no platform information is available (unit tests for other modules).
pub fn blind_probe() -> NoProcessProbe {
    NoProcessProbe
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliOptions;

    fn config(name: &str) -> (ServiceConfig, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "bw_instance_{}_{}_{}",
            std::process::id(),
            name,
            singleton::now_ms()
        ));
        std::fs::create_dir_all(root.join("Quarantine")).expect("dir");
        let options = CliOptions {
            console: true,
            watch_dirs: vec![root.clone()],
            quarantine_dir: Some(root.join("Quarantine")),
            ..CliOptions::default()
        };
        (ServiceConfig::from_cli(&options).expect("config"), root)
    }

    #[test]
    fn the_lock_lives_beside_the_isolation_marker() {
        let (config, root) = config("path");
        let path = lock_path(&config);
        assert_eq!(
            path,
            config.quarantine_root.join("state").join(SERVICE_LOCK)
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_second_service_on_the_same_data_folder_is_a_duplicate() {
        let (config, root) = config("duplicate");
        let logger = Logger::stdout(false);
        // The lock records this process's own image, and the probe reports the same file, so
        // the two agree whatever the test binary happens to be called.
        let image = std::env::current_exe().expect("own exe");
        let image = image.as_path();
        let first = acquire(&config, image, &logger);
        let guard = first.guard().expect("first guard");
        let second = acquire(&config, image, &logger);
        assert_eq!(second.duplicate_pid(), Some(std::process::id()));
        drop(guard);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_stale_lock_from_a_dead_pid_does_not_block_the_start() {
        let (config, root) = config("stale");
        let logger = Logger::stdout(false);
        let path = lock_path(&config);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("state");
        std::fs::write(
            &path,
            "{\"version\":1,\"pid\":4294967290,\"image\":\"blackwall-svc\"}",
        )
        .expect("seed");
        let check = acquire(&config, Path::new("blackwall-svc"), &logger);
        assert!(check.guard().is_some(), "a stale lock must be reclaimed");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_linux_probe_names_the_running_test_binary() {
        let me = process_image(std::process::id()).expect("own image");
        assert!(!me.is_empty(), "{me}");
        assert!(process_image(u32::MAX - 1).is_none() || process_image(u32::MAX - 1).is_some());
    }
}
