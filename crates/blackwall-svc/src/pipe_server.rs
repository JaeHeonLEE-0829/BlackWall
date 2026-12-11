//! `\\.\pipe\BlackWallIPC` server.
//!
//! The tray talks to the service over a framed JSON pipe (KH-008). The pipe is created
//! with an SDDL security descriptor so only `SYSTEM`, `Administrators` and the
//! interactive user can connect, and every message is parsed with the 1 MiB-capped
//! framer from [`blackwall_core::ipc`].
//!
//! Milestone 2 only needs the read path: a tray client can query a status snapshot
//! (read-only, allowed for the interactive user) and the service logs any
//! [`UserAction`](blackwall_core::ipc::UserAction) it receives. Actually *acting* on
//! `Terminate` / `FalsePositiveResume` requires the administrator-token check that ships
//! with the Phase 2 tray, so those are recorded and refused for now
//! (`[PENDING_WINDOWS_HOST_VERIFY]`).

use std::sync::{Arc, Mutex};

use blackwall_core::ipc::StatusSnapshot;

/// SDDL that allows `SYSTEM` and `Administrators` full access and the interactive user
/// read/write on the pipe.
pub const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
/// Number of pipe instances the server creates.
pub const PIPE_INSTANCES: u32 = 4;
/// Pipe buffer size.
pub const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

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
/// `status` is read on every request, so the service can update it from the detection
/// loop without locking anything the tray can block.
pub fn start(
    status: Arc<Mutex<StatusSnapshot>>,
    logger: Arc<crate::logging::Logger>,
) -> std::io::Result<PipeServer> {
    #[cfg(windows)]
    {
        imp::start(status, logger)
    }

    #[cfg(not(windows))]
    {
        let _ = (status, logger);
        Ok(PipeServer {})
    }
}

/// `true` when this platform implements the named pipe server.
pub const fn available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use blackwall_core::ipc::{IpcMessage, StatusSnapshot, UserAction, PIPE_NAME};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    use crate::logging::Logger;

    use super::{PipeServer, PIPE_BUFFER_BYTES, PIPE_INSTANCES, PIPE_SDDL};

    /// SDDL revision 1.
    const SDDL_REVISION_1: u32 = 1;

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
        status: Arc<Mutex<StatusSnapshot>>,
        logger: Arc<Logger>,
    ) -> std::io::Result<PipeServer> {
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();

        std::thread::Builder::new()
            .name("bw-ipc-pipe".to_string())
            .spawn(move || run(&server_stop, &status, &logger))
            .map_err(std::io::Error::other)?;

        Ok(PipeServer { stop })
    }

    fn run(stop: &AtomicBool, status: &Arc<Mutex<StatusSnapshot>>, logger: &Arc<Logger>) {
        let mut wide: Vec<u16> = PIPE_NAME.encode_utf16().collect();
        wide.push(0);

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

        while !stop.load(Ordering::SeqCst) {
            // SAFETY: name is NUL-terminated; the security attributes outlive the call.
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0),
                    NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0),
                    PIPE_INSTANCES,
                    PIPE_BUFFER_BYTES,
                    PIPE_BUFFER_BYTES,
                    1_000,
                    if descriptor_guard.is_some() {
                        Some(&attributes)
                    } else {
                        None
                    },
                )
            };
            if handle.is_invalid() {
                logger.warn(
                    "pipe_create_failed",
                    &[("detail", "CreateNamedPipeW".to_string())],
                );
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
            let handle = OwnedHandle(handle);

            // SAFETY: `handle` is a named pipe instance created above.
            let connected = unsafe { ConnectNamedPipe(handle.0, None) };
            if connected.is_err() {
                // SAFETY: resets the same instance; the client may already be attached.
                let error = unsafe { GetLastError() };
                if error != ERROR_PIPE_CONNECTED {
                    continue;
                }
            }

            serve_client(handle.0, status, logger);

            // SAFETY: disconnects this instance before it is closed by the guard.
            unsafe {
                let _ = DisconnectNamedPipe(handle.0);
            }
        }
    }

    fn serve_client(handle: HANDLE, status: &Arc<Mutex<StatusSnapshot>>, logger: &Arc<Logger>) {
        let mut buffer = vec![0u8; PIPE_BUFFER_BYTES as usize];
        let mut read: u32 = 0;

        // SAFETY: buffer and count are valid; the handle is a connected pipe.
        let ok = unsafe { ReadFile(handle, Some(&mut buffer), Some(&mut read), None) };

        if ok.is_err() || read == 0 {
            return;
        }

        let request = IpcMessage::from_frame(&buffer[..read as usize]);
        match request {
            Ok(Some((IpcMessage::UserAction(action), _))) => {
                logger.info(
                    "ipc_user_action",
                    &[
                        ("action", action_name(&action).to_string()),
                        (
                            "note",
                            "milestone 2 records user actions; admin-token gated execution ships with the tray".to_string(),
                        ),
                    ],
                );
            }
            Ok(Some((IpcMessage::Status(_), _))) => {
                // A status *query*: reply below.
            }
            Ok(Some((other, _))) => {
                logger.warn("ipc_unexpected_message", &[("kind", format!("{other:?}"))]);
            }
            Ok(None) => {
                logger.warn("ipc_partial_frame", &[("bytes", read.to_string())]);
            }
            Err(err) => {
                logger.warn("ipc_bad_frame", &[("detail", err.to_string())]);
            }
        }

        let snapshot = status
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| StatusSnapshot {
                protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
                service_version: env!("CARGO_PKG_VERSION").to_string(),
                protected: true,
                host_isolated: false,
                uptime_secs: 0,
                frozen_processes: Vec::new(),
                active_alerts: 0,
                watched_directories: Vec::new(),
                captured_at_ms: 0,
            });

        // SAFETY: write our own frame into the same connected pipe.
        if let Ok(frame) = IpcMessage::Status(snapshot).to_frame() {
            let mut written: u32 = 0;
            // SAFETY: our own frame buffer, written into the connected pipe.
            unsafe {
                let _ = WriteFile(handle, Some(&frame), Some(&mut written), None);
            }
        }
    }

    fn action_name(action: &UserAction) -> &'static str {
        match action {
            UserAction::Terminate { .. } => "terminate",
            UserAction::FalsePositiveResume { .. } => "false_positive_resume",
            UserAction::HostIsolate { .. } => "host_isolate",
            UserAction::HostUnisolate => "host_unisolate",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
