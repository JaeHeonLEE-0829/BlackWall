//! Starts the tray on the interactive user's desktop from the Session 0 service.
//!
//! A silent MSI upgrade closes the tray, and until the next logon nothing starts it again:
//! the `Run` key fires at logon only, and the installer runs as SYSTEM with no desktop. The
//! new service therefore starts the installed tray itself, with the console session user's
//! own token (so the tray is exactly as unprivileged as the one the `Run` key starts).

use std::path::Path;

/// Starts `tray` in the active console session and returns its PID.
#[cfg(not(windows))]
pub fn launch_in_active_session(_tray: &Path) -> Result<u32, String> {
    Err("windows_only".to_string())
}

/// Starts `tray` in the active console session and returns its PID.
///
/// Needs `SeTcbPrivilege` (LocalSystem): from an administrator's shell the token query is
/// refused, which is reported, not worked around.
// shortcut: only the physical console session is served; a tray for a Remote Desktop
// session waits for that user's next logon. Enumerate WTS sessions if that matters.
#[cfg(windows)]
pub fn launch_in_active_session(tray: &Path) -> Result<u32, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn WTSGetActiveConsoleSessionId() -> u32;
    }
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session: u32, token: *mut HANDLE) -> i32;
    }
    #[link(name = "userenv")]
    extern "system" {
        fn CreateEnvironmentBlock(block: *mut *mut c_void, token: HANDLE, inherit: i32) -> i32;
        fn DestroyEnvironmentBlock(block: *mut c_void) -> i32;
    }

    if !tray.is_file() {
        return Err(format!("{} is not there", tray.display()));
    }
    let mut command: Vec<u16> = std::iter::once(u16::from(b'"'))
        .chain(tray.as_os_str().encode_wide())
        .chain([u16::from(b'"'), 0])
        .collect();
    let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();

    // SAFETY: every pointer names a live local buffer that outlives the call it is passed to,
    // and every handle and the environment block are released on each path below.
    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == u32::MAX {
            return Err("no interactive session".to_string());
        }
        let mut token = HANDLE::default();
        if WTSQueryUserToken(session, &mut token) == 0 {
            return Err(format!(
                "WTSQueryUserToken(session {session}): {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut environment: *mut c_void = std::ptr::null_mut();
        // Without the user's own block the tray would inherit SYSTEM's %USERPROFILE%.
        if CreateEnvironmentBlock(&mut environment, token, 0) == 0 {
            environment = std::ptr::null_mut();
        }

        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            token,
            PCWSTR::null(),
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            (!environment.is_null()).then_some(environment as *const c_void),
            PCWSTR::null(),
            &startup,
            &mut process,
        );

        if !environment.is_null() {
            DestroyEnvironmentBlock(environment);
        }
        let _ = CloseHandle(token);
        match created {
            Ok(()) => {
                let _ = CloseHandle(process.hThread);
                let _ = CloseHandle(process.hProcess);
                Ok(process.dwProcessId)
            }
            Err(error) => Err(format!("CreateProcessAsUserW: {error}")),
        }
    }
}
