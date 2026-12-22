//! Authorization for IPC requests (TDD 3.4.A, PICKLE_BRIEF 4.3).
//!
//! Reading a status snapshot is something any interactive user may do. Every
//! [`UserAction`] — resuming a frozen process, whitelisting a binary, terminating a
//! process, toggling host-wide isolation — changes the machine's defence state, so the
//! service accepts it only from a client whose token is *elevated* (UAC administrator).
//!
//! The rule lives here, behind a plain enum, so it is verified on Linux. The Windows pipe
//! server only has to answer one question — "is the token this connection carries
//! elevated?" — through [`privilege`]. A failed or inconclusive check is
//! [`ClientPrivilege::Unknown`], which is treated like a standard user: never fail open.

use blackwall_core::ipc::UserAction;

/// How much the connected client is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPrivilege {
    /// Regular interactive user (`TokenElevation.Type == TokenElevationTypeDefault` and
    /// not elevated, or an unelevated split token).
    StandardUser,
    /// Elevated administrator token.
    Elevated,
    /// The check could not be performed (impersonation refused, token query failed, ...).
    Unknown,
}

impl ClientPrivilege {
    /// `true` when control actions are allowed.
    pub const fn may_control(self) -> bool {
        matches!(self, ClientPrivilege::Elevated)
    }

    /// Short name used in logs and in the [`ActionResult`](blackwall_core::ipc::ActionResult)
    /// detail string.
    pub const fn name(self) -> &'static str {
        match self {
            ClientPrivilege::StandardUser => "standard_user",
            ClientPrivilege::Elevated => "elevated",
            ClientPrivilege::Unknown => "unknown",
        }
    }
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    /// The action is well-formed but the client is not elevated.
    ElevationRequired,
}

impl Denial {
    /// Stable detail string returned to the client.
    pub const fn detail(self) -> &'static str {
        match self {
            Denial::ElevationRequired => "elevation_required",
        }
    }
}

/// Returns `Ok(())` when `action` may run for a client with `privilege`.
///
/// Only [`ClientPrivilege::Elevated`] passes: `StandardUser` and `Unknown` are refused so
/// a broken token query can never hand control of the defence to an unelevated process.
pub fn authorize(action: &UserAction, privilege: ClientPrivilege) -> Result<(), Denial> {
    if privilege.may_control() {
        return Ok(());
    }
    let _ = action;
    Err(Denial::ElevationRequired)
}

/// Asks the OS whether the token this pipe connection carries is elevated.
///
/// Call it after a request was read from `pipe`: the answer comes from impersonating the
/// connection, which Windows refuses on a pipe nothing was read from.
#[cfg(windows)]
pub fn privilege(pipe: windows::Win32::Foundation::HANDLE) -> ClientPrivilege {
    imp::privilege(pipe)
}

/// Asks the OS whether the connected client runs with an elevated token.
#[cfg(not(windows))]
pub fn privilege(_pipe: ()) -> ClientPrivilege {
    ClientPrivilege::Unknown
}

/// Asks the OS which process is on the other end of `pipe` (hardening wave 16).
///
/// The id is only used to *recognise a repeat offender* — a client whose connections keep
/// being dropped for silence — so an unreadable or absent id is `None`, which simply means
/// "no penalty" (the connect-time budgets still apply).
#[cfg(windows)]
pub fn client_pid(pipe: windows::Win32::Foundation::HANDLE) -> Option<u32> {
    imp::client_pid(pipe)
}

/// The client process id is unknown off Windows (there is no pipe there).
#[cfg(not(windows))]
pub fn client_pid(_pipe: ()) -> Option<u32> {
    None
}

/// `true` when **this** process holds an elevated token.
///
/// The doctor uses it as the precondition for the ETW `Kernel-Process` session and for
/// touching `%ProgramData%\BlackWall` ACLs. On other platforms it is always `false`, and
/// the doctor reports the check as not evaluated rather than pretending it passed.
#[cfg(windows)]
pub fn process_is_elevated() -> bool {
    imp::process_is_elevated()
}

/// `true` when **this** process holds an elevated token (never, off Windows).
#[cfg(not(windows))]
pub fn process_is_elevated() -> bool {
    false
}

#[cfg(windows)]
mod imp {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, RevertToSelf, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
    use windows::Win32::System::Threading::{GetCurrentThread, OpenProcessToken, OpenThreadToken};

    use super::ClientPrivilege;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: the handle is owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// The process id on the other end of `pipe`, when the OS will say.
    pub fn client_pid(pipe: HANDLE) -> Option<u32> {
        let mut client_pid: u32 = 0;
        // SAFETY: `pipe` is a connected server instance and `client_pid` is a valid
        // out-parameter.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }.is_err() || client_pid == 0
        {
            return None;
        }
        Some(client_pid)
    }

    /// `true` when the token carried by the connection behind `pipe` is elevated.
    ///
    /// The token comes from the connection itself, never from the client's process id: the
    /// id names whoever opened the pipe, and once that process exits Windows can hand the id
    /// to an elevated process while a child still writes through an inherited handle.
    pub fn privilege(pipe: HANDLE) -> ClientPrivilege {
        // SAFETY: `pipe` is the server end of a connected instance.
        if unsafe { ImpersonateNamedPipeClient(pipe) }.is_err() {
            return ClientPrivilege::Unknown;
        }

        let mut token = HANDLE::default();
        // SAFETY: pseudo handle of this thread, `token` is a valid out-parameter. `true`
        // (OpenAsSelf) makes the service's own identity pass the access check, so a token
        // the client only lets us identify can still be queried.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
        // SAFETY: plain Win32 call that ends the impersonation started above.
        if unsafe { RevertToSelf() }.is_err() {
            // Win32 guidance: a thread still wearing the client's identity must not serve
            // anything else, so the process stops here.
            std::process::abort();
        }
        if opened.is_err() {
            return ClientPrivilege::Unknown;
        }
        let token = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned: u32 = 0;
        let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: the buffer and its declared size match `TOKEN_ELEVATION`.
        let status = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                size,
                &mut returned,
            )
        };
        if status.is_err() {
            return ClientPrivilege::Unknown;
        }

        if elevation.TokenIsElevated != 0 {
            ClientPrivilege::Elevated
        } else {
            ClientPrivilege::StandardUser
        }
    }

    /// `true` when the current process token is elevated.
    pub fn process_is_elevated() -> bool {
        use windows::Win32::System::Threading::GetCurrentProcess;

        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess` returns a pseudo handle and `token` is a valid
        // out-parameter.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let token = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned: u32 = 0;
        let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: the buffer and its declared size match `TOKEN_ELEVATION`.
        let status = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                size,
                &mut returned,
            )
        };
        status.is_ok() && elevation.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_action() -> Vec<UserAction> {
        vec![
            UserAction::Terminate {
                pid: 4242,
                group_id: None,
            },
            UserAction::FalsePositiveResume {
                pid: 4242,
                add_to_whitelist: true,
                note: None,
            },
            UserAction::HostIsolate { reason: None },
            UserAction::HostUnisolate,
        ]
    }

    #[test]
    fn only_an_elevated_client_may_control() {
        for action in every_action() {
            assert_eq!(
                authorize(&action, ClientPrivilege::Elevated),
                Ok(()),
                "{} must be allowed for an elevated client",
                action.name()
            );
            assert_eq!(
                authorize(&action, ClientPrivilege::StandardUser),
                Err(Denial::ElevationRequired),
                "{} must be refused for a standard user",
                action.name()
            );
            assert_eq!(
                authorize(&action, ClientPrivilege::Unknown),
                Err(Denial::ElevationRequired),
                "{} must fail closed when the token cannot be read",
                action.name()
            );
        }
    }

    #[test]
    fn privilege_names_and_denial_detail_are_stable() {
        assert_eq!(ClientPrivilege::Elevated.name(), "elevated");
        assert_eq!(ClientPrivilege::StandardUser.name(), "standard_user");
        assert_eq!(ClientPrivilege::Unknown.name(), "unknown");
        assert!(!ClientPrivilege::Unknown.may_control());
        assert_eq!(Denial::ElevationRequired.detail(), "elevation_required");
    }
}
