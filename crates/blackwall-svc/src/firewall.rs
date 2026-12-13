//! Is the Windows filtering engine actually running?
//!
//! `--unisolate` and `--doctor` both talk to WFP, and both used to treat every WFP failure as
//! "you are not Administrator". That is wrong in one case that matters: the **Base Filtering
//! Engine** (`BFE`) — the service that hosts the whole filtering platform — can be stopped,
//! disabled by a tuning tool, or refuse to start because its stack is broken. When that
//! happens:
//!
//! * `FwpmEngineOpen0` fails with `FWP_E_SERVICE_NOT_RUNNING` (`0x8032_000C`), not
//!   `E_ACCESSDENIED`, and the emergency clean-up reported the raw code with a hint to run as
//!   Administrator — advice that cannot help.
//! * **No filter of any kind is being enforced**, `BlackWall`'s included. So the host is not
//!   isolated — but it is also not protected, and that is the fact the user has to hear.
//! * There is nothing to purge: the filters live in the engine's memory, which is gone.
//!
//! So the state is read once, up front, with a plain SCM query (bounded, no WFP involved), and
//! both commands branch on it: "the engine is stopped" is reported as such instead of being
//! dressed up as a permission problem.
//!
//! The classification of the SCM's `dwCurrentState` is unit tested here; the query itself is
//! Windows-only, and everywhere else the answer is [`FirewallState::NotEvaluated`].

/// What the SCM says about the Base Filtering Engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FirewallState {
    /// `BFE` is running: WFP filters are being enforced.
    Running,
    /// `BFE` exists but is not running: nothing is being filtered, by anyone.
    Stopped {
        /// The SCM's name for the state (`stopped`, `start_pending`, `stop_pending`, …).
        label: String,
    },
    /// The `BFE` service is not installed at all (a stripped-down or damaged Windows).
    NotInstalled,
    /// The question could not be answered (`None` on a platform without the SCM).
    ///
    /// The default, because "not asked" must never read as "running".
    #[default]
    NotEvaluated,
    /// The SCM answered something unexpected.
    Unknown {
        /// What went wrong.
        detail: String,
    },
}

impl FirewallState {
    /// Stable name for JSON and the CLI.
    pub const fn name(&self) -> &'static str {
        match self {
            FirewallState::Running => "running",
            FirewallState::Stopped { .. } => "stopped",
            FirewallState::NotInstalled => "not_installed",
            FirewallState::NotEvaluated => "not_evaluated",
            FirewallState::Unknown { .. } => "unknown",
        }
    }

    /// `true` when the platform can filter at all.
    pub fn filters_are_enforced(&self) -> bool {
        matches!(self, FirewallState::Running)
    }

    /// `true` when the state proves that no filter can be active right now.
    ///
    /// Only a *stopped or missing* engine proves that. `Unknown` does not: guessing there
    /// would let a broken SCM query turn into "your isolation is gone" or "your isolation is
    /// still on", and both are lies the user would act on.
    pub fn nothing_can_be_filtered(&self) -> bool {
        matches!(
            self,
            FirewallState::Stopped { .. } | FirewallState::NotInstalled
        )
    }

    /// One sentence for the report, including the label when there is one.
    pub fn describe(&self) -> String {
        match self {
            FirewallState::Running => {
                "the Base Filtering Engine (BFE) is running: WFP filters are enforced".to_string()
            }
            FirewallState::Stopped { label } => format!(
                "the Base Filtering Engine (BFE) is {label}, so no firewall filter — BlackWall's or anyone else's — can be active"
            ),
            FirewallState::NotInstalled => {
                "the Base Filtering Engine (BFE) service is not installed, so no firewall filter can be active"
                    .to_string()
            }
            FirewallState::NotEvaluated => {
                "the firewall engine state was not checked on this platform".to_string()
            }
            FirewallState::Unknown { detail } => {
                format!("the firewall engine state could not be read: {detail}")
            }
        }
    }

    /// What the user can do, when there is something to do.
    pub fn remediation(&self) -> Option<&'static str> {
        match self {
            FirewallState::Stopped { .. } | FirewallState::NotInstalled => Some(
                "start it from an elevated prompt (`net start bfe`, or `sc config bfe start= auto` then `net start bfe`); until it runs, the machine has no firewall at all",
            ),
            _ => None,
        }
    }
}

/// Turns the SCM's `dwCurrentState` into a state.
///
/// The numbers are `SERVICE_*` constants (`SERVICE_STOPPED = 1` … `SERVICE_RUNNING = 4`,
/// `SERVICE_CONTINUE_PENDING = 8`). Kept as plain numbers so the mapping is tested on Linux.
pub fn state_from_service_state(current_state: u32) -> FirewallState {
    match current_state {
        4 => FirewallState::Running,
        1 => FirewallState::Stopped {
            label: "stopped".to_string(),
        },
        2 => FirewallState::Stopped {
            label: "start pending".to_string(),
        },
        3 => FirewallState::Stopped {
            label: "stop pending".to_string(),
        },
        5 => FirewallState::Stopped {
            label: "continue pending".to_string(),
        },
        6 => FirewallState::Stopped {
            label: "pause pending".to_string(),
        },
        7 => FirewallState::Stopped {
            label: "paused".to_string(),
        },
        other => FirewallState::Unknown {
            detail: format!("the SCM reported state {other}"),
        },
    }
}

/// Reads the state of the Base Filtering Engine.
#[cfg(windows)]
pub fn query() -> FirewallState {
    imp::query()
}

/// No SCM outside Windows.
#[cfg(not(windows))]
pub fn query() -> FirewallState {
    FirewallState::NotEvaluated
}

#[cfg(windows)]
mod imp {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };

    use super::{state_from_service_state, FirewallState};

    /// The service that hosts WFP. Without it, nothing filters.
    const BFE: &str = "BFE";

    pub fn query() -> FirewallState {
        let mut wide: Vec<u16> = BFE.encode_utf16().collect();
        wide.push(0);
        // SAFETY: every handle opened here is closed before returning, and the status struct
        // is a local the SCM writes into with the size we pass.
        unsafe {
            let manager = match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(handle) => handle,
                Err(err) => {
                    return FirewallState::Unknown {
                        detail: format!("cannot open the SCM: {err}"),
                    }
                }
            };
            let service = match OpenServiceW(manager, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) {
                Ok(handle) => handle,
                Err(err) => {
                    let _ = CloseServiceHandle(manager);
                    // ERROR_SERVICE_DOES_NOT_EXIST is the one answer that is not a failure.
                    if err.code().0 as u32 & 0xFFFF == 1060 {
                        return FirewallState::NotInstalled;
                    }
                    return FirewallState::Unknown {
                        detail: format!("cannot open the {BFE} service: {err}"),
                    };
                }
            };
            // A byte buffer of exactly one `SERVICE_STATUS_PROCESS`: the call writes the
            // struct into it, and the alignment is guaranteed by a properly typed local.
            let mut status = SERVICE_STATUS_PROCESS::default();
            let buffer = std::slice::from_raw_parts_mut(
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
            let mut needed = 0u32;
            let result =
                QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, Some(buffer), &mut needed);
            let _ = CloseServiceHandle(service);
            let _ = CloseServiceHandle(manager);
            if result.is_err() {
                return FirewallState::Unknown {
                    detail: format!("QueryServiceStatusEx({BFE}) failed: {result:?}"),
                };
            }
            state_from_service_state(status.dwCurrentState.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_engine_enforces_filters() {
        assert!(state_from_service_state(4).filters_are_enforced());
        assert!(!state_from_service_state(4).nothing_can_be_filtered());
    }

    #[test]
    fn a_stopped_engine_proves_nothing_is_filtered() {
        let state = state_from_service_state(1);
        assert!(!state.filters_are_enforced());
        assert!(state.nothing_can_be_filtered());
        assert!(state.describe().contains("no firewall filter"));
        assert!(state
            .remediation()
            .unwrap_or_default()
            .contains("net start bfe"));
    }

    #[test]
    fn pending_states_are_stopped_for_our_purposes() {
        // "start pending" is not running yet, and a purge that waits for it would be a hang.
        for (code, label) in [
            (2u32, "start pending"),
            (3, "stop pending"),
            (5, "continue pending"),
            (6, "pause pending"),
            (7, "paused"),
        ] {
            match state_from_service_state(code) {
                FirewallState::Stopped { label: seen } => assert_eq!(seen, label),
                other => panic!("state {code} was classified as {other:?}"),
            }
        }
    }

    #[test]
    fn an_unexpected_number_is_unknown_not_optimistic() {
        let state = state_from_service_state(99);
        assert!(matches!(state, FirewallState::Unknown { .. }));
        // Crucially: "unknown" never claims that filtering is off, or that it is on.
        assert!(!state.filters_are_enforced());
        assert!(!state.nothing_can_be_filtered());
        assert!(state.remediation().is_none());
    }

    #[test]
    fn a_missing_engine_is_not_installed() {
        assert!(FirewallState::NotInstalled.nothing_can_be_filtered());
        assert_eq!(FirewallState::NotInstalled.name(), "not_installed");
    }

    #[test]
    fn the_non_windows_answer_is_not_evaluated() {
        assert_eq!(FirewallState::default(), FirewallState::NotEvaluated);
        assert!(!FirewallState::NotEvaluated.nothing_can_be_filtered());
        #[cfg(not(windows))]
        assert_eq!(query(), FirewallState::NotEvaluated);
        // On Windows the answer is whatever the SCM says. It must be one of the five known
        // states — the point of the test here is that `query` returns a classified state and
        // never panics or guesses when the service is missing (the CI runner has BFE, so the
        // expected answer is `running`, but a stopped engine is a valid answer too).
        #[cfg(windows)]
        assert!(
            [
                "running",
                "stopped",
                "not_installed",
                "not_evaluated",
                "unknown"
            ]
            .contains(&query().name()),
            "{} is not a classified state",
            query().name()
        );
    }
}
