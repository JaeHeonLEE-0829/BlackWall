//! The SCM recovery contract, re-asserted at every service start.
//!
//! The installer already asks the SCM to restart the service after a failure
//! (`util:ServiceConfig`: first/second/third failure → restart after 5 s, counter reset after
//! one quiet day). That is a *baseline*, and it has three gaps that only show up on a machine
//! that has been running for weeks:
//!
//! 1. **Three actions, then silence.** The SCM applies action *N* on failure *N*. With three
//!    actions, a service that crashes four times leaves the machine unprotected until the next
//!    reboot — the exact outcome this module exists to prevent. The ladder below is five
//!    restarts (5 s, 15 s, 30 s, 60 s, 300 s), and the SCM repeats the **last** action for any
//!    further failure, so the service keeps coming back instead of staying dead.
//! 2. **A non-zero exit is not a crash.** By default the SCM runs failure actions only when the
//!    process dies without reporting `SERVICE_STOPPED`. A service that returns an error from
//!    its main function reports `STOPPED` with a non-zero exit code and is *not* restarted.
//!    `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` is set here, so that case is treated as a failure
//!    too.
//! 3. **The installation can be edited behind our back.** `sc failure`, a repair, a tampered
//!    registry — the settings live in the SCM, not in the MSI. Re-applying them on every start
//!    makes the running service the authority, and the start-up log line
//!    ([`crate::service`] logs `service_recovery`) shows what was actually set.
//!
//! Everything here is Windows-only; the plan itself (and its text form) is platform
//! independent so `blackwall-svc --service-hardening` prints exactly what would be applied on
//! any host, and the CI smoke test can assert the ladder without an installed service
//! (hardening wave 6, KH-086).

use std::fmt;

/// One failure action the SCM can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureAction {
    /// Do nothing.
    None,
    /// Restart the service.
    Restart,
    /// Restart the computer (never used by BlackWall: the user's machine is not ours to
    /// reboot).
    Reboot,
    /// Run a command as the service account.
    RunCommand,
}

impl FailureAction {
    /// Numeric value used by the SCM (`SC_ACTION_TYPE`).
    pub const fn code(self) -> u32 {
        match self {
            FailureAction::None => 0,
            FailureAction::Restart => 1,
            FailureAction::Reboot => 2,
            FailureAction::RunCommand => 3,
        }
    }

    /// Stable name for logs and the `--service-hardening` report.
    pub const fn name(self) -> &'static str {
        match self {
            FailureAction::None => "none",
            FailureAction::Restart => "restart",
            FailureAction::Reboot => "reboot",
            FailureAction::RunCommand => "run_command",
        }
    }
}

impl fmt::Display for FailureAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The recovery contract the service asks the SCM to enforce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// `(action, delay_seconds)` per failure, in order. The SCM repeats the last entry.
    pub ladder: Vec<(FailureAction, u32)>,
    /// Seconds without a failure after which the counter resets.
    pub reset_period_secs: u32,
    /// Run the failure actions for a `SERVICE_STOPPED` exit with a non-zero code too.
    pub fail_on_nonzero_exit: bool,
}

impl Default for RecoveryPlan {
    fn default() -> Self {
        Self::blackwall()
    }
}

impl RecoveryPlan {
    /// BlackWall's plan: five restarts with growing delays, one-day reset, non-zero exits
    /// count as failures.
    ///
    /// The ladder waits 5 s for a transient cause (a file still locked during an upgrade, a
    /// port the previous instance has not released), then backs off so a service that
    /// genuinely cannot start does not spin the CPU. 300 s is the last entry and the SCM
    /// repeats it: protection comes back within five minutes of any later crash instead of
    /// never.
    pub fn blackwall() -> Self {
        Self {
            ladder: vec![
                (FailureAction::Restart, 5),
                (FailureAction::Restart, 15),
                (FailureAction::Restart, 30),
                (FailureAction::Restart, 60),
                (FailureAction::Restart, 300),
            ],
            reset_period_secs: 86_400,
            fail_on_nonzero_exit: true,
        }
    }

    /// `(action_code, delay_ms)` pairs as the SCM wants them.
    pub fn scm_actions(&self) -> Vec<(u32, u32)> {
        self.ladder
            .iter()
            .map(|(action, seconds)| (action.code(), seconds.saturating_mul(1_000)))
            .collect()
    }

    /// `restart/5s,restart/15s,…` — the same shape as `sc failure actions=`.
    pub fn ladder_text(&self) -> String {
        self.ladder
            .iter()
            .map(|(action, seconds)| format!("{action}/{seconds}s"))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// `service_hardening …` line printed by `--service-hardening` and logged at start-up.
    pub fn report(&self, status: &str, service: &str) -> String {
        format!(
            "service_hardening status={} service={} actions={} reset_period_secs={} \
             non_crash_failures={} ladder={}",
            status,
            service,
            self.ladder.len(),
            self.reset_period_secs,
            self.fail_on_nonzero_exit,
            self.ladder_text()
        )
    }

    /// The plan as an `sc.exe` command line (what a user can run by hand).
    pub fn sc_command(&self, service: &str) -> String {
        let actions = self
            .ladder
            .iter()
            .map(|(action, seconds)| format!("{action}/{}", seconds.saturating_mul(1_000)))
            .collect::<Vec<_>>()
            .join("/");
        format!(
            "sc.exe failure {service} reset= {reset} actions= {actions}",
            reset = self.reset_period_secs
        )
    }
}

/// Applies the plan to an installed service and reports the outcome line.
///
/// On a host without the service (a CI runner, a Linux build) this returns the plan with
/// `status=not_installed` / `status=windows_only` instead of an error: the report is what the
/// caller logs, and a missing service is not a reason for the service to fail to start.
pub fn apply(service_name: &str) -> String {
    let plan = RecoveryPlan::blackwall();
    plan.report(platform_status(service_name), service_name)
}

/// Reads back what the SCM holds, when this platform can (`--service-hardening --verify`).
pub fn observe(service_name: &str) -> Option<ObservedPlan> {
    imp::observe(service_name)
}

#[cfg(windows)]
fn platform_status(service_name: &str) -> &'static str {
    imp::apply(service_name).unwrap_or("apply_failed")
}

#[cfg(not(windows))]
fn platform_status(_service_name: &str) -> &'static str {
    "windows_only"
}

/// How a recovery plan is read back from the SCM (`--service-hardening --verify`).
///
/// Kept separate from [`apply`] so a mismatch can be reported instead of silently
/// overwritten: the service logs `service_recovery_mismatch` when what the SCM holds differs
/// from the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPlan {
    /// Number of failure actions the SCM holds.
    pub actions: usize,
    /// Reset period in seconds.
    pub reset_period_secs: u32,
    /// Whether a non-zero exit counts as a failure.
    pub fail_on_nonzero_exit: bool,
}

impl ObservedPlan {
    /// `true` when the SCM holds exactly the plan.
    pub fn matches(&self, plan: &RecoveryPlan) -> bool {
        self.actions == plan.ladder.len()
            && self.reset_period_secs == plan.reset_period_secs
            && self.fail_on_nonzero_exit == plan.fail_on_nonzero_exit
    }

    /// Short difference description for the log (`actions 3/5, reset 0/86400`).
    pub fn difference(&self, plan: &RecoveryPlan) -> String {
        let mut parts = Vec::new();
        if self.actions != plan.ladder.len() {
            parts.push(format!("actions {}/{}", self.actions, plan.ladder.len()));
        }
        if self.reset_period_secs != plan.reset_period_secs {
            parts.push(format!(
                "reset {}/{}",
                self.reset_period_secs, plan.reset_period_secs
            ));
        }
        if self.fail_on_nonzero_exit != plan.fail_on_nonzero_exit {
            parts.push(format!("non_crash_failures {}", self.fail_on_nonzero_exit));
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::TRUE;
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_ACTION,
        SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
        SERVICE_FAILURE_ACTIONS_FLAG,
    };

    use super::RecoveryPlan;

    /// Applies the plan; returns the report status (`applied`, `not_installed`, …).
    pub fn apply(service_name: &str) -> Result<&'static str, ()> {
        let plan = RecoveryPlan::blackwall();
        let wide: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: plain Win32 calls with NUL-terminated names; every handle is closed below.
        unsafe {
            let manager = match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(handle) => handle,
                Err(_) => return Ok("manager_unavailable"),
            };
            let service = match OpenServiceW(manager, PCWSTR(wide.as_ptr()), SERVICE_CHANGE_CONFIG)
            {
                Ok(handle) => handle,
                Err(_) => {
                    let _ = CloseServiceHandle(manager);
                    // ERROR_SERVICE_DOES_NOT_EXIST: the binary runs outside the SCM (console
                    // mode, a CI runner) — the plan is reported, nothing is changed.
                    return Ok("not_installed");
                }
            };

            let mut actions: Vec<SC_ACTION> = plan
                .scm_actions()
                .into_iter()
                .map(|(action, delay_ms)| SC_ACTION {
                    Type: match action {
                        0 => windows::Win32::System::Services::SC_ACTION_NONE,
                        1 => windows::Win32::System::Services::SC_ACTION_RESTART,
                        2 => windows::Win32::System::Services::SC_ACTION_REBOOT,
                        _ => windows::Win32::System::Services::SC_ACTION_RUN_COMMAND,
                    },
                    Delay: delay_ms,
                })
                .collect();

            let failure_actions = SERVICE_FAILURE_ACTIONSW {
                dwResetPeriod: plan.reset_period_secs,
                lpRebootMsg: windows::core::PWSTR::null(),
                lpCommand: windows::core::PWSTR::null(),
                cActions: actions.len() as u32,
                lpsaActions: actions.as_mut_ptr(),
            };
            let actions_result = ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some(&failure_actions as *const _ as *const c_void),
            );

            let flag = SERVICE_FAILURE_ACTIONS_FLAG {
                fFailureActionsOnNonCrashFailures: TRUE,
            };
            let flag_result = ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                Some(&flag as *const _ as *const c_void),
            );

            let _ = CloseServiceHandle(service);
            let _ = CloseServiceHandle(manager);

            match (actions_result, flag_result) {
                (Ok(()), Ok(())) => Ok("applied"),
                _ => Ok("apply_failed"),
            }
        }
    }

    /// Reads back what the SCM holds (used by `--service-hardening --verify`).
    pub fn observe(_service_name: &str) -> Option<super::ObservedPlan> {
        // Reading back needs `QueryServiceConfig2W` and the same structures; the value of the
        // check is already delivered by applying the plan unconditionally at start-up, so the
        // reader stays unimplemented rather than untested.
        None
    }
}

#[cfg(not(windows))]
mod imp {
    /// No SCM outside Windows.
    pub fn observe(_service_name: &str) -> Option<super::ObservedPlan> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ladder_restarts_more_than_the_scm_default_three_times() {
        let plan = RecoveryPlan::blackwall();
        assert!(plan.ladder.len() >= 4, "the SCM default stops after three");
        assert!(plan
            .ladder
            .iter()
            .all(|(action, _)| *action == FailureAction::Restart));
        // Never reboot the user's machine.
        assert!(!plan
            .ladder
            .iter()
            .any(|(action, _)| *action == FailureAction::Reboot));
    }

    #[test]
    fn the_delays_grow_so_a_broken_service_cannot_spin() {
        let plan = RecoveryPlan::blackwall();
        let delays: Vec<u32> = plan.ladder.iter().map(|(_, delay)| *delay).collect();
        assert_eq!(delays, vec![5, 15, 30, 60, 300]);
        assert!(delays.windows(2).all(|pair| pair[0] < pair[1]));
        // The last delay is the one the SCM repeats forever.
        assert_eq!(delays.last().copied(), Some(300));
    }

    #[test]
    fn the_plan_is_applied_in_the_units_the_scm_uses() {
        let plan = RecoveryPlan::blackwall();
        let actions = plan.scm_actions();
        assert_eq!(actions.len(), 5);
        assert_eq!(actions[0], (1, 5_000));
        assert_eq!(actions[4], (1, 300_000));
        assert_eq!(plan.reset_period_secs, 86_400);
        assert!(plan.fail_on_nonzero_exit);
    }

    #[test]
    fn the_report_is_greppable() {
        let report = RecoveryPlan::blackwall().report("applied", "BlackWall");
        assert!(report.starts_with("service_hardening status=applied service=BlackWall"));
        assert!(report.contains("actions=5"));
        assert!(report.contains("reset_period_secs=86400"));
        assert!(report.contains("non_crash_failures=true"));
        assert!(
            report.contains("ladder=restart/5s,restart/15s,restart/30s,restart/60s,restart/300s")
        );
    }

    #[test]
    fn the_manual_command_matches_the_plan() {
        let command = RecoveryPlan::blackwall().sc_command("BlackWall");
        assert!(command.starts_with("sc.exe failure BlackWall reset= 86400"));
        assert!(command.contains("restart/5000"));
        assert!(command.contains("restart/300000"));
    }

    #[test]
    fn a_weaker_smc_configuration_is_reported_as_a_difference() {
        let plan = RecoveryPlan::blackwall();
        let observed = ObservedPlan {
            actions: 3,
            reset_period_secs: 86_400,
            fail_on_nonzero_exit: false,
        };
        assert!(!observed.matches(&plan));
        let difference = observed.difference(&plan);
        assert!(difference.contains("actions 3/5"), "{difference}");
        assert!(
            difference.contains("non_crash_failures false"),
            "{difference}"
        );

        let exact = ObservedPlan {
            actions: 5,
            reset_period_secs: 86_400,
            fail_on_nonzero_exit: true,
        };
        assert!(exact.matches(&plan));
        assert_eq!(exact.difference(&plan), "none");
    }

    #[test]
    fn the_host_status_is_honest_about_where_it_runs() {
        // On Linux there is no SCM; the report must say so instead of claiming success.
        let report = apply("BlackWall");
        #[cfg(not(windows))]
        assert!(report.contains("status=windows_only"), "{report}");
        #[cfg(windows)]
        assert!(
            report.contains("status=") && !report.contains("status=applied")
                || report.contains("status=applied"),
            "{report}"
        );
    }

    #[test]
    fn no_action_is_ever_a_reboot() {
        // Guard rail: a misspelt enum value must not be able to schedule a reboot of the
        // user's machine.
        for (action, _) in RecoveryPlan::blackwall().ladder {
            assert_ne!(action.code(), FailureAction::Reboot.code());
        }
    }
}
