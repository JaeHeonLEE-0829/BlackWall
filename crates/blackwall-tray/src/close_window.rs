//! The window that lets an installer close the tray instead of killing it.
//!
//! ## The problem this exists for
//!
//! An MSI upgrade or uninstall replaces `blackwall-tray.exe`, so Windows Installer asks the
//! running tray to close. `installer/BlackWall.wxs` uses `util:CloseApplication` with a 10 s
//! timeout and `TerminateProcess="1"`: polite first, then a kill. "Polite" means `WM_CLOSE`
//! to every top-level window the process owns — and the tray had nothing that answers one.
//!
//! `tray-icon`'s own hidden window does not handle `WM_CLOSE`, so `DefWindowProcW` treats it
//! as "destroy this window": the window goes away, the icon it owned becomes a ghost in the
//! notification area until the process exits, and the tray's message loop keeps running
//! (there is simply nothing left to dispatch). The installer then waits its full ten seconds
//! and terminates the process — every upgrade and every uninstall, on every machine.
//!
//! ## The fix
//!
//! One ordinary top-level window, never shown, whose window procedure turns `WM_CLOSE` into
//! "stop the loop and exit cleanly". `EnumWindows` — what `CloseApplication` uses — sees
//! top-level windows whether or not they are visible, so the message lands here; the loop
//! notices on its next 50 ms tick and returns through the normal path (drop the icon, exit 0).
//! That is milliseconds instead of ten seconds, exit code 0 instead of 1, and no ghost icon,
//! because the icon is removed by the same `drop(tray)` the `[종료]` menu item uses.
//!
//! `WM_QUERYENDSESSION`/`WM_ENDSESSION` are answered too: Windows sends them to every
//! top-level window at logoff and shutdown, and a tray that ignores them can delay a shutdown.
//! `WM_QUERYENDSESSION` answers TRUE — the tray holds no unsaved work — and `WM_ENDSESSION`
//! with a non-zero `wParam` asks the loop to exit like a close does.
//!
//! The window is created inside [`crate::tray_win::run`], after the icon, and it is harmless
//! when nothing ever closes it: it is not visible, takes no input and costs one window handle.
//!
//! On Linux the whole thing is a stub, because the tray binary is also the headless client the
//! tests and the smoke script drive (KH-017) and it must keep building there.

#[cfg(windows)]
pub use imp::{close_requested, selftest_lines, CloseWindow};

/// The scripted proof that a close request reaches the loop (`tray --close-selftest`).
///
/// The installer cannot be run inside the CI job, so the decision that matters — "does this
/// process turn `WM_CLOSE` into an exit request instead of a destroyed window" — is exercised
/// on a real window with a real posted message, and the output is asserted by the smoke test.
/// A `false` answer would mean every upgrade still costs ten seconds and a killed tray.
#[cfg(not(windows))]
pub fn selftest_lines() -> Vec<String> {
    vec![
        "close_window created=false detail=windows-only (there is no notification-area window here)"
            .to_string(),
        "close_window handled=false".to_string(),
    ]
}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows::core::{w, Error, PCWSTR};
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        PostMessageW, RegisterClassW, SendMessageW, TranslateMessage, HMENU, MSG, WINDOW_EX_STYLE,
        WM_CLOSE, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WNDCLASS_STYLES, WS_OVERLAPPED,
    };

    /// `ERROR_CLASS_ALREADY_EXISTS` — a second registration in the same process is not an error.
    const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;

    /// The window class this module registers (one per process; the tray is one per session).
    const CLASS_NAME: PCWSTR = w!("BlackWallTrayClose");

    /// Set by the window procedure, read by the tray loop.
    static CLOSE_REQUESTED: AtomicBool = AtomicBool::new(false);

    /// `true` once anything asked this tray to exit (a close message, an end of session).
    pub fn close_requested() -> bool {
        CLOSE_REQUESTED.load(Ordering::SeqCst)
    }

    /// Forgets a previous request (used by the self-test between steps).
    pub fn reset_close_request() {
        CLOSE_REQUESTED.store(false, Ordering::SeqCst);
    }

    unsafe extern "system" fn close_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CLOSE => {
                // Do not destroy the window here: the loop exits on its own tick and drops
                // this guard, which destroys it in order. Returning 0 says "handled".
                CLOSE_REQUESTED.store(true, Ordering::SeqCst);
                LRESULT(0)
            }
            WM_QUERYENDSESSION => {
                // No unsaved work: the tray may be closed for logoff or shutdown.
                LRESULT(1)
            }
            WM_ENDSESSION => {
                if wparam.0 != 0 {
                    CLOSE_REQUESTED.store(true, Ordering::SeqCst);
                }
                LRESULT(0)
            }
            // SAFETY: forward everything else to the default procedure for this class.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    /// The never-shown window. Dropping it destroys the window.
    pub struct CloseWindow {
        hwnd: HWND,
    }

    impl CloseWindow {
        /// Creates the window on the current thread.
        ///
        /// The thread must pump messages (the tray loop does) for `WM_CLOSE` to arrive.
        pub fn create() -> Result<Self, String> {
            // SAFETY: a plain Win32 window registration and creation on this thread, with a
            // procedure that only touches an atomic.
            unsafe {
                let instance =
                    GetModuleHandleW(None).map_err(|err| format!("module handle: {err}"))?;
                let class = WNDCLASSW {
                    style: WNDCLASS_STYLES(0),
                    lpfnWndProc: Some(close_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: HINSTANCE(instance.0),
                    hIcon: Default::default(),
                    hCursor: Default::default(),
                    hbrBackground: Default::default(),
                    lpszMenuName: PCWSTR::null(),
                    lpszClassName: CLASS_NAME,
                };
                if RegisterClassW(&class) == 0 {
                    let err = Error::from_win32();
                    // `Error::from_win32()` wraps the Win32 code in an HRESULT
                    // (`HRESULT_FROM_WIN32(1410)` = 0x8007_0582), so the code has to be read
                    // out of the low 16 bits — comparing the HRESULT to 1410 made a second
                    // window in the same process look like a failure (the Windows CI test
                    // process creates two).
                    let win32_code = (err.code().0 as u32) & 0x0000_FFFF;
                    if win32_code != ERROR_CLASS_ALREADY_EXISTS {
                        return Err(format!("RegisterClassW: {err}"));
                    }
                }
                // WS_OVERLAPPED (zero) and no WS_VISIBLE: an ordinary top-level window that is
                // never shown, which is what makes `EnumWindows` (and therefore the installer)
                // able to find it.
                let hwnd = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    CLASS_NAME,
                    w!("BlackWall"),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    HWND::default(),
                    HMENU::default(),
                    HINSTANCE(instance.0),
                    None,
                )
                .map_err(|err| format!("CreateWindowExW: {err}"))?;
                Ok(Self { hwnd })
            }
        }

        /// Posts `WM_CLOSE` to this window, exactly as the installer does.
        pub fn post_close(&self) -> Result<(), String> {
            // SAFETY: a posted message to a window this thread owns.
            unsafe { PostMessageW(self.hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) }
                .map_err(|err| format!("PostMessageW: {err}"))
        }

        /// Asks the procedure what it would answer to an end-of-session query (1 = "close me").
        pub fn query_end_session(&self) -> i32 {
            // SAFETY: a synchronous message to a window this thread owns; the procedure returns
            // a constant and touches nothing else.
            unsafe { SendMessageW(self.hwnd, WM_QUERYENDSESSION, WPARAM(0), LPARAM(0)).0 as i32 }
        }

        /// Tells the procedure the session is ending (as Windows does after the query).
        pub fn end_session(&self) {
            // SAFETY: as above.
            unsafe {
                SendMessageW(self.hwnd, WM_ENDSESSION, WPARAM(1), LPARAM(0));
            }
        }
    }

    impl Drop for CloseWindow {
        fn drop(&mut self) {
            // SAFETY: destroying a window this thread created, once.
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
        }
    }

    /// The scripted proof that a close request reaches the loop (`tray --close-selftest`).
    pub fn selftest_lines() -> Vec<String> {
        let mut lines = Vec::new();
        reset_close_request();
        let window = match CloseWindow::create() {
            Ok(window) => window,
            Err(err) => {
                lines.push(format!("close_window created=false detail={err}"));
                lines.push("close_window handled=false".to_string());
                return lines;
            }
        };
        lines.push("close_window created=true class=BlackWallTrayClose".to_string());
        lines.push(format!(
            "close_window endsession_answer={} (1 = the tray may be closed for logoff)",
            window.query_end_session()
        ));
        lines.push(format!(
            "close_window requested_before={}",
            close_requested()
        ));

        if let Err(err) = window.post_close() {
            lines.push(format!("close_window posted=false detail={err}"));
            lines.push("close_window handled=false".to_string());
            return lines;
        }
        // Pump like the tray loop does, with a deadline: a message that never arrives must be
        // a failed assertion, not a hung CI job (KH-021).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut message = MSG::default();
        while std::time::Instant::now() < deadline && !close_requested() {
            // SAFETY: plain message pump on this thread.
            let fetched = unsafe { GetMessageW(&mut message, None, 0, 0) }.0;
            if fetched <= 0 {
                break;
            }
            // SAFETY: dispatch of a message this thread just fetched.
            unsafe {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        let handled = close_requested();
        lines.push(format!("close_window posted=true handled={handled}"));

        // The end-of-session path must set the same flag, so a shutdown does not leave the
        // tray outliving the session it belongs to.
        reset_close_request();
        window.end_session();
        lines.push(format!(
            "close_window endsession_requested={}",
            close_requested()
        ));
        reset_close_request();
        drop(window);
        lines
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_selftest_proves_the_message_reaches_the_flag() {
            let lines = selftest_lines();
            let joined = lines.join("\n");
            assert!(joined.contains("close_window created=true"), "{joined}");
            assert!(joined.contains("endsession_answer=1"), "{joined}");
            assert!(joined.contains("requested_before=false"), "{joined}");
            assert!(joined.contains("posted=true handled=true"), "{joined}");
            assert!(joined.contains("endsession_requested=true"), "{joined}");
            assert!(!close_requested(), "the self-test leaves the flag clear");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Off Windows the document still exists, and says why nothing was exercised.
    #[cfg(not(windows))]
    #[test]
    fn the_selftest_answers_with_a_document_off_windows() {
        let lines = selftest_lines();
        assert!(lines[0].starts_with("close_window created=false"));
        assert!(lines[0].contains("windows-only"));
        assert!(lines
            .iter()
            .any(|line| line == "close_window handled=false"));
    }

    #[cfg(windows)]
    #[test]
    fn a_close_request_is_a_flag_and_not_a_destroyed_window() {
        imp::reset_close_request();
        assert!(!close_requested());
        let window = CloseWindow::create().expect("window");
        window.post_close().expect("post");
        // The flag is only set once the message is dispatched by a pump; without one, it is
        // still clear — which is exactly the difference from a destroyed window.
        assert!(!close_requested());
        imp::reset_close_request();
    }
}
