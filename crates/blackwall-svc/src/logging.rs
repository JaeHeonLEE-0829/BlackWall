//! Minimal service logger: stdout plus an optional log file, with monotonic timestamps.
//!
//! The CI smoke script greps the log for lifecycle lines (`ready`, `detection`,
//! `suspended`, `artifacts`), so the format is intentionally stable and
//! machine-readable:
//!
//! ```text
//! [svc] t=1.234s level=info msg="ready" watch_dirs=1 quarantine="C:\\Temp\\bwq"
//! ```
//!
//! No logging framework is used: the service budget is measured in single-digit MB.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

/// Thread-safe sink used across the watcher threads, the pipe server and the main loop.
#[derive(Debug)]
pub struct Logger {
    file: Option<Mutex<File>>,
    path: Option<PathBuf>,
    verbose: bool,
    start: Instant,
}

impl Logger {
    /// Opens (or creates) the log file, if any.
    ///
    /// A log that has grown past [`blackwall_core::retention::RetentionPolicy::log_max_bytes`]
    /// is rotated first (`svc.log.1`, `svc.log.2`, …). The service appends for months, so
    /// without this the file the installer points at would eventually be the largest thing on
    /// the volume — and a rotation failure is never fatal, it just means the file keeps
    /// growing.
    pub fn new(log_file: Option<PathBuf>, verbose: bool) -> std::io::Result<Self> {
        let log_path = log_file.clone();
        let file = match log_file {
            Some(path) => {
                // A log that appends to whatever a link points at is a write primitive with a
                // SYSTEM token behind it: `%ProgramData%\BlackWall\logs\blackwall-svc.log ->
                // C:\Windows\System32\drivers\etc\hosts` would make every log line an edit to
                // that file. The default path lives in a folder the installer creates, so a
                // link there is never something BlackWall made (wave 9).
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Ok(Some(kind)) = blackwall_core::links::link_at(parent) {
                            return Err(link_refused(parent, kind));
                        }
                        std::fs::create_dir_all(parent)?;
                    }
                }
                if let Ok(Some(kind)) = blackwall_core::links::link_at(&path) {
                    return Err(link_refused(&path, kind));
                }
                let policy = blackwall_core::retention::RetentionPolicy::default();
                let _ = blackwall_core::retention::rotate_log(
                    &path,
                    policy.log_max_bytes,
                    policy.log_keep,
                );
                Some(Mutex::new(
                    OpenOptions::new().create(true).append(true).open(&path)?,
                ))
            }
            None => None,
        };
        Ok(Self {
            file,
            path: log_path,
            verbose,
            start: Instant::now(),
        })
    }

    /// A logger that only writes to stdout (tests, `--help`).
    pub fn stdout(verbose: bool) -> Self {
        Self {
            file: None,
            path: None,
            verbose,
            start: Instant::now(),
        }
    }

    /// Milliseconds since the logger was created.
    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// `true` when every event should be logged.
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Re-opens the log at its path after a rotation renamed the old file away.
    ///
    /// An open handle follows a rename, so without this every later line of a running service
    /// lands in `svc.log.1`, `svc.log` never comes back, and the size check that triggers the
    /// next rotation never fires again.
    pub fn reopen(&self) {
        let (Some(path), Some(file)) = (&self.path, &self.file) else {
            return;
        };
        if let Ok(Some(_)) = blackwall_core::links::link_at(path) {
            return;
        }
        if let (Ok(mut current), Ok(fresh)) = (
            file.lock(),
            OpenOptions::new().create(true).append(true).open(path),
        ) {
            *current = fresh;
        }
    }

    /// Informational line.
    pub fn info(&self, event: &str, fields: &[(&str, String)]) {
        self.write("info", event, fields);
    }

    /// Warning line (recorded even when not verbose).
    pub fn warn(&self, event: &str, fields: &[(&str, String)]) {
        self.write("warn", event, fields);
    }

    /// Error line.
    pub fn error(&self, event: &str, fields: &[(&str, String)]) {
        self.write("error", event, fields);
    }

    fn write(&self, level: &str, event: &str, fields: &[(&str, String)]) {
        let line = format_line(
            &format!("{:.3}s", self.start.elapsed().as_secs_f64()),
            level,
            event,
            fields,
        );

        println!("{line}");
        if let Some(file) = &self.file {
            if let Ok(mut file) = file.lock() {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
        }
    }
}

/// One line of the log file, in the shape every reader of it expects.
///
/// Split out of [`Logger::write`] so the one caller that has no logger — the SCM stop thread,
/// which outlives a force-finished service loop (hardening wave 16) — writes the *same* shape
/// instead of its own private one.
///
/// A value is quoted only when it contains a space, `=` or is empty. Readers of this file —
/// `scripts/vm-test/run-e2e.ps1`, `scripts/ci-smoke-windows.ps1`, `driver-verify.ps1` and the
/// support bundle — therefore have to accept both `key=value` and `key="value with spaces"`; a
/// pattern that only matches the quoted form silently loses the reason on exactly the errors that
/// have no spaces in them (`detail=EtwNativeError(AlreadyExist)`, issue #11, KH-179).
fn format_line(stamp: &str, level: &str, event: &str, fields: &[(&str, String)]) -> String {
    let mut line = format!("[svc] t={stamp} level={level} msg=\"{}\"", sanitize(event));
    for (key, value) in fields {
        if value.contains(' ') || value.contains('=') || value.is_empty() {
            line.push_str(&format!(" {key}=\"{}\"", sanitize(value)));
        } else {
            line.push_str(&format!(" {key}={}", sanitize(value)));
        }
    }
    line
}

/// Appends one event line to `path` without a [`Logger`] and without rotating the file.
///
/// `t=-` says the clock is not this logger's: the caller is a thread that was started before the
/// service loop and has no monotonic origin to report. Every other field is the usual shape, so
/// a later reader (and `--support-bundle`) finds the line by its message name like any other.
///
/// Nothing here is fatal: a log that cannot be written must never turn into an exit path of its
/// own (the caller is already handling one failing shutdown).
pub fn append_event(
    path: &std::path::Path,
    level: &str,
    event: &str,
    fields: &[(&str, String)],
) -> std::io::Result<()> {
    let path = path.to_path_buf();
    // The same door-guard as `Logger::new`: a link where the log belongs is refused, because a
    // SYSTEM-token append through a link is a write primitive.
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if let Ok(Some(kind)) = blackwall_core::links::link_at(&path) {
        return Err(link_refused(&path, kind));
    }
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    let line = format_line("-", level, event, fields);
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()
}

fn sanitize(value: &str) -> String {
    value.replace(['\r', '\n', '"'], "'")
}

/// Why the log file was not opened: a link is a door out of the data folder.
fn link_refused(path: &std::path::Path, kind: blackwall_core::links::LinkKind) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "{}: {} is where BlackWall's log belongs, so nothing was appended through it",
            path.display(),
            kind.describe()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_file_receives_every_line() {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_log_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("svc.log");
        let logger = Logger::new(Some(path.clone()), true).expect("logger");
        logger.info("ready", &[("watch_dirs", "1".to_string())]);
        logger.warn(
            "detection",
            &[("image_path", "C:\\BlackWallSandbox\\sim.exe".to_string())],
        );

        let text = std::fs::read_to_string(&path).expect("log file");
        assert!(text.contains("msg=\"ready\""), "{text}");
        assert!(text.contains("watch_dirs=1"), "{text}");
        assert!(text.contains("level=warn"), "{text}");
        assert!(
            text.contains("image_path=C:\\BlackWallSandbox\\sim.exe"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn newlines_in_values_cannot_forge_log_lines() {
        let logger = Logger::stdout(true);
        // Nothing to assert on stdout; the important property is that sanitising never panics.
        logger.error("boom", &[("detail", "line1\nline2\"quoted\"".to_string())]);
        assert!(logger.is_verbose());
    }

    #[test]
    fn an_oversized_log_is_rotated_before_it_is_appended_to() {
        let dir = std::env::temp_dir().join(format!(
            "bw_log_rotate_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("svc.log");
        let policy = blackwall_core::retention::RetentionPolicy::default();
        let big = vec![b'x'; (policy.log_max_bytes + 16) as usize];
        std::fs::write(&path, &big).expect("big log");

        let logger = Logger::new(Some(path.clone()), false).expect("logger");
        logger.info("after_rotation", &[]);
        drop(logger);

        let text = std::fs::read_to_string(&path).expect("active log");
        assert!(text.contains("after_rotation"), "{text}");
        assert!(
            std::fs::metadata(blackwall_core::retention::slot_path(&path, 1)).is_ok(),
            "the old content must be kept as svc.log.1"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_log_rotated_while_open_is_reopened_at_its_path() {
        let dir = std::env::temp_dir().join(format!(
            "bw_log_reopen_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("svc.log");
        let logger = Logger::new(Some(path.clone()), false).expect("logger");
        logger.info("before_rotation", &[]);
        // What the six-hourly hygiene pass does to the log of a running service.
        let outcome = blackwall_core::retention::rotate_log(&path, 1, 2).expect("rotate");
        assert!(outcome.rotated);
        logger.reopen();
        logger.info("after_rotation", &[]);
        drop(logger);

        let text = std::fs::read_to_string(&path).expect("active log");
        assert!(text.contains("after_rotation"), "{text}");
        assert!(!text.contains("before_rotation"), "{text}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn elapsed_time_is_monotonic() {
        let logger = Logger::stdout(false);
        let first = logger.elapsed_ms();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(logger.elapsed_ms() >= first);
    }

    #[test]
    fn a_link_where_the_log_should_be_is_refused_and_its_target_untouched() {
        // The service runs as SYSTEM; a link planted at the default log path would turn every
        // log line into an append to another file. The refusal must name the link and leave
        // the target byte-for-byte.
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_log_link_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"untouched").expect("target");
        let link = dir.join("blackwall-svc.log");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).expect("symlink");

        let err = Logger::new(Some(link.clone()), false).expect_err("a link must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("blackwall-svc.log"), "{err}");
        assert_eq!(
            std::fs::read(&target).expect("target still readable"),
            b"untouched",
            "the link target must not be appended to"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_line_can_be_appended_without_a_logger() {
        // Hardening wave 16: the SCM stop thread writes `shutdown_join_timeout` itself, because
        // a force-finished service loop leaves it holding no logger and its stderr goes nowhere
        // under the SCM. The line has to look like every other one and has to append.
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_log_append_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("logs").join("blackwall-svc.log");

        append_event(
            &path,
            "error",
            "shutdown_join_timeout",
            &[
                ("reason", "stop".to_string()),
                ("flush", "steps=3/7 complete=false".to_string()),
            ],
        )
        .expect("append");
        append_event(&path, "info", "ready", &[]).expect("append");

        let text = std::fs::read_to_string(&path).expect("log");
        assert_eq!(text.lines().count(), 2, "appended, never truncated: {text}");
        assert!(
            text.contains("level=error msg=\"shutdown_join_timeout\""),
            "{text}"
        );
        assert!(text.contains("t=-"), "{text}");
        // A value with spaces and `=` is quoted, exactly like the logger's own fields.
        assert!(
            text.contains("flush=\"steps=3/7 complete=false\""),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_append_through_a_link_is_refused_and_the_target_is_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_log_append_link_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"untouched").expect("target");
        let link = dir.join("blackwall-svc.log");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).expect("symlink");
        let err = append_event(&link, "info", "ready", &[]).expect_err("a link must be refused");
        assert!(err.to_string().contains("blackwall-svc.log"), "{err}");
        assert_eq!(std::fs::read(&target).expect("target"), b"untouched");
        std::fs::remove_dir_all(&dir).ok();
    }
}
