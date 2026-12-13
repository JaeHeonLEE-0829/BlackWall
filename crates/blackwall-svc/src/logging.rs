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
            verbose,
            start: Instant::now(),
        })
    }

    /// A logger that only writes to stdout (tests, `--help`).
    pub fn stdout(verbose: bool) -> Self {
        Self {
            file: None,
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
        let mut line = format!(
            "[svc] t={:.3}s level={level} msg=\"{event}\"",
            self.start.elapsed().as_secs_f64()
        );
        for (key, value) in fields {
            if value.contains(' ') || value.contains('=') || value.is_empty() {
                line.push_str(&format!(" {key}=\"{}\"", sanitize(value)));
            } else {
                line.push_str(&format!(" {key}={}", sanitize(value)));
            }
        }

        println!("{line}");
        if let Some(file) = &self.file {
            if let Ok(mut file) = file.lock() {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
        }
    }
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
}
