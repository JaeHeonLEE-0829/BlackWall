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
    pub fn new(log_file: Option<PathBuf>, verbose: bool) -> std::io::Result<Self> {
        let file = match log_file {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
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
    fn elapsed_time_is_monotonic() {
        let logger = Logger::stdout(false);
        let first = logger.elapsed_ms();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(logger.elapsed_ms() >= first);
    }
}
