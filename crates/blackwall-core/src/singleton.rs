//! One BlackWall process per role, without ever bricking the next start.
//!
//! A detection service and a notification-area tray are both things a user can start
//! twice: double-clicking the tray icon twice, a second `--console` service left over from
//! debugging, the SCM starting the service while a console copy is running. Two of them
//! would fight over the same data folder, the same pipe name and the same decoy registry.
//!
//! The obvious guard — "a lock file exists, therefore refuse to start" — is exactly the
//! wrong one for a protection product: a crash, a force-kill, a BSOD or a restored backup
//! leaves the file behind, and the user is then locked out of their own antivirus with no
//! way to fix it from the UI. So this guard is built to give the *new* start the benefit of
//! every doubt:
//!
//! | state of the lock file | what happens |
//! | :--- | :--- |
//! | absent | we create it and hold it ([`InstanceCheck::Acquired`]) |
//! | 0 bytes / truncated / not JSON / a newer schema | stale: removed, we hold it ([`InstanceCheck::Stale`]) |
//! | PID is gone | stale: removed, we hold it |
//! | PID alive but running a **different** image | stale: the PID was reused, removed, we hold it |
//! | PID alive and running **our** image | duplicate: we start nothing and say who holds it |
//! | the folder is not writable | no guard, but the caller keeps starting ([`InstanceCheck::Unavailable`]) |
//!
//! Nothing here is Windows specific: the "is that PID alive and what is it running" question
//! is the caller's [`ProcessProbe`], so every branch above is a Linux unit test. The Windows
//! caller answers it with `OpenProcess` + `QueryFullProcessImageNameW`.
//!
//! Releasing is also forgiving: [`InstanceGuard`] deletes the file on drop **only when it
//! still carries this holder's token**, so a guard that was already replaced by a newer
//! process cannot delete the newer process's lock on its way out.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Schema version of the lock document. A newer document is treated as unreadable (stale),
/// because this build cannot know what a newer field means.
pub const LOCK_VERSION: u32 = 1;

/// Answers "is `pid` alive, and which executable is it running?".
///
/// `None` means the PID does not exist (or cannot be inspected at all, which for a
/// protection product must mean "do not let it block our start").
pub trait ProcessProbe {
    /// Image path of `pid`, or `None` when it is not running.
    fn image_of(&self, pid: u32) -> Option<String>;
}

impl<F> ProcessProbe for F
where
    F: Fn(u32) -> Option<String>,
{
    fn image_of(&self, pid: u32) -> Option<String> {
        self(pid)
    }
}

/// A probe that never sees anything alive (tests and platforms without `/proc`).
pub struct NoProcessProbe;

impl ProcessProbe for NoProcessProbe {
    fn image_of(&self, _pid: u32) -> Option<String> {
        None
    }
}

/// What the lock file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRecord {
    /// Schema version of the document.
    pub version: u32,
    /// PID of the holder.
    pub pid: u32,
    /// Full path of the executable the holder recorded for itself.
    pub image: String,
    /// Unix epoch milliseconds when the holder started.
    pub started_at_ms: u64,
    /// Value that identifies one acquisition (so a release cannot delete a successor's lock).
    pub token: String,
}

impl InstanceRecord {
    /// A record for the current process.
    pub fn new(pid: u32, image: impl Into<String>, now_ms: u64) -> Self {
        let image = image.into();
        Self {
            version: LOCK_VERSION,
            pid,
            image,
            started_at_ms: now_ms,
            token: make_token(pid, now_ms),
        }
    }

    /// The lock document, as it is written to disk (and as tests seed one).
    pub fn to_json(&self) -> String {
        format!(
            "{{\"version\":{},\"pid\":{},\"image\":{},\"started_at_ms\":{},\"token\":{}}}",
            self.version,
            self.pid,
            json_string(&self.image),
            self.started_at_ms,
            json_string(&self.token)
        )
    }

    /// Parses a lock document, refusing a newer schema and anything that is not an object
    /// with a usable PID and image.
    pub fn parse(text: &str) -> Result<Self, String> {
        let cleaned = text.trim_start_matches(['\u{feff}', '\0', ' ', '\n', '\r', '\t']);
        if cleaned.trim().is_empty() {
            return Err("the lock file is empty".to_string());
        }
        let value: serde_json::Value =
            serde_json::from_str(cleaned).map_err(|err| format!("not JSON: {err}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "the lock file is not a JSON object".to_string())?;

        let version = object
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if version > u64::from(LOCK_VERSION) {
            return Err(format!(
                "written by a newer BlackWall (lock schema {version})"
            ));
        }
        let pid = object
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .filter(|pid| *pid > 0 && *pid <= u64::from(u32::MAX))
            .ok_or_else(|| "no usable pid".to_string())? as u32;
        let image = object
            .get("image")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();

        Ok(Self {
            version: version as u32,
            pid,
            image,
            started_at_ms: object
                .get("started_at_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            token: object
                .get("token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string(),
        })
    }
}

fn json_string(value: &str) -> String {
    // Only used for two fields (path, token); serde_json would be heavier than needed here
    // but it is already a dependency and escaping by hand is how bugs get in.
    serde_json::Value::String(value.to_string()).to_string()
}

/// Why a lock file was considered stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleReason {
    /// The file could not be read as a lock document (empty, truncated, newer schema).
    Unreadable,
    /// The recorded PID is not running.
    ProcessGone,
    /// The recorded PID is running, but it is a different program now (PID reuse).
    PidReused,
}

impl StaleReason {
    /// Short machine-readable name used in log lines.
    pub const fn name(self) -> &'static str {
        match self {
            StaleReason::Unreadable => "unreadable",
            StaleReason::ProcessGone => "process_gone",
            StaleReason::PidReused => "pid_reused",
        }
    }
}

/// Result of asking for the guard.
#[derive(Debug)]
pub enum InstanceCheck {
    /// This process holds the guard; the file is removed when the value is dropped.
    Acquired(InstanceGuard),
    /// Another live process with the same image holds it. Start nothing.
    Duplicate {
        /// What the holder recorded.
        holder: InstanceRecord,
        /// Image path the probe reported for the holder's PID.
        image: String,
    },
    /// A lock was left behind; it was removed and this process now holds the guard.
    Stale {
        /// The abandoned record, when it could be read.
        record: Option<InstanceRecord>,
        /// Why it was abandoned.
        reason: StaleReason,
        /// The new guard.
        guard: InstanceGuard,
    },
    /// The lock file could not be created (read-only folder, no permission). The caller
    /// keeps starting: a guard is a convenience, protection is the job.
    Unavailable {
        /// Filesystem reason.
        reason: String,
    },
}

impl InstanceCheck {
    /// The guard when this process may run.
    pub fn guard(self) -> Option<InstanceGuard> {
        match self {
            InstanceCheck::Acquired(guard) => Some(guard),
            InstanceCheck::Stale { guard, .. } => Some(guard),
            InstanceCheck::Duplicate { .. } | InstanceCheck::Unavailable { .. } => None,
        }
    }

    /// PID of the other instance, when one is running.
    pub fn duplicate_pid(&self) -> Option<u32> {
        match self {
            InstanceCheck::Duplicate { holder, .. } => Some(holder.pid),
            _ => None,
        }
    }
}

/// The held guard: owns the lock file for as long as it lives.
#[derive(Debug)]
pub struct InstanceGuard {
    path: PathBuf,
    token: String,
    held: bool,
}

impl InstanceGuard {
    /// Path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Releases the lock now instead of at drop time.
    pub fn release(mut self) {
        self.clear();
        self.held = false;
    }

    /// Deletes the file only when it is still ours.
    fn clear(&mut self) {
        if !self.held {
            return;
        }
        let ours = std::fs::read_to_string(&self.path)
            .ok()
            .map(|text| text.contains(&self.token))
            .unwrap_or(false);
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
        self.held = false;
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Acquires `lock_path` for `record`, reclaiming it from a dead or unrelated holder.
pub fn acquire(
    lock_path: &Path,
    record: &InstanceRecord,
    probe: &dyn ProcessProbe,
) -> InstanceCheck {
    if let Some(early) = inspect(lock_path, record, probe) {
        return early;
    }

    if let Some(parent) = lock_path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            return InstanceCheck::Unavailable {
                reason: format!("cannot create {}: {err}", parent.display()),
            };
        }
    }

    // Two processes can race here; `create_new` makes exactly one of them win.
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(mut file) => {
            if let Err(err) = file.write_all(record.to_json().as_bytes()) {
                let _ = std::fs::remove_file(lock_path);
                return InstanceCheck::Unavailable {
                    reason: format!("cannot write {}: {err}", lock_path.display()),
                };
            }
            InstanceCheck::Acquired(InstanceGuard {
                path: lock_path.to_path_buf(),
                token: record.token.clone(),
                held: true,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // Somebody created it between our read and our write: that is a duplicate unless
            // it is already dead, in which case one more pass reclaims it.
            inspect(lock_path, record, probe).unwrap_or_else(|| InstanceCheck::Duplicate {
                holder: record.clone(),
                image: record.image.clone(),
            })
        }
        Err(err) => InstanceCheck::Unavailable {
            reason: format!("cannot create {}: {err}", lock_path.display()),
        },
    }
}

/// Returns a taken-over lock when the file is stale, and `None` when it is free or held by
/// a live twin (in which case it also decides between `Duplicate` and `Unavailable`).
fn inspect(
    lock_path: &Path,
    record: &InstanceRecord,
    probe: &dyn ProcessProbe,
) -> Option<InstanceCheck> {
    let existing = match std::fs::read(lock_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            return Some(InstanceCheck::Unavailable {
                reason: format!("cannot read {}: {err}", lock_path.display()),
            })
        }
    };

    let decoded = crate::robust::decode_artifact(&existing);
    let parsed = InstanceRecord::parse(&decoded.text);
    let (record_opt, reason) = match parsed {
        Ok(holder) => match probe.image_of(holder.pid) {
            Some(image) if same_image(&image, &record.image) => {
                return Some(InstanceCheck::Duplicate { holder, image })
            }
            Some(_) => (Some(holder), StaleReason::PidReused),
            None => (Some(holder), StaleReason::ProcessGone),
        },
        Err(_) => (None, StaleReason::Unreadable),
    };

    // Take the file over. A failure here is not fatal for the caller but must not be
    // reported as "acquired".
    if let Err(err) = std::fs::remove_file(lock_path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Some(InstanceCheck::Unavailable {
                reason: format!(
                    "a stale lock at {} cannot be removed: {err}",
                    lock_path.display()
                ),
            });
        }
    }

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(mut file) => {
            let _ = file.write_all(record.to_json().as_bytes());
            Some(InstanceCheck::Stale {
                record: record_opt,
                reason,
                guard: InstanceGuard {
                    path: lock_path.to_path_buf(),
                    token: record.token.clone(),
                    held: true,
                },
            })
        }
        Err(err) => Some(InstanceCheck::Unavailable {
            reason: format!("cannot recreate {}: {err}", lock_path.display()),
        }),
    }
}

/// `true` when two image paths name the same program.
///
/// Only the file name matters: the same build can be started from `Program Files`, from a
/// USB stick or from a debug folder, and a PID that now runs `blackwall-svc.exe` is a
/// duplicate no matter where that copy lives. Paths are compared with either separator,
/// because the Linux tests hold Windows paths (KH-030).
pub fn same_image(left: &str, right: &str) -> bool {
    fn basename(path: &str) -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .trim()
            .to_ascii_lowercase()
    }
    let left = basename(left);
    let right = basename(right);
    !left.is_empty() && left == right
}

/// Current wall-clock milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// `pid` combined with the clock and a stack address, so two processes (and two runs of the
/// same test) never mint the same token.
fn make_token(pid: u32, now_ms: u64) -> String {
    let local = 0u8;
    let address = std::ptr::addr_of!(local) as usize;
    format!("{pid:x}-{now_ms:x}-{address:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_singleton_{}_{}_{}",
            std::process::id(),
            name,
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn ours() -> InstanceRecord {
        InstanceRecord::new(4000, r"C:\Program Files\BlackWall\blackwall-svc.exe", 1_000)
    }

    /// A probe that answers with one image for one PID.
    fn probe_for(pid: u32, image: &'static str) -> impl Fn(u32) -> Option<String> {
        move |asked| {
            if asked == pid {
                Some(image.to_string())
            } else {
                None
            }
        }
    }

    #[test]
    fn a_free_path_is_acquired_and_released_on_drop() {
        let dir = temp_dir("free");
        let path = dir.join("blackwall-svc.lock");
        let check = acquire(&path, &ours(), &NoProcessProbe);
        assert!(matches!(check, InstanceCheck::Acquired(_)), "{check:?}");
        assert!(path.is_file(), "the lock must exist while it is held");
        let text = std::fs::read_to_string(&path).expect("lock text");
        assert!(text.contains("\"pid\":4000"), "{text}");
        drop(check);
        assert!(!path.exists(), "dropping the guard must release the lock");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_live_twin_with_the_same_image_is_a_duplicate() {
        let dir = temp_dir("duplicate");
        let path = dir.join("svc.lock");
        let first = acquire(&path, &ours(), &NoProcessProbe);
        // Keep the first guard alive: a second start from the same image.
        let guard = first.guard().expect("first guard");
        let probe = probe_for(4000, r"d:\build\blackwall-svc.exe");
        let second = acquire(&path, &ours(), &probe);
        assert_eq!(second.duplicate_pid(), Some(4000));
        assert!(matches!(second, InstanceCheck::Duplicate { .. }));
        drop(guard);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_dead_pid_is_reclaimed() {
        let dir = temp_dir("dead");
        let path = dir.join("svc.lock");
        std::fs::write(&path, ours().to_json()).expect("seed");
        let check = acquire(&path, &ours(), &NoProcessProbe);
        match check {
            InstanceCheck::Stale { reason, guard, .. } => {
                assert_eq!(reason, StaleReason::ProcessGone);
                assert!(guard.path().is_file());
            }
            other => panic!("expected a reclaimed lock, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reused_pid_running_another_program_is_reclaimed() {
        let dir = temp_dir("reuse");
        let path = dir.join("svc.lock");
        std::fs::write(&path, ours().to_json()).expect("seed");
        let probe = probe_for(4000, r"C:\Windows\System32\notepad.exe");
        match acquire(&path, &ours(), &probe) {
            InstanceCheck::Stale { reason, .. } => assert_eq!(reason, StaleReason::PidReused),
            other => panic!("a reused PID must not block the start: {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_corrupt_or_newer_lock_is_reclaimed() {
        let dir = temp_dir("corrupt");
        let path = dir.join("svc.lock");
        for (name, body) in [
            ("empty", String::new()),
            ("truncated", "{\"version\":1,\"pid\":40".to_string()),
            (
                "newer",
                "{\"version\":9,\"pid\":4000,\"image\":\"x\"}".to_string(),
            ),
            ("weird", "not json at all".to_string()),
            ("no-pid", "{\"version\":1}".to_string()),
        ] {
            std::fs::write(&path, body).expect("seed");
            match acquire(&path, &ours(), &NoProcessProbe) {
                InstanceCheck::Stale { reason, .. } => {
                    assert_eq!(reason, StaleReason::Unreadable, "case {name}");
                }
                other => panic!("case {name}: expected a reclaimed lock, got {other:?}"),
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bom_prefixed_lock_of_a_live_twin_is_still_a_duplicate() {
        let dir = temp_dir("bom_live");
        let path = dir.join("svc.lock");
        std::fs::write(&path, format!("\u{feff}{}", ours().to_json())).expect("seed");
        let probe = probe_for(4000, "blackwall-svc.exe");
        assert!(matches!(
            acquire(&path, &ours(), &probe),
            InstanceCheck::Duplicate { .. }
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unwritable_folder_means_no_guard_but_no_failure() {
        let dir = temp_dir("unwritable");
        // A lock path whose parent is a *file*: creating the directory must fail.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let path = blocker.join("svc.lock");
        match acquire(&path, &ours(), &NoProcessProbe) {
            InstanceCheck::Unavailable { reason } => assert!(!reason.is_empty()),
            other => panic!("expected Unavailable, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_replaced_lock_is_not_deleted_by_the_old_holder() {
        let dir = temp_dir("replaced");
        let path = dir.join("svc.lock");
        let first = acquire(&path, &ours(), &NoProcessProbe);
        let guard = first.guard().expect("guard");
        // A newer process overwrote the lock (crash-less handover, a reinstall, a test).
        let mut newer = ours();
        newer.pid = 5000;
        newer.token = "newer-token".to_string();
        std::fs::write(&path, newer.to_json()).expect("overwrite");
        drop(guard);
        assert!(
            path.is_file(),
            "the old holder must not delete the new holder's lock"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sequential_acquire_release_cycles_keep_working() {
        let dir = temp_dir("cycles");
        let path = dir.join("svc.lock");
        for round in 0..5 {
            let mut record = ours();
            record.started_at_ms = 1_000 + round;
            let check = acquire(&path, &record, &NoProcessProbe);
            assert!(
                check.guard().is_some(),
                "round {round}: a released lock must be free again"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn record_round_trips_and_rejects_junk() {
        let record = ours();
        let text = record.to_json();
        let parsed = InstanceRecord::parse(&text).expect("parse");
        assert_eq!(parsed.pid, 4000);
        assert_eq!(parsed.image, record.image);
        assert_eq!(parsed.token, record.token);

        assert!(InstanceRecord::parse("").is_err());
        assert!(InstanceRecord::parse("[]").is_err());
        assert!(InstanceRecord::parse("{\"version\":1}").is_err());
        assert!(InstanceRecord::parse("{\"version\":1,\"pid\":0}").is_err());
    }

    #[test]
    fn image_comparison_uses_the_file_name_on_either_separator() {
        assert!(same_image(
            r"C:\Program Files\BlackWall\blackwall-svc.exe",
            r"D:\build\BlackWall-SVC.EXE"
        ));
        assert!(same_image(
            "/usr/local/bin/blackwall-tray",
            "blackwall-tray"
        ));
        assert!(!same_image(
            r"C:\Program Files\BlackWall\blackwall-svc.exe",
            r"C:\Program Files\BlackWall\blackwall-tray.exe"
        ));
        assert!(!same_image("", "blackwall-svc.exe"));
    }
}
