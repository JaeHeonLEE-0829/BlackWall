//! The one place the tray decides **where it may write**.
//!
//! Windows has two application-data folders and they are not interchangeable:
//!
//! | folder | who can write | what BlackWall keeps there |
//! | :--- | :--- | :--- |
//! | `%ProgramData%\BlackWall` | SYSTEM and Administrators only (the installer's ACL) | the quarantine, `intel.db`, `allowlist.json`, the rule bundles, the service log |
//! | `%LOCALAPPDATA%\BlackWall` | **the user** running the tray | recovered plaintext, doctor JSON exports, support bundles, the single-instance lock |
//!
//! The tray is an ordinary unelevated process in the user's session, so every path it
//! *creates* has to live in the second row. A tray that exported a support bundle into
//! `%ProgramData%\BlackWall` would work perfectly for the administrator who tested it and
//! fail with `ACCESS_DENIED` for the user who needs it — at the worst possible moment, on a
//! screen whose whole purpose is "help me get my files back" (hardening wave 12 audit).
//!
//! Reading from `%ProgramData%` is fine and deliberate: the recovery wizard opens
//! `incident.json` / `key_candidates.json` in the quarantine folder, and the doctor reads the
//! service log. The installer therefore grants `Users` **read** (never write) on the data
//! folder, which is the least privilege that keeps those two screens working.
//!
//! Everything here is a pure function of the environment it is handed, so the Linux tests can
//! state the rule without touching the real `%LOCALAPPDATA%`.

use std::path::{Path, PathBuf};

/// Folder name BlackWall uses under whatever root it was given.
pub const APP_DIR: &str = "BlackWall";

/// The per-user folder the tray writes under: `%LOCALAPPDATA%\BlackWall`.
///
/// Without `%LOCALAPPDATA%` (a service account, a stripped environment, a POSIX test) the
/// temporary folder is used. Both answers are writable by the user, which is the only property
/// this function promises — it must never answer `%ProgramData%`.
pub fn per_user_root() -> PathBuf {
    per_user_root_from(
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .as_deref(),
        &std::env::temp_dir(),
    )
}

/// [`per_user_root`] with the environment passed in.
pub fn per_user_root_from(local_app_data: Option<&Path>, temp: &Path) -> PathBuf {
    let root = local_app_data
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| temp.to_path_buf());
    root.join(APP_DIR)
}

/// `%ProgramData%\BlackWall` — the service's data folder, which the tray only ever **reads**.
///
/// The installer gives SYSTEM and Administrators full control and `Users` read-only, so the
/// program-update state and the policy file are readable here and writable only through the
/// elevated one-shot (`blackwall-svc --app-update-policy …`). That is the same boundary the
/// allowlist lives behind, and the reason a policy change from the tray is a UAC prompt.
pub fn service_data_root() -> PathBuf {
    service_data_root_from(
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .as_deref(),
        &std::env::temp_dir(),
    )
}

/// [`service_data_root`] with the environment passed in (tests).
pub fn service_data_root_from(program_data: Option<&Path>, temp: &Path) -> PathBuf {
    let root = program_data
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| temp.to_path_buf());
    root.join(APP_DIR)
}

/// `…\BlackWall\Recovered` — the parent of one folder per incident.
pub fn recovered_root() -> PathBuf {
    per_user_root().join("Recovered")
}

/// `…\BlackWall\exports` — the doctor's JSON exports.
pub fn exports_dir() -> PathBuf {
    per_user_root().join("exports")
}

/// `…\BlackWall\support` — parent of one support bundle per export.
pub fn support_dir() -> PathBuf {
    per_user_root().join("support")
}

/// `…\BlackWall\state` — the tray's single-instance lock.
pub fn state_dir() -> PathBuf {
    per_user_root().join("state")
}

/// `…\BlackWall\temp` — one-shot files that must not outlive the run.
///
/// The elevated doctor repair writes its `--out` document here (hardening wave 13). The
/// folder is under `%LOCALAPPDATA%` for the same reason everything else is: the elevated
/// child runs as *this user* with a raised token, so it can write here, and the unelevated
/// tray can read the answer back and delete it. A file under `%ProgramData%` would fail for
/// the standard user who needs the repair most.
pub fn temp_dir() -> PathBuf {
    per_user_root().join("temp")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four folders the tray creates, each with the name it must answer.
    fn defaults(local: Option<&Path>, temp: &Path) -> Vec<(&'static str, PathBuf)> {
        let root = per_user_root_from(local, temp);
        vec![
            ("recovered", root.join("Recovered")),
            ("exports", root.join("exports")),
            ("support", root.join("support")),
            ("state", root.join("state")),
            ("temp", root.join("temp")),
        ]
    }

    #[test]
    fn every_folder_the_tray_writes_is_under_local_app_data() {
        let local = Path::new(r"C:\Users\me\AppData\Local");
        let temp = Path::new(r"C:\Windows\Temp");
        for (name, path) in defaults(Some(local), temp) {
            assert!(
                path.starts_with(local),
                "{name} is not under LOCALAPPDATA: {}",
                path.display()
            );
            let text = path.to_string_lossy().to_lowercase();
            assert!(
                !text.contains("programdata") && !text.contains("commonappdata"),
                "{name} points at the shared folder a standard user cannot write: {}",
                path.display()
            );
        }
    }

    #[test]
    fn without_local_app_data_the_fallback_is_still_the_users_own_temp_folder() {
        let temp = Path::new("/tmp/session");
        for (name, path) in defaults(None, temp) {
            assert!(path.starts_with(temp), "{name}: {}", path.display());
        }
        // An empty variable behaves like a missing one: `\BlackWall` alone would resolve
        // against the current drive's root, which is not the user's folder.
        for (name, path) in defaults(Some(Path::new("")), temp) {
            assert!(path.starts_with(temp), "{name}: {}", path.display());
        }
    }

    #[test]
    fn the_public_helpers_agree_with_the_injected_root() {
        // The functions the app calls must be the same ones the tests reason about; a helper
        // that quietly joined something else would make the audit above pointless.
        let root = per_user_root();
        assert_eq!(recovered_root(), root.join("Recovered"));
        assert_eq!(exports_dir(), root.join("exports"));
        assert_eq!(support_dir(), root.join("support"));
        assert_eq!(state_dir(), root.join("state"));
        assert_eq!(temp_dir(), root.join("temp"));
    }
}
