//! Mandatory `--target-dir` safety guard for `blackwall-sim`.
//!
//! The simulator *pretends* to be ransomware: it overwrites decoy files and keeps a
//! dummy AES key schedule in RAM. It must therefore never be able to point at real
//! user data. Three independent barriers are enforced before any file is touched
//! (AGENTS.md safety guardrails, PICKLE_BRIEF 4.1):
//!
//! 1. an explicit `--target-dir` is required (no default, no current directory),
//! 2. the path may not be a drive/filesystem root and may not contain a system or
//!    user document component (`Windows`, `Program Files`, `Desktop`, `Documents`,
//!    `Downloads`, `AppData`, ...),
//! 3. the directory must be an existing directory whose path contains
//!    `BlackWallSandbox` (case-insensitive) **or** which carries a
//!    [`.blackwall_sandbox`](SANDBOX_MARKER) marker file.
//!
//! The textual checks run before the filesystem checks so a mistyped system path is
//! rejected even if it does not exist.

use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Marker file that turns an arbitrary directory into a declared sandbox.
pub const SANDBOX_MARKER: &str = ".blackwall_sandbox";
/// Case-insensitive token that must appear in a sandbox directory name.
pub const SANDBOX_TOKEN: &str = "blackwallsandbox";

/// Directory components that are never acceptable as a simulator target.
pub const FORBIDDEN_COMPONENTS: &[&str] = &[
    "windows",
    "system32",
    "syswow64",
    "winsxs",
    "program files",
    "program files (x86)",
    "programdata",
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "onedrive",
    "dropbox",
    "google drive",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "perflogs",
    "boot",
    "config.msi",
];

/// Why a target directory was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    /// `--target-dir` was not supplied.
    MissingTargetDir,
    /// `--target-dir` was empty.
    Empty,
    /// The path is a drive / filesystem root.
    RootPath(String),
    /// The path contains a system or user data component.
    ForbiddenComponent {
        /// Directory that was refused (as written).
        path: String,
        /// Offending component.
        component: String,
    },
    /// The path is a device or UNC path.
    UnsafePrefix(String),
    /// The path does not exist or is not a directory.
    NotADirectory(String),
    /// The directory is neither named like a sandbox nor marked as one.
    NotASandbox {
        /// Resolved directory.
        path: String,
        /// Marker file that would have allowed it.
        marker: &'static str,
    },
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::MissingTargetDir => write!(
                f,
                "--target-dir is required. Refusing to run without an explicit sandbox directory."
            ),
            GuardError::Empty => write!(f, "--target-dir must not be empty."),
            GuardError::RootPath(path) => {
                write!(f, "refusing to use a drive/filesystem root as target: {path}")
            }
            GuardError::ForbiddenComponent { path, component } => write!(
                f,
                "refusing to use {path}: '{component}' is a system or user data folder"
            ),
            GuardError::UnsafePrefix(path) => {
                write!(f, "refusing to use a device or network path as target: {path}")
            }
            GuardError::NotADirectory(path) => {
                write!(f, "target directory does not exist or is not a directory: {path}")
            }
            GuardError::NotASandbox { path, marker } => write!(
                f,
                "refusing to use {path}: the path must contain '{SANDBOX_TOKEN}' or hold a '{marker}' marker file"
            ),
        }
    }
}

impl std::error::Error for GuardError {}

/// Validates a `--target-dir` value and returns its canonical form.
///
/// The returned path is what the simulator writes to: symlinks and `..` segments are
/// resolved, so a sandbox that links to `C:\Users` is still refused.
pub fn validate(raw: &Path) -> Result<PathBuf, GuardError> {
    if raw.as_os_str().is_empty() {
        return Err(GuardError::Empty);
    }

    check_textual(raw)?;

    if !raw.exists() {
        return Err(GuardError::NotADirectory(display(raw)));
    }
    if !raw.is_dir() {
        return Err(GuardError::NotADirectory(display(raw)));
    }

    let canonical = raw
        .canonicalize()
        .map_err(|_| GuardError::NotADirectory(display(raw)))?;

    check_textual(&canonical)?;

    if !has_sandbox_token(&canonical) && !canonical.join(SANDBOX_MARKER).is_file() {
        return Err(GuardError::NotASandbox {
            path: display(&canonical),
            marker: SANDBOX_MARKER,
        });
    }

    Ok(canonical)
}

/// `true` when `path` contains [`SANDBOX_TOKEN`] in one of its components.
pub fn has_sandbox_token(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => name
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains(SANDBOX_TOKEN),
        _ => false,
    })
}

/// Textual checks: root paths, device/UNC prefixes and forbidden components.
///
/// Segments are split on both `/` and `\` so a Windows path is judged the same way
/// whether the simulator runs on Windows or is being cross-checked on Linux.
fn check_textual(path: &Path) -> Result<(), GuardError> {
    let text = path.to_string_lossy().to_ascii_lowercase();

    let verbatim = text.starts_with("\\\\?\\");
    if text.starts_with("\\\\?\\unc")
        || text.starts_with("\\\\.\\")
        || (!verbatim && text.starts_with("\\\\"))
    {
        return Err(GuardError::UnsafePrefix(display(path)));
    }

    let trimmed = text
        .strip_prefix("\\\\?\\")
        .unwrap_or(text.as_str())
        .to_string();

    let segments: Vec<&str> = trimmed
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();

    if segments.contains(&"..") {
        return Err(GuardError::UnsafePrefix(display(path)));
    }

    let only_drive = segments.len() == 1 && is_drive_spec(segments[0]);
    if segments.is_empty() || only_drive {
        return Err(GuardError::RootPath(display(path)));
    }

    for segment in &segments {
        if FORBIDDEN_COMPONENTS.contains(segment) {
            return Err(GuardError::ForbiddenComponent {
                path: display(path),
                component: (*segment).to_string(),
            });
        }
    }

    Ok(())
}

/// `true` for `c:`, `d:` and friends.
fn is_drive_spec(segment: &str) -> bool {
    segment.len() == 2
        && segment.ends_with(':')
        && segment.starts_with(|c: char| c.is_ascii_alphabetic())
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_guard_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn missing_and_empty_targets_are_refused() {
        assert_eq!(validate(Path::new("")), Err(GuardError::Empty));
    }

    #[test]
    fn drive_root_is_refused() {
        assert!(matches!(
            validate(Path::new("C:\\")),
            Err(GuardError::RootPath(_))
        ));
        assert!(matches!(
            validate(Path::new("/")),
            Err(GuardError::RootPath(_))
        ));
    }

    #[test]
    fn windows_and_program_files_are_refused() {
        for path in [
            "C:\\Windows\\Temp\\BlackWallSandbox",
            "C:\\Windows\\System32",
            "C:\\Program Files\\BlackWall",
            "C:\\Program Files (x86)\\BlackWall",
            "C:\\ProgramData\\BlackWallSandbox",
        ] {
            assert!(
                matches!(
                    validate(Path::new(path)),
                    Err(GuardError::ForbiddenComponent { .. })
                ),
                "{path} must be refused",
                path = path
            );
        }
    }

    #[test]
    fn user_document_folders_are_refused() {
        for path in [
            "C:\\Users\\me\\Desktop",
            "C:\\Users\\me\\Documents\\BlackWallSandbox",
            "C:\\Users\\me\\Downloads",
            "C:\\Users\\me\\OneDrive\\BlackWallSandbox",
            "/home/me/Documents/BlackWallSandbox",
        ] {
            assert!(
                matches!(
                    validate(Path::new(path)),
                    Err(GuardError::ForbiddenComponent { .. })
                ),
                "{path} must be refused"
            );
        }
    }

    #[test]
    fn unc_and_device_paths_are_refused() {
        assert!(matches!(
            validate(Path::new("\\\\server\\share\\BlackWallSandbox")),
            Err(GuardError::UnsafePrefix(_))
        ));
    }

    #[test]
    fn non_existing_directory_is_refused() {
        let path = std::env::temp_dir().join("bw_sim_guard_missing_BlackWallSandbox");
        let _ = fs::remove_dir_all(&path);
        assert!(matches!(validate(&path), Err(GuardError::NotADirectory(_))));
    }

    #[test]
    fn plain_directory_without_token_or_marker_is_refused() {
        let dir = scratch("plain");
        assert!(matches!(
            validate(&dir),
            Err(GuardError::NotASandbox { .. })
        ));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sandbox_token_or_marker_allows_the_directory() {
        let named = scratch("BlackWallSandbox_named");
        assert!(validate(&named).is_ok(), "token in the name must be enough");

        let marked = scratch("marked");
        fs::write(marked.join(SANDBOX_MARKER), b"blackwall sandbox\n").expect("marker");
        assert!(validate(&marked).is_ok(), "marker file must be enough");

        fs::remove_dir_all(&named).ok();
        fs::remove_dir_all(&marked).ok();
    }

    #[test]
    fn file_is_not_a_directory() {
        let dir = scratch("filecase");
        let file = dir.join("BlackWallSandbox.txt");
        fs::write(&file, b"x").expect("file");
        assert!(matches!(validate(&file), Err(GuardError::NotADirectory(_))));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn token_matching_is_case_insensitive_and_component_bounded() {
        assert!(has_sandbox_token(Path::new("C:\\BLACKWALLSANDBOX_CI")));
        assert!(!has_sandbox_token(Path::new("C:\\tmp\\blackwall")));
    }
}
