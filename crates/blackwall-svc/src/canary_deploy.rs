//! Canary (decoy) deployment.
//!
//! When the service starts it scatters the four canonical decoys
//! ([`blackwall_core::canary::default_set`]) through every protected folder: two that
//! sort to the very top of the directory and two that sort to the very bottom, so an
//! alphabetical traversal hits a decoy almost immediately (TDD 3.1.A).
//!
//! Deployment is idempotent and never overwrites an existing decoy: a file that is being
//! written right now is exactly the evidence we want to keep.
//!
//! ## A decoy path that is a link is never written
//!
//! `create_new` — not `write` after an `exists()` check — is what makes this safe. A decoy
//! path occupied by a symbolic link (or a Windows junction) is not a decoy: `fs::write` would
//! follow it and create or overwrite a file wherever it points, which is a write outside the
//! protected folder, made by the defence tool itself (hardening wave 7). `create_new` fails
//! when *anything* is at the path, a link included, so the write cannot be redirected, and the
//! link is reported instead of being silently replaced.

use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};

use blackwall_core::canary::{default_set, generate_content};
use blackwall_core::links;
use blackwall_core::read_canary::{self, ReadCanaryId};

/// Outcome of one deployment pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeployReport {
    /// Directory the decoys were deployed into.
    pub directory: PathBuf,
    /// Decoys written by this pass.
    pub created: Vec<PathBuf>,
    /// Decoys that already existed.
    pub existing: Vec<PathBuf>,
    /// Deployment errors (the pass continues with the remaining decoys).
    pub errors: Vec<String>,
}

impl DeployReport {
    /// All expected decoy paths, whether freshly created or pre-existing.
    pub fn all_paths(&self) -> Vec<PathBuf> {
        let mut paths = self.created.clone();
        paths.extend(self.existing.iter().cloned());
        paths
    }
}

/// Paths of the four canonical decoys inside `directory`.
pub fn canary_paths(directory: &Path) -> Vec<PathBuf> {
    default_set()
        .into_iter()
        .map(|spec| directory.join(spec.file_name()))
        .collect()
}

/// Deploys the canonical decoys into `directory`, skipping existing files.
///
/// Three outcomes per decoy: **created** (this pass wrote it), **existing** (a real file is
/// already there, which is the evidence we want to keep), or an **error** — which includes a
/// path occupied by a link, because writing through it would land outside the folder.
pub fn deploy_canaries(directory: &Path) -> DeployReport {
    let mut report = DeployReport {
        directory: directory.to_path_buf(),
        ..DeployReport::default()
    };

    for spec in default_set() {
        let path = directory.join(spec.file_name());
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if let Some(kind) = links::link_kind_of(&meta) {
                    report
                        .errors
                        .push(links::write_blocked_warning(&path, kind));
                    continue;
                }
                report.existing.push(path);
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                report.errors.push(format!("{}: {err}", path.display()));
                continue;
            }
        }
        // `create_new` is the check and the write in one step: if a link (or a file) appeared
        // between the stat above and here, the open fails instead of writing through it.
        match write_new(&path, &generate_content(spec)) {
            Ok(()) => report.created.push(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => report.existing.push(path),
            Err(err) => report.errors.push(format!("{}: {err}", path.display())),
        }
    }

    report
}

/// Creates `path` and writes `bytes`, refusing to reuse anything already there.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

/// Deploys canaries into every directory, returning one report per directory.
pub fn deploy_canaries_into(directories: &[PathBuf]) -> Vec<DeployReport> {
    directories
        .iter()
        .map(|directory| deploy_canaries(directory))
        .collect()
}

/// Paths of the three Read-Canary honey-tokens inside `directory` (Phase 4, Task 4-2).
pub fn read_canary_paths(directory: &Path) -> Vec<PathBuf> {
    read_canary::default_set()
        .into_iter()
        .map(|spec| directory.join(spec.name))
        .collect()
}

/// Deploys the Read-Canary honey-tokens into `directory`, skipping existing files.
///
/// The same rules as [`deploy_canaries`]: `create_new` is the check and the write in one
/// step, a symlink/junction at a honey-token path is refused and reported (never followed),
/// and the user's real `.env`/`.ssh`/`.aws` files are never named or touched.
pub fn deploy_read_canaries(directory: &Path) -> DeployReport {
    let mut report = DeployReport {
        directory: directory.to_path_buf(),
        ..DeployReport::default()
    };

    for spec in read_canary::default_set() {
        let path = directory.join(spec.name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if let Some(kind) = links::link_kind_of(&meta) {
                    report
                        .errors
                        .push(links::write_blocked_warning(&path, kind));
                    continue;
                }
                report.existing.push(path);
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                report.errors.push(format!("{}: {err}", path.display()));
                continue;
            }
        }
        match write_new(&path, &read_canary::content_for(&spec)) {
            Ok(()) => report.created.push(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => report.existing.push(path),
            Err(err) => report.errors.push(format!("{}: {err}", path.display())),
        }
    }

    report
}

/// Deploys the Read-Canary honey-tokens into every directory.
pub fn deploy_read_canaries_into(directories: &[PathBuf]) -> Vec<DeployReport> {
    directories
        .iter()
        .map(|directory| deploy_read_canaries(directory))
        .collect()
}

/// Collects `(volume serial, file id)` of the honey-tokens that really exist on disk.
///
/// Feeds the minifilter policy table (max 64; duplicates and links are skipped). Off Windows,
/// or when a file cannot be opened, nothing is collected for it — the file-name gate still
/// works and the doctor reports the passive (no-driver) state.
pub fn read_canary_identities(directories: &[PathBuf]) -> Vec<ReadCanaryId> {
    let mut ids = Vec::new();
    for directory in directories {
        for path in read_canary_paths(directory) {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if links::link_kind_of(&meta).is_none() && meta.is_file() => {}
                _ => continue,
            }
            if let Some(id) = file_identity(&path) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
                if ids.len() >= read_canary::MAX_READ_CANARIES {
                    return ids;
                }
            }
        }
    }
    ids
}

/// `(volume serial, file id)` of one open file.
fn file_identity(path: &Path) -> Option<ReadCanaryId> {
    #[cfg(windows)]
    {
        imp::file_identity(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::io::AsRawHandle;

    use blackwall_core::read_canary::ReadCanaryId;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    use std::path::Path;

    pub fn file_identity(path: &Path) -> Option<ReadCanaryId> {
        let file = std::fs::File::open(path).ok()?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` owns a live handle for the duration of the call.
        let ok =
            unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.is_ok();
        if !ok {
            return None;
        }
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Some(ReadCanaryId::from_index(info.dwVolumeSerialNumber, index))
    }
}

/// Creates the directory (and parents) if needed; helper for start-up paths.
pub fn ensure_directory(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_canary_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn deploy_writes_the_four_canonical_decoys() {
        let dir = temp_dir("deploy");
        let report = deploy_canaries(&dir);

        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.created.len(), 4);
        assert!(report.existing.is_empty());

        for name in [
            "!00_bw_canary_01.docx",
            "!00_bw_canary_02.xlsx",
            "zzz_bw_canary_03.pdf",
            "zzz_bw_canary_04.txt",
        ] {
            let path = dir.join(name);
            assert!(path.is_file(), "{} missing", path.display());
            let bytes = std::fs::read(&path).expect("read");
            assert!(!bytes.is_empty());
            assert!(
                blackwall_core::canary::is_canary_path(&path),
                "{name} must match the canary matcher"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn deploy_is_idempotent_and_never_overwrites() {
        let dir = temp_dir("idempotent");
        let first = deploy_canaries(&dir);
        assert_eq!(first.created.len(), 4);

        let marker = dir.join("!00_bw_canary_01.docx");
        std::fs::write(&marker, b"tampered-by-test").expect("write");
        let bytes_before = std::fs::read(&marker).expect("read");

        let second = deploy_canaries(&dir);
        assert!(second.created.is_empty());
        assert_eq!(second.existing.len(), 4);
        assert_eq!(std::fs::read(&marker).expect("read"), bytes_before);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn canary_paths_lists_the_documented_names() {
        let dir = Path::new("sandbox");
        let names: Vec<String> = canary_paths(dir)
            .iter()
            .map(|path| {
                path.file_name()
                    .expect("file name")
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        assert_eq!(
            names,
            vec![
                "!00_bw_canary_01.docx",
                "!00_bw_canary_02.xlsx",
                "zzz_bw_canary_03.pdf",
                "zzz_bw_canary_04.txt",
            ]
        );
    }

    #[test]
    fn deploy_into_missing_directory_reports_errors_without_panicking() {
        let missing = temp_dir("missing").join("nope");
        let reports = deploy_canaries_into(&[missing]);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].errors.len(), 4);
        assert!(reports[0].created.is_empty());
    }

    #[test]
    fn ensure_directory_creates_parents() {
        let base = temp_dir("ensure");
        let nested = base.join("a").join("b");
        ensure_directory(&nested).expect("create");
        assert!(nested.is_dir());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn read_canaries_are_deployed_idempotently_and_hold_no_real_secret() {
        let dir = temp_dir("read-canary");
        let first = deploy_read_canaries(&dir);
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert_eq!(first.created.len(), 3);
        for path in read_canary_paths(&dir) {
            assert!(path.is_file(), "{}", path.display());
            assert!(blackwall_core::is_read_canary_path(&path));
            let text = std::fs::read_to_string(&path).expect("utf8");
            assert!(text.starts_with(blackwall_core::READ_CANARY_MARKER));
        }
        let second = deploy_read_canaries(&dir);
        assert!(second.created.is_empty());
        assert_eq!(second.existing.len(), 3);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_read_canary_path_that_is_a_link_is_refused_not_written_through() {
        let dir = temp_dir("read-canary-link");
        let outside = temp_dir("read-canary-link-outside");
        let target = outside.join("real.env");
        let link = dir.join(".env.bw_rcanary");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let report = deploy_read_canaries(&dir);
        assert_eq!(report.created.len(), 2);
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(!target.exists(), "nothing was written through the link");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: a decoy path that is a link is never written through
    // -----------------------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_decoy_path_that_is_a_link_is_refused_not_written_through() {
        let dir = temp_dir("link-dangling");
        let outside = temp_dir("link-dangling-outside");
        let target = outside.join("target.docx");
        let link = dir.join("!00_bw_canary_01.docx");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let report = deploy_canaries(&dir);

        assert_eq!(
            report.created.len(),
            3,
            "the other three are ordinary files"
        );
        assert!(
            !target.exists(),
            "writing through the link would have created a file outside the folder"
        );
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(
            report.errors[0].contains("nothing was written"),
            "{:?}",
            report.errors
        );
        assert!(
            blackwall_core::links::is_link(&link),
            "the link is reported, not replaced"
        );

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_decoy_path_that_links_to_an_existing_file_leaves_it_alone() {
        let dir = temp_dir("link-existing");
        let outside = temp_dir("link-existing-outside");
        let target = outside.join("important.docx");
        std::fs::write(&target, b"the user's real document").expect("write");
        let link = dir.join("zzz_bw_canary_04.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let report = deploy_canaries(&dir);

        assert_eq!(report.created.len(), 3);
        assert_eq!(
            std::fs::read(&target).expect("read"),
            b"the user's real document",
            "a decoy write must never reach the link's target"
        );
        assert!(
            report.existing.iter().all(|path| path != &link),
            "a link is not an existing decoy"
        );
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
