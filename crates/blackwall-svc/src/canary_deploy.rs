//! Canary (decoy) deployment.
//!
//! When the service starts it scatters the four canonical decoys
//! ([`blackwall_core::canary::default_set`]) through every protected folder: two that
//! sort to the very top of the directory and two that sort to the very bottom, so an
//! alphabetical traversal hits a decoy almost immediately (TDD 3.1.A).
//!
//! Deployment is idempotent and never overwrites an existing decoy: a file that is being
//! written right now is exactly the evidence we want to keep.

use std::io;
use std::path::{Path, PathBuf};

use blackwall_core::canary::{default_set, generate_content};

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
pub fn deploy_canaries(directory: &Path) -> DeployReport {
    let mut report = DeployReport {
        directory: directory.to_path_buf(),
        ..DeployReport::default()
    };

    for spec in default_set() {
        let path = directory.join(spec.file_name());
        if path.exists() {
            report.existing.push(path);
            continue;
        }
        match std::fs::write(&path, generate_content(spec)) {
            Ok(()) => report.created.push(path),
            Err(err) => report.errors.push(format!("{}: {err}", path.display())),
        }
    }

    report
}

/// Deploys canaries into every directory, returning one report per directory.
pub fn deploy_canaries_into(directories: &[PathBuf]) -> Vec<DeployReport> {
    directories
        .iter()
        .map(|directory| deploy_canaries(directory))
        .collect()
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
}
