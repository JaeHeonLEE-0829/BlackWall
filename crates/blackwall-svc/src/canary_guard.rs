//! Second guard for an ETW canary touch (issue #35): the file itself must have changed.
//!
//! ## Why a second check on top of the tracker fix
//!
//! The ETW `Write` event carries no path; the path comes from the `FileObjectTracker`
//! (`etw.rs`). A stale entry for a recycled `FILE_OBJECT` address is what scored
//! `DwarfAxe.exe` (a signed overlay process that never touched the decoy) with
//! `CanaryModify`, and WFP blocked its traffic. The tracker fix evicts the entry at
//! `Cleanup`/`Close`; this module is the independent evidence underneath it: **the decoy on
//! disk must actually differ from the file BlackWall deployed.**
//!
//! Decoys are deterministic: [`blackwall_core::canary::generate_content`] builds the exact
//! bytes for a canonical name (`!00_bw_canary_01.docx`, `zzz_bw_canary_03.pdf`, ...), so
//! "unchanged" needs no stored baseline — the bytes are recomputed and compared. If the file
//! is still byte-for-byte the decoy, the ETW record named a stale `FileObject` and is dropped
//! with a diagnostic line instead of reaching the scorer.
//!
//! ## What is *not* proven unchanged
//!
//! Only [`CanaryState::Pristine`] suppresses the response. A file that is missing (deleted or
//! renamed), a different size, or different bytes is a real change; a path whose name is not
//! one of the four canonical decoys (a ransomware `.locked` twin), or a file that cannot be
//! read, is **unverifiable** and keeps the normal detection path. Failures towards detection
//! are deliberate: a missed real attack is worse than an extra alert, and the actual change
//! is still read from the file, not from the suspect's claim.

use std::io::Read;
use std::path::Path;

use blackwall_core::canary::{self, CanarySpec};
use blackwall_core::links;

use crate::runtime::dos_path;

/// Result of comparing a canary on disk with the decoy BlackWall deployed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryState {
    /// The file differs from the generated decoy (or is gone/renamed): a real modification.
    Changed(&'static str),
    /// The file still holds the exact bytes of the deployed decoy: the ETW touch was stale.
    Pristine,
    /// The file could not be compared (not a canonical decoy name, unreadable): treat as real.
    Unverifiable(&'static str),
}

impl CanaryState {
    /// Short label for the log line.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Changed(reason) | Self::Unverifiable(reason) => reason,
            Self::Pristine => "pristine",
        }
    }

    /// `true` only when the file is proven byte-for-byte unchanged.
    pub const fn is_pristine(self) -> bool {
        matches!(self, Self::Pristine)
    }
}

/// Compares the canary at `path` with the decoy BlackWall deploys under that name.
///
/// `path` may be the NT device path ETW reports (`\Device\HarddiskVolume2\...`); it is
/// translated to a drive path first on Windows (`runtime::dos_path`). Off Windows the path
/// is used as given, which is what the unit tests exercise with a temp folder.
pub fn verify_canary_change(path: &Path) -> CanaryState {
    let translated = dos_path(path);
    let text = translated.to_string_lossy();
    let file_name = text.rsplit(['\\', '/']).next().unwrap_or_default();
    let Some(spec) = CanarySpec::parse(file_name) else {
        // A ransomware twin (`…docx.locked`) or a non-canonical name: no deterministic
        // baseline to compare against. Never suppress on a guess.
        return CanaryState::Unverifiable("not_a_canonical_decoy");
    };
    let expected = canary::generate_content(spec);

    let meta = match std::fs::symlink_metadata(&translated) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Deleted, or renamed to something else: the decoy did change.
            return CanaryState::Changed("missing");
        }
        Err(_) => return CanaryState::Unverifiable("metadata_unreadable"),
    };
    if links::link_kind_of(&meta).is_some() {
        // A link at a decoy path is not the decoy (the deployer never writes through one).
        return CanaryState::Changed("replaced_by_link");
    }
    if !meta.is_file() {
        return CanaryState::Changed("not_a_file");
    }
    if meta.len() != expected.len() as u64 {
        // Truncated or grown: the cheapest positive proof that the write landed (the
        // simulator truncates first, so this is seen even before its payload is complete).
        return CanaryState::Changed("size_changed");
    }

    let Ok(file) = std::fs::File::open(&translated) else {
        // A sharing violation or an access denial means the file is held by something:
        // unverifiable, not unchanged.
        return CanaryState::Unverifiable("open_failed");
    };
    let mut actual = Vec::with_capacity(expected.len() + 1);
    // Bounded: one byte more than the decoy is enough to tell a grown file apart, and a
    // decoy replaced by a huge file was already caught by the length check above.
    if file
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)
        .is_err()
    {
        return CanaryState::Unverifiable("read_failed");
    }
    if actual == expected {
        CanaryState::Pristine
    } else {
        CanaryState::Changed("content_changed")
    }
}

/// `true` only when the file is proven to be the unchanged decoy (the suppress condition).
pub fn is_pristine_decoy(path: &Path) -> bool {
    verify_canary_change(path).is_pristine()
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::canary::{default_set, generate_content};

    /// A fresh temp folder holding one decoy, deployed the way the service does.
    fn deployed(name: &str) -> (std::path::PathBuf, CanarySpec) {
        let spec = default_set()
            .into_iter()
            .find(|spec| spec.file_name() == name)
            .expect("canonical decoy name");
        let dir = std::env::temp_dir().join(format!(
            "bw_canary_guard_{}_{}_{}",
            std::process::id(),
            spec.index,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(name);
        std::fs::write(&path, generate_content(spec)).expect("decoys");
        (path, spec)
    }

    #[test]
    fn an_untouched_decoy_is_pristine() {
        let (path, _) = deployed("zzz_bw_canary_03.pdf");
        assert_eq!(verify_canary_change(&path), CanaryState::Pristine);
        assert!(is_pristine_decoy(&path));
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_grown_or_truncated_decoy_is_changed() {
        let (path, _) = deployed("!00_bw_canary_01.docx");
        // The simulator truncates then writes 12 KiB: either size is a change.
        std::fs::write(&path, b"overwritten").expect("write");
        assert_eq!(
            verify_canary_change(&path),
            CanaryState::Changed("size_changed")
        );
        std::fs::write(&path, generate_content(default_set()[0])).expect("restore");
        assert!(is_pristine_decoy(&path));
        let mut grown = generate_content(default_set()[0]);
        grown.extend_from_slice(b"tail");
        std::fs::write(&path, grown).expect("write");
        assert_eq!(
            verify_canary_change(&path),
            CanaryState::Changed("size_changed")
        );
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_same_size_rewrite_is_detected_by_content() {
        let (path, _) = deployed("zzz_bw_canary_03.pdf");
        let mut content = generate_content(default_set()[2]);
        let last = content.len() - 1;
        content[last] ^= 0xFF;
        std::fs::write(&path, content).expect("write");
        assert_eq!(
            verify_canary_change(&path),
            CanaryState::Changed("content_changed")
        );
        assert!(!is_pristine_decoy(&path));
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_missing_decoy_is_changed() {
        let (path, _) = deployed("zzz_bw_canary_04.txt");
        std::fs::remove_file(&path).expect("remove");
        assert_eq!(verify_canary_change(&path), CanaryState::Changed("missing"));
        assert!(!is_pristine_decoy(&path));
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_renamed_twin_is_not_verifiable_and_never_suppressed() {
        let (path, _) = deployed("!00_bw_canary_01.docx");
        let locked = path.with_file_name("!00_bw_canary_01.docx.locked");
        std::fs::write(&locked, b"encrypted twin").expect("write");
        assert_eq!(
            verify_canary_change(&locked),
            CanaryState::Unverifiable("not_a_canonical_decoy")
        );
        assert!(!is_pristine_decoy(&locked));
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_link_at_a_decoy_path_is_changed() {
        #[cfg(unix)]
        {
            let (path, _) = deployed("zzz_bw_canary_03.pdf");
            let target = path.with_file_name("target.bin");
            std::fs::write(&target, generate_content(default_set()[2])).expect("target");
            std::fs::remove_file(&path).expect("remove decoy");
            std::os::unix::fs::symlink(&target, &path).expect("symlink");
            assert_eq!(
                verify_canary_change(&path),
                CanaryState::Changed("replaced_by_link")
            );
            std::fs::remove_dir_all(path.parent().expect("parent")).ok();
        }
    }

    #[test]
    fn a_parenthesised_path_from_a_device_prefix_is_read_by_file_name() {
        // The guard splits on both separators (the NT device prefix uses backslashes even on
        // the Linux test host, like the other Windows path literals in this crate).
        let (path, _) = deployed("zzz_bw_canary_03.pdf");
        let text = path.to_string_lossy().replace('/', "\\");
        let device_style = format!(r"\Device\HarddiskVolume3{text}");
        // Off Windows dos_path is the identity and the synthetic NT path does not exist —
        // it must be a *changed* answer (missing), never a suppressed pristine one.
        if !cfg!(windows) {
            assert_eq!(
                verify_canary_change(Path::new(&device_style)),
                CanaryState::Changed("missing")
            );
        }
        std::fs::remove_dir_all(path.parent().expect("parent")).ok();
    }
}
