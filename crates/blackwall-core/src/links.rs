//! Links that must never be followed: symbolic links and Windows reparse points.
//!
//! Every recursive walk in BlackWall (the recovery scan, the retention pass, decoy healing)
//! operates on a folder the *user* owns. A link inside that folder is not something those
//! walks have any business following, for two reasons that both end with damage:
//!
//! 1. **Escape.** A link is a door out of the folder. A recovery pass that descends into
//!    `C:\Users\me\Documents\link -> D:\` would read (and offer to rewrite) files that were
//!    never in the incident, and a retention pass would *delete* them.
//! 2. **Infinite recursion.** `Documents\loop -> Documents` is a legal, one-line directory
//!    link. A walker that follows it never finishes, and the pass that was supposed to
//!    protect the machine instead pins a core until it is killed.
//!
//! On POSIX a link is a link: `symlink_metadata` reports `is_symlink()`. Windows has more
//! spellings of the same idea, and `std` reports them as follows (measured, not assumed — the
//! Windows runner says so in hardening wave 7's smoke test):
//!
//! | entry | `file_type().is_symlink()` | `is_dir()` | `FILE_ATTRIBUTE_REPARSE_POINT` |
//! | :--- | :---: | :---: | :---: |
//! | symbolic link (file or directory) | true | false | true |
//! | junction (`mklink /J`) | **true** | **false** | true |
//! | volume mount point | true | false | true |
//! | OneDrive placeholder / dedup file / appexeclink | **false** | false | true |
//!
//! Two things follow, and both matter:
//!
//! 1. `std` treats a junction as a link, so `is_symlink()` protects a walker on this version of
//!    Rust — but that is a *property of the standard library*, not of the file system, and it
//!    was not true of every past version. The reparse attribute is the file system's own answer
//!    and is checked as well, because the remaining reparse tags (cloud placeholders,
//!    deduplicated files) are **not** reported as symlinks at all.
//! 2. The failure mode this module exists for is a walker that asks `fs::metadata()` (which
//!    *follows*) or plain `is_dir()` instead of `symlink_metadata`/`DirEntry::file_type` (which
//!    do not). `metadata()` on a junction returns the target directory, so `is_dir()` is true,
//!    the walk descends, and a `loop -> .` junction never comes back. That was the real gap in
//!    the retention pass, which sized and planned folders with `metadata()`.
//!
//! Everything here is a pure `std` check and compiles (and is tested) on Linux; the Windows
//! attribute branch is exercised by the Windows CI smoke test, which creates real junctions.

use std::fs::{self, Metadata};
use std::io;
use std::path::Path;

/// `FILE_ATTRIBUTE_REPARSE_POINT` from `winnt.h` (same value on every Windows).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Which kind of link a path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// A symbolic link (POSIX `symlink`, Windows `mklink`), to a file or a directory.
    Symbolic,
    /// A Windows reparse point that is not a symbolic link: a junction, a volume mount
    /// point, or another reparse tag (cloud placeholder, deduplicated file).
    ReparsePoint,
}

impl LinkKind {
    /// Stable, greppable name (`symbolic_link`, `reparse_point`) for logs and reports.
    pub const fn name(self) -> &'static str {
        match self {
            LinkKind::Symbolic => "symbolic_link",
            LinkKind::ReparsePoint => "reparse_point",
        }
    }

    /// Human-readable form for a warning that has to explain itself.
    ///
    /// On Windows `std` reports junctions and volume mount points as symbolic links, so the
    /// sentence names them: a user who created a `mklink /J` should not be told about a
    /// "symbolic link" that they never made.
    pub const fn describe(self) -> &'static str {
        match self {
            #[cfg(windows)]
            LinkKind::Symbolic => "a symbolic link or junction",
            #[cfg(not(windows))]
            LinkKind::Symbolic => "a symbolic link",
            LinkKind::ReparsePoint => "a reparse point that is not a symbolic link",
        }
    }
}

/// Classifies metadata that was read **without following links**.
///
/// The caller must pass `symlink_metadata` (or a `DirEntry::file_type`), never `metadata`: the
/// latter follows the link and answers about the target, which is the question this module
/// exists to avoid. On Windows `is_symlink()` already covers junctions and mount points; the
/// attribute check catches the reparse tags `std` does not call links.
pub fn link_kind_of(metadata: &Metadata) -> Option<LinkKind> {
    if metadata.file_type().is_symlink() {
        return Some(LinkKind::Symbolic);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Some(LinkKind::ReparsePoint);
        }
    }
    None
}

/// `Ok(Some(kind))` when `path` itself is a link, `Ok(None)` when it is a plain file or
/// directory, and `Err` when it cannot be read (missing, permission denied).
///
/// A link whose *target* is missing answers `Ok(Some(_))`: the link is still a link, and a
/// walker must still not descend into — or write through — it.
pub fn link_at(path: &Path) -> io::Result<Option<LinkKind>> {
    let metadata = fs::symlink_metadata(path)?;
    Ok(link_kind_of(&metadata))
}

/// `true` when `path` is a link of any kind (and therefore must not be followed).
///
/// An unreadable path is *not* a link: the caller reports the I/O error separately, and a
/// missing entry is already handled by the walker.
pub fn is_link(path: &Path) -> bool {
    matches!(link_at(path), Ok(Some(_)))
}

/// One sentence a walker can put in its warnings list.
///
/// `C:\Users\me\Documents\loop: a reparse point (junction or mount point) is not followed`
pub fn not_followed_warning(path: &Path, kind: LinkKind) -> String {
    format!("{}: {} is not followed", path.display(), kind.describe())
}

/// Comparison key for a path: lower case, `/` separators, no verbatim (`\\?\`) prefix.
///
/// The same file reaches BlackWall under several spellings — `C:\Users\…` from
/// `incident.json`, `\\?\C:\Users\…` after `canonicalize()` or `robust::long_path`, `/`
/// after a JSON round trip (KH-030). Any decision of the form "is this the same folder?"
/// has to recognise all of them, and the two decisions that matter are both destructive if
/// it does not: a checkpoint would redo (or skip) the wrong file, and a retention pass would
/// delete the incident folder the service is writing into.
///
/// Lower-casing on every platform is deliberate. On Linux two names that differ only in case
/// are two folders, so this key can only ever make two *different* paths look equal — and
/// both callers use it to **keep** something (skip a file, keep a folder). Erring towards
/// keeping is the safe direction.
pub fn path_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    text.replace('\\', "/").to_lowercase()
}

/// Why a decoy path could not be used, when the path is a link.
///
/// Kept separate from [`not_followed_warning`] because a decoy is *written*, not walked: the
/// danger there is writing through the link into a file outside the protected folder.
pub fn write_blocked_warning(path: &Path, kind: LinkKind) -> String {
    format!(
        "{}: {} is where a decoy belongs, so nothing was written through it",
        path.display(),
        kind.describe()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_core_links_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_plain_file_and_directory_are_not_links() {
        let dir = temp_dir("plain");
        let file = dir.join("note.txt");
        std::fs::write(&file, b"hello").expect("write");

        assert_eq!(link_at(&file).expect("stat"), None);
        assert_eq!(link_at(&dir).expect("stat"), None);
        assert!(!is_link(&file));
        assert!(!is_link(&dir));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_path_is_an_error_not_a_link() {
        let dir = temp_dir("missing");
        let missing = dir.join("nope");
        assert!(link_at(&missing).is_err());
        assert!(!is_link(&missing), "an unreadable path is not a link");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_symlink_is_recognised_without_following_it() {
        let dir = temp_dir("dir_symlink");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(outside.join("secret.txt"), b"outside").expect("write");
        let link = dir.join("door");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        // The link is a directory *if followed* — which is exactly why the walkers ask this.
        assert!(link.is_dir());
        assert_eq!(link_at(&link).expect("stat"), Some(LinkKind::Symbolic));
        assert!(is_link(&link));
        assert_eq!(
            link_kind_of(&std::fs::metadata(&link).expect("follow")),
            None
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_is_still_a_link() {
        let dir = temp_dir("dangling");
        let link = dir.join("gone");
        std::os::unix::fs::symlink(dir.join("does_not_exist"), &link).expect("symlink");

        assert!(!link.exists(), "a dangling link has no target");
        assert_eq!(link_at(&link).expect("stat"), Some(LinkKind::Symbolic));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_is_one_link_not_an_infinite_walk() {
        let dir = temp_dir("loop");
        let link = dir.join("loop");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");

        // One stat, and the answer is "do not go in there".
        assert_eq!(link_at(&link).expect("stat"), Some(LinkKind::Symbolic));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_warning_sentences_name_the_path_and_the_kind() {
        let path = Path::new("C:\\Users\\me\\Documents\\loop");
        let symbolic = not_followed_warning(path, LinkKind::Symbolic);
        assert!(symbolic.contains("Documents\\loop"), "{symbolic}");
        assert!(symbolic.contains("symbolic link"), "{symbolic}");
        assert!(symbolic.contains("not followed"), "{symbolic}");

        let junction = not_followed_warning(path, LinkKind::ReparsePoint);
        assert!(junction.contains("reparse point"), "{junction}");
        assert!(junction.contains("not followed"), "{junction}");
        // The wording is precise per platform: Windows names junctions, POSIX does not.
        #[cfg(windows)]
        assert!(LinkKind::Symbolic.describe().contains("junction"));
        #[cfg(not(windows))]
        assert_eq!(LinkKind::Symbolic.describe(), "a symbolic link");

        let blocked = write_blocked_warning(path, LinkKind::ReparsePoint);
        assert!(blocked.contains("nothing was written"), "{blocked}");
    }

    #[test]
    fn the_kind_names_are_stable() {
        // The names land in JSON warnings and log lines, so they are part of the contract.
        assert_eq!(LinkKind::Symbolic.name(), "symbolic_link");
        assert_eq!(LinkKind::ReparsePoint.name(), "reparse_point");
        assert_eq!(FILE_ATTRIBUTE_REPARSE_POINT, 0x400);
    }
}
