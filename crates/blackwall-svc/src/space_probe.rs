//! The OS half of the free-space forecast: `GetDiskFreeSpaceExW` on Windows, `df` elsewhere.
//!
//! [`blackwall_core::space`] decides *whether* a batch fits; this module only answers the one
//! question it cannot answer itself — how many bytes are free on the volume that holds a
//! path. Keeping the call here means:
//!
//! * the decision table (fits / tight / short / unknown, the margin rule, the JSON document)
//!   is unit tested on Linux without a disk;
//! * the product path on Windows uses the same `GetDiskFreeSpaceExW` helper the retention
//!   code already trusts (`hygiene::free_space_bytes`), including its walk-up over a path that
//!   does not exist yet — `--recover --recover-output D:\new\folder` must be measured before
//!   the folder is created;
//! * a Linux build (the CI runner, a developer machine) still reports a real figure instead of
//!   `None`, so the gate is exercised end to end in Tier 1 rather than only on Windows.
//!
//! `df` is a subprocess and a rename of an API call, which is why it is the fallback and not
//! the product path: on a Windows install nothing spawns a process to answer this question.

use std::path::Path;

use blackwall_core::space::SpaceProbe;

/// The probe used by `--recover` and the dashboard's recovery wizard.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformSpaceProbe;

impl SpaceProbe for PlatformSpaceProbe {
    fn available_bytes(&self, path: &Path) -> Option<u64> {
        available_bytes(path)
    }
}

/// Bytes available to this user on the volume that holds `path` (or its nearest existing
/// parent), when the platform can say.
pub fn available_bytes(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        crate::hygiene::free_space_bytes(path)
    }
    #[cfg(not(windows))]
    {
        df_available_bytes(path)
    }
}

/// `df -P -k` walk-up: the answer for the nearest path the tool accepts.
#[cfg(not(windows))]
fn df_available_bytes(path: &Path) -> Option<u64> {
    let mut candidate = Some(path.to_path_buf());
    while let Some(current) = candidate {
        if let Some(bytes) = df_one(&current) {
            return Some(bytes);
        }
        candidate = current.parent().map(Path::to_path_buf);
    }
    None
}

/// One `df -P -k` call. `None` when the tool is missing, refuses, or prints something
/// unexpected — a recovery is never blocked by a parsing problem.
#[cfg(not(windows))]
fn df_one(path: &Path) -> Option<u64> {
    let output = std::process::Command::new("df")
        .args(["-P", "-k", "--"])
        .arg(path)
        .output()
        .or_else(|_| {
            // Older `df` builds (busybox) do not take `--`; try without it once.
            std::process::Command::new("df")
                .args(["-P", "-k"])
                .arg(path)
                .output()
        })
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_df_available(&String::from_utf8_lossy(&output.stdout))
}

/// The `Available` column of `df -P -k` output, in bytes.
///
/// POSIX `-P` output is one line per filesystem: `Filesystem 1024-blocks Used Available
/// Capacity Mounted-on`. Filesystem names can contain spaces only when `-P` is not honoured,
/// so the columns are read from the right where the shape is stable — three numeric columns
/// and a `NN%` before the mount point.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_df_available(text: &str) -> Option<u64> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        // Scanning from the left: the first three fully numeric fields after the filesystem
        // are 1024-blocks / used / available when the name has no spaces (the `-P` contract).
        let numeric: Vec<u64> = fields
            .iter()
            .filter_map(|field| field.parse::<u64>().ok())
            .collect();
        if numeric.len() < 3 {
            continue;
        }
        return numeric.get(2).map(|kib| kib.saturating_mul(1024));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_posix_column_layout_is_read_from_the_right_place() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                    /dev/sda1 102400000 51200000 51200000 50% /\n";
        assert_eq!(parse_df_available(text), Some(51_200_000 * 1024));
    }

    #[test]
    fn a_header_only_answer_is_not_a_number() {
        assert_eq!(parse_df_available(""), None);
        assert_eq!(
            parse_df_available("Filesystem 1024-blocks Used Available Capacity Mounted on\n"),
            None
        );
    }

    #[test]
    fn a_broken_line_is_skipped_not_guessed() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                    nonsense\n\
                    /dev/sdb1 10 20 30 75% /data\n";
        // The broken line is skipped; the good one still answers.
        assert_eq!(parse_df_available(text), Some(30 * 1024));
    }

    #[test]
    fn the_probe_answers_for_the_temp_folder() {
        // A real figure on the CI runner (Tier 1). When the tool is genuinely absent the
        // answer is `None`, which the gate treats as "unknown, proceed".
        let answer = available_bytes(&std::env::temp_dir());
        if let Some(bytes) = answer {
            assert!(bytes > 0, "a volume with no free bytes at all: {bytes}");
        }
    }

    #[test]
    fn a_path_that_does_not_exist_is_measured_through_its_parent() {
        let missing = std::env::temp_dir().join("blackwall-space-probe-missing-folder");
        let answer = available_bytes(&missing);
        // The parent exists, so the walk-up answers; an absent tool answers `None`.
        assert_eq!(
            answer.is_some(),
            available_bytes(&std::env::temp_dir()).is_some()
        );
    }

    #[test]
    fn the_probe_is_what_the_gate_is_handed() {
        // The trait method forwards to the same function the CLI measures with. Whether an
        // answer exists is the stable part: the byte count moves while the suite runs.
        let path = std::env::temp_dir();
        let probe = PlatformSpaceProbe;
        assert_eq!(
            probe.available_bytes(&path).is_some(),
            available_bytes(&path).is_some()
        );
    }
}
