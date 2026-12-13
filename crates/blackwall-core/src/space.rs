//! Free-space forecasting for writes that must not stop half way.
//!
//! A ransomware incident is the worst possible moment to run a disk out of room. The
//! recovery assistant writes a plaintext copy of every verified file, and on a nearly full
//! `C:` that used to mean: the first files land, then one write fails inside
//! `write_all`, and what is left behind is a `.tmp` with a truncated file in it. The user
//! sees "access denied" or "not enough space" per file and has no idea which of their
//! documents are whole.
//!
//! So the batch is *planned* before its first byte is written:
//!
//! 1. The plaintext sizes are already known from the scan header (`BWLK` stores the
//!    plaintext length), so the requirement is an exact sum — not a guess.
//! 2. A margin is added ([`SpacePolicy`]): 32 MiB or 5 % whichever is larger, because the
//!    filesystem needs room for its own metadata, the temporary file exists beside the final
//!    one for a moment, and the machine keeps running while the batch writes.
//! 3. The volume is asked how much room it really has ([`SpaceProbe`]). When the answer is
//!    unknown (`None`: a platform without the call, a permission problem) the batch is
//!    **not** blocked — refusing to recover a user's files because the free-space figure was
//!    unavailable would be worse than the risk it prevents. The verdict says
//!    [`SpaceVerdict::Unknown`] so the report can be honest about it.
//! 4. A shortfall is reported once, before anything is written, with the exact numbers, and
//!    the batch refuses to start (`EXIT_NO_SPACE`). Nothing is left half written.
//!
//! The decision itself is pure arithmetic (`#![forbid(unsafe_code)]`, no OS call), so the
//! whole table — fits, short by a byte, unknown, zero-byte batch, absurd sizes — is unit
//! tested on Linux while the real probe is Windows' `GetDiskFreeSpaceExW`.

use std::path::{Path, PathBuf};

/// Bytes in one mebibyte.
pub const MIB: u64 = 1024 * 1024;

/// How much room to keep free in addition to the bytes being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacePolicy {
    /// Floor of the margin, in bytes.
    pub margin_bytes: u64,
    /// Additional margin as a percentage of the bytes being written.
    pub margin_percent: u64,
}

impl Default for SpacePolicy {
    /// 32 MiB or 5 %, whichever is larger.
    ///
    /// The floor covers a small batch on a volume that has almost nothing left (metadata,
    /// the temporary file, the log line); the percentage covers a very large batch whose
    /// writes are spread over minutes while the system keeps using the disk.
    fn default() -> Self {
        Self {
            margin_bytes: 32 * MIB,
            margin_percent: 5,
        }
    }
}

impl SpacePolicy {
    /// A policy with an explicit floor and percentage (used by tests and `--recover` tuning).
    pub const fn new(margin_bytes: u64, margin_percent: u64) -> Self {
        Self {
            margin_bytes,
            margin_percent,
        }
    }

    /// The margin this policy adds to a batch of `body_bytes`.
    pub fn margin_for(&self, body_bytes: u64) -> u64 {
        let percent = body_bytes.saturating_mul(self.margin_percent.min(100)) / 100;
        self.margin_bytes.max(percent)
    }
}

/// What the volume said when asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceVerdict {
    /// The volume has room for the batch and the margin.
    Fits {
        /// Bytes available to this user on the volume.
        available: u64,
    },
    /// The batch fits only if nothing else needs the disk.
    Tight {
        /// Bytes available to this user on the volume.
        available: u64,
    },
    /// The batch would not fit: writing it would fail part way.
    Short {
        /// Bytes available to this user on the volume.
        available: u64,
        /// Bytes the batch needs (plaintext + margin).
        needed: u64,
        /// `needed - available`.
        shortfall: u64,
    },
    /// The free-space figure could not be read; the batch proceeds.
    Unknown {
        /// Why the figure is missing.
        reason: String,
    },
}

impl SpaceVerdict {
    /// `true` when the batch must not start.
    pub fn blocks(&self) -> bool {
        matches!(self, SpaceVerdict::Short { .. })
    }

    /// Stable name for JSON and the CLI.
    pub const fn name(&self) -> &'static str {
        match self {
            SpaceVerdict::Fits { .. } => "fits",
            SpaceVerdict::Tight { .. } => "tight",
            SpaceVerdict::Short { .. } => "short",
            SpaceVerdict::Unknown { .. } => "unknown",
        }
    }

    /// Bytes available, when they are known.
    pub fn available(&self) -> Option<u64> {
        match self {
            SpaceVerdict::Fits { available }
            | SpaceVerdict::Tight { available }
            | SpaceVerdict::Short { available, .. } => Some(*available),
            SpaceVerdict::Unknown { .. } => None,
        }
    }
}

/// The plan for one batch: what it needs, what is there, and the verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceForecast {
    /// Folder (or volume) the requirement was measured against.
    pub target: PathBuf,
    /// Plaintext bytes the batch will write.
    pub body_bytes: u64,
    /// Margin added on top (see [`SpacePolicy::margin_for`]).
    pub margin_bytes: u64,
    /// `body_bytes + margin_bytes`.
    pub needed_bytes: u64,
    /// Files the requirement was summed over.
    pub files: usize,
    /// What the volume answered.
    pub verdict: SpaceVerdict,
}

impl SpaceForecast {
    /// Human sentence for the report (`need 412.0 MiB … have 96.5 MiB`).
    pub fn describe(&self) -> String {
        let needed = human_bytes(self.needed_bytes);
        match &self.verdict {
            SpaceVerdict::Fits { available } => format!(
                "{} file(s) need {needed} (margin {}); {} has {} free",
                self.files,
                human_bytes(self.margin_bytes),
                self.target.display(),
                human_bytes(*available)
            ),
            SpaceVerdict::Tight { available } => format!(
                "{} file(s) need {needed} and {} has {}. It fits with very little to spare",
                self.files,
                self.target.display(),
                human_bytes(*available)
            ),
            SpaceVerdict::Short {
                available,
                shortfall,
                ..
            } => format!(
                "{} file(s) need {needed} but {} has only {}: short by {}. Nothing was written",
                self.files,
                self.target.display(),
                human_bytes(*available),
                human_bytes(*shortfall)
            ),
            SpaceVerdict::Unknown { reason } => format!(
                "{} file(s) need {needed}; the free space on {} could not be read ({reason}), so the batch proceeds",
                self.files,
                self.target.display()
            ),
        }
    }

    /// The JSON object the `--recover` document carries.
    pub fn to_json(&self) -> serde_json::Value {
        let mut object = serde_json::json!({
            "target": self.target.display().to_string(),
            "files": self.files,
            "body_bytes": self.body_bytes,
            "margin_bytes": self.margin_bytes,
            "needed_bytes": self.needed_bytes,
            "verdict": self.verdict.name(),
            "available_bytes": self.verdict.available(),
        });
        if let SpaceVerdict::Short { shortfall, .. } = &self.verdict {
            object["shortfall_bytes"] = serde_json::json!(shortfall);
        }
        if let SpaceVerdict::Unknown { reason } = &self.verdict {
            object["reason"] = serde_json::json!(reason);
        }
        object
    }

    /// The one-line `notes`/`warnings` entry used when the gate blocks a batch.
    pub fn blocking_message(&self) -> String {
        match &self.verdict {
            SpaceVerdict::Short {
                available,
                needed,
                shortfall,
            } => format!(
                "not enough free space to recover safely: {} file(s) need {} but {} has {} (short by {}). \
                 Nothing was written. Free space on that volume (empty the Recycle Bin, move the \
                 incident folder, or pass --recover-output pointing at another drive) and run again — \
                 files already recovered are skipped, so a second run only does the rest",
                self.files,
                human_bytes(*needed),
                self.target.display(),
                human_bytes(*available),
                human_bytes(*shortfall)
            ),
            _ => self.describe(),
        }
    }
}

/// A free-space figure the batch can be planned against.
///
/// The trait exists so the decision is unit tested on Linux with a fixed number while the
/// Windows build asks `GetDiskFreeSpaceExW` (see `blackwall-svc`'s probe).
pub trait SpaceProbe {
    /// Bytes available to this user on the volume that holds `path`, if the platform can
    /// say. A path that does not exist yet is allowed: the probe walks up to a parent.
    fn available_bytes(&self, path: &Path) -> Option<u64>;
}

/// The probe used when no OS answer is wanted: everything is [`SpaceVerdict::Unknown`].
#[derive(Debug, Default, Clone, Copy)]
pub struct UnknownSpace;

impl SpaceProbe for UnknownSpace {
    fn available_bytes(&self, _path: &Path) -> Option<u64> {
        None
    }
}

/// A probe with a fixed answer (tests, and `--recover --space-available <BYTES>` for
/// reproducing a full disk on a healthy machine).
#[derive(Debug, Clone, Copy)]
pub struct FixedSpace(pub Option<u64>);

impl SpaceProbe for FixedSpace {
    fn available_bytes(&self, _path: &Path) -> Option<u64> {
        self.0
    }
}

impl SpaceProbe for Option<u64> {
    fn available_bytes(&self, _path: &Path) -> Option<u64> {
        *self
    }
}

/// Plans a batch of `body_bytes` in `files` files against `target`.
///
/// `tight` (the second element of the result of [`forecast_verdict`]) means "fits, but with
/// less than a quarter of the margin to spare" — the report says so without blocking.
pub fn forecast(
    target: &Path,
    body_bytes: u64,
    files: usize,
    policy: &SpacePolicy,
    probe: &dyn SpaceProbe,
) -> SpaceForecast {
    let margin_bytes = policy.margin_for(body_bytes);
    let needed_bytes = body_bytes.saturating_add(margin_bytes);
    // An empty batch is never blocked: there is nothing to write, so there is nothing to
    // truncate. Without this a second `--recover` run (every file already done) would be
    // refused on a full disk instead of telling the user their files are there.
    let verdict = if files == 0 && body_bytes == 0 {
        match probe.available_bytes(target) {
            Some(available) => SpaceVerdict::Fits { available },
            None => SpaceVerdict::Unknown {
                reason: "this platform or account cannot report free space".to_string(),
            },
        }
    } else {
        match probe.available_bytes(target) {
            Some(available) => forecast_verdict(needed_bytes, margin_bytes, available),
            None => SpaceVerdict::Unknown {
                reason: "this platform or account cannot report free space".to_string(),
            },
        }
    };
    SpaceForecast {
        target: target.to_path_buf(),
        body_bytes,
        margin_bytes,
        needed_bytes,
        files,
        verdict,
    }
}

/// The comparison itself: `needed + headroom` against what is there.
///
/// Room is "tight" when the batch fits but leaves less than a quarter of its own margin
/// free afterwards: that is the state where the *next* thing the user does runs out.
pub fn forecast_verdict(needed_bytes: u64, margin_bytes: u64, available: u64) -> SpaceVerdict {
    if available < needed_bytes {
        return SpaceVerdict::Short {
            available,
            needed: needed_bytes,
            shortfall: needed_bytes - available,
        };
    }
    let headroom = available - needed_bytes;
    if headroom < margin_bytes / 4 {
        SpaceVerdict::Tight { available }
    } else {
        SpaceVerdict::Fits { available }
    }
}

/// Bytes as the report prints them (`412.0 MiB`, `1.2 GiB`, `900 B`).
pub fn human_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    if bytes < KIB {
        return format!("{bytes} B");
    }
    if bytes < MIB {
        return format!("{:.1} KiB", bytes as f64 / KIB as f64);
    }
    if bytes < 1024 * MIB {
        return format!("{:.1} MiB", bytes as f64 / MIB as f64);
    }
    format!("{:.1} GiB", bytes as f64 / (1024.0 * MIB as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> SpacePolicy {
        SpacePolicy::default()
    }

    #[test]
    fn the_margin_is_the_larger_of_the_floor_and_a_percentage() {
        let policy = policy();
        // Small batch: the 32 MiB floor wins over 5 %.
        assert_eq!(policy.margin_for(10 * MIB), 32 * MIB);
        // Large batch: 5 % of 4 GiB is 204.8 MiB, which is more than the floor.
        assert_eq!(policy.margin_for(4 * 1024 * MIB), 4 * 1024 * MIB * 5 / 100);
    }

    #[test]
    fn a_batch_that_fits_with_room_says_fits() {
        let available = 10 * 1024 * MIB;
        let plan = forecast(
            Path::new("/tmp"),
            100 * MIB,
            3,
            &policy(),
            &FixedSpace(Some(available)),
        );
        assert!(
            matches!(plan.verdict, SpaceVerdict::Fits { available: seen } if seen == available),
            "{:?}",
            plan.verdict
        );
        assert_eq!(plan.needed_bytes, 132 * MIB);
        assert!(!plan.verdict.blocks());
        assert!(plan.describe().contains("free"));
    }

    #[test]
    fn one_byte_short_blocks_the_batch_and_says_by_how_much() {
        let body = 64 * MIB;
        let needed = body + policy().margin_for(body);
        let plan = forecast(
            Path::new("/tmp"),
            body,
            2,
            &policy(),
            &FixedSpace(Some(needed - 1)),
        );
        match &plan.verdict {
            SpaceVerdict::Short {
                available,
                needed: reported,
                shortfall,
            } => {
                assert_eq!(*available, needed - 1);
                assert_eq!(*reported, needed);
                assert_eq!(*shortfall, 1);
            }
            other => panic!("expected Short, got {other:?}"),
        }
        assert!(plan.verdict.blocks());
        let message = plan.blocking_message();
        assert!(message.contains("Nothing was written"), "{message}");
        assert!(message.contains("short by 1 B"), "{message}");
    }

    #[test]
    fn exactly_enough_is_tight_not_short() {
        let body = 64 * MIB;
        let needed = body + policy().margin_for(body);
        let plan = forecast(
            Path::new("/tmp"),
            body,
            1,
            &policy(),
            &FixedSpace(Some(needed)),
        );
        assert!(
            matches!(plan.verdict, SpaceVerdict::Tight { .. }),
            "{:?}",
            plan.verdict
        );
        assert!(!plan.verdict.blocks());
    }

    #[test]
    fn an_unreadable_figure_never_blocks_a_recovery() {
        let plan = forecast(Path::new("/tmp"), 100 * MIB, 1, &policy(), &UnknownSpace);
        assert!(
            matches!(plan.verdict, SpaceVerdict::Unknown { .. }),
            "{:?}",
            plan.verdict
        );
        assert!(!plan.verdict.blocks());
        assert!(plan.describe().contains("proceeds"));
        assert_eq!(plan.to_json()["verdict"], "unknown");
        assert!(plan.to_json()["available_bytes"].is_null());
    }

    #[test]
    fn an_empty_batch_needs_only_the_margin_and_is_never_blocked() {
        let plan = forecast(Path::new("C:\\"), 0, 0, &policy(), &FixedSpace(Some(0)));
        assert_eq!(plan.needed_bytes, 32 * MIB);
        assert!(
            !plan.verdict.blocks(),
            "a batch with nothing to write must not be refused on a full disk"
        );
        let roomy = forecast(
            Path::new("C:\\"),
            0,
            0,
            &policy(),
            &FixedSpace(Some(32 * MIB)),
        );
        assert!(!roomy.verdict.blocks());
    }

    #[test]
    fn absurd_sizes_do_not_overflow() {
        let plan = forecast(
            Path::new("/tmp"),
            u64::MAX,
            1,
            &policy(),
            &FixedSpace(Some(u64::MAX)),
        );
        // Saturation, not a panic: the numbers are wrong either way, but a report that says
        // "short by …" beats an arithmetic overflow in a recovery run.
        assert_eq!(plan.needed_bytes, u64::MAX);
        assert!(!plan.verdict.blocks());
    }

    #[test]
    fn the_json_document_carries_the_numbers_the_user_needs() {
        let plan = forecast(
            Path::new("D:\\incident"),
            200 * MIB,
            7,
            &policy(),
            &FixedSpace(Some(100 * MIB)),
        );
        let json = plan.to_json();
        assert_eq!(json["files"], 7);
        assert_eq!(json["body_bytes"], 200 * MIB);
        assert_eq!(json["needed_bytes"], 232 * MIB);
        assert_eq!(json["available_bytes"], 100 * MIB);
        assert_eq!(json["shortfall_bytes"], 132 * MIB);
        assert_eq!(json["verdict"], "short");
        assert_eq!(json["target"], "D:\\incident");
    }

    #[test]
    fn bytes_are_printed_the_way_a_person_reads_them() {
        assert_eq!(human_bytes(900), "900 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * MIB), "5.0 MiB");
        assert_eq!(human_bytes(3 * 1024 * MIB), "3.0 GiB");
    }

    #[test]
    fn a_policy_cannot_add_more_than_a_hundred_percent() {
        let policy = SpacePolicy::new(0, 500);
        assert_eq!(policy.margin_for(1000), 1000);
    }
}
