//! # BlackWall core
//!
//! Platform-independent building blocks of **BlackWall**, a lightweight one-click
//! ransomware defence and response system.
//!
//! Everything in this crate must compile and pass its unit tests on Linux as well as
//! on Windows. Windows-only OS APIs (`NtSuspendProcess`, WFP, `ReadDirectoryChangesW`,
//! ETW, tray icons) live behind the traits in [`traits`] and are implemented by
//! `blackwall-svc` / `blackwall-tray` under `#[cfg(windows)]`; in-memory mocks live in
//! this crate so the whole detect → freeze → isolate → dump pipeline is testable
//! without a Windows host (see [`pipeline`]).
//!
//! Module map:
//!
//! | Module | Responsibility |
//! | :--- | :--- |
//! | [`atomic`] | Whole-file replacement with a per-writer temporary, and a directory lock two processes can share |
//! | [`entropy`] | 3-chunk (head/mid/tail, max 12 KiB) sampled Shannon entropy |
//! | [`scorer`] | 10-second sliding-window weighted behavioural scorer per PID / process group |
//! | [`ipc`] | Named-pipe JSON schemas ([`ipc::AlertEvent`], [`ipc::StatusSnapshot`], [`ipc::UserAction`]) |
//! | [`lineage`] | Process lineage (upward + downward), PID-reuse defence and the two-layer trust boundary |
//! | [`canary`] | Canary file naming, low-entropy decoy content and path matcher |
//! | [`decoy`] | Decoy-watchdog registry and kill-attempt report shared with the test harness |
//! | [`key_scanner`] | AES-128/192/256 key-schedule consistency scanner |
//! | [`links`] | Symbolic links and Windows reparse points that a walk must never follow |
//! | [`recover`] | Pure-Rust AES decryption, the `BWLK` container and the extracted-key recovery assistant |
//! | [`robust`] | Reading damaged artifacts: BOM/UTF-16, empty or truncated JSON, key salvage, I/O messages |
//! | [`singleton`] | One process per role: stale-lock reclamation, PID reuse, unwritable-folder fallback |
//! | [`upgrade`] | Program-update policy, the upgrade hand-off marker and the state file the tray reads |
//! | [`space`] | Free-space forecast before a recovery writes a single byte |
//! | [`retention`] | Bounded logs/quarantine/backups, log rotation and the low-disk dump cap |
//! | [`traits`] | `ProcessControl`, `NetworkIsolator`, `FsWatcher` abstractions + mocks |
//! | [`pipeline`] | Suspend → isolate → dump responder built on those traits |

#![forbid(unsafe_code)]

pub mod atomic;
pub mod canary;
pub mod crash;
pub mod decoy;
pub mod entropy;
pub mod exfil;
pub mod high_entropy;
pub mod ipc;
pub mod key_scanner;
pub mod lineage;
pub mod links;
pub mod pipeline;
pub mod read_canary;
pub mod recover;
pub mod retention;
pub mod robust;
pub mod scorer;
pub mod singleton;
pub mod space;
pub mod traits;
pub mod upgrade;

pub use canary::{CanaryKind, CanaryPosition, CanarySpec};
pub use decoy::{DecoyRecord, KillAttemptReport, RegistryFile};
pub use entropy::{EntropySample, SampleSpan};
pub use exfil::{
    is_external_endpoint, ExfilReadTracker, ReadVerdict, SocketEndpoint, SocketInspector,
    MASS_UNIQUE_READ_THRESHOLD, MAX_EXFIL_SLOTS,
};
pub use high_entropy::{
    is_benign_container, EntropyVerdict, RenameVerdict, WeakSignalFacts, WeakSignalGuard,
};
pub use ipc::{AlertEvent, IpcMessage, SignalHit, StatusSnapshot, UserAction};
pub use key_scanner::{AesVariant, ScheduleHit};
pub use lineage::{
    classify_image, is_system_binary, AttackRoot, LineageTable, ProcessKey, TrustClass,
};
pub use links::{is_link, link_at, link_kind_of, LinkKind};
pub use pipeline::{DefenderPipeline, ResponseOutcome, ResponseStep};
pub use read_canary::{
    content_for, content_sha256, is_read_canary_path, ReadCanaryId, ReadCanarySpec,
    ReadCanaryTable, MAX_READ_CANARIES, READ_CANARY_MARKER, READ_CANARY_TOKEN,
};
pub use recover::{AesMode, KeyCandidate, RecoveryScan, RecoveryStatus};
pub use retention::{
    dump_allowance, rotate_log, ApplyReport, DumpAllowance, Entry, PruneItem, PrunePlan,
    QuotaSummary, RetentionPolicy,
};
pub use robust::{
    decode_artifact, describe_io_error, parse_json, salvage_hex_values, ArtifactText,
};
pub use scorer::{BehavioralScorer, ScoreSnapshot, Severity, Signal};
pub use singleton::{InstanceCheck, InstanceGuard, InstanceRecord, ProcessProbe, StaleReason};
pub use space::{SpaceForecast, SpacePolicy, SpaceProbe, SpaceVerdict, UnknownSpace};
pub use traits::{
    CallLog, DumpReport, FileAction, FileEvent, FsWatcher, NetworkIsolator, OsError,
    ProcessControl, ProcessGroupId, ProcessId,
};
pub use upgrade::{
    active_handoff, AppUpdatePhase, AppUpdatePolicy, AppUpdateState, ApplyDecision,
    AvailableRelease, HandoffRead, HandoffState, NotifyReason, StagedRelease, UpgradeHandoff,
    HANDOFF_WINDOW_MS, MSIEXEC_IMAGE,
};

/// Version of the `blackwall-core` crate (from `Cargo.toml`).
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
