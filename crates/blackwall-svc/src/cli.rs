//! Command-line parsing for `blackwall-svc`.
//!
//! The service is normally started by the Service Control Manager with no arguments
//! (`--service` is accepted for clarity), but development, E2E and CI runs use
//! `--console` together with an explicit watch folder and quarantine folder:
//!
//! ```text
//! blackwall-svc --console --watch-dir C:\BlackWallSandbox_CI --quarantine-dir C:\Temp\bwq
//!               --max-seconds 120 --log-file C:\Temp\bwq\svc.log --verbose
//! ```
//!
//! Parsing is deliberately tiny (no CLI framework) so the static footprint stays small.

use std::path::PathBuf;

use blackwall_core::recover::ConflictPolicy;
use blackwall_core::upgrade::AppUpdatePolicy;

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    /// Run attached to the console instead of the SCM.
    pub console: bool,
    /// Explicit service dispatch (`--service`).
    pub service: bool,
    /// Directories to watch (repeatable).
    pub watch_dirs: Vec<PathBuf>,
    /// Quarantine root for dumps and incident reports.
    pub quarantine_dir: Option<PathBuf>,
    /// File that remembers the user's "false positive" allowlist decisions.
    pub allowlist_file: Option<PathBuf>,
    /// Directory holding the threat-intelligence database.
    pub intel_dir: Option<PathBuf>,
    /// Run as a decoy watchdog process (`--decoy`, spawned by the service).
    pub decoy: bool,
    /// Ordinal of the decoy, part of its executable name.
    pub decoy_id: u32,
    /// PID of the service that spawned this decoy; the decoy exits when it disappears.
    pub decoy_parent: u32,
    /// Keep decoy watchdogs alive and watch them (Phase 2 `KilledProcessCanary`).
    pub watchdog: bool,
    /// How many decoys to keep alive.
    pub watchdog_count: u32,
    /// Test harness only: directory `blackwall-sim` writes kill-attempt reports into.
    pub watchdog_report_dir: Option<PathBuf>,
    /// Consume `Microsoft-Windows-Kernel-Process` / `-File` ETW telemetry.
    pub etw: bool,
    /// Connect to the `blackwall_flt.sys` minifilter port when it is loaded.
    pub flt: bool,
    /// Hash and scan every started binary (off: only suspicious processes are scanned).
    pub scan_process_starts: bool,
    /// Deploy the four canonical decoys into every watch directory at start-up.
    pub deploy_canaries: bool,
    /// Phase 4 test hook: treat `127.0.0.1:<PORT>` as an external outbound destination for
    /// the exfiltration gate (CI has no internet). Off by default; `--doctor` warns when on.
    pub test_exfil_loopback_port: Option<u16>,
    /// Stop after this many seconds (CI/E2E convenience).
    pub max_seconds: Option<u64>,
    /// Event poll interval.
    pub tick_ms: u64,
    /// Mirror the log into this file.
    pub log_file: Option<PathBuf>,
    /// Write no log file at all (console only).
    ///
    /// The service writes `<data dir>\logs\blackwall-svc.log` by default since hardening
    /// wave 9; this is how a run that must leave the data folder untouched (a one-shot
    /// experiment, a test that asserts "nothing was written") says so. `--log-file` still
    /// wins when both are given.
    pub no_log_file: bool,
    /// Log every event, not only detections.
    pub verbose: bool,
    /// Upper bound for `fast_rw_dump.bin` per process.
    pub max_dump_mb: u64,
    /// Run the extracted-key recovery assistant against this incident directory.
    pub recover_dir: Option<PathBuf>,
    /// Recovery: directory to scan for encrypted files (default: the incident directory).
    pub recover_scan_dir: Option<PathBuf>,
    /// Recovery: report only, write nothing.
    pub dry_run: bool,
    /// Recovery: write recovered files here (mirroring the incident directory).
    pub recover_output_dir: Option<PathBuf>,
    /// Recovery: move the encrypted original here after a verified write.
    pub recover_backup_dir: Option<PathBuf>,
    /// Recovery: also write `probable` (guessed layout) matches.
    pub accept_probable: bool,
    /// Recovery: replace an existing target instead of picking a `.recovered` name.
    pub overwrite: bool,
    /// Recovery: what to do when the plaintext's own name is already taken
    /// (`--on-conflict skip|rename|overwrite`).
    ///
    /// `None` keeps the historical behaviour (`--overwrite` ⇒ replace, otherwise rename),
    /// which is why the flag is optional rather than defaulted here (hardening wave 11).
    pub on_conflict: Option<ConflictPolicy>,
    /// Recovery: extra candidate keys, as hex (repeatable).
    pub recover_keys: Vec<String>,
    /// Recovery: folder that holds the resume checkpoint (`recover_checkpoint.json`).
    pub recover_checkpoint: Option<PathBuf>,
    /// Recovery: trust (and re-verify) the checkpoint so finished files are skipped.
    pub resume: bool,
    /// Recovery: print one JSON progress object per line on stderr.
    pub progress_jsonl: bool,
    /// Validate (and, if needed, roll back) the installed rule bundle under this intel
    /// directory, then exit (`--intel-rules-check`).
    pub intel_rules_check: Option<PathBuf>,
    /// Inspect a protected folder and re-create the decoys that are gone, then exit
    /// (`--decoy-heal-check <DIR>`).
    ///
    /// The same code the service runs every five seconds, exposed as one shot so a test (and a
    /// user whose decoys keep disappearing) can see the decision without a running service.
    pub decoy_heal_check: Option<PathBuf>,
    /// Report whether a process image would be excluded from freezing, then exit
    /// (`--exclusion-check <IMAGE>`).
    pub exclusion_check: Option<PathBuf>,
    /// Report what the allowlist says about one image, then exit
    /// (`--allowlist-check <IMAGE>`, with `--allowlist-file`).
    ///
    /// The same `AllowlistStore::check` the detection fast path uses, printed: a CI job can
    /// prove that a swapped binary at an allowlisted path loses the user's bypass without
    /// needing a running service and a real canary attack (hardening wave 6).
    pub allowlist_check: Option<PathBuf>,
    /// Apply the data-folder ACL (protection, owner, SYSTEM/Administrators/Users) to the data
    /// directory and its five sub-folders, read it back and exit (`--harden-data-acl`).
    ///
    /// Issue #8: `util:PermissionEx` writes the explicit entries but does **not** stop the DACL
    /// from inheriting `C:\ProgramData`'s `(A;CIID;DCLCRPCR;;;BU)` and `(A;OICIIOID;GA;;;CO)`, so
    /// a standard user could create files in `%ProgramData%\BlackWall` (measured in a VM). The
    /// installer runs this as a deferred custom action after the folders exist, and a service
    /// start re-applies it; the flag is the one implementation both of them call, and what the
    /// Windows smoke test drives to read a real DACL back.
    pub harden_data_acl: bool,
    /// Report which process holds the service's pipe names, and exit
    /// (`--pipe-selfcheck [--json]`).
    ///
    /// The start-up claim of hardening wave 18 asked as a one-shot: a named pipe is created by
    /// whoever asks for the name first, so before the service exists an unelevated program can
    /// be the only server of `\\.\pipe\BlackWallIPCControl` and answer the tray with a snapshot
    /// that says "protected". The service now detects that at start-up and leaves an
    /// `ipc_pipe_squatted` line; this flag is how a user (and the Windows CI smoke) asks the
    /// same question without a running service, and how the doctor's `ipc-pipe` check reads it.
    pub pipe_selfcheck: bool,
    /// Audit both IPC lanes once, as the service does every minute, then exit
    /// (`--ipc-lane-audit [--json] [--out <PATH>]`).
    ///
    /// Wave 18 asked the kernel once, at start-up, whether the pipe name was still ours.
    /// A service runs for weeks after that, so wave 20 asks the *client's* question on a
    /// timer: connect to each lane, learn which process answers, send a status request and
    /// decode the reply. This flag runs exactly one of those cycles and writes the same
    /// `ipc-lanes.json` record the service keeps — the one-shot and the loop cannot disagree.
    pub ipc_lane_audit: bool,
    /// Measure `fit_status_frame` on a snapshot of this many frozen records, then exit
    /// (`--status-frame-load <N>`).
    ///
    /// Hardening wave 18 taught a status reply that exceeds the 1 MiB frame budget to shrink
    /// itself instead of claiming `protected:false`, and wave 20 has to answer the question
    /// that followed: **at what scale does that actually happen?** The service's own cap on
    /// frozen records is 512, so the honest way to find out is to measure the function at the
    /// cap and far past it — with a synthetic snapshot, which the report says out loud.
    pub status_frame_load: Option<usize>,
    /// With `--status-frame-load`: characters in each synthetic path (default 260).
    ///
    /// Two different paths blow the frame budget — many records with ordinary paths, or a few
    /// with the longest path Windows allows — and wave 18 shortens paths before dropping
    /// records, so the measurement is only complete when both are run.
    pub frame_path_chars: Option<usize>,
    /// Build a diagnostic support bundle in this folder and exit
    /// (`--support-bundle <DIR> [--json]`).
    ///
    /// One folder that a user can hand to a support engineer: the doctor report, the SCM
    /// recovery state, the tail of the service log, the last rule rollback, summaries of the
    /// newest incidents and the allowlist metadata. It never copies a memory dump or a
    /// recovered AES key, and it never follows a link (hardening wave 8).
    pub support_bundle: Option<PathBuf>,
    /// Remove one path's decision from the allowlist file and exit
    /// (`--allowlist-remove <PATH>`, with `--allowlist-file`).
    ///
    /// The safe way to drop a stale or compromised entry: the file is read through the same
    /// tolerant reader the service uses and replaced atomically, so a script never has to
    /// hand-edit JSON (hardening wave 7).
    pub allowlist_remove: Option<PathBuf>,
    /// Apply the SCM recovery contract to the installed service and report it, then exit
    /// (`--service-hardening`, `--verify` to read it back).
    pub service_hardening: bool,
    /// `--launch-tray`: start the tray in the active console session (LocalSystem only).
    pub launch_tray: bool,
    /// With `--service-hardening`: read the SCM configuration back instead of applying it.
    pub service_hardening_verify: bool,
    /// Recovery: stop cleanly when this file appears (`--stop-file`).
    ///
    /// This is the dashboard's `[복구 중단]` button. The wizard creates the file and the
    /// batch notices it **between files**, writes its checkpoint and stops — so a cancel is
    /// an ordinary end of the batch that `--resume` continues, not a killed process whose
    /// last file may be half-written (KH-075).
    pub recover_stop_file: Option<PathBuf>,
    /// Recovery: only act on these encrypted files (repeatable; empty means all).
    ///
    /// The dashboard's recovery wizard lets the user untick files in the preview, and the
    /// run must then write exactly the ticked ones — a selection that the command ignores
    /// would be a lie in the UI.
    pub recover_only: Vec<PathBuf>,
    /// Recovery: pretend the target volume has this many bytes free (`--space-available`).
    ///
    /// Diagnostics only: it exists so a nearly-full disk can be rehearsed on a healthy
    /// machine (and in CI). The gate's decisions and its refusal are identical either way.
    pub space_available: Option<u64>,
    /// Machine-readable output (`--recover --json`, `--doctor --json`).
    pub json: bool,
    /// Run the self-diagnostics (`--doctor`).
    pub doctor: bool,
    /// Remove every BlackWall WFP filter and the isolation marker, then exit
    /// (`--unisolate`, alias `--clear-isolation`).
    pub unisolate: bool,
    /// Run the retention pass once and exit (`--prune-only`).
    pub prune_only: bool,
    /// Start even when another instance holds this data folder (`--allow-multiple`).
    pub allow_multiple: bool,
    /// TEST HARNESS ONLY: PIDs that must never be suspended (`--protect-pid`, repeatable).
    pub protect_pids: Vec<u32>,
    /// Doctor: report problems but repair nothing.
    pub no_repair: bool,
    /// Doctor: repair (the default; written out so an elevated launch says what it does).
    pub repair: bool,
    /// Write the report (`--json` document or the human report) to this file instead of
    /// stdout, then exit (`--out <PATH>`).
    ///
    /// The tray's `[손상 파일 자동 복구]` runs `--doctor` through `ShellExecuteExW runas`,
    /// which hands the parent no pipe: the elevated child writes one file and the tray reads
    /// it back with a link and size guard (hardening wave 13). Atomic (temp + rename) so a
    /// reader never sees half a document. `--allowlist-remove` uses the same contract for the
    /// `[허용 목록에서 제거]` button (hardening wave 14).
    pub out: Option<PathBuf>,
    /// Run one abuse.ch Tier 1 sync at start-up (service mode does this by default).
    pub feed_sync: bool,
    /// Program (MSI) update: run one check/stage pass and exit (`--app-update-check`).
    pub app_update_check: bool,
    /// With `--app-update-check`: actually start the installer (the user's answer).
    pub app_update_apply: bool,
    /// Release base for the program update: a URL or a folder (an offline VM).
    pub app_update_url: Option<String>,
    /// Overrides the policy file for this run (`off` / `notify` / `auto`).
    pub app_update_policy: Option<AppUpdatePolicy>,
    /// Data directory the program update uses (default: the service's data directory).
    pub app_update_data_dir: Option<PathBuf>,
    /// How often the running service checks for a new program version.
    pub app_update_interval_secs: Option<u64>,
    /// Generate an Ed25519 signing key pair into this folder (`--app-update-keygen`).
    pub app_update_keygen: Option<PathBuf>,
    /// Sign this manifest file (`--app-update-sign`).
    pub app_update_sign: Option<PathBuf>,
    /// Seed file used by `--app-update-sign`.
    pub app_update_sign_key: Option<PathBuf>,
    /// Write the signature here (default: `<manifest>.sig`).
    pub app_update_sign_out: Option<PathBuf>,
    /// Verify this manifest's signature (`--app-update-verify`).
    pub app_update_verify: Option<PathBuf>,
    /// Signature file used by `--app-update-verify` (default: `<manifest>.sig`).
    pub app_update_signature: Option<PathBuf>,
    /// Public key used by `--app-update-verify` (default: the compiled-in one).
    pub app_update_public_key: Option<String>,
    /// TEST HOOK: start this program instead of `msiexec` when applying an update.
    pub app_update_launcher: Option<PathBuf>,
    /// Wait for an in-flight upgrade and restart the service if it never finished
    /// (`--app-update-watch`, started by the service before the installer).
    pub app_update_watch: bool,
    /// Run one Tier 1 sync and exit (no service loop).
    pub feed_sync_only: bool,
    /// Override the Tier 1 feed URL (mirrors, offline bundles, smoke tests).
    pub feed_sync_url: Option<String>,
    /// Per-attempt HTTP timeout for the feed sync, milliseconds.
    pub feed_sync_timeout_ms: u64,
    /// How many times one feed request is attempted before falling back to offline.
    pub feed_sync_attempts: u32,
    /// Print usage and exit.
    pub help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            console: false,
            service: false,
            watch_dirs: Vec::new(),
            quarantine_dir: None,
            allowlist_file: None,
            intel_dir: None,
            decoy: false,
            decoy_id: 1,
            decoy_parent: 0,
            watchdog: true,
            watchdog_count: crate::watchdog::DEFAULT_DECOYS,
            watchdog_report_dir: None,
            etw: true,
            flt: true,
            scan_process_starts: false,
            deploy_canaries: true,
            test_exfil_loopback_port: None,
            max_seconds: None,
            tick_ms: 50,
            log_file: None,
            no_log_file: false,
            verbose: false,
            max_dump_mb: 128,
            recover_dir: None,
            recover_scan_dir: None,
            dry_run: false,
            recover_output_dir: None,
            recover_backup_dir: None,
            accept_probable: false,
            overwrite: false,
            on_conflict: None,
            recover_keys: Vec::new(),
            recover_only: Vec::new(),
            space_available: None,
            recover_checkpoint: None,
            resume: false,
            progress_jsonl: false,
            recover_stop_file: None,
            intel_rules_check: None,
            decoy_heal_check: None,
            harden_data_acl: false,
            exclusion_check: None,
            allowlist_check: None,
            allowlist_remove: None,
            pipe_selfcheck: false,
            ipc_lane_audit: false,
            status_frame_load: None,
            frame_path_chars: None,
            support_bundle: None,
            service_hardening: false,
            launch_tray: false,
            service_hardening_verify: false,
            json: false,
            doctor: false,
            unisolate: false,
            prune_only: false,
            allow_multiple: false,
            protect_pids: Vec::new(),
            no_repair: false,
            repair: false,
            out: None,
            feed_sync: false,
            feed_sync_only: false,
            feed_sync_url: None,
            feed_sync_timeout_ms: 10_000,
            feed_sync_attempts: 3,
            app_update_check: false,
            app_update_apply: false,
            app_update_url: None,
            app_update_policy: None,
            app_update_data_dir: None,
            app_update_interval_secs: None,
            app_update_keygen: None,
            app_update_sign: None,
            app_update_sign_key: None,
            app_update_sign_out: None,
            app_update_verify: None,
            app_update_signature: None,
            app_update_public_key: None,
            app_update_launcher: None,
            app_update_watch: false,
            help: false,
        }
    }
}

/// Usage text shown by `--help` and on a parse error.
pub const USAGE: &str = "\
blackwall-svc - BlackWall defence service

USAGE:
    blackwall-svc --console --watch-dir <DIR> [--watch-dir <DIR> ...] [OPTIONS]
    blackwall-svc --service
    blackwall-svc --recover <INCIDENT_DIR> [--dry-run] [OPTIONS]
    blackwall-svc --doctor [--json] [--no-repair] [--out <PATH>]
    blackwall-svc --harden-data-acl [--intel-dir <DIR>]
    blackwall-svc --pipe-selfcheck [--json] [--out <PATH>]
    blackwall-svc --ipc-lane-audit [--json] [--out <PATH>] [--intel-dir <DIR>]
    blackwall-svc --status-frame-load <N> [--json] [--out <PATH>]
    blackwall-svc --support-bundle <DIR> [--json]
    blackwall-svc --decoy-heal-check <DIR> [--json]
    blackwall-svc --exclusion-check <IMAGE> [--json]
    blackwall-svc --service-hardening [--verify]
    blackwall-svc --launch-tray
    blackwall-svc --unisolate [--dry-run] [--json] [--quarantine-dir <DIR>]
    blackwall-svc --prune-only [--json] [--quarantine-dir <DIR>]
    blackwall-svc --sync-feed-only [--sync-feed-url <URL>]
    blackwall-svc --app-update-check [--app-update-url <URL|DIR>] [--app-update-apply]
    blackwall-svc --app-update-keygen <DIR>
    blackwall-svc --app-update-sign <MANIFEST> --app-update-sign-key <SEED_FILE>
    blackwall-svc --app-update-verify <MANIFEST> [--app-update-signature <SIG>]
    blackwall-svc --app-update-watch [--app-update-data-dir <DIR>]

OPTIONS:
    --console                Run in the foreground (development / E2E / CI).
    --service                Run under the Service Control Manager (default on Windows).
    --watch-dir <DIR>        Directory to protect. Repeatable.
    --quarantine-dir <DIR>   Where dumps, incident.json and key_candidates.json go.
    --allowlist-file <PATH>  File holding the user's false-positive allowlist entries.
    --intel-dir <DIR>        Directory for blackwall_intel.db (Bloom/SQLite IOCs).
    --no-canary              Do not deploy decoy files at start-up.
    --decoy                  Run as a decoy watchdog process (spawned by the service).
    --decoy-id <N>           Ordinal of this decoy (default 1).
    --decoy-parent <PID>     Service that owns this decoy; the decoy exits when it is gone.
    --no-watchdog            Do not keep decoy watchdog processes alive.
    --watchdog-count <N>     How many decoys to watch (default 1, max 4).
    --watchdog-report-dir <DIR>
                             TEST HARNESS ONLY: read simulated kill attempts from DIR.
    --no-etw                 Do not consume kernel ETW telemetry.
    --no-flt                 Do not connect to the blackwall_flt.sys minifilter port.
    --scan-process-starts    Hash and scan every process start (off by default).
    --max-seconds <N>        Stop cleanly after N seconds.
    --tick-ms <N>            Event poll interval in milliseconds (default 50).
    --log-file <PATH>        Append the service log to this file (overrides the default).
    --no-log-file            Write no log file (console only). The default log is
                             <data dir>\\logs\\blackwall-svc.log, rotated at 8 MiB.
    --max-dump-mb <N>        Cap fast_rw_dump.bin at N MiB (default 128).
    --verbose                Log every observed file event.
    --recover <DIR>          Recover encrypted files using key_candidates.json in DIR.
    --recover-scan <DIR>     With --recover: scan DIR for encrypted files (default: DIR of --recover).
    --dry-run                With --recover: report what is recoverable, write nothing.
    --recover-output <DIR>   With --recover: write plaintext here instead of in place.
    --recover-backup <DIR>   With --recover: move the encrypted original here after success.
    --accept-probable        With --recover: also write guessed-layout matches.
    --overwrite              With --recover: replace an existing target file.
    --on-conflict <POLICY>   With --recover: what to do when the plaintext's own name is
                             already taken — skip | rename | overwrite. `rename` (the
                             default) writes `name (recovered N).ext` and never replaces;
                             `skip` leaves the existing file and reports the file as left
                             alone. `--overwrite` is the same as `overwrite`.
    --recover-key <HEX>      Extra candidate key (repeatable).
    --recover-only <PATH>    With --recover: only act on this encrypted file (repeatable).
    --space-available <N>    With --recover: pretend the target volume has N bytes free
                             (diagnostics: rehearse a full disk without filling one).
    --recover-checkpoint <DIR>
                             With --recover: keep recover_checkpoint.json in DIR.
    --resume                 With --recover: skip files a previous run finished (re-verified).
    --progress-jsonl         With --recover: one JSON progress object per line on stderr.
    --stop-file <PATH>       With --recover: stop between files as soon as PATH exists
                             (the checkpoint stays valid; continue with --resume).
    --json                   Machine-readable output for --recover / --doctor.
    --intel-rules-check <INTEL_DIR>
                             Load INTEL_DIR\rules like a start-up would, roll back to the
                             last known good bundle if it will not load, and report.
    --harden-data-acl        Apply the data-folder ACL (DACL protected from the parent's inherited
                             ACEs, owner SYSTEM, SYSTEM/Administrators full, Users read+execute)
                             to the data directory and its five sub-folders, then read it back
                             and report. Exit 0 when every folder ends up hardened, 1 when a
                             folder keeps an inherited or writable entry, 3 off Windows.
                             --intel-dir points at <data dir>\\intel, as for every other mode.
    --pipe-selfcheck         Who holds \\\\.\\pipe\\BlackWallIPC and \\\\.\\pipe\\BlackWallIPCControl
                             right now (clear | ours | service | impostor | unknown). Exit 0 when
                             nothing else holds them, 3 when somebody else does, 4 when the
                             platform could not be asked.
    --ipc-lane-audit         Ask both IPC lanes the client's question once (who answers, and does
                             the answer come) and record it in ipc-lanes.json, exactly as the
                             running service does every minute. Exit 0 when this product serves
                             and answers both lanes, 3 when another program answers, 5 when no
                             one does, 4 when the platform could not be asked.
    --doctor                 Self-diagnostics: 16 checks with PASS/WARN/FAIL and a hint.
    --status-frame-load N    Measure the status-reply frame budget on a synthetic snapshot of N
                             frozen records (the real cap is 512): bytes before and after
                             `fit_status_frame`, how many records it had to drop, whether the
                             fitted frame still decodes and still says protected=true.
    --frame-path-chars N     With --status-frame-load: characters per synthetic path (default 260).
    --support-bundle DIR     Write a diagnostic bundle (doctor, SCM, logs, incidents, allowlist
                             metadata) into DIR\\blackwall-support-<stamp>. No dump, no AES key,
                             no links followed, and nothing repaired.
    --no-repair              With --doctor: report corrupt files but repair nothing.
    --repair                 With --doctor: repair (the default; explicit for clarity).
    --out <PATH>             Write the report to PATH instead of stdout (--doctor and
                             --allowlist-remove: the elevated repair and the [허용 목록에서 제거]
                             button run through runas, which hands the parent no pipe).
    --decoy-heal-check DIR   Re-create the decoys missing from DIR (as the service does every 5 s).
    --exclusion-check IMAGE  Would this process image be excluded from freezing? (OS/AV/sync/self)
    --allowlist-check IMAGE  What does the allowlist (--allowlist-file) say about IMAGE?
                             (verified / no digest / hash mismatch / unverified / not listed)
    --app-update-check       Verify (and stage) the latest program release and report it.
                             The verification order is manifest size, Ed25519 (program key),
                             MSI size, SHA-256, then a strictly greater version.
    --app-update-apply       With --app-update-check: start the installer (the user's answer
                             to a 'notify' announcement). Requires an elevated command prompt.
    --app-update-url <BASE>  Release base: an https URL (GitHub Releases) or a folder that
                             holds the manifest, its .sig and the MSI (an offline VM).
    --app-update-policy <P>  off | notify | auto (notify is the default and the safe one).
    --app-update-data-dir <DIR>
                             Data directory for staging/state (default: the service's).
    --app-update-interval-secs <N>
                             How often a running service checks (default 21600 = 6 h).
    --app-update-keygen <DIR>
                             Generate the Ed25519 signing key pair (seed + public key) in DIR.
    --app-update-sign <MANIFEST>
                             Sign MANIFEST with --app-update-sign-key (hex 32-byte seed) and
                             write <MANIFEST>.sig (or --app-update-sign-out).
    --app-update-verify <MANIFEST>
                             Verify MANIFEST against its .sig and the compiled-in public key
                             (or --app-update-public-key <HEX>).
    --app-update-watch       Wait for an in-flight upgrade; restart the service if it never
                             finished (the service starts this before the installer runs).
    --app-update-launcher <EXE>
                             TEST HOOK: run EXE <msi> instead of msiexec (VM E2E only).
    --allowlist-remove PATH  Remove PATH's decision from the allowlist (--allowlist-file) and
                             report it. The file is read tolerantly (BOM/UTF-16) and replaced
                             atomically; a damaged file is never overwritten.
    --service-hardening      Apply the SCM failure-action ladder (5 restarts, non-zero exit counts
                             as a failure) to the installed service and report it.
    --verify                 With --service-hardening: read the SCM configuration back.
    --unisolate              EMERGENCY: remove every BlackWall WFP filter and the isolation
                             marker, so a crashed or wedged service can never leave the host
                             without internet. Needs Administrator. Alias: --clear-isolation.
    --clear-isolation        Alias of --unisolate.
    --prune-only             Run the log-rotation and retention pass once, report it and exit.
    --allow-multiple         Start even when another instance already holds this data folder.
    --protect-pid <N>        TEST HARNESS ONLY: never suspend this PID (repeatable). The Windows
                             smoke protects its own PowerShell and the Runner.Worker processes,
                             because a frozen runner cannot resume itself.
    --sync-feed              Run one abuse.ch Tier 1 sync before the service loop.
    --sync-feed-only         Run one Tier 1 sync and exit (CI/offline check).
    --sync-feed-url <URL>    Override the Tier 1 feed URL.
    --sync-feed-timeout-ms <N>
                             Per-attempt HTTP timeout in milliseconds (default 10000).
    --sync-feed-attempts <N> Attempts per request before the offline fallback (default 3).
    --help                   Show this message.

The service never terminates a process on its own: a critical score suspends the
process tree (NtSuspendProcess), blocks its outbound traffic (WFP) and writes a memory
dump plus decryptable key candidates into the quarantine directory.
";

impl CliOptions {
    /// `true` when at least one operation mode was requested.
    pub fn has_mode(&self) -> bool {
        self.console || self.service
    }
}

/// Parses `args` (without the program name).
pub fn parse<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut options = CliOptions::default();
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
            None => (arg, None),
        };

        match flag.as_str() {
            "--app-update-check" => options.app_update_check = true,
            "--app-update-apply" => options.app_update_apply = true,
            "--app-update-watch" => options.app_update_watch = true,
            "--app-update-url" => {
                options.app_update_url = Some(take_value(&flag, inline, &mut iter)?);
            }
            "--app-update-policy" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.app_update_policy =
                    Some(AppUpdatePolicy::parse(&value).ok_or_else(|| {
                        format!("--app-update-policy expects off | notify | auto (got '{value}')")
                    })?);
            }
            "--app-update-data-dir" => {
                options.app_update_data_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-interval-secs" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.app_update_interval_secs = Some(value);
            }
            "--app-update-keygen" => {
                options.app_update_keygen =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-sign" => {
                options.app_update_sign =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-sign-key" => {
                options.app_update_sign_key =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-sign-out" => {
                options.app_update_sign_out =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-verify" => {
                options.app_update_verify =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-signature" => {
                options.app_update_signature =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--app-update-public-key" => {
                options.app_update_public_key = Some(take_value(&flag, inline, &mut iter)?);
            }
            "--app-update-launcher" => {
                options.app_update_launcher =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--console" => options.console = true,
            "--service" => options.service = true,
            "--help" | "-h" => options.help = true,
            "--no-canary" => options.deploy_canaries = false,
            "--decoy" => options.decoy = true,
            "--no-watchdog" => options.watchdog = false,
            "--no-etw" => options.etw = false,
            "--no-flt" => options.flt = false,
            "--scan-process-starts" => options.scan_process_starts = true,
            "--decoy-id" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.decoy_id = u32::try_from(value).unwrap_or(u32::MAX);
            }
            "--decoy-parent" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.decoy_parent = u32::try_from(value).unwrap_or(0);
            }
            "--watchdog-count" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.watchdog_count = u32::try_from(value)
                    .unwrap_or(u32::MAX)
                    .min(crate::watchdog::MAX_DECOYS);
            }
            "--watchdog-report-dir" => {
                options.watchdog_report_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--verbose" => options.verbose = true,
            "--dry-run" => options.dry_run = true,
            "--accept-probable" => options.accept_probable = true,
            "--overwrite" => options.overwrite = true,
            "--on-conflict" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.on_conflict = Some(ConflictPolicy::parse(&value).ok_or_else(|| {
                    format!(
                        "--on-conflict expects one of {} (got '{value}')",
                        ConflictPolicy::CHOICES
                    )
                })?);
            }
            "--json" => options.json = true,
            "--doctor" => options.doctor = true,
            "--unisolate" | "--clear-isolation" => options.unisolate = true,
            "--prune-only" => options.prune_only = true,
            "--allow-multiple" => options.allow_multiple = true,
            "--protect-pid" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options
                    .protect_pids
                    .push(u32::try_from(value).unwrap_or(u32::MAX));
            }
            "--no-repair" => options.no_repair = true,
            "--repair" => options.repair = true,
            "--out" => {
                let value = take_value(&flag, inline, &mut iter)?;
                if value.trim().is_empty() {
                    return Err("--out expects a file path".to_string());
                }
                options.out = Some(PathBuf::from(value));
            }
            "--sync-feed" => options.feed_sync = true,
            "--sync-feed-only" => {
                options.feed_sync_only = true;
                options.feed_sync = true;
            }
            "--recover" => {
                options.recover_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--recover-scan" => {
                options.recover_scan_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--recover-output" => {
                options.recover_output_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--recover-backup" => {
                options.recover_backup_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--recover-key" => {
                options
                    .recover_keys
                    .push(take_value(&flag, inline, &mut iter)?);
            }
            "--recover-checkpoint" => {
                options.recover_checkpoint =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--resume" => options.resume = true,
            "--progress-jsonl" => options.progress_jsonl = true,
            "--intel-rules-check" => {
                options.intel_rules_check =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--decoy-heal-check" => {
                options.decoy_heal_check =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--exclusion-check" => {
                options.exclusion_check =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--allowlist-check" => {
                options.allowlist_check =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--allowlist-remove" => {
                options.allowlist_remove =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--harden-data-acl" => options.harden_data_acl = true,
            "--pipe-selfcheck" => options.pipe_selfcheck = true,
            "--ipc-lane-audit" => options.ipc_lane_audit = true,
            "--status-frame-load" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let count = value.parse::<usize>().map_err(|_| {
                    format!("--status-frame-load needs a record count, got `{value}`")
                })?;
                options.status_frame_load = Some(count);
            }
            "--frame-path-chars" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let chars = value.parse::<usize>().map_err(|_| {
                    format!("--frame-path-chars needs a character count, got `{value}`")
                })?;
                options.frame_path_chars = Some(chars);
            }
            "--support-bundle" => {
                options.support_bundle = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--service-hardening" => options.service_hardening = true,
            "--launch-tray" => options.launch_tray = true,
            "--verify" => options.service_hardening_verify = true,
            "--stop-file" => {
                options.recover_stop_file =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--recover-only" => {
                options
                    .recover_only
                    .push(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--space-available" => {
                options.space_available = Some(parse_number(&flag, inline, &mut iter)?);
            }
            "--sync-feed-url" => {
                options.feed_sync_url = Some(take_value(&flag, inline, &mut iter)?);
            }
            "--sync-feed-timeout-ms" => {
                options.feed_sync_timeout_ms =
                    parse_number(&flag, inline, &mut iter)?.clamp(100, 120_000);
            }
            "--sync-feed-attempts" => {
                options.feed_sync_attempts = u32::try_from(parse_number(&flag, inline, &mut iter)?)
                    .unwrap_or(1)
                    .clamp(1, 10);
            }
            "--watch-dir" => {
                options
                    .watch_dirs
                    .push(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--quarantine-dir" => {
                options.quarantine_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--allowlist-file" => {
                options.allowlist_file = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--intel-dir" => {
                options.intel_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--log-file" => {
                options.log_file = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--no-log-file" => options.no_log_file = true,
            "--max-seconds" => {
                options.max_seconds = Some(parse_number(&flag, inline, &mut iter)?);
            }
            "--tick-ms" => {
                options.tick_ms = parse_number(&flag, inline, &mut iter)?.max(1);
            }
            "--max-dump-mb" => {
                options.max_dump_mb = parse_number(&flag, inline, &mut iter)?.max(1);
            }
            "--test-exfil-loopback-port" => {
                let port = parse_number(&flag, inline, &mut iter)?;
                if port == 0 || port > u64::from(u16::MAX) {
                    return Err(
                        "--test-exfil-loopback-port expects a port between 1 and 65535".to_string(),
                    );
                }
                options.test_exfil_loopback_port = Some(port as u16);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    // Two contradictory instructions cannot both be obeyed, and silently picking one would
    // mean a user who typed both does not know which file was replaced.
    if options.overwrite && options.on_conflict == Some(ConflictPolicy::Skip) {
        return Err(
            "--overwrite and --on-conflict skip contradict each other; use --on-conflict overwrite \
             or drop --overwrite"
                .to_string(),
        );
    }

    if options.repair && options.no_repair {
        return Err(
            "--repair and --no-repair contradict each other; --repair is the default, so drop one"
                .to_string(),
        );
    }

    Ok(options)
}

fn take_value<I>(flag: &str, inline: Option<String>, iter: &mut I) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    match inline {
        Some(value) if !value.is_empty() => Ok(value),
        Some(_) => Err(format!("{flag} expects a value")),
        None => iter.next().ok_or_else(|| format!("{flag} expects a value")),
    }
}

fn parse_number<I>(flag: &str, inline: Option<String>, iter: &mut I) -> Result<u64, String>
where
    I: Iterator<Item = String>,
{
    let raw = take_value(flag, inline, iter)?;
    raw.parse()
        .map_err(|_| format!("{flag} expects a non-negative number, got '{raw}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<CliOptions, String> {
        parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn defaults_are_documented_values() {
        let options = parse_args(&[]).expect("parse");
        assert!(!options.console && !options.service);
        assert!(options.deploy_canaries);
        assert_eq!(options.tick_ms, 50);
        assert_eq!(options.max_dump_mb, 128);
        assert!(options.watch_dirs.is_empty());
    }

    #[test]
    fn console_mode_and_repeated_watch_dirs_are_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox_CI",
            "--watch-dir",
            "C:\\BlackWallSandbox_CI\\Sub",
            "--quarantine-dir",
            "C:\\Temp\\bwq",
            "--max-seconds",
            "120",
            "--log-file",
            "C:\\Temp\\bwq\\svc.log",
            "--verbose",
            "--no-canary",
        ])
        .expect("parse");

        assert!(options.console && !options.service);
        assert_eq!(
            options.watch_dirs,
            vec![
                PathBuf::from("C:\\BlackWallSandbox_CI"),
                PathBuf::from("C:\\BlackWallSandbox_CI\\Sub")
            ]
        );
        assert_eq!(options.quarantine_dir, Some(PathBuf::from("C:\\Temp\\bwq")));
        assert_eq!(options.max_seconds, Some(120));
        assert_eq!(
            options.log_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\svc.log"))
        );
        assert!(options.verbose);
        assert!(!options.deploy_canaries);
    }

    #[test]
    fn inline_values_are_accepted() {
        let options = parse_args(&[
            "--console",
            "--watch-dir=C:\\BlackWallSandbox",
            "--tick-ms=25",
        ])
        .expect("parse");
        assert_eq!(
            options.watch_dirs,
            vec![PathBuf::from("C:\\BlackWallSandbox")]
        );
        assert_eq!(options.tick_ms, 25);
    }

    #[test]
    fn unknown_flag_missing_value_and_bad_number_are_errors() {
        assert!(parse_args(&["--protect-the-world"]).is_err());
        assert!(parse_args(&["--watch-dir"]).is_err());
        assert!(parse_args(&["--max-seconds", "later"]).is_err());
    }

    #[test]
    fn allowlist_file_is_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--allowlist-file",
            "C:\\Temp\\bwq\\allowlist.json",
        ])
        .expect("parse");
        assert_eq!(
            options.allowlist_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\allowlist.json"))
        );
        assert_eq!(CliOptions::default().allowlist_file, None);
    }

    #[test]
    fn no_log_file_is_a_switch_and_not_a_value() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--no-log-file",
        ])
        .expect("parse");
        assert!(options.no_log_file);
        assert_eq!(options.log_file, None);
        assert!(
            !CliOptions::default().no_log_file,
            "the default writes a log"
        );
        // It takes no value, so a following argument is still a flag.
        let with_watch = parse_args(&[
            "--no-log-file",
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
        ])
        .expect("parse");
        assert!(with_watch.console);
        assert_eq!(with_watch.watch_dirs.len(), 1);
    }

    #[test]
    fn the_allowlist_check_reports_on_one_image() {
        let options = parse_args(&[
            "--allowlist-check",
            "C:\\Tools\\agent.exe",
            "--allowlist-file",
            "C:\\Temp\\bwq\\allowlist.json",
            "--json",
        ])
        .expect("parse");
        assert_eq!(
            options.allowlist_check,
            Some(PathBuf::from("C:\\Tools\\agent.exe"))
        );
        assert_eq!(
            options.allowlist_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\allowlist.json"))
        );
        assert!(options.json);
        assert_eq!(CliOptions::default().allowlist_check, None);
    }

    #[test]
    fn the_allowlist_remove_flag_takes_one_path() {
        let options = parse_args(&[
            "--allowlist-remove",
            "C:\\Tools\\agent.exe",
            "--allowlist-file",
            "C:\\Temp\\bwq\\allowlist.json",
            "--json",
        ])
        .expect("parse");
        assert_eq!(
            options.allowlist_remove,
            Some(PathBuf::from("C:\\Tools\\agent.exe"))
        );
        assert_eq!(
            options.allowlist_check, None,
            "two one-shots are told apart"
        );
        assert_eq!(
            options.allowlist_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\allowlist.json"))
        );
        assert!(options.json);
        assert_eq!(CliOptions::default().allowlist_remove, None);
        // A missing value is a usage error, not an empty removal.
        assert!(parse_args(&["--allowlist-remove"]).is_err());
    }

    #[test]
    fn the_help_lists_the_allowlist_commands() {
        let help = USAGE;
        assert!(help.contains("--allowlist-check"), "{help}");
        assert!(help.contains("--allowlist-remove"), "{help}");
    }

    #[test]
    fn the_help_lists_the_conflict_policy() {
        assert!(USAGE.contains("--on-conflict"), "{USAGE}");
        assert!(USAGE.contains("skip | rename | overwrite"), "{USAGE}");
    }

    #[test]
    fn intel_dir_is_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--intel-dir",
            "C:\\Temp\\bwq\\intel",
        ])
        .expect("parse");
        assert_eq!(
            options.intel_dir,
            Some(PathBuf::from("C:\\Temp\\bwq\\intel"))
        );
        assert_eq!(CliOptions::default().intel_dir, None);
    }

    #[test]
    fn the_on_conflict_policy_is_parsed_and_a_contradiction_is_refused() {
        let options =
            parse_args(&["--recover", "C:\\q\\inc_1", "--on-conflict", "skip"]).expect("parse");
        assert_eq!(options.on_conflict, Some(ConflictPolicy::Skip));

        // `=` form, mixed case, and the default (nothing said).
        let inline = parse_args(&["--recover", "C:\\q", "--on-conflict=OverWrite"]).expect("parse");
        assert_eq!(inline.on_conflict, Some(ConflictPolicy::Overwrite));
        assert_eq!(CliOptions::default().on_conflict, None);

        // A value nobody can act on is a usage error, and so is asking to both replace and
        // leave alone.
        assert!(parse_args(&["--recover", "C:\\q", "--on-conflict", "clobber"]).is_err());
        assert!(parse_args(&["--recover", "C:\\q", "--on-conflict"]).is_err());
        assert!(
            parse_args(&["--recover", "C:\\q", "--overwrite", "--on-conflict", "skip"]).is_err()
        );
        assert!(parse_args(&[
            "--recover",
            "C:\\q",
            "--overwrite",
            "--on-conflict",
            "overwrite"
        ])
        .is_ok());
    }

    #[test]
    fn recovery_flags_are_parsed() {
        let options = parse_args(&[
            "--recover",
            "C:\\ProgramData\\BlackWall\\Quarantine\\1765000000000-4242",
            "--dry-run",
            "--recover-output",
            "C:\\Recovered",
            "--recover-backup",
            "C:\\Recovered\\enc",
            "--accept-probable",
            "--overwrite",
            "--recover-key",
            "00112233445566778899aabbccddeeff",
            "--recover-key",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--recover-only",
            "C:\\Sandbox\\a.docx.locked",
            "--recover-only",
            "C:\\Sandbox\\b.pdf.enc",
            "--json",
        ])
        .expect("parse");
        assert_eq!(
            options.recover_dir,
            Some(PathBuf::from(
                "C:\\ProgramData\\BlackWall\\Quarantine\\1765000000000-4242"
            ))
        );
        assert!(options.dry_run && options.accept_probable && options.overwrite && options.json);
        assert_eq!(
            options.recover_output_dir,
            Some(PathBuf::from("C:\\Recovered"))
        );
        assert_eq!(
            options.recover_backup_dir,
            Some(PathBuf::from("C:\\Recovered\\enc"))
        );
        assert_eq!(options.recover_keys.len(), 2);
        assert_eq!(
            options.recover_only,
            vec![
                PathBuf::from("C:\\Sandbox\\a.docx.locked"),
                PathBuf::from("C:\\Sandbox\\b.pdf.enc"),
            ],
            "the wizard's ticked files arrive in order"
        );
        assert!(!options.has_mode(), "recovery is not a service mode");
        assert!(!options.resume && !options.progress_jsonl && options.recover_checkpoint.is_none());
    }

    #[test]
    fn the_resume_flags_are_parsed() {
        let options = parse_args(&[
            "--recover",
            "C:\\q\\inc_1",
            "--recover-output",
            "C:\\Recovered",
            "--recover-checkpoint",
            "C:\\Recovered\\state",
            "--resume",
            "--progress-jsonl",
            "--json",
        ])
        .expect("parse");
        assert!(options.resume);
        assert!(options.progress_jsonl);
        assert_eq!(
            options.recover_checkpoint,
            Some(PathBuf::from("C:\\Recovered\\state"))
        );
    }

    #[test]
    fn doctor_and_feed_flags_are_parsed() {
        let options = parse_args(&["--doctor", "--json", "--no-repair"]).expect("parse");
        assert!(options.doctor && options.json && options.no_repair);
        assert_eq!(options.feed_sync_timeout_ms, 10_000);

        let feed = parse_args(&[
            "--sync-feed-only",
            "--sync-feed-url",
            "http://127.0.0.1:1/feed.json",
            "--sync-feed-timeout-ms",
            "300",
            "--sync-feed-attempts",
            "2",
        ])
        .expect("parse");
        assert!(feed.feed_sync_only && feed.feed_sync);
        assert_eq!(
            feed.feed_sync_url.as_deref(),
            Some("http://127.0.0.1:1/feed.json")
        );
        assert_eq!(feed.feed_sync_timeout_ms, 300);
        assert_eq!(feed.feed_sync_attempts, 2);

        // Clamped, because a 0 attempt count would mean "never try".
        let clamped = parse_args(&["--sync-feed-attempts", "0", "--sync-feed-timeout-ms", "1"])
            .expect("parse");
        assert_eq!(clamped.feed_sync_attempts, 1);
        assert_eq!(clamped.feed_sync_timeout_ms, 100);

        let defaults = parse_args(&[]).expect("parse");
        assert!(!defaults.doctor && !defaults.feed_sync && !defaults.feed_sync_only);
        assert!(!defaults.json);
        assert!(
            !defaults.repair,
            "repair is the default behaviour, not a set flag"
        );
        assert!(defaults.out.is_none());
    }

    #[test]
    fn the_elevated_repair_argument_list_is_parsed() {
        // Exactly the vector `blackwall_tray::elevate::doctor_args(true, Some(out))` builds:
        // the elevated child must be started with the same switch meanings a user would type.
        let options = parse_args(&[
            "--doctor",
            "--repair",
            "--json",
            "--out",
            "C:\\Users\\me\\AppData\\Local\\BlackWall\\temp\\doctor-elevated-1-2.json",
        ])
        .expect("parse");
        assert!(options.doctor && options.repair && options.json);
        assert!(!options.no_repair);
        assert_eq!(
            options.out,
            Some(PathBuf::from(
                "C:\\Users\\me\\AppData\\Local\\BlackWall\\temp\\doctor-elevated-1-2.json"
            ))
        );

        // Contradictions are refused instead of silently picking a winner.
        assert!(parse_args(&["--doctor", "--repair", "--no-repair"]).is_err());
        assert!(parse_args(&["--doctor", "--out"]).is_err());
        assert!(parse_args(&["--doctor", "--out", "  "]).is_err());

        // The rescan vector the tray uses has no `--out` and no repair.
        let rescan = parse_args(&["--doctor", "--no-repair", "--json"]).expect("parse");
        assert!(rescan.no_repair && !rescan.repair && rescan.out.is_none());
    }

    #[test]
    fn the_escape_hatch_and_prune_modes_are_parsed() {
        let escape = parse_args(&["--unisolate", "--json"]).expect("parse");
        assert!(escape.unisolate && escape.json);
        assert!(!escape.has_mode(), "an escape run is not a service mode");

        // The long spelling docs and scripts use is the same switch.
        let alias = parse_args(&["--clear-isolation"]).expect("parse");
        assert!(alias.unisolate);

        let dry = parse_args(&["--unisolate", "--dry-run"]).expect("parse");
        assert!(dry.unisolate && dry.dry_run);

        let prune =
            parse_args(&["--prune-only", "--json", "--quarantine-dir", "/q"]).expect("parse");
        assert!(prune.prune_only && prune.json);
        assert_eq!(prune.quarantine_dir, Some(PathBuf::from("/q")));

        let multiple = parse_args(&["--console", "--allow-multiple"]).expect("parse");
        assert!(multiple.allow_multiple);

        let defaults = parse_args(&[]).expect("parse");
        assert!(!defaults.unisolate && !defaults.prune_only && !defaults.allow_multiple);
        assert!(defaults.protect_pids.is_empty());
    }

    #[test]
    fn the_harness_can_protect_extra_pids() {
        let options = parse_args(&["--console", "--protect-pid", "980", "--protect-pid", "1234"])
            .expect("parse");
        assert_eq!(options.protect_pids, vec![980, 1234]);
        assert!(parse_args(&["--protect-pid", "runner"]).is_err());
    }

    #[test]
    fn mode_and_help_helpers() {
        assert!(!parse_args(&[]).expect("parse").has_mode());
        assert!(parse_args(&["--console"]).expect("parse").has_mode());
        assert!(parse_args(&["--service"]).expect("parse").has_mode());
        assert!(parse_args(&["--help"]).expect("parse").help);
    }

    #[test]
    fn phase_two_telemetry_flags_are_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--no-etw",
            "--no-watchdog",
            "--scan-process-starts",
            "--watchdog-count",
            "9",
        ])
        .expect("parse");
        assert!(!options.etw);
        assert!(!options.watchdog);
        assert!(options.scan_process_starts);
        // Clamped to the documented maximum.
        assert_eq!(options.watchdog_count, crate::watchdog::MAX_DECOYS);

        let decoy =
            parse_args(&["--decoy", "--decoy-id", "3", "--decoy-parent", "777"]).expect("parse");
        assert!(decoy.decoy);
        assert_eq!(decoy.decoy_id, 3);
        assert_eq!(decoy.decoy_parent, 777);

        let defaults = parse_args(&[]).expect("parse");
        assert!(defaults.etw && defaults.watchdog);
        assert_eq!(defaults.watchdog_count, crate::watchdog::DEFAULT_DECOYS);
        assert!(!defaults.scan_process_starts);
        assert!(defaults.watchdog_report_dir.is_none());
    }

    #[test]
    fn zero_values_are_clamped_where_a_zero_would_spin() {
        let options = parse_args(&["--tick-ms", "0", "--max-dump-mb", "0"]).expect("parse");
        assert_eq!(options.tick_ms, 1);
        assert_eq!(options.max_dump_mb, 1);
    }
}
