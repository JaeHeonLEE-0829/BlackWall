//! Harmless "ransomware-like" behaviour used to exercise the BlackWall pipeline.
//!
//! The scenario is fully deterministic and confined to the guarded `--target-dir`:
//!
//! 1. a fixed AES-256 key is expanded into a real 240-byte round-key schedule that is
//!    parked on the heap (`PAGE_READWRITE` private memory) and kept alive for the whole
//!    run, so `blackwall-svc` can recover it from the frozen process dump,
//! 2. a throwaway connection to a closed local port is attempted (a stand-in for a C2
//!    beacon; nothing leaves the machine and no data is sent),
//! 3. decoy canary files inside the sandbox are overwritten with high-entropy bytes and
//!    a `.locked` twin is created — the +100 [`Signal::CanaryModify`] signal,
//! 4. the process then keeps burning CPU in a tight loop until it is either suspended
//!    by the service (`NtSuspendProcess`) or its deadline expires, which makes
//!    "suspended vs. still running" externally observable through CPU time.
//!
//! Nothing here encrypts, deletes or exfiltrates anything, and no file outside
//! `--target-dir` is touched.

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use blackwall_core::canary::{default_set, CanaryKind, CanaryPosition, CanarySpec};
use blackwall_core::key_scanner::{expand_key_with, AesVariant};
use blackwall_core::recover::{encrypt_container, sha256_hex, AesMode};

/// Dummy AES-256 key that the simulator plants in RAM. The exact value is public: it is
/// only ever used as a test fixture, and the smoke test asserts that this value comes
/// back out of `key_candidates.json`.
pub const SIM_AES256_KEY: [u8; 32] = [
    0x42, 0x6c, 0x61, 0x63, 0x6b, 0x57, 0x61, 0x6c, 0x6c, 0x53, 0x69, 0x6d, 0x4b, 0x65, 0x79, 0x32,
    0x36, 0x30, 0x2d, 0x64, 0x65, 0x74, 0x65, 0x72, 0x6d, 0x69, 0x6e, 0x69, 0x73, 0x74, 0x69, 0x63,
];

/// Marker bytes in front of the planted schedule (`BWKEY`), useful when triaging dumps.
pub const KEY_BUFFER_MAGIC: [u8; 5] = *b"BWKEY";
/// Heap allocation size that holds the planted key schedule.
pub const KEY_BUFFER_BYTES: usize = 4096;
/// Offset of the schedule inside that allocation.
pub const KEY_BUFFER_SCHEDULE_OFFSET: usize = 64;
/// High-entropy payload written over each decoy file.
///
/// Deliberately larger than the 8 KiB decoys (and the file is truncated first), so the
/// overwrite *grows* the file: a size change is what `ReadDirectoryChangesW` reports
/// promptly, whereas a same-size rewrite only updates the last-write timestamp, which
/// NTFS defers until the handle is closed (KH-011).
pub const PAYLOAD_BYTES: usize = 12 * 1024;
/// Name of the scenario description file written into the sandbox.
pub const SCENARIO_FILE: &str = "blackwall_sim_scenario.json";

/// Description of what the simulator planted, written next to the decoys for the CI
/// harness (and for a human triaging a failed run).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioReport {
    /// Fixed schema version.
    pub schema_version: u32,
    /// AES variant planted in memory.
    pub key_variant: String,
    /// Raw key as lower-case hex: the value the dumper must recover.
    pub expected_aes256_key_hex: String,
    /// Length of the expanded schedule in bytes.
    pub schedule_len: usize,
    /// Byte offset of the schedule inside its heap allocation.
    pub schedule_offset: usize,
    /// Size of the heap allocation holding the schedule.
    pub buffer_bytes: usize,
    /// Decoy files the simulator intends to modify.
    pub canary_targets: Vec<String>,
    /// Local port the throwaway connection targeted.
    pub socket_test_port: u16,
    /// Seed of the payload generator, so the write pattern is reproducible.
    pub payload_seed: u64,
    /// Process ID of the simulator (filled in at runtime).
    pub pid: u32,
    /// Encrypted twins the recovery assistant must be able to decrypt, with the SHA-256 of
    /// the plaintext that went into each one (filled in by [`run_attack`]).
    #[serde(default)]
    pub recovery_targets: Vec<RecoveryTarget>,
}

/// One encrypted file the simulator produced with the planted key.
///
/// The smoke script feeds this list to `blackwall-svc --recover` and compares the hash of
/// every recovered file with `plaintext_sha256`: that is what makes "the extracted key
/// really decrypts the file" a measurement instead of a claim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryTarget {
    /// Encrypted file (`…docx.locked`) the simulator wrote.
    pub encrypted_path: String,
    /// Name the plaintext should be recovered to.
    pub suggested_name: String,
    /// SHA-256 of the plaintext that was encrypted, lower-case hex.
    pub plaintext_sha256: String,
    /// Plaintext length in bytes.
    pub plaintext_bytes: u64,
    /// Block mode of the container (`CBC`).
    pub mode: String,
    /// Size of the encrypted file.
    pub container_bytes: u64,
}

/// A live planted key schedule.
///
/// The buffer is a `Vec<u8>` on the heap: a committed, private, read/write page the
/// service's `VirtualQueryEx` + `ReadProcessMemory` dump can capture while the process
/// is suspended.
pub struct PlantedKey {
    buffer: Box<[u8]>,
    schedule_len: usize,
}

impl PlantedKey {
    /// Expands [`SIM_AES256_KEY`] and stores the schedule in a fresh heap allocation.
    pub fn plant() -> Self {
        let schedule = expand_key_with(&SIM_AES256_KEY, AesVariant::Aes256);
        let mut buffer = vec![0u8; KEY_BUFFER_BYTES];
        let start = KEY_BUFFER_SCHEDULE_OFFSET;
        buffer[start..start + KEY_BUFFER_MAGIC.len()].copy_from_slice(&KEY_BUFFER_MAGIC);
        let schedule_start = start + KEY_BUFFER_MAGIC.len();
        buffer[schedule_start..schedule_start + schedule.len()].copy_from_slice(&schedule);
        Self {
            buffer: buffer.into_boxed_slice(),
            schedule_len: schedule.len(),
        }
    }

    /// Length of the expanded schedule that is sitting in memory.
    pub fn schedule_len(&self) -> usize {
        self.schedule_len
    }

    /// Keeps the allocation observably alive and returns the schedule bytes.
    ///
    /// `black_box` stops the optimiser from removing the allocation in release builds,
    /// which would make the dump legitimately empty.
    pub fn touch(&self) -> Option<&[u8]> {
        let slice = std::hint::black_box(&*self.buffer);
        let start = KEY_BUFFER_SCHEDULE_OFFSET + KEY_BUFFER_MAGIC.len();
        slice.get(start..self.schedule_len + start)
    }

    /// Raw slice of the whole allocation (test helper).
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }
}

/// Renders a path for the report without the `\\?\` verbatim prefix.
///
/// The guard canonicalises `--target-dir`, and on Windows `canonicalize` returns a verbatim
/// path (`\\?\C:\BlackWallSandbox_CI`). A reader of the JSON (PowerShell's `Test-Path`,
/// Explorer, the user's own tools) does not understand that form, so the report carries the
/// ordinary one while the file operations keep using the `Path` it came from (KH-050).
pub fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    text
}

/// Lower-case hex helper (no external dependency needed for 32 bytes).
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Builds the scenario report for this process.
pub fn report(dir: &Path, canary_targets: Vec<String>, socket_test_port: u16) -> ScenarioReport {
    ScenarioReport {
        schema_version: 1,
        key_variant: AesVariant::Aes256.name().to_string(),
        expected_aes256_key_hex: to_hex(&SIM_AES256_KEY),
        schedule_len: AesVariant::Aes256.schedule_len(),
        schedule_offset: KEY_BUFFER_SCHEDULE_OFFSET + KEY_BUFFER_MAGIC.len(),
        buffer_bytes: KEY_BUFFER_BYTES,
        canary_targets,
        socket_test_port,
        payload_seed: 0x5DEE_CE66_D1CE_1234,
        pid: std::process::id(),
        recovery_targets: recovery_targets(dir),
    }
}

/// Encrypted twins the simulator will produce, with the hash of the plaintext that goes
/// into each one.
///
/// The plaintext is [`blackwall_core::canary::generate_content`] for the spec — the same
/// bytes the service deploys — so the values are known **before** the attack starts and
/// survive the process being frozen in the middle of it.
pub fn recovery_targets(dir: &Path) -> Vec<RecoveryTarget> {
    recovery_targets_for(dir, &canary_targets(dir))
}

/// Same as [`recovery_targets`], for an explicit decoy list.
fn recovery_targets_for(dir: &Path, specs: &[CanarySpec]) -> Vec<RecoveryTarget> {
    specs
        .iter()
        .map(|spec| {
            let plaintext = blackwall_core::canary::generate_content(*spec);
            let name = spec.file_name();
            let encrypted = dir.join(format!("{name}{}", blackwall_core::recover::LOCKED_SUFFIX));
            RecoveryTarget {
                encrypted_path: display_path(&encrypted),
                suggested_name: name,
                plaintext_sha256: sha256_hex(&plaintext),
                plaintext_bytes: plaintext.len() as u64,
                mode: AesMode::Cbc.name().to_string(),
                container_bytes: expected_container_bytes(&plaintext),
            }
        })
        .collect()
}

/// Size of a CBC `BWLK` container for `plaintext`.
///
/// PKCS#7 always adds between one and sixteen bytes, so a plaintext that is already block
/// aligned still grows by a whole block.
fn expected_container_bytes(plaintext: &[u8]) -> u64 {
    (blackwall_core::recover::CONTAINER_HEADER_LEN + (plaintext.len() / 16 + 1) * 16) as u64
}

/// Writes the scenario description into the sandbox next to the decoys.
pub fn write_report(dir: &Path, report: &ScenarioReport) -> std::io::Result<PathBuf> {
    let path = dir.join(SCENARIO_FILE);
    let json = serde_json::to_vec_pretty(report)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    std::fs::write(&path, json)?;
    Ok(path)
}

/// Canary files in `dir` that already exist (deployed by the service), with the
/// documented default set as a fallback.
pub fn canary_targets(dir: &Path) -> Vec<CanarySpec> {
    let mut found: Vec<CanarySpec> = default_set()
        .into_iter()
        .filter(|spec| dir.join(spec.file_name()).is_file())
        .collect();

    if found.is_empty() {
        // Nothing deployed yet: target the two alphabetical extremes anyway.
        found = vec![
            CanarySpec::new(CanaryPosition::Top, 1, CanaryKind::Docx),
            CanarySpec::new(CanaryPosition::Bottom, 3, CanaryKind::Pdf),
        ];
    }
    found
}

/// Makes sure the decoy exists before it is overwritten (idempotent).
fn ensure_canary(dir: &Path, spec: CanarySpec) -> std::io::Result<PathBuf> {
    let path = dir.join(spec.file_name());
    if !path.is_file() {
        let content = blackwall_core::canary::generate_content(spec);
        std::fs::write(&path, content)?;
    }
    Ok(path)
}

/// Deterministic pseudo-random payload (high entropy, no external RNG).
pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Result of the "attack" phase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttackReport {
    /// Decoy files that were overwritten.
    pub modified: Vec<String>,
    /// Extra `.locked` twin the simulator created.
    pub locked_copy: Option<String>,
    /// Decoy the simulator renamed to `.enc`.
    pub renamed: Option<String>,
    /// Payload writes that succeeded.
    pub writes: u32,
    /// Socket error text (empty when the connection unexpectedly succeeded).
    pub socket_result: String,
    /// Encrypted twins the recovery assistant must be able to decrypt.
    pub recovery: Vec<RecoveryTarget>,
}

/// Deterministic per-file IV.
///
/// A fixed IV is fine here (and deliberate): the simulator is a test fixture, and a
/// reproducible container lets the smoke script compare hashes across runs.
fn container_iv(index: usize) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0] = index as u8;
    iv[1] = 0xB1;
    iv[15] = 0xA5;
    iv
}

/// Overwrites the decoy files a few times, then leaves their last write in place.
///
/// The file handle is deliberately kept open between writes so a same-machine PID
/// correlator (Restart Manager / handle inspection) can attribute the write.
pub fn run_attack(
    dir: &Path,
    specs: &[CanarySpec],
    rewrites: u32,
    pause: Duration,
    keep_open: &mut Vec<File>,
) -> std::io::Result<AttackReport> {
    let mut report = AttackReport {
        recovery: recovery_targets_for(dir, specs),
        ..AttackReport::default()
    };

    let socket = SocketAddr::from(([127, 0, 0, 1], 9));
    report.socket_result = match TcpStream::connect_timeout(&socket, Duration::from_millis(250)) {
        Ok(_) => "connected (unexpected: port 9 answered)".to_string(),
        Err(err) => err.to_string(),
    };

    // Make sure every decoy exists before anything else: the containers below are built
    // from `generate_content`, which is only the file's real content if the file is the
    // pristine decoy.
    for spec in specs {
        ensure_canary(dir, *spec)?;
    }

    // Extension change: a brand-new `.locked` file is a prompt create notification, and
    // the overwritten decoy is still open, which is what the PID correlator needs.
    //
    // Unlike a real locker's payload, the twin is a genuine AES-256-CBC `BWLK` container
    // of the decoy's original bytes, encrypted with the dummy key sitting in this
    // process's RAM. That is what makes the recovery assistant testable end to end.
    for (index, spec) in specs.iter().enumerate() {
        let path = dir.join(spec.file_name());
        let locked = PathBuf::from(format!("{}.locked", path.display()));
        let plaintext = blackwall_core::canary::generate_content(*spec);
        let container = encrypt_container(
            &SIM_AES256_KEY,
            AesMode::Cbc,
            &container_iv(index),
            &plaintext,
        )
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("container encryption failed: {err}"),
            )
        })?;
        std::fs::write(&locked, &container)?;
        report.writes += 1;
        report.locked_copy = Some(display_path(&locked));
        if let Some(target) = report.recovery.get(index) {
            debug_assert_eq!(target.encrypted_path, display_path(&locked));
            debug_assert_eq!(target.container_bytes, container.len() as u64);
        } else {
            // The caller passed a decoy list this run did not describe; record the real
            // twin so a reader still sees what was written.
            report.recovery.push(RecoveryTarget {
                encrypted_path: display_path(&locked),
                suggested_name: blackwall_core::recover::suggested_name(&locked),
                plaintext_sha256: sha256_hex(&plaintext),
                plaintext_bytes: plaintext.len() as u64,
                mode: AesMode::Cbc.name().to_string(),
                container_bytes: container.len() as u64,
            });
        }
    }

    let mut handles: Vec<(PathBuf, File)> = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let path = dir.join(spec.file_name());
        // Truncate first: 0 -> PAYLOAD_BYTES is a size change, which is reported at once.
        let mut file = OpenOptions::new().write(true).truncate(true).open(&path)?;
        let body = payload(0x5DEE_CE66_D1CE_1234 ^ index as u64, PAYLOAD_BYTES);
        file.write_all(&body)?;
        file.flush()?;
        report.writes += 1;
        report.modified.push(display_path(&path));
        handles.push((path, file));
    }

    // Rename the last decoy in place: renames are always reported, and the simulator keeps
    // a handle on the renamed file, so the event can be attributed to this process.
    if let Some((path, _file)) = handles.last() {
        let renamed = PathBuf::from(format!("{}.enc", path.display()));
        if std::fs::rename(path, &renamed).is_ok() {
            report.renamed = Some(display_path(&renamed));
        }
    }

    for round in 0..rewrites.max(1) {
        for (index, (_path, file)) in handles.iter_mut().enumerate() {
            if std::hint::black_box(round) == u32::MAX {
                continue;
            }
            let body = payload(
                0x5DEE_CE66_D1CE_1234 ^ (index as u64) << 8 ^ u64::from(round),
                PAYLOAD_BYTES,
            );
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&body)?;
            file.flush()?;
            report.writes += 1;
        }
        std::thread::sleep(pause);
    }

    // Hand the open handles back to the caller: keeping them open for the rest of the run
    // is what lets Restart Manager attribute the write at any moment.
    for (_path, file) in handles {
        keep_open.push(file);
    }

    Ok(report)
}

/// Spins until `deadline`, keeping the key schedule reachable.
///
/// Returns `true` when the deadline passed (i.e. the process was never suspended).
pub fn spin_until(
    deadline: Instant,
    planted: &PlantedKey,
    heartbeat: Option<Duration>,
    keep_open: &[File],
) -> bool {
    let mut next_beat = Instant::now() + heartbeat.unwrap_or(Duration::from_millis(500));
    let mut rounds: u64 = 0;
    while Instant::now() < deadline {
        rounds = rounds.wrapping_add(1);
        // Keep the decoy handles open (and un-optimised away): Restart Manager needs them.
        std::hint::black_box(keep_open.len());
        if let Some(schedule) = planted.touch() {
            std::hint::black_box(schedule.as_ptr());
        }
        if heartbeat.is_some() && Instant::now() >= next_beat {
            println!("[sim] heartbeat rounds={rounds} still running");
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            next_beat = Instant::now() + heartbeat.unwrap_or(Duration::from_millis(500));
        }
        std::hint::black_box(rounds);
    }
    true
}

/// Spins on the CPU until `deadline`, without any file or key work.
///
/// The watchdog scenario uses it: a process that keeps burning CPU is what lets the smoke
/// script prove "suspended" with a CPU-time delta (KH-012, KH-020).
pub fn spin_wait(deadline: Instant) {
    let mut rounds: u64 = 0;
    while Instant::now() < deadline {
        rounds = rounds.wrapping_add(1);
        std::hint::black_box(rounds);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::key_scanner::find_schedules;

    /// Closes the decoy handles, then removes the sandbox.
    ///
    /// The handles have to go first: Windows cannot delete a file that is still open, so the
    /// old `remove_dir_all(..)` silently left a 12 KiB high-entropy file and a `.locked`
    /// container behind in `%TEMP%` on every run — litter, and something for a scanner to find
    /// later in a folder this project does not own.
    fn cleanup(dir: &Path, keep_open: &mut Vec<File>) {
        keep_open.clear();
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn planted_key_is_recoverable_from_its_own_memory_image() {
        let planted = PlantedKey::plant();
        let buffer = planted.buffer();
        let hits = find_schedules(buffer);
        assert_eq!(hits.len(), 1, "exactly one schedule expected");
        assert_eq!(hits[0].variant, AesVariant::Aes256);
        assert_eq!(hits[0].key_hex(), to_hex(&SIM_AES256_KEY));
        assert_eq!(planted.schedule_len(), AesVariant::Aes256.schedule_len());
    }

    #[test]
    fn report_paths_drop_the_verbatim_prefix() {
        assert_eq!(
            display_path(Path::new(
                r"\\?\C:\BlackWallSandbox_CI\!00_bw_canary_01.docx.locked"
            )),
            r"C:\BlackWallSandbox_CI\!00_bw_canary_01.docx.locked"
        );
        assert_eq!(
            display_path(Path::new(r"\\?\UNC\server\share\a.docx.locked")),
            r"\\server\share\a.docx.locked"
        );
        assert_eq!(
            display_path(Path::new("/tmp/a.docx.locked")),
            "/tmp/a.docx.locked"
        );
    }

    #[test]
    fn planted_key_reports_the_documented_hex() {
        assert_eq!(to_hex(&SIM_AES256_KEY).len(), 64);
        assert!(to_hex(&SIM_AES256_KEY)
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn payload_is_deterministic_and_high_entropy() {
        let first = payload(7, PAYLOAD_BYTES);
        let second = payload(7, PAYLOAD_BYTES);
        let other = payload(8, PAYLOAD_BYTES);
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.len(), PAYLOAD_BYTES);
        assert!(blackwall_core::entropy::shannon_entropy(&first) > 6.5);
    }

    #[test]
    fn attack_only_touches_the_sandbox_decoys_and_keeps_handles() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_attack_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let specs = default_set();
        let mut keep_open = Vec::new();
        let report = run_attack(
            &dir,
            &specs[..1],
            1,
            Duration::from_millis(0),
            &mut keep_open,
        )
        .expect("attack");

        assert_eq!(report.modified.len(), 1);
        assert!(report.locked_copy.is_some());
        assert!(report.renamed.is_some());
        assert!(report.writes >= 3);
        assert_eq!(keep_open.len(), 1, "handle must stay open for attribution");

        let renamed = report.renamed.expect("renamed path");
        let bytes = std::fs::read(&renamed).expect("encrypted twin");
        assert_eq!(bytes.len(), PAYLOAD_BYTES);
        assert!(blackwall_core::entropy::shannon_entropy(&bytes) > 6.5);

        // The `.locked` twin is a real container of the decoy's original bytes.
        assert_eq!(report.recovery.len(), 1);
        let target = &report.recovery[0];
        let container = std::fs::read(&target.encrypted_path).expect("container");
        assert!(blackwall_core::recover::is_container(&container));
        assert_eq!(container.len() as u64, target.container_bytes);
        let decrypted = blackwall_core::recover::decrypt_container(&container, &SIM_AES256_KEY)
            .expect("decrypt");
        assert_eq!(sha256_hex(&decrypted.plaintext), target.plaintext_sha256);
        assert_eq!(decrypted.plaintext.len() as u64, target.plaintext_bytes);

        let mut files: Vec<String> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        files.sort();
        assert_eq!(
            files.len(),
            2,
            "sandbox must contain only the encrypted decoy and its twin: {files:?}"
        );
        cleanup(&dir, &mut keep_open);
    }

    #[test]
    fn canary_targets_falls_back_to_the_documented_pair() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_targets_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let specs = canary_targets(&dir);
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].file_name(), "!00_bw_canary_01.docx");
        assert_eq!(specs[1].file_name(), "zzz_bw_canary_03.pdf");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn report_round_trips_through_json() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_report_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let report = report(&dir, vec!["!00_bw_canary_01.docx".to_string()], 9);
        let json = serde_json::to_string(&report).expect("json");
        let parsed: ScenarioReport = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, report);
        assert_eq!(parsed.expected_aes256_key_hex, to_hex(&SIM_AES256_KEY));
        assert_eq!(
            parsed.recovery_targets.len(),
            2,
            "the documented decoy pair"
        );
        assert!(parsed.recovery_targets[0]
            .encrypted_path
            .ends_with("!00_bw_canary_01.docx.locked"));
        assert_eq!(parsed.recovery_targets[0].plaintext_bytes, 8 * 1024);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_encrypted_twin_is_a_container_of_the_canary_content() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_container_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let specs = default_set();
        let mut keep_open = Vec::new();
        let report = run_attack(
            &dir,
            &specs[..1],
            1,
            Duration::from_millis(0),
            &mut keep_open,
        )
        .expect("attack");
        let target = report.recovery.first().expect("recovery target");
        let container = std::fs::read(&target.encrypted_path).expect("container");
        let decrypted = blackwall_core::recover::decrypt_container(&container, &SIM_AES256_KEY)
            .expect("decrypt");
        assert_eq!(
            decrypted.plaintext,
            blackwall_core::canary::generate_content(specs[0])
        );
        assert_eq!(sha256_hex(&decrypted.plaintext), target.plaintext_sha256);
        cleanup(&dir, &mut keep_open);
    }
}
