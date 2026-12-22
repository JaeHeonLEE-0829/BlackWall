//! Phase 4 harmless scenarios (Task 4-5.2): `multi-spawn`, `read-canary`, `agent-exfil`,
//! `header-corrupt`.
//!
//! Every function here works **only inside the already-validated sandbox directory**
//! ([`crate::guard`]); nothing touches a real user file, a real service, a volume or the
//! network beyond `127.0.0.1:<--exfil-port>`. They never run `vssadmin`, `bcdedit` or any OS
//! tool — the wiper command parser is exercised by unit tests, not by executing anything.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use blackwall_core::read_canary::{READ_CANARY_MARKER, READ_CANARY_TOKEN};

/// Deterministic pseudo-random bytes (high entropy, reproducible, harmless).
pub fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

/// `multi-spawn` worker: overwrite the sandbox decoys for `run_seconds` (parent + worker).
pub fn run_multi_spawn_worker(
    target: &Path,
    worker_index: u32,
    run_seconds: u64,
) -> Result<(), String> {
    let specs = crate::scenario::canary_targets(target);
    // Give the parent a moment to spawn and report all workers before the first canary write
    // triggers the freeze; otherwise the parent could be suspended after one child.
    std::thread::sleep(Duration::from_millis(800));
    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    let mut round = 0u64;
    println!(
        "[sim] multi_spawn_worker index={worker_index} pid={} phase=attack",
        std::process::id()
    );
    while Instant::now() < deadline {
        // Only worker 0 writes the decoys: with several simultaneous writers the service's
        // I/O-delta attribution cannot pick one (tied candidates are refused), which is the
        // right call for unrelated busy processes. One writer per attack tree is enough to
        // trigger the canary, and the whole tree is frozen under its Attack Root.
        if worker_index == 0 {
            for spec in &specs {
                let path = target.join(spec.file_name());
                let bytes = pseudo_random(worker_index as u64 * 1000 + round + 1, 4_096);
                // Only the sandbox: every path is `target.join(<known canary name>)`.
                let _ = std::fs::write(&path, &bytes);
            }
        }
        round += 1;
        println!("[sim] multi_spawn_worker index={worker_index} round={round}");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// `multi-spawn` parent: spawn `workers` child processes running this same simulator, then
/// spin. When the service freezes the tree, the parent and every child stop.
pub fn run_multi_spawn_parent(
    target: &Path,
    workers: usize,
    run_seconds: u64,
) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("current_exe failed: {err}"))?;
    let mut children = Vec::new();
    let count = workers.max(3);
    for index in 0..count {
        let child = Command::new(&exe)
            .arg("--target-dir")
            .arg(target)
            .arg("--internal-worker")
            .arg(index.to_string())
            .arg("--run-seconds")
            .arg(run_seconds.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("spawn worker {index} failed: {err}"))?;
        println!(
            "[sim] multi_spawn parent_pid={} child_index={index} child_pid={}",
            std::process::id(),
            child.id()
        );
        children.push(child);
    }
    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    let mut rounds = 0u64;
    while Instant::now() < deadline {
        // Try one more spawn after the first round: a frozen parent never reaches it.
        rounds += 1;
        println!(
            "[sim] multi_spawn parent round={rounds} children={}",
            children.len()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    for mut child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(())
}

/// `read-canary`: create (if missing) sandbox honey-tokens named `*bw_rcanary*` and open them
/// for data (`File::open` = `FILE_READ_DATA`) every 200 ms until the deadline or freeze.
pub fn run_read_canary(target: &Path, run_seconds: u64) -> Result<(), String> {
    let names = [
        format!(".env.{READ_CANARY_TOKEN}"),
        format!("id_ed25519_{READ_CANARY_TOKEN}.pem"),
    ];
    for name in &names {
        let path = target.join(name);
        if !path.exists() {
            let body = format!(
                "{READ_CANARY_MARKER} kind=sim\nSIM_DUMMY=BlackWall read-canary scenario (no real secret)\n"
            );
            std::fs::write(&path, body)
                .map_err(|err| format!("write {}: {err}", path.display()))?;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    let mut reads = 0u64;
    println!(
        "[sim] read_canary pid={} phase=read (FILE_READ_DATA on honey-tokens)",
        std::process::id()
    );
    while Instant::now() < deadline {
        for name in &names {
            let path = target.join(name);
            if let Ok(mut file) = File::open(&path) {
                let mut buffer = [0u8; 32];
                let _ = file.read(&mut buffer);
                reads += 1;
            }
        }
        println!("[sim] read_canary reads={reads}");
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("[sim] read_canary finished reads={reads} without being suspended");
    Ok(())
}

/// `agent-exfil`: plant 64 unique dummy documents if missing (disk writes happen once, before
/// the read phase), read every one of them back-to-back with zero writes, then stream to the
/// local test sink `127.0.0.1:<port>` until frozen.
pub fn run_agent_exfil(target: &Path, port: u16, run_seconds: u64) -> Result<(), String> {
    let count = 64usize;
    let files: Vec<PathBuf> = (0..count)
        .map(|index| target.join(format!("exfil_dummy_{index:03}.txt")))
        .collect();
    let mut planted = 0usize;
    for (index, path) in files.iter().enumerate() {
        if !path.exists() {
            let body =
                format!("BlackWall exfil simulation dummy document {index}. No real data.\n");
            std::fs::write(path, body).map_err(|err| format!("plant {}: {err}", path.display()))?;
            planted += 1;
        }
    }
    println!(
        "[sim] agent_exfil pid={} phase=plant planted={planted} files={count}",
        std::process::id()
    );
    if planted > 0 {
        // Let the service drain the plant events before the read phase starts.
        std::thread::sleep(Duration::from_millis(400));
    }

    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    let sink = format!("127.0.0.1:{port}");
    let mut rounds = 0u64;
    println!("[sim] agent_exfil phase=read_then_stream sink={sink}");
    while Instant::now() < deadline {
        // Zero writes: read every distinct dummy file, then drop the handles.
        let mut total = 0usize;
        for path in &files {
            if let Ok(mut file) = File::open(path) {
                let mut buffer = [0u8; 128];
                if let Ok(read) = file.read(&mut buffer) {
                    total += read;
                }
            }
        }
        rounds += 1;
        println!("[sim] agent_exfil round={rounds} read_bytes={total}");

        // Stream the collected bytes to the loopback test sink (the CI hook port).
        match TcpStream::connect_timeout(
            &sink.parse().expect("loopback address literal"),
            Duration::from_millis(1_500),
        ) {
            Ok(mut stream) => {
                let chunk = pseudo_random(rounds + 1, 4_096);
                for _ in 0..8 {
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                }
                let _ = stream.flush();
                println!("[sim] agent_exfil sent bytes=32768 sink={sink}");
                std::thread::sleep(Duration::from_millis(300));
            }
            Err(err) => {
                println!("[sim] agent_exfil connect_failed sink={sink} detail={err}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(())
}

/// One dummy file for `header-corrupt`: a valid magic at offset 0 + 1 MiB of pseudo-random
/// body (so the whole-file entropy is already high — only the magic loss is the evidence).
fn header_file_content(kind: &str) -> Vec<u8> {
    let mut bytes = pseudo_random(kind.len() as u64 + 17, 1_048_576);
    match kind {
        "gguf" => bytes[0..4].copy_from_slice(b"GGUF"),
        "safetensors" => {
            bytes[0..8].copy_from_slice(&17u64.to_le_bytes());
            bytes[8] = b'{';
            bytes[9] = b' ';
        }
        "sqlite" => bytes[0..16].copy_from_slice(b"SQLite format 3\0"),
        "zip" => bytes[0..4].copy_from_slice(b"PK\x03\x04"),
        _ => {}
    }
    bytes
}

/// `header-corrupt`: four files with valid magics (`GGUF`, `Safetensors` with `{ `, `SQLite`,
/// `ZIP`), each 1 MiB high-entropy. For each one: open a write handle, let the service see the
/// write-open (350 ms), overwrite **only the first 4 KiB** with random bytes, wait 350 ms.
/// The third destruction reaches 3 × 45 = 135 and the service freezes the process.
pub fn run_header_corrupt(target: &Path, run_seconds: u64) -> Result<(), String> {
    let files = [
        ("dummy_model.gguf", "gguf"),
        ("dummy_weights.safetensors", "safetensors"),
        ("dummy_app.sqlite", "sqlite"),
        ("dummy_archive.zip", "zip"),
    ];
    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    println!(
        "[sim] header_corrupt pid={} phase=prepare",
        std::process::id()
    );
    for (name, kind) in &files {
        let path = target.join(name);
        std::fs::write(&path, header_file_content(kind))
            .map_err(|err| format!("plant {}: {err}", path.display()))?;
    }
    std::thread::sleep(Duration::from_millis(400));

    let mut destroyed = 0u32;
    for (name, kind) in &files {
        if Instant::now() >= deadline {
            break;
        }
        let path = target.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| format!("open {}: {err}", path.display()))?;
        // Write-open handle held for a moment so the service's ETW write-open event records
        // the original magic before the header changes.
        println!("[sim] header_corrupt open path={name} magic={kind}");
        std::thread::sleep(Duration::from_millis(350));
        let random = pseudo_random(900 + destroyed as u64, 4_096);
        file.seek(SeekFrom::Start(0))
            .map_err(|err| format!("seek {}: {err}", path.display()))?;
        file.write_all(&random)
            .map_err(|err| format!("write header {}: {err}", path.display()))?;
        let _ = file.flush();
        drop(file);
        destroyed += 1;
        println!("[sim] header_corrupt destroyed={destroyed} path={name} first_4k_random=true");
        std::thread::sleep(Duration::from_millis(350));
    }
    // Spin until the freeze or the deadline.
    while Instant::now() < deadline {
        println!("[sim] header_corrupt spin destroyed={destroyed} (waiting to be suspended)");
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("[sim] header_corrupt finished destroyed={destroyed} without being suspended");
    Ok(())
}

/// `benign-workloads`: runs 7 realistic everyday workloads inside the sandbox and returns
/// `Ok(())` (exit 0). Any detection/freeze of this process is a false positive.
pub fn run_benign_workloads(target: &Path, exfil_port: Option<u16>) -> Result<(), String> {
    let base = target.join("benign_workloads");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)
        .map_err(|err| format!("create benign_workloads dir failed: {err}"))?;

    // 1. 30 atomic saves (.tmp -> .txt / .docx / .hwpx)
    let atomic_dir = base.join("atomic");
    std::fs::create_dir_all(&atomic_dir).map_err(|err| format!("mkdir atomic: {err}"))?;
    for index in 0..30u32 {
        let ext = match index % 3 {
            0 => "txt",
            1 => "docx",
            _ => "hwpx",
        };
        let tmp = atomic_dir.join(format!("save_{index:02}.tmp"));
        let dst = atomic_dir.join(format!("save_{index:02}.{ext}"));
        std::fs::write(&tmp, format!("atomic save payload {index}\n"))
            .map_err(|err| format!("write tmp: {err}"))?;
        std::fs::rename(&tmp, &dst).map_err(|err| format!("rename atomic: {err}"))?;
    }

    // 2. 30 same-extension renames (draft_XX.txt -> final_XX.TXT)
    let rename_dir = base.join("renames");
    std::fs::create_dir_all(&rename_dir).map_err(|err| format!("mkdir renames: {err}"))?;
    for index in 0..30u32 {
        let src = rename_dir.join(format!("draft_{index:02}.txt"));
        let dst = rename_dir.join(format!("final_{index:02}.TXT"));
        std::fs::write(&src, format!("same ext payload {index}\n"))
            .map_err(|err| format!("write draft: {err}"))?;
        std::fs::rename(&src, &dst).map_err(|err| format!("rename same ext: {err}"))?;
    }

    // 3. 4 in-place format conversions (PNG -> JPEG / WebP / ZSTD / GZIP) with 350 ms hold
    let conv_dir = base.join("convert");
    std::fs::create_dir_all(&conv_dir).map_err(|err| format!("mkdir convert: {err}"))?;
    let mut png = vec![0u8; 8_192];
    png[0..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let transitions: [(&str, &[u8]); 4] = [
        ("to_jpeg.dat", &[0xFF, 0xD8, 0xFF]),
        ("to_webp.dat", b"RIFF\x00\x10\x00\x00WEBP"),
        ("to_zstd.dat", &[0x28, 0xB5, 0x2F, 0xFD]),
        ("to_gzip.dat", &[0x1F, 0x8B, 0x08]),
    ];
    for (idx, (name, magic)) in transitions.iter().enumerate() {
        let path = conv_dir.join(name);
        std::fs::write(&path, &png).map_err(|err| format!("seed png: {err}"))?;
        let mut handle = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| format!("open conv {name}: {err}"))?;
        std::thread::sleep(Duration::from_millis(350));
        let mut converted = pseudo_random(500 + idx as u64, 8_192);
        converted[..magic.len()].copy_from_slice(magic);
        handle
            .seek(SeekFrom::Start(0))
            .map_err(|err| format!("seek conv: {err}"))?;
        handle
            .write_all(&converted)
            .map_err(|err| format!("write conv: {err}"))?;
        let _ = handle.flush();
    }

    // 4. 5 in-place SQLite transaction updates (magic preserved)
    let db_path = base.join("benign_app.sqlite");
    let mut db = pseudo_random(700, 8_192);
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    std::fs::write(&db_path, &db).map_err(|err| format!("seed sqlite: {err}"))?;
    for tx in 1..=5u8 {
        let mut handle = OpenOptions::new()
            .write(true)
            .open(&db_path)
            .map_err(|err| format!("open sqlite: {err}"))?;
        db[24] = tx;
        db[25] = tx.wrapping_mul(3);
        handle
            .seek(SeekFrom::Start(0))
            .map_err(|err| format!("seek sqlite: {err}"))?;
        handle
            .write_all(&db)
            .map_err(|err| format!("write sqlite: {err}"))?;
        let _ = handle.flush();
        std::thread::sleep(Duration::from_millis(60));
    }

    // 5. Dev workspace churn: 60 reads + 25 renames inside .venv and .git + TCP stream
    let venv_dir = base.join(".venv").join("Lib").join("site-packages");
    let git_dir = base.join(".git").join("objects");
    std::fs::create_dir_all(&venv_dir).map_err(|err| format!("mkdir venv: {err}"))?;
    std::fs::create_dir_all(&git_dir).map_err(|err| format!("mkdir git: {err}"))?;
    for index in 0..60u32 {
        let p = if index < 30 {
            venv_dir.join(format!("mod_{index:02}.pyc"))
        } else {
            git_dir.join(format!("obj_{index:02}.pack"))
        };
        std::fs::write(&p, format!("dev churn {index}\n"))
            .map_err(|err| format!("write dev file: {err}"))?;
    }
    for index in 0..60u32 {
        let p = if index < 30 {
            venv_dir.join(format!("mod_{index:02}.pyc"))
        } else {
            git_dir.join(format!("obj_{index:02}.pack"))
        };
        if let Ok(mut f) = File::open(&p) {
            let mut buf = [0u8; 64];
            let _ = f.read(&mut buf);
        }
    }
    for index in 0..25u32 {
        let src = venv_dir.join(format!("mod_{index:02}.pyc"));
        let dst = venv_dir.join(format!("mod_{index:02}.staged"));
        let _ = std::fs::rename(&src, &dst);
    }
    if let Some(port) = exfil_port {
        let sink = format!("127.0.0.1:{port}");
        if let Ok(mut stream) = TcpStream::connect_timeout(
            &sink.parse().expect("loopback literal"),
            Duration::from_millis(1_500),
        ) {
            let _ = stream.write_all(b"benign dev workspace telemetry check\n");
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(350));
        }
    }

    // 6. 8 high-entropy benign container writes
    let cont_dir = base.join("containers");
    std::fs::create_dir_all(&cont_dir).map_err(|err| format!("mkdir containers: {err}"))?;
    for (idx, ext) in [
        "zip", "gguf", "wz", "hwpx", "sqlite", "mp4", "pak", "parquet",
    ]
    .iter()
    .enumerate()
    {
        let path = cont_dir.join(format!("asset_{idx}.{ext}"));
        let bytes = pseudo_random(1_200 + idx as u64, 8_192);
        std::fs::write(&path, &bytes).map_err(|err| format!("write container {ext}: {err}"))?;
    }

    // 7. Read-only open/read of !00_bw_canary_01.docx (if present, zero writes)
    let canary_path = target.join("!00_bw_canary_01.docx");
    if canary_path.exists() {
        if let Ok(mut file) = File::open(&canary_path) {
            let mut buf = [0u8; 64];
            let _ = file.read(&mut buf);
        }
    }

    let _ = std::fs::remove_dir_all(&base);
    println!("[sim] benign_workloads completed ok");
    Ok(())
}

/// `benign-cli-quoting`: spawns real `findstr.exe` children that pass recovery-disable strings
/// purely as inert literal search arguments against a sandbox probe file (never executing them).
pub fn run_benign_cli_quoting(target: &Path) -> Result<(), String> {
    let base = target.join("benign_cli");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).map_err(|err| format!("mkdir benign_cli: {err}"))?;
    let probe = base.join("cli_quote_probe.txt");
    std::fs::write(&probe, "BlackWall benign CLI quoting probe file.\n")
        .map_err(|err| format!("write probe: {err}"))?;

    let quoted_patterns = [
        "/C:vssadmin delete shadows /all",
        "/C:wmic shadowcopy delete",
        "/C:wbadmin delete catalog",
        "/C:bcdedit /set {default} recoveryenabled no",
    ];
    #[cfg(windows)]
    {
        for pattern in quoted_patterns {
            let status = Command::new("findstr.exe")
                .arg("/I")
                .arg(pattern)
                .arg(&probe)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|err| format!("spawn findstr failed: {err}"))?;
            // Exit code 1 means "no match found", which is expected for the inert probe file.
            if !matches!(status.code(), Some(0 | 1)) {
                return Err(format!("unexpected findstr exit status: {status}"));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = quoted_patterns;
    }
    let _ = std::fs::remove_dir_all(&base);
    println!("[sim] benign_cli_quoting completed ok");
    Ok(())
}

/// `benign-loopback`: reads 60 distinct sandbox files and streams 32 KiB to a **non-hook**
/// loopback TCP listener (`127.0.0.1:<port>`), holding it open briefly for Gate 2 socket checks.
pub fn run_benign_loopback(target: &Path, port: u16) -> Result<(), String> {
    let base = target.join("benign_loopback");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).map_err(|err| format!("mkdir benign_loopback: {err}"))?;
    let mut files = Vec::with_capacity(60);
    for idx in 0..60u32 {
        let path = base.join(format!("loop_doc_{idx:02}.txt"));
        std::fs::write(&path, format!("benign loopback payload {idx}\n"))
            .map_err(|err| format!("write loop_doc: {err}"))?;
        files.push(path);
    }
    std::thread::sleep(Duration::from_millis(400));
    for path in &files {
        if let Ok(mut file) = File::open(path) {
            let mut buf = [0u8; 64];
            let _ = file.read(&mut buf);
        }
    }
    let sink = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect_timeout(
        &sink.parse().expect("loopback literal"),
        Duration::from_millis(1_500),
    )
    .map_err(|err| format!("connect loopback {sink}: {err}"))?;
    let payload = pseudo_random(4242, 4_096);
    for _ in 0..8 {
        stream
            .write_all(&payload)
            .map_err(|err| format!("write loopback: {err}"))?;
    }
    let _ = stream.flush();
    std::thread::sleep(Duration::from_millis(900));
    drop(stream);
    let _ = std::fs::remove_dir_all(&base);
    println!("[sim] benign_loopback completed ok");
    Ok(())
}

/// `burst-then-attack`: produces a rapid 1,500-file benign churn burst inside `.venv\` (2,500+
/// FS operations) and then overwrites the sandbox canary decoys until suspended by the service.
pub fn run_burst_then_attack(target: &Path, run_seconds: u64) -> Result<(), String> {
    let base = target.join("burst_churn").join(".venv");
    let _ = std::fs::remove_dir_all(target.join("burst_churn"));
    std::fs::create_dir_all(&base).map_err(|err| format!("mkdir burst .venv: {err}"))?;
    for idx in 0..1_500u32 {
        let p = base.join(format!("mod_{idx:04}.pyc"));
        std::fs::write(&p, format!("pyc {idx}\n"))
            .map_err(|err| format!("write burst pyc {idx}: {err}"))?;
    }
    for idx in 0..500u32 {
        let p = base.join(format!("mod_{idx:04}.pyc"));
        if let Ok(mut f) = File::open(&p) {
            let mut buf = [0u8; 32];
            let _ = f.read(&mut buf);
        }
    }
    for idx in 0..500u32 {
        let src = base.join(format!("mod_{idx:04}.pyc"));
        let dst = base.join(format!("mod_{idx:04}.staged"));
        let _ = std::fs::rename(&src, &dst);
    }
    println!("[sim] burst_then_attack phase=benign_done ops=2500");
    let _ = std::fs::remove_dir_all(target.join("burst_churn"));
    std::thread::sleep(Duration::from_millis(250));

    let specs = crate::scenario::canary_targets(target);
    let deadline = Instant::now() + Duration::from_secs(run_seconds.max(1));
    let mut round = 0u64;
    while Instant::now() < deadline {
        for spec in &specs {
            let path = target.join(spec.file_name());
            let bytes = pseudo_random(8_000 + round, 4_096);
            let _ = std::fs::write(&path, &bytes);
        }
        round += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("[sim] burst_then_attack finished rounds={round} without being suspended");
    Ok(())
}

/// The four dummy header magics (for tests and CI log greps).
pub const HEADER_CORRUPT_MAGICS: [&str; 4] = ["gguf", "safetensors", "sqlite", "zip"];

/// Creates an unconnected helper file inside the sandbox (unused placeholder for future
/// scenarios; kept so clippy does not flag dead code).
pub fn touch_inside(target: &Path, name: &str) -> std::io::Result<()> {
    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .open(target.join(name))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dummy_magics_are_exact_and_the_body_is_high_entropy() {
        let gguf = header_file_content("gguf");
        assert_eq!(&gguf[0..4], b"GGUF");
        assert_eq!(gguf.len(), 1_048_576);
        let safe = header_file_content("safetensors");
        assert_eq!(u64::from_le_bytes(safe[0..8].try_into().expect("8")), 17);
        assert_eq!(safe[8], b'{');
        assert_eq!(safe[9], b' ');
        let sqlite = header_file_content("sqlite");
        assert_eq!(&sqlite[0..16], b"SQLite format 3\0");
        let zip = header_file_content("zip");
        assert_eq!(&zip[0..4], b"PK\x03\x04");
        for bytes in [&gguf, &safe, &sqlite, &zip] {
            assert!(blackwall_core::high_entropy::KnownMagicKind::from_header(bytes).is_some());
            assert!(blackwall_core::entropy::shannon_entropy(&bytes[..4_096]) > 7.2);
        }
    }

    #[test]
    fn the_header_corruption_is_only_in_the_first_4k() {
        let before = header_file_content("gguf");
        let mut after = before.clone();
        after[..4_096].copy_from_slice(&pseudo_random(900, 4_096));
        assert_eq!(
            blackwall_core::high_entropy::KnownMagicKind::from_header(&after),
            None
        );
        assert!(blackwall_core::entropy::shannon_entropy(&after[..4_096]) >= 7.2);
        // The tail (what makes the whole-file delta ~0) is untouched.
        assert_eq!(&before[4_096..], &after[4_096..]);
    }

    #[test]
    fn benign_workloads_complete_cleanly_inside_temp_sandbox() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_benign_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        run_benign_workloads(&dir, None).expect("benign workloads");
        std::fs::remove_dir_all(&dir).ok();
    }
}
