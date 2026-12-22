//! Comprehensive cross-platform false-positive & adversarial invariant matrix for
//! `blackwall-core` (Wave A).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use blackwall_core::exfil::{
    is_external_endpoint, ExfilReadTracker, SocketEndpoint, MAX_EXFIL_SLOTS,
};
use blackwall_core::high_entropy::{
    is_benign_container, is_dev_or_cache_path, HeaderDestructionGuard, KnownMagicKind,
    RenameVerdict, WeakSignalGuard, HEADER_WINDOW_BYTES, MAX_TRACKED_PIDS, OPEN_MAGIC_CACHE_SLOTS,
    RENAME_BURST_MIN,
};
use blackwall_core::lineage::{classify_image, LineageTable, ProcessKey, TrustClass};
use blackwall_core::scorer::{BehavioralScorer, Severity, Signal};
use blackwall_core::traits::ProcessGroupId;

fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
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

fn magic_header(kind: KnownMagicKind) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    match kind {
        KnownMagicKind::Gguf => bytes[0..4].copy_from_slice(b"GGUF"),
        KnownMagicKind::Safetensors => {
            bytes[0..8].copy_from_slice(&17u64.to_le_bytes());
            bytes[8] = b'{';
            bytes[9] = b'"';
        }
        KnownMagicKind::Sqlite => bytes[0..16].copy_from_slice(b"SQLite format 3\0"),
        KnownMagicKind::Zip => bytes[0..4].copy_from_slice(b"PK\x03\x04"),
        KnownMagicKind::SevenZip => {
            bytes[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
        }
        KnownMagicKind::Png => {
            bytes[0..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        }
        KnownMagicKind::Jpeg => bytes[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]),
        KnownMagicKind::Pdf => bytes[0..5].copy_from_slice(b"%PDF-"),
        KnownMagicKind::Parquet => bytes[0..4].copy_from_slice(b"PAR1"),
    }
    bytes
}

#[test]
fn exhaustive_ip_and_network_exfil_matrix() {
    let ep = |ip: &str, port: u16, outbound: bool| SocketEndpoint {
        pid: 1234,
        remote: ip.parse::<IpAddr>().expect("valid ip"),
        remote_port: port,
        active_outbound: outbound,
    };

    let non_external = [
        // RFC 1918 private
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.30.1.93",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.100",
        // CGNAT
        "100.64.0.1",
        "100.127.255.254",
        // Benchmark
        "198.18.0.1",
        "198.19.255.254",
        // Loopback / unspecified / link-local / multicast / broadcast / reserved
        "127.0.0.1",
        "127.10.20.30",
        "0.0.0.0",
        "0.12.34.56",
        "169.254.10.20",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        // IPv6 non-public
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd00::1",
        "fd12:3456:789a::1",
        "ff02::1",
        // IPv4-mapped IPv6 non-public
        "::ffff:127.0.0.1",
        "::ffff:10.1.2.3",
        "::ffff:172.30.1.93",
        "::ffff:192.168.1.1",
        "::ffff:100.64.1.2",
        "::ffff:169.254.1.2",
    ];
    for ip in non_external {
        assert!(!is_external_endpoint(&ep(ip, 443, true), None), "{ip}");
    }

    let external = [
        "1.1.1.1",
        "8.8.8.8",
        "151.101.1.63",
        "203.0.113.9",
        "198.51.100.7",
        "2001:db8::1",
        "2606:4700:4700::1111",
        "::ffff:203.0.113.9",
    ];
    for ip in external {
        assert!(is_external_endpoint(&ep(ip, 443, true), None), "{ip}");
        assert!(
            !is_external_endpoint(&ep(ip, 443, false), None),
            "{ip} idle"
        );
    }

    // CI loopback hook matches only the exact configured port.
    assert!(is_external_endpoint(
        &ep("127.0.0.1", 45123, true),
        Some(45123)
    ));
    assert!(is_external_endpoint(&ep("::1", 45123, true), Some(45123)));
    assert!(!is_external_endpoint(
        &ep("127.0.0.1", 45124, true),
        Some(45123)
    ));
    assert!(!is_external_endpoint(
        &ep("127.0.0.1", 45123, false),
        Some(45123)
    ));
}

#[test]
fn real_world_file_workload_matrix_produces_zero_false_signals() {
    let mut weak = WeakSignalGuard::new();

    // Browser profile churn, Korean office, game patchers, AI/ML containers
    let benign_files = [
        r"C:\Users\me\AppData\Local\BraveSoftware\User Data\Default\Local Storage\leveldb\000123.ldb",
        r"C:\Users\me\AppData\Local\BraveSoftware\User Data\Default\Sync Data\000001.sst",
        r"C:\Users\me\Downloads\installer.crdownload",
        r"C:\Users\me\Documents\report.hwp",
        r"C:\Users\me\Documents\report.hwpx",
        r"C:\Games\MapleStory\Data\Skill.wz",
        r"C:\Games\MapleStory\Data\Base.nx",
        r"C:\Games\Unreal\Content\Main.pak",
        r"C:\Games\Unity\Data\sharedassets0.assets",
        r"C:\Games\Valve\pak01_dir.vpk",
        r"C:\Games\Game\tex.dds",
        r"C:\Models\llama3.gguf",
        r"C:\Models\model.safetensors",
        r"C:\Models\net.onnx",
        r"C:\Data\events.parquet",
        r"C:\Fonts\Pretendard.woff2",
        r"C:\Fonts\NotoSans.ttf",
    ];
    for file in benign_files {
        let path = Path::new(file);
        assert!(
            is_benign_container(path),
            "expected benign container: {file}"
        );
        let entropy = weak.judge_entropy(101, path, false, 1_000);
        assert!(
            !entropy.records(),
            "container entropy must not score: {file}"
        );
    }

    // Dev/cache subtrees are ignored by weak signals and metadata/build extensions match.
    let dev_paths = [
        r"C:\repo\.git\objects\ab\cdef",
        r"C:\repo\node_modules\react\index.js",
        r"C:\repo\.venv\Lib\site-packages\foo.pyc",
        r"C:\repo\venv\Scripts\python.exe",
        r"C:\repo\pkg\__pycache__\bar.cpython-314.pyc",
        r"C:\repo\target\debug\deps\libfoo.rlib",
        r"C:\repo\target\release\build\out.rmeta",
        r"C:\Users\me\.cargo\registry\src\a.rs",
        r"C:\Users\me\.rustup\toolchains\stable\bin\rustc.exe",
        r"C:\Users\me\AppData\Local\BraveSoftware\User Data\Default\Code Cache\js\abc",
        r"C:\Users\me\AppData\Local\BraveSoftware\User Data\Default\GPUCache\data_1",
        r"C:\Users\me\AppData\Local\NVIDIA\DXCache\shader.bin",
        r"C:\Users\me\Desktop\desktop.ini",
        r"C:\Users\me\Pictures\Thumbs.db",
        r"C:\Users\me\Documents\notes.lnk",
        r"C:\Users\me\build\app.pdb",
    ];
    for file in dev_paths {
        let path = Path::new(file);
        assert!(
            is_dev_or_cache_path(path),
            "expected dev/cache path: {file}"
        );
        assert_eq!(
            weak.note_rename(Some(202), None, path, 2_000),
            RenameVerdict::Ignored {
                reason: "dev_or_cache_path"
            },
            "{file}"
        );
    }

    // User temp/sandbox directories must NOT be treated as dev/cache paths.
    assert!(!is_dev_or_cache_path(Path::new(
        r"C:\Users\me\AppData\Local\Temp\bw_runtime_123\report.docx"
    )));
    assert!(!is_dev_or_cache_path(Path::new(
        r"C:\BlackWallSandbox\report.locked"
    )));
}

#[test]
fn safetensors_random_header_false_match_rate_is_tiny() {
    let mut false_hits = 0usize;
    for seed in 0..10_000u64 {
        let bytes = pseudo_random(seed + 10_000, 32);
        if KnownMagicKind::from_header(&bytes) == Some(KnownMagicKind::Safetensors) {
            false_hits += 1;
        }
    }
    // Length <= 100MB (~2.3%), byte[8] == '{' (1/256), byte[9] in 6 values (6/256)
    // yields an expected rate far below 0.1%.
    assert!(
        false_hits <= 10,
        "unexpectedly high safetensors random-byte match rate: {false_hits}/10000"
    );
}

#[test]
fn media_and_archive_format_transitions_do_not_trigger_header_destruction() {
    let mut guard = HeaderDestructionGuard::new();
    let target = Path::new(r"C:\Users\me\Pictures\asset.dat");
    let random = pseudo_random(777, HEADER_WINDOW_BYTES);
    let transitions: [(&str, &[u8]); 10] = [
        ("jpeg", &[0xFF, 0xD8, 0xFF]),
        ("webp", b"RIFF\x00\x10\x00\x00WEBP"),
        ("gif", b"GIF89a"),
        ("bmp", b"BM\x36\x10\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"),
        ("avif", &[0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p']),
        ("zstd", &[0x28, 0xB5, 0x2F, 0xFD]),
        ("gzip", &[0x1F, 0x8B, 0x08]),
        ("xz", &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
        ("bzip2", b"BZh9\x31\x41\x59\x26\x53\x59"),
        ("rar", b"Rar!"),
    ];
    for (name, magic) in transitions {
        guard.note_write_open(target, 65_536, &magic_header(KnownMagicKind::Png));
        let mut after = random.clone();
        after[..magic.len()].copy_from_slice(magic);
        assert!(
            guard.check_header(target, &after).is_none(),
            "benign transition PNG -> {name} must not trigger HeaderDestruction"
        );
    }

    // Normal SQLite transaction keeps its magic intact.
    let db = Path::new(r"C:\Users\me\Documents\data.sqlite");
    guard.note_write_open(db, 65_536, &magic_header(KnownMagicKind::Sqlite));
    let mut after_tx = random.clone();
    after_tx[0..16].copy_from_slice(b"SQLite format 3\0");
    after_tx[24] = 0x77;
    assert!(guard.check_header(db, &after_tx).is_none());
}

#[test]
fn adversarial_true_positives_remain_intact() {
    // 1. Rename burst to .locked/.enc fires once at RENAME_BURST_MIN.
    let mut weak = WeakSignalGuard::new();
    let mut bursts = 0;
    for i in 0..RENAME_BURST_MIN + 5 {
        let verdict = weak.note_rename(
            Some(42),
            Some(Path::new(&format!(r"C:\Users\me\Documents\doc_{i}.docx"))),
            Path::new(&format!(r"C:\Users\me\Documents\doc_{i}.docx.locked")),
            1_000 + u64::from(i),
        );
        if verdict.records() {
            bursts += 1;
        }
    }
    assert_eq!(bursts, 1);

    // 2. Intermittent 4 KiB random overwrite triggers HeaderDestruction for all 9 kinds.
    let mut header_guard = HeaderDestructionGuard::new();
    let all_kinds = [
        KnownMagicKind::Gguf,
        KnownMagicKind::Safetensors,
        KnownMagicKind::Sqlite,
        KnownMagicKind::Zip,
        KnownMagicKind::SevenZip,
        KnownMagicKind::Png,
        KnownMagicKind::Jpeg,
        KnownMagicKind::Pdf,
        KnownMagicKind::Parquet,
    ];
    for (idx, kind) in all_kinds.iter().enumerate() {
        let path = PathBuf::from(format!(r"C:\Users\me\Documents\f_{idx}.dat"));
        header_guard.note_write_open(&path, 65_536, &magic_header(*kind));
        let destroyed = pseudo_random(900 + idx as u64, HEADER_WINDOW_BYTES);
        assert_eq!(
            header_guard.check_header(&path, &destroyed),
            Some(*kind),
            "kind {:?} must still detect destruction",
            kind
        );
    }

    // 3. Canary corroboration unlocks entropy scoring even for .zip.
    weak.note_canary(77, 2_000);
    assert!(weak
        .judge_entropy(77, Path::new(r"C:\Users\me\Documents\a.zip"), false, 2_050)
        .records());

    // 4. Split-tree group scoring sums parent + child to Critical.
    let mut scorer = BehavioralScorer::new();
    let group = ProcessGroupId::for_pid(500);
    let _ = scorer.record(500, group, Signal::MassUniqueRead, 1_000);
    let _ = scorer.record(501, group, Signal::ExfilOutboundConfirmed, 1_100);
    assert_eq!(
        scorer.group_score(group, 1_150).severity,
        Severity::Critical
    );
}

#[test]
fn launcher_lineage_and_anti_spoof_matrix() {
    let root = Path::new(r"C:\Windows");
    let trusted = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Users\me\AppData\Local\Naver\Naver Whale\Application\whale.exe",
        r"C:\Program Files\Opera\opera.exe",
        r"C:\Users\me\AppData\Local\Vivaldi\Application\vivaldi.exe",
        r"C:\Program Files (x86)\Steam\steam.exe",
        r"C:\Program Files\Riot Games\Riot Client\RiotClientServices.exe",
        r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
        r"C:\Program Files (x86)\Battle.net\Battle.net.exe",
        r"C:\Program Files (x86)\Kakao\KakaoTalk\KakaoTalk.exe",
        r"C:\Users\me\AppData\Local\Discord\app-1.0\Discord.exe",
        r"C:\Users\me\AppData\Local\slack\app-4.0\slack.exe",
        r"C:\Users\me\AppData\Local\AnthropicClaude\app-19.0\claude.exe",
        r"C:\Program Files\Unity Hub\Unity Hub.exe",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25\WindowsTerminal.exe",
        r"C:\Users\me\AppData\Local\Programs\antigravity\Antigravity.exe",
        r"C:\Users\me\AppData\Local\Programs\antigravity\resources\bin\language_server.exe",
        r"C:\Users\me\AppData\Local\JetBrains\Toolbox\apps\IDEA-U\ch-0\bin\idea64.exe",
    ];
    for image in trusted {
        assert_eq!(
            classify_image(Path::new(image), root),
            TrustClass::TrustBoundary,
            "{image}"
        );
    }

    let spoofed = [
        r"C:\Temp\chrome.exe",
        r"C:\Users\Public\brave.exe",
        r"C:\Users\me\Downloads\Discord.exe",
        r"C:\Users\me\.local\bin\claude.exe",
        r"C:\Temp\steam.exe",
        r"C:\Users\Public\KakaoTalk.exe",
        r"C:\Users\me\Downloads\Unity Hub.exe",
        r"C:\Users\me\AppData\Local\Programs\evil\language_server.exe",
        r"C:\Temp\language_server.exe",
    ];
    for image in spoofed {
        assert_eq!(
            classify_image(Path::new(image), root),
            TrustClass::Untrusted,
            "{image}"
        );
    }

    // Upward walk stops at trusted browser/IDE boundary and handles PID reuse & brokers.
    let mut table = LineageTable::new(root);
    table.note_process(
        100,
        4,
        10,
        Some(Path::new(
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        )),
        1,
    );
    table.note_process(101, 100, 20, Some(Path::new(r"C:\Temp\dropper.exe")), 2);
    let resolved = table.resolve_attack_root(ProcessKey::new(101, 20));
    assert_eq!(resolved.root, Some(ProcessKey::new(101, 20)));
    assert_eq!(resolved.boundary, Some(ProcessKey::new(100, 10)));
    assert_eq!(resolved.boundary_class, Some(TrustClass::TrustBoundary));

    // Recycled parent PID created after child is rejected.
    table.note_process(200, 4, 500, Some(Path::new(r"C:\Windows\explorer.exe")), 3);
    table.note_process(201, 200, 100, Some(Path::new(r"C:\Temp\child.exe")), 4);
    assert_eq!(table.resolve_parent(ProcessKey::new(201, 100)), None);

    // Spawn broker marks `spawn_broker_boundary`.
    table.note_process(
        300,
        4,
        10,
        Some(Path::new(r"C:\Windows\System32\WmiPrvSE.exe")),
        5,
    );
    table.note_process(
        301,
        300,
        20,
        Some(Path::new(r"C:\Windows\System32\cmd.exe")),
        6,
    );
    let broker_res = table.resolve_attack_root(ProcessKey::new(301, 20));
    assert!(broker_res.spawn_broker_boundary);
    assert_eq!(broker_res.root, Some(ProcessKey::new(301, 20)));
}

#[test]
fn deterministic_5000_event_benign_fuzz_stays_clean_and_bounded() {
    let mut weak = WeakSignalGuard::new();
    let mut exfil = ExfilReadTracker::new();
    let mut header_guard = HeaderDestructionGuard::new();
    let scorer = BehavioralScorer::new();

    for i in 0..5_000u64 {
        let pid = 1_000 + (i % 50) as u32;
        let now = 1_000 + i * 2;
        match i % 5 {
            0 => {
                // Atomic save
                let v = weak.note_rename(
                    Some(pid),
                    Some(Path::new(&format!(r"C:\Users\me\Documents\f{i}.tmp"))),
                    Path::new(&format!(r"C:\Users\me\Documents\f{i}.txt")),
                    now,
                );
                assert!(!v.records());
            }
            1 => {
                // Same-extension rename
                let v = weak.note_rename(
                    Some(pid),
                    Some(Path::new(&format!(r"C:\Users\me\Documents\old_{i}.md"))),
                    Path::new(&format!(r"C:\Users\me\Documents\new_{i}.MD")),
                    now,
                );
                assert!(!v.records());
            }
            2 => {
                // Dev/cache read/rename
                let p = PathBuf::from(format!(r"C:\repo\node_modules\pkg\m{i}.js"));
                assert!(is_dev_or_cache_path(&p));
                assert!(!weak.note_rename(Some(pid), None, &p, now).records());
            }
            3 => {
                // Benign container write
                let p = PathBuf::from(format!(r"C:\Users\me\Downloads\pack_{i}.zip"));
                assert!(!weak.judge_entropy(pid, &p, false, now).records());
            }
            _ => {
                // Benign header-preserving SQLite tx
                let p = PathBuf::from(format!(r"C:\Users\me\Documents\db_{}.sqlite", i % 600));
                header_guard.note_write_open(&p, 65_536, &magic_header(KnownMagicKind::Sqlite));
                assert!(header_guard
                    .check_header(&p, &magic_header(KnownMagicKind::Sqlite))
                    .is_none());
                // Distinct read tracking bounded by MAX_EXFIL_SLOTS
                let _ = exfil.note_read(u64::from(pid), pid, &p, now);
            }
        }
        assert_eq!(scorer.score(pid, now), 0);
        assert_eq!(
            scorer
                .group_score(ProcessGroupId::for_pid(pid), now)
                .severity,
            Severity::Normal
        );
    }

    assert!(weak.tracked_pids() <= MAX_TRACKED_PIDS);
    assert!(exfil.len() <= MAX_EXFIL_SLOTS);
    assert!(header_guard.cache().len() <= OPEN_MAGIC_CACHE_SLOTS);
}
