//! Embeds `assets/blackwall.ico` into `blackwall-tray.exe` on Windows builds.
//!
//! Uses the Windows SDK's `rc.exe` directly with zero extra crate dependencies so the Linux
//! `cargo check --target x86_64-pc-windows-msvc` cross-check keeps working unchanged.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/blackwall.rc");
    println!("cargo:rerun-if-changed=assets/blackwall.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    // Linux cross-check hosts cannot run `rc.exe`; native Windows builds and releases always do.
    if !cfg!(windows) {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rc_file = manifest_dir.join("assets").join("blackwall.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_file = out_dir.join("blackwall.res");

    let rc_exe = find_rc_exe().unwrap_or_else(|| {
        panic!(
            "Windows SDK rc.exe not found; cannot embed assets/blackwall.ico into blackwall-tray.exe"
        )
    });

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status()
        .unwrap_or_else(|err| panic!("failed to run {}: {err}", rc_exe.display()));

    if !status.success() {
        panic!(
            "rc.exe failed to compile {} (status: {status})",
            rc_file.display()
        );
    }

    println!("cargo:rustc-link-arg-bins={}", res_file.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path) = Command::new("rc.exe").arg("/?").output() {
        if path.status.success() || !path.stdout.is_empty() || !path.stderr.is_empty() {
            return Some(PathBuf::from("rc.exe"));
        }
    }

    let mut roots = Vec::new();
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = env::var(var) {
            roots.push(Path::new(&base).join("Windows Kits").join("10").join("bin"));
        }
    }

    let mut candidates = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path().join("x64").join("rc.exe");
            if path.is_file() {
                candidates.push(path);
            }
        }
    }

    candidates.sort();
    candidates.pop()
}
