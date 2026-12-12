//! Where the encrypted files most likely are.
//!
//! The wizard opens on the quarantine folder, but the quarantine folder holds
//! `key_candidates.json` and the dump — **not** the documents that were encrypted. A user
//! in the middle of an incident should not have to type `C:\Users\<name>\Documents` into a
//! text box from memory, so the wizard fills the target folder itself and says where the
//! guess came from.
//!
//! The order, most trustworthy first:
//!
//! 1. `scan_roots` in `incident.json` — written by whoever recorded the incident, so it is a
//!    fact rather than a guess (newer service versions may write it; older ones do not).
//! 2. `BLACKWALL_RECOVER_SCAN` — an explicit override for scripts and unusual layouts.
//! 3. A Windows user folder (`%USERPROFILE%\Documents`, `OneDrive\Documents`, `Desktop`, …)
//!    that actually **contains** an encrypted file (`*.locked`, `*.enc`, …). Evidence first.
//! 4. The same folders without evidence, reported as a guess so the window can warn.
//!
//! Everything is injected ([`Environment`]) so the whole ladder is unit tested on Linux,
//! where `%USERPROFILE%` does not exist (KH-030).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Environment the search runs against, injected for tests.
pub struct Environment {
    /// Environment variables (`USERPROFILE`, `OneDrive`, `HOMEDRIVE`, …).
    pub vars: BTreeMap<String, String>,
    /// `true` when `path` is an existing directory.
    pub is_dir: Box<dyn Fn(&Path) -> bool + Send + Sync>,
    /// How many encrypted-looking files sit directly in `path`.
    pub encrypted_files: Box<dyn Fn(&Path) -> usize + Send + Sync>,
}

impl Default for Environment {
    fn default() -> Self {
        Self::current()
    }
}

impl Environment {
    /// The real environment of this process.
    pub fn current() -> Self {
        let mut vars = BTreeMap::new();
        for name in [
            "USERPROFILE",
            "OneDrive",
            "OneDriveConsumer",
            "OneDriveCommercial",
            "HOMEDRIVE",
            "HOMEPATH",
            "HOME",
            "BLACKWALL_RECOVER_SCAN",
        ] {
            if let Ok(value) = std::env::var(name) {
                if !value.trim().is_empty() {
                    vars.insert(name.to_string(), value);
                }
            }
        }
        Self {
            vars,
            is_dir: Box::new(|path| path.is_dir()),
            encrypted_files: Box::new(count_encrypted),
        }
    }

    /// A scripted environment for tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn scripted(
        vars: &[(&str, &str)],
        dirs: Vec<PathBuf>,
        encrypted: Vec<(PathBuf, usize)>,
    ) -> Self {
        let mut map = BTreeMap::new();
        for (name, value) in vars {
            map.insert((*name).to_string(), (*value).to_string());
        }
        Self {
            vars: map,
            is_dir: Box::new(move |path| dirs.iter().any(|dir| dir == path)),
            encrypted_files: Box::new(move |path| {
                encrypted
                    .iter()
                    .find(|(dir, _)| dir == path)
                    .map(|(_, count)| *count)
                    .unwrap_or(0)
            }),
        }
    }

    fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }
}

/// A suggested target folder and why it was suggested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanHint {
    /// Folder to put in the "대상 폴더" field, when one was found.
    pub path: Option<PathBuf>,
    /// Korean one-liner for the window (`문서 폴더에서 자동 선택 · 암호화 파일 3개 발견`).
    pub reason: String,
    /// `true` when the folder was chosen without evidence of encrypted files.
    pub guess: bool,
}

impl ScanHint {
    /// No folder at all: the caller keeps the incident folder as the scan target.
    pub fn none(reason: impl Into<String>) -> Self {
        Self {
            path: None,
            reason: reason.into(),
            guess: false,
        }
    }
}

/// User folders Windows puts documents in, in the order a person would look.
fn user_folders(environment: &Environment) -> Vec<(PathBuf, &'static str)> {
    let mut folders: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut push = |root: Option<&str>, leaf: &str, label: &'static str| {
        if let Some(root) = root {
            let path = PathBuf::from(root).join(leaf);
            if !folders.iter().any(|(known, _)| known == &path) {
                folders.push((path, label));
            }
        }
    };

    // Documents first: that is where a locker leaves most of its victims.
    push(environment.var("USERPROFILE"), "Documents", "문서 폴더");
    push(
        environment.var("OneDrive"),
        "Documents",
        "OneDrive 문서 폴더",
    );
    push(
        environment.var("OneDriveConsumer"),
        "Documents",
        "OneDrive 문서 폴더",
    );
    push(
        environment.var("OneDriveCommercial"),
        "Documents",
        "OneDrive 회사 문서 폴더",
    );
    push(environment.var("USERPROFILE"), "Desktop", "바탕 화면");
    push(environment.var("OneDrive"), "Desktop", "OneDrive 바탕 화면");
    // A profile whose Documents folder was moved still has %HOMEPATH%.
    if let (Some(drive), Some(path)) = (environment.var("HOMEDRIVE"), environment.var("HOMEPATH")) {
        push(Some(&format!("{drive}{path}")), "Documents", "홈 문서 폴더");
    }
    push(environment.var("HOME"), "Documents", "홈 문서 폴더");
    folders
}

/// Picks the target folder from the environment.
///
/// `incident_roots` are the `scan_roots` written into `incident.json` (may be empty).
pub fn scan_hint(incident_roots: &[PathBuf], environment: &Environment) -> ScanHint {
    // 1. A recorded fact beats every guess.
    for root in incident_roots {
        if (environment.is_dir)(root) {
            return ScanHint {
                path: Some(root.clone()),
                reason: format!("사건 기록에 저장된 대상 폴더: {}", root.display()),
                guess: false,
            };
        }
    }

    // 2. An explicit override.
    if let Some(value) = environment.var("BLACKWALL_RECOVER_SCAN") {
        let path = PathBuf::from(value);
        let found = (environment.encrypted_files)(&path);
        let reason = if found > 0 {
            format!(
                "BLACKWALL_RECOVER_SCAN 설정 · 암호화 파일 {found}개 발견: {}",
                path.display()
            )
        } else {
            format!(
                "BLACKWALL_RECOVER_SCAN 설정 (암호화 파일을 찾지 못했습니다): {}",
                path.display()
            )
        };
        return ScanHint {
            path: Some(path),
            reason,
            guess: found == 0,
        };
    }

    let folders = user_folders(environment);

    // 3. Evidence: a user folder that actually holds encrypted files.
    for (path, label) in &folders {
        if !(environment.is_dir)(path) {
            continue;
        }
        let found = (environment.encrypted_files)(path);
        if found > 0 {
            return ScanHint {
                path: Some(path.clone()),
                reason: format!(
                    "{label}에서 자동 선택 · 암호화 파일 {found}개 발견: {}",
                    path.display()
                ),
                guess: false,
            };
        }
    }

    // 4. No evidence: offer the first existing folder, clearly marked as a guess.
    for (path, label) in &folders {
        if (environment.is_dir)(path) {
            return ScanHint {
                path: Some(path.clone()),
                reason: format!(
                    "{label}로 추정 (암호화 파일을 찾지 못했습니다 — 직접 확인해 주십시오): {}",
                    path.display()
                ),
                guess: true,
            };
        }
    }

    ScanHint::none(
        "대상 폴더를 자동으로 찾지 못했습니다 — 암호화 파일이 있는 폴더를 직접 지정해 주십시오.",
    )
}

/// Counts encrypted-looking files directly inside `dir` (bounded, never recursive).
fn count_encrypted(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .take(2_048)
        .filter(|entry| {
            entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
        })
        .filter(|entry| blackwall_core::recover::is_encrypted_name(&entry.path()))
        .count()
}

/// `scan_roots` recorded in an `incident.json`, when the document has them.
///
/// Tolerant on purpose: this runs while the user waits, and an incident file written by an
/// older service simply has no such field.
pub fn scan_roots_from_incident(incident_dir: &Path) -> Vec<PathBuf> {
    let path = incident_dir.join("incident.json");
    let Ok(text) = blackwall_core::robust::read_artifact_text(&path) else {
        return Vec::new();
    };
    let Ok(document) = blackwall_core::robust::parse_json(&text.text) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    if let Some(values) = document
        .get("scan_roots")
        .and_then(|value| value.as_array())
    {
        for value in values {
            if let Some(text) = value.as_str() {
                let path = PathBuf::from(text);
                if !text.trim().is_empty() && !roots.contains(&path) {
                    roots.push(path);
                }
            }
        }
    }
    // The watch directory of the incident is the folder the service was protecting, which
    // is the next best recorded fact.
    if roots.is_empty() {
        for key in ["watch_dir", "protected_dir"] {
            if let Some(text) = document.get(key).and_then(|value| value.as_str()) {
                if !text.trim().is_empty() {
                    roots.push(PathBuf::from(text));
                }
            }
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> PathBuf {
        PathBuf::from(text)
    }

    /// `Path::join`, so the expected path uses the host separator (KH-030: a Windows
    /// literal compared against a joined path fails on Linux with `\` vs `/`).
    fn user_folder(root: &str, leaf: &str) -> PathBuf {
        PathBuf::from(root).join(leaf)
    }

    #[test]
    fn a_recorded_scan_root_wins_over_every_guess() {
        let environment = Environment::scripted(
            &[("USERPROFILE", r"C:\Users\me")],
            vec![user_folder(r"C:\Users\me", "Documents"), path(r"D:\Work")],
            vec![(user_folder(r"C:\Users\me", "Documents"), 4)],
        );
        let hint = scan_hint(&[path(r"D:\Work")], &environment);
        assert_eq!(hint.path, Some(path(r"D:\Work")));
        assert!(!hint.guess);
        assert!(hint.reason.contains("사건 기록"), "{}", hint.reason);
    }

    #[test]
    fn a_missing_recorded_root_falls_through_to_evidence() {
        let environment = Environment::scripted(
            &[("USERPROFILE", r"C:\Users\me")],
            vec![user_folder(r"C:\Users\me", "Documents")],
            vec![(user_folder(r"C:\Users\me", "Documents"), 3)],
        );
        let hint = scan_hint(&[path(r"D:\Gone")], &environment);
        assert_eq!(hint.path, Some(user_folder(r"C:\Users\me", "Documents")));
        assert!(!hint.guess, "3 encrypted files is evidence");
        assert!(hint.reason.contains("암호화 파일 3개"), "{}", hint.reason);
    }

    #[test]
    fn documents_beat_desktop_even_when_the_desktop_has_more() {
        let environment = Environment::scripted(
            &[("USERPROFILE", r"C:\Users\me")],
            vec![
                user_folder(r"C:\Users\me", "Documents"),
                user_folder(r"C:\Users\me", "Desktop"),
            ],
            vec![
                (user_folder(r"C:\Users\me", "Documents"), 1),
                (user_folder(r"C:\Users\me", "Desktop"), 99),
            ],
        );
        let hint = scan_hint(&[], &environment);
        assert_eq!(hint.path, Some(user_folder(r"C:\Users\me", "Documents")));
        assert!(hint.reason.contains("문서"), "{}", hint.reason);
    }

    #[test]
    fn onedrive_documents_are_considered_when_the_profile_has_none() {
        let environment = Environment::scripted(
            &[
                ("USERPROFILE", r"C:\Users\me"),
                ("OneDrive", r"C:\Users\me\OneDrive"),
            ],
            vec![user_folder(r"C:\Users\me\OneDrive", "Documents")],
            vec![(user_folder(r"C:\Users\me\OneDrive", "Documents"), 2)],
        );
        let hint = scan_hint(&[], &environment);
        assert_eq!(
            hint.path,
            Some(user_folder(r"C:\Users\me\OneDrive", "Documents"))
        );
        assert!(hint.reason.contains("OneDrive"), "{}", hint.reason);
    }

    #[test]
    fn a_folder_without_evidence_is_offered_but_marked_as_a_guess() {
        let environment = Environment::scripted(
            &[("USERPROFILE", r"C:\Users\me")],
            vec![user_folder(r"C:\Users\me", "Documents")],
            vec![(user_folder(r"C:\Users\me", "Documents"), 0)],
        );
        let hint = scan_hint(&[], &environment);
        assert_eq!(hint.path, Some(user_folder(r"C:\Users\me", "Documents")));
        assert!(hint.guess);
        assert!(hint.reason.contains("추정"), "{}", hint.reason);
    }

    #[test]
    fn the_override_variable_is_used_and_reported() {
        let environment = Environment::scripted(
            &[
                ("USERPROFILE", r"C:\Users\me"),
                ("BLACKWALL_RECOVER_SCAN", r"E:\Backup"),
            ],
            vec![user_folder(r"C:\Users\me", "Documents"), path(r"E:\Backup")],
            vec![(path(r"E:\Backup"), 7)],
        );
        let hint = scan_hint(&[], &environment);
        assert_eq!(hint.path, Some(path(r"E:\Backup")));
        assert!(!hint.guess);
        assert!(hint.reason.contains("BLACKWALL_RECOVER_SCAN"));
    }

    #[test]
    fn nothing_found_is_an_honest_empty_answer() {
        let environment = Environment::scripted(&[], vec![], vec![]);
        let hint = scan_hint(&[], &environment);
        assert_eq!(hint.path, None);
        assert!(hint.reason.contains("직접 지정"), "{}", hint.reason);
    }

    #[test]
    fn scan_roots_are_read_from_a_real_incident_file() {
        let dir = std::env::temp_dir().join(format!(
            "bw_hint_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            dir.join("incident.json"),
            r#"{"schema_version":1,"scan_roots":["C:\\Users\\me\\Documents"]}"#,
        )
        .expect("write");
        assert_eq!(
            scan_roots_from_incident(&dir),
            vec![path(r"C:\Users\me\Documents")]
        );

        // A byte-order mark must not hide the roots (the file may come from PowerShell).
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"{"watch_dir":"D:\\Data"}"#);
        std::fs::write(dir.join("incident.json"), bytes).expect("write");
        assert_eq!(scan_roots_from_incident(&dir), vec![path(r"D:\Data")]);

        std::fs::write(dir.join("incident.json"), b"{truncated").expect("write");
        assert!(scan_roots_from_incident(&dir).is_empty());
        assert!(scan_roots_from_incident(&dir.join("missing")).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_real_folder_with_locked_files_counts_as_evidence() {
        let dir = std::env::temp_dir().join(format!(
            "bw_hint_count_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("report.docx.locked"), b"x").expect("write");
        std::fs::write(dir.join("notes.txt"), b"x").expect("write");
        std::fs::create_dir_all(dir.join("sub.locked")).expect("dir");
        assert_eq!(count_encrypted(&dir), 1, "files only, not directories");
        assert_eq!(count_encrypted(&dir.join("missing")), 0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
