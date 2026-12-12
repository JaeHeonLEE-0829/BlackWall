//! Persistent allowlist for the user's "false positive: resume" decision.
//!
//! When the user decides a freeze was a mistake, the tray sends
//! [`UserAction::FalsePositiveResume`](blackwall_core::ipc::UserAction::FalsePositiveResume)
//! with `add_to_whitelist = true`. The process is resumed, its WFP block is lifted, and the
//! executable is recorded here so the same binary is never frozen again:
//!
//! * the entry keeps the image path (matched case-insensitively) **and** its SHA-256 when
//!   it could be computed, so the incident report and the user can see *what* was allowed,
//! * the file is rewritten atomically (write to `*.tmp`, then rename) so a crash can never
//!   leave a truncated allowlist behind,
//! * a missing or unreadable file simply means "no allowlist entries yet" — an unreadable
//!   allowlist must never stop the service from protecting the machine.
//!
//! Lookups on the detection fast path match **by path only**: hashing every candidate
//! executable inside the 10-second scoring window would cost disk I/O on the hot path
//! (TDD 4.1). The hash is stored for audit, not for matching.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// One allowed executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    /// Full path of the executable as the service saw it.
    pub image_path: String,
    /// SHA-256 of that file at the time of the decision, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Free-form reason recorded with the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// When the entry was added, Unix epoch milliseconds.
    pub added_at_ms: u64,
}

impl AllowlistEntry {
    /// Builds an entry for `image_path`.
    pub fn new(
        image_path: impl Into<String>,
        sha256: Option<String>,
        note: Option<String>,
        added_at_ms: u64,
    ) -> Self {
        Self {
            image_path: image_path.into(),
            sha256,
            note,
            added_at_ms,
        }
    }
}

/// File format: a JSON object with a version and the entries, so a later schema change
/// can migrate instead of guessing.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowlistFile {
    version: u32,
    entries: Vec<AllowlistEntry>,
}

/// Current on-disk format version.
const FORMAT_VERSION: u32 = 1;

/// In-memory allowlist, optionally backed by a JSON file.
#[derive(Debug)]
pub struct AllowlistStore {
    path: Option<PathBuf>,
    entries: RwLock<Vec<AllowlistEntry>>,
    /// Problem met while loading, kept for the start-up log.
    load_error: Option<String>,
}

impl AllowlistStore {
    /// Store that is never persisted (tests, platforms without a writable data folder).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: RwLock::new(Vec::new()),
            load_error: None,
        }
    }

    /// Loads `path` (if any). A missing file is normal; a corrupt file is reported and
    /// treated as empty.
    pub fn load(path: Option<PathBuf>) -> Self {
        let mut store = Self {
            path,
            entries: RwLock::new(Vec::new()),
            load_error: None,
        };

        let Some(path) = store.path.clone() else {
            return store;
        };
        if !path.exists() {
            return store;
        }

        // A byte-order mark or UTF-16 encoding must not cost the user their allowlist: losing
        // it means their answered false-positive questions are asked again (a resumed backup
        // agent gets frozen a second time). The document is read through `robust`, and any
        // repair is recorded so the log still shows what the file looked like.
        match blackwall_core::robust::read_artifact_text(&path) {
            Ok(artifact) => {
                let parsed = blackwall_core::robust::parse_json(&artifact.text)
                    .map_err(|problem| problem.describe())
                    .and_then(|value| {
                        serde_json::from_value::<AllowlistFile>(value)
                            .map_err(|err| err.to_string())
                    });
                match parsed {
                    Ok(file) => {
                        if let Ok(mut entries) = store.entries.write() {
                            *entries = file.entries;
                        }
                        if !artifact.notes.is_empty() {
                            store.load_error = Some(format!(
                                "{}: read despite damage ({})",
                                path.display(),
                                artifact.notes.join("; ")
                            ));
                        }
                    }
                    Err(reason) => store.load_error = Some(format!("{}: {reason}", path.display())),
                }
            }
            Err(err) => {
                store.load_error = Some(format!(
                    "{}: {}",
                    path.display(),
                    blackwall_core::robust::describe_io_error(&err)
                ))
            }
        }
        store
    }

    /// Path this store persists to, when it has one.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Error met while loading, when the file was unreadable or malformed.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.read().map(|e| e.len()).unwrap_or(0)
    }

    /// `true` when no executable is allowlisted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copy of the entries, in insertion order.
    pub fn entries(&self) -> Vec<AllowlistEntry> {
        self.entries
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default()
    }

    /// `true` when `image_path` is allowlisted (case-insensitive path comparison).
    pub fn contains(&self, image_path: &Path) -> bool {
        let needle = normalise(image_path);
        if needle.is_empty() {
            return false;
        }
        self.entries
            .read()
            .map(|entries| {
                entries
                    .iter()
                    .any(|entry| normalise_str(&entry.image_path) == needle)
            })
            .unwrap_or(false)
    }

    /// Adds an entry (replacing an entry with the same path) and persists the file.
    ///
    /// Returns the number of entries after the change. A persistence failure is returned
    /// to the caller but the in-memory entry stays: the running session still honours the
    /// decision, and the caller logs that it will not survive a restart.
    pub fn add(&self, entry: AllowlistEntry) -> Result<usize, String> {
        let needle = normalise_str(&entry.image_path);
        let count = {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| "allowlist lock poisoned".to_string())?;
            entries.retain(|existing| normalise_str(&existing.image_path) != needle);
            entries.push(entry);
            entries.len()
        };
        self.persist()?;
        Ok(count)
    }

    /// Removes an entry by path, returning whether something was removed.
    pub fn remove(&self, image_path: &Path) -> Result<bool, String> {
        let needle = normalise(image_path);
        let removed = {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| "allowlist lock poisoned".to_string())?;
            let before = entries.len();
            entries.retain(|existing| normalise_str(&existing.image_path) != needle);
            entries.len() != before
        };
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Writes the current entries atomically. A store without a path is a no-op.
    pub fn persist(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };

        let entries = self
            .entries
            .read()
            .map(|entries| entries.clone())
            .map_err(|_| "allowlist lock poisoned".to_string())?;
        let document = AllowlistFile {
            version: FORMAT_VERSION,
            entries,
        };
        let body = serde_json::to_vec_pretty(&document)
            .map_err(|err| format!("serialise allowlist: {err}"))?;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("create {}: {err}", parent.display()))?;
            }
        }
        let temporary = path.with_extension("json.tmp");
        std::fs::write(&temporary, body)
            .map_err(|err| format!("write {}: {err}", temporary.display()))?;
        std::fs::rename(&temporary, path)
            .map_err(|err| format!("rename {}: {err}", path.display()))?;
        Ok(())
    }
}

/// Lower-cased path string used for comparisons (Windows paths are case-insensitive).
fn normalise(path: &Path) -> String {
    normalise_str(&path.to_string_lossy())
}

fn normalise_str(path: &str) -> String {
    path.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_allow_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn entries_persist_and_match_case_insensitively() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        assert!(store.is_empty());

        let count = store
            .add(AllowlistEntry::new(
                r"C:\Tools\Backup Agent\agent.exe",
                Some("ab".repeat(32)),
                Some("signed backup agent".to_string()),
                7,
            ))
            .expect("add");
        assert_eq!(count, 1);

        // Same file, other case: still matched (Windows paths are case-insensitive).
        assert!(store.contains(Path::new(r"c:\tools\backup agent\AGENT.EXE")));
        assert!(!store.contains(Path::new(r"C:\Tools\Other\agent.exe")));

        // Reload from disk: the decision survives a service restart.
        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.contains(Path::new(r"C:\Tools\Backup Agent\agent.exe")));
        assert_eq!(
            reloaded.entries()[0].note.as_deref(),
            Some("signed backup agent")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adding_the_same_path_replaces_the_entry() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 1))
            .expect("first");
        store
            .add(AllowlistEntry::new(
                "C:/X/A.EXE",
                None,
                Some("second".into()),
                2,
            ))
            .expect("second");

        assert_eq!(store.len(), 1);
        assert_eq!(store.entries()[0].note.as_deref(), Some("second"));
    }

    #[test]
    fn removing_an_entry_takes_effect_immediately() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 1))
            .expect("add");
        assert!(store.remove(Path::new("c:/X/a.exe")).expect("remove"));
        assert!(!store.contains(Path::new("C:/x/a.exe")));
        assert!(!store
            .remove(Path::new("C:/x/a.exe"))
            .expect("second remove"));
    }

    #[test]
    fn a_corrupt_file_is_reported_and_treated_as_empty() {
        let dir = temp_dir("corrupt");
        let path = dir.join("allowlist.json");
        std::fs::write(&path, b"{not json").expect("write");

        let store = AllowlistStore::load(Some(path.clone()));
        assert!(store.is_empty());
        assert!(store.load_error().is_some(), "the problem must be visible");

        // A fresh decision still saves over the broken file.
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 3))
            .expect("add");
        let reloaded = AllowlistStore::load(Some(path));
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.load_error().is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bom_or_utf16_allowlist_is_still_the_users_allowlist() {
        // Both shapes come out of Windows tooling (`Out-File`, `Set-Content`), and losing the
        // entries here would ask the user the same false-positive question twice.
        let dir = temp_dir("bom");
        let path = dir.join("allowlist.json");
        let document =
            br#"{"version":1,"entries":[{"image_path":"C:/Apps/backup.exe","added_at_ms":7}]}"#;

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(document);
        std::fs::write(&path, bom).expect("write");
        let store = AllowlistStore::load(Some(path.clone()));
        assert_eq!(store.len(), 1, "the BOM did not cost the entry");
        assert!(store.contains(Path::new("c:/apps/BACKUP.exe")));
        assert!(
            store
                .load_error()
                .is_some_and(|error| error.contains("despite damage")),
            "the repair is reported: {:?}",
            store.load_error()
        );

        let text = String::from_utf8(document.to_vec()).expect("utf8");
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, utf16).expect("write");
        let store = AllowlistStore::load(Some(path));
        assert_eq!(store.len(), 1, "UTF-16 is decoded");
        assert!(store.contains(Path::new("C:/Apps/backup.exe")));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_paths_are_never_matched() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("", None, None, 1))
            .expect("add");
        assert!(!store.contains(Path::new("")));
        assert!(!store.contains(Path::new("C:/x/a.exe")));
    }

    #[test]
    fn a_store_without_a_path_does_not_touch_the_disk() {
        let store = AllowlistStore::in_memory();
        assert!(store.path().is_none());
        store.persist().expect("persist is a no-op");
        assert_eq!(
            store.add(AllowlistEntry::new("C:/x/a.exe", None, None, 1)),
            Ok(1)
        );
    }
}
