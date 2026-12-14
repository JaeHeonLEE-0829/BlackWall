//! Reading the artifacts BlackWall leaves behind when they are **damaged**.
//!
//! Everything the trial user's PC will hand back after a real incident is suspect: the
//! quarantine folder may have been written by a half-dead process, a copy tool or a USB
//! stick, and the file in front of the recovery wizard can be 0 bytes, carry a byte-order
//! mark, be cut off in the middle, or have been written by a newer BlackWall. None of that
//! may panic, hang or silently pretend the file was fine — the user is already having a bad
//! day, and the recovery wizard is the last thing standing between them and their files.
//!
//! The three functions here are the whole defence:
//!
//! * [`read_artifact_text`] turns bytes on disk into text: empty files are text too,
//!   UTF-8/UTF-16 byte-order marks are honoured instead of poisoning `serde_json`,
//!   invalid UTF-8 is replaced rather than fatal, and every repair is reported.
//! * [`parse_json`] parses that text and — when it cannot — says *where* it gave up, so
//!   the message can point at a column instead of saying "invalid JSON".
//! * [`salvage_hex_values`] pulls `"key_hex": "…"` values out of a document that no longer
//!   parses, because a truncated `key_candidates.json` still holds the one key that matters.
//!
//! This module is platform independent on purpose (it is the reading half of the recovery
//! assistant, which the Linux tests exercise in full).

use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The Unicode byte-order mark, as a character (U+FEFF).
pub const BOM: char = '\u{feff}';
/// Longest hex key a candidate file may carry (AES-256 = 32 bytes = 64 hex digits).
pub const MAX_KEY_HEX: usize = 64;

/// Text read from an artifact, with what had to be repaired to get it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactText {
    /// The text, with the byte-order mark removed and invalid sequences replaced.
    pub text: String,
    /// Size of the file on disk, in bytes (0 when it is empty).
    pub bytes: u64,
    /// Repairs that were applied, in the order they were applied.
    pub notes: Vec<String>,
}

impl ArtifactText {
    /// `true` when nothing but whitespace survived (an empty or blank artifact).
    pub fn is_blank(&self) -> bool {
        self.text.trim_matches(is_blank_char).is_empty()
    }
}

fn is_blank_char(character: char) -> bool {
    character.is_whitespace() || character == BOM || character == '\0'
}

/// Where parsing stopped, and what the text looked like there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonProblem {
    /// The file held nothing but whitespace.
    pub empty: bool,
    /// Human-readable reason, including the line/column `serde_json` reported.
    pub message: String,
    /// Byte offset the parser stopped at, when it can be estimated.
    pub offset: Option<usize>,
    /// A short excerpt around that offset (`…"candidates":[{"key_hex"…`).
    pub snippet: String,
}

impl JsonProblem {
    /// One line for a log or a report.
    pub fn describe(&self) -> String {
        if self.empty {
            return "the file is empty (0 bytes)".to_string();
        }
        if self.snippet.is_empty() {
            self.message.clone()
        } else {
            format!("{} near `{}`", self.message, self.snippet)
        }
    }
}

/// Largest artifact a reader will load into memory (4 MiB).
///
/// Every document BlackWall writes as an artifact is measured in kilobytes: `incident.json`
/// with a full score breakdown, `key_candidates.json`, `crash_state.json`,
/// `recover_checkpoint.json`. Four mebibytes is three orders of magnitude of headroom, and it
/// is small enough that a reader can hold the file and its decoded copy at once without
/// touching the 25 MB idle budget the product promises (hardening wave 18).
///
/// Since hardening wave 22 this ceiling is **not optional**: [`read_artifact_text`] applies it
/// itself, so a new reader cannot forget it. Wave 18 gave the dashboard a bounded read and
/// wave 21 gave `allowlist.json` and the tamper ledger one, but the same unbounded call was
/// still behind `crash_state.json`, `host-isolation.json`, the decoy registry, `key_candidates.json`
/// and `recover_checkpoint.json` — five files in the service's own data folder that anything
/// running as SYSTEM (an installer, a half-dead writer, a tool somebody left behind) can
/// replace with four gigabytes. The rule that came out of it: **a ceiling that each caller
/// has to remember is a ceiling some caller will not have.**
pub const MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024;

/// Reads `path` as text, repairing byte-order marks and invalid UTF-8 instead of failing.
///
/// Only a real I/O problem (missing file, access denied, a directory in the way) or a file over
/// [`MAX_ARTIFACT_BYTES`] is an error; a damaged *content* is reported through
/// [`ArtifactText::notes`]. A file over the ceiling comes back as
/// [`io::ErrorKind::InvalidData`] naming both numbers, which is the kind a caller matches on to
/// say "too large to read" instead of "missing" or "denied".
pub fn read_artifact_text(path: &Path) -> io::Result<ArtifactText> {
    read_artifact_text_limited(path, MAX_ARTIFACT_BYTES)
}

/// [`read_artifact_text`] with a size ceiling, checked **before** the file is read.
///
/// The dashboard used to `fs::read` `incident.json` with no ceiling. The file is written by
/// the service into a quarantined folder, so in a normal life it is a few kilobytes — but a
/// truncated write, a folder somebody else filled, or a file replaced by a huge one is exactly
/// the situation in which the UI has to stay usable. A refused read is a sentence the caller
/// can show; an `fs::read` of two gigabytes is a dashboard that stops answering.
///
/// The error kind is [`io::ErrorKind::InvalidData`] so a caller can tell "too large to read"
/// from "missing" or "denied" without matching on the wording.
pub fn read_artifact_text_limited(path: &Path, max_bytes: u64) -> io::Result<ArtifactText> {
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the file is {} bytes, larger than the {} byte limit for a diagnostic artifact",
                metadata.len(),
                max_bytes
            ),
        ));
    }
    // The metadata check is advisory: a file can grow between `metadata` and `read`, so the
    // decoded length is checked too, and the caller still gets a bounded answer.
    let bytes = std::fs::read(path)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the file grew to {} bytes while it was being read (limit {})",
                bytes.len(),
                max_bytes
            ),
        ));
    }
    Ok(decode_artifact(&bytes))
}

/// Renames `path` aside as `<file name>.<kind>-<stamp>`, returning where it went.
///
/// The counterpart of the read ceiling for callers that **rewrite** a file: a state file we
/// could not read (too large, cut off, filled with something else) is about to be replaced by
/// a fresh one, and that moment is when its bytes are worth the most — it is the only record
/// of what happened (KH-143, KH-144). Nothing is ever deleted, and nothing but `path` is
/// touched: the new name is derived from the file's own, so a folder holding
/// `crash_state.json` ends up with `crash_state.json.oversize-<stamp>` beside it.
///
/// Best effort on purpose: the caller is about to write a fresh document and must not stop
/// protecting because a rename failed (a read-only folder, a file somebody else holds open).
pub fn preserve_aside(path: &Path, kind: &str) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let suffix = stamp_ms();
    for attempt in 0..8u32 {
        let name = format!(
            "{}.{kind}-{suffix}{}",
            path.file_name()?.to_string_lossy(),
            if attempt == 0 {
                String::new()
            } else {
                format!("-{attempt}")
            }
        );
        let target = path.with_file_name(name);
        if target.exists() {
            continue;
        }
        if std::fs::rename(path, &target).is_ok() {
            return Some(target);
        }
        break;
    }
    None
}

/// Wall-clock milliseconds, used only to name a preserved file.
fn stamp_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

/// Same as [`read_artifact_text`] for bytes already in memory (used by tests and callers
/// that read the file for their own reasons).
pub fn decode_artifact(bytes: &[u8]) -> ArtifactText {
    let mut notes = Vec::new();
    let size = bytes.len() as u64;

    if bytes.is_empty() {
        notes.push("the file is empty (0 bytes)".to_string());
        return ArtifactText {
            text: String::new(),
            bytes: 0,
            notes,
        };
    }

    // UTF-16 is what Windows tooling writes when nobody says otherwise (PowerShell 5.1's
    // `Out-File` default), so a BOM is decoded rather than stripped: the document inside is
    // perfectly good and the user should get their keys back.
    let (text, encoding_note) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (
            decode_utf16(&bytes[2..], true),
            "UTF-16LE byte-order mark: decoded as UTF-16LE",
        )
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (
            decode_utf16(&bytes[2..], false),
            "UTF-16BE byte-order mark: decoded as UTF-16BE",
        )
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (
            String::from_utf8_lossy(&bytes[3..]).into_owned(),
            "UTF-8 BOM (EF BB BF) stripped",
        )
    } else {
        (String::from_utf8_lossy(bytes).into_owned(), "")
    };
    if !encoding_note.is_empty() {
        notes.push(encoding_note.to_string());
    }
    if !bytes.starts_with(&[0xFF, 0xFE])
        && !bytes.starts_with(&[0xFE, 0xFF])
        && std::str::from_utf8(bytes).is_err()
    {
        notes.push("invalid UTF-8 was replaced with U+FFFD (the file is damaged)".to_string());
    }

    // A BOM that survived (U+FEFF written *inside* a UTF-8 document, which is what a naive
    // `Set-Content -Encoding utf8BOM` append produces) and trailing NUL padding from a
    // pre-allocated write both make `serde_json` refuse the document.
    let mut text = text;
    if text.starts_with(BOM) {
        text.remove(0);
        notes.push("stray U+FEFF at the start was removed".to_string());
    }
    let trimmed_nuls = text.trim_end_matches('\0').len();
    if trimmed_nuls != text.len() {
        text.truncate(trimmed_nuls);
        notes.push("trailing NUL padding was removed".to_string());
    }

    ArtifactText {
        text,
        bytes: size,
        notes,
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let (pairs, _remainder) = bytes.as_chunks::<2>();
    let mut units = Vec::with_capacity(pairs.len());
    for pair in pairs {
        units.push(if little_endian {
            u16::from_le_bytes(*pair)
        } else {
            u16::from_be_bytes(*pair)
        });
    }
    String::from_utf16_lossy(&units)
}

/// Parses one JSON document, ignoring a byte-order mark and surrounding whitespace.
///
/// On failure the problem says where the parser stopped: serde_json's line/column is turned
/// into a byte offset and a short excerpt, which is what makes a truncated
/// `key_candidates.json` diagnosable ("cut off at column 214 inside `candidates`").
pub fn parse_json(text: &str) -> Result<Value, JsonProblem> {
    let cleaned = text.trim_start_matches(is_blank_char);
    if cleaned.trim_matches(is_blank_char).is_empty() {
        return Err(JsonProblem {
            empty: true,
            message: "the file is empty (0 bytes)".to_string(),
            offset: None,
            snippet: String::new(),
        });
    }
    match serde_json::from_str::<Value>(cleaned) {
        Ok(value) => Ok(value),
        Err(err) => Err(problem_for(cleaned, &err)),
    }
}

fn problem_for(cleaned: &str, err: &serde_json::Error) -> JsonProblem {
    // serde_json reports 1-based line and column; the column is counted in characters, so
    // the offset is reconstructed by walking the lines (no allocation for the common case).
    let line = err.line();
    let column = err.column();
    let mut offset = 0usize;
    for (index, text_line) in cleaned.split_inclusive('\n').enumerate() {
        if index + 1 == line {
            offset += text_line
                .char_indices()
                .nth(column.saturating_sub(1))
                .map(|(index, _)| index)
                .unwrap_or_else(|| text_line.len().saturating_sub(1));
            break;
        }
        offset += text_line.len();
    }
    offset = offset.min(cleaned.len());

    let start = cleaned[..offset]
        .char_indices()
        .rev()
        .nth(24)
        .map(|(index, _)| index)
        .unwrap_or(0);
    let end = cleaned[offset..]
        .char_indices()
        .nth(24)
        .map(|(index, _)| offset + index)
        .unwrap_or(cleaned.len());
    let mut snippet = String::new();
    if start > 0 {
        snippet.push('…');
    }
    snippet.push_str(&cleaned[start..end].replace(['\n', '\r', '\t'], " "));
    if end < cleaned.len() {
        snippet.push('…');
    }

    JsonProblem {
        empty: false,
        message: format!(
            "invalid JSON at line {} column {}: {}",
            line,
            column,
            trimmed_reason(&err.to_string())
        ),
        offset: Some(offset),
        snippet,
    }
}

/// Drops serde_json's own "at line N column M" tail: the message already carries it.
fn trimmed_reason(message: &str) -> String {
    match message.find(" at line ") {
        Some(cut) => message[..cut].to_string(),
        None => message.to_string(),
    }
}

/// Collects the string values of `field` (`"key_hex": "…"`) from a document that no longer
/// parses.
///
/// Only plausible key hex is returned — 32/48/64 hex digits, in file order, duplicates
/// dropped — so a truncated `key_candidates.json` still offers the candidate the service
/// found before it was cut off. Nothing is trusted here: every salvaged value is a
/// *candidate*, and a candidate only becomes a recovery once a `BWLK` digest matches.
pub fn salvage_hex_values(text: &str, field: &str) -> Vec<String> {
    let pattern = format!("\"{field}\"");
    let mut found: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(position) = rest.find(&pattern) {
        rest = &rest[position + pattern.len()..];
        let after = rest.trim_start();
        let Some(after) = after.strip_prefix(':') else {
            continue;
        };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix('"') else {
            continue;
        };
        let end = after
            .find(|character: char| !character.is_ascii_hexdigit())
            .unwrap_or(after.len());
        let hex = after[..end].to_ascii_lowercase();
        if matches!(hex.len(), 32 | 48 | MAX_KEY_HEX) && !found.contains(&hex) {
            found.push(hex);
        }
        rest = &after[end..];
    }
    found
}

/// One line describing an I/O failure, with the remediation a user can act on.
///
/// The numbers are the `Win32` error codes Windows returns for the cases the recovery
/// assistant hits most: a file open in another program (32/33), a full disk (112) and a
/// path that is too long (206).
pub fn describe_io_error(err: &io::Error) -> String {
    let raw = err.raw_os_error();
    let kind = err.kind();
    let detail = match (kind, raw) {
        (_, Some(32)) | (_, Some(33)) => {
            "the file is open in another program (sharing violation); close it and try again"
        }
        (io::ErrorKind::PermissionDenied, _) => {
            "access denied: the file or folder is read-only or owned by another account"
        }
        (io::ErrorKind::NotFound, _) => "the file or folder does not exist",
        (io::ErrorKind::AlreadyExists, _) => "the file already exists",
        (io::ErrorKind::WriteZero, _) => "the disk refused the write (out of space?)",
        (_, Some(112)) => "the disk is full",
        (_, Some(206)) => "the path is longer than Windows allows (260 characters)",
        _ => return err.to_string(),
    };
    format!("{detail} ({err})")
}

/// `true` when the file carries the read-only attribute (Windows) or no write permission.
pub fn is_read_only(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    let readonly = metadata.permissions().readonly();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o200 == 0 {
            return true;
        }
    }
    readonly
}

/// Clears the read-only attribute so a verified plaintext can replace a lock the user left
/// on the file. Returns whether an attribute actually changed.
pub fn clear_read_only(path: &Path) -> io::Result<bool> {
    let metadata = std::fs::metadata(path)?;
    let mut permissions = metadata.permissions();
    if !permissions.readonly() {
        return Ok(false);
    }
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions)?;
    Ok(true)
}

/// Path that Windows APIs must see for names longer than `MAX_PATH`.
///
/// `\\?\` disables path normalisation (no `.`/`..`, no forward slashes), which is exactly
/// what a 300-character recovered-file name needs. On every other platform the path is
/// returned unchanged, and a relative Windows path is left alone because the prefix only
/// accepts absolute ones.
pub fn long_path(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let text = path.as_os_str().to_string_lossy();
        let absolute = text.len() >= 3
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/');
        let unc = text.starts_with("\\\\") && !text.starts_with("\\\\?\\");
        if text.starts_with("\\\\?\\") {
            return path.to_path_buf();
        }
        if (absolute || unc) && text.len() >= 240 {
            let rest = if unc { &text[1..] } else { &text[..] };
            return std::path::PathBuf::from(format!("\\\\?\\{rest}"));
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Why a bounded operation did not produce an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineError {
    /// The work did not finish inside the budget.
    Timeout {
        /// The budget that was exceeded, in milliseconds.
        budget_ms: u64,
    },
    /// The worker thread could not be started.
    Unavailable,
}

impl std::fmt::Display for DeadlineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeadlineError::Timeout { budget_ms } => {
                write!(formatter, "no answer within {budget_ms} ms")
            }
            DeadlineError::Unavailable => write!(formatter, "cannot start a worker thread"),
        }
    }
}

/// Runs `work` on a worker thread and gives up after `budget`.
///
/// This exists for the one-shot diagnostic paths (`--doctor`'s minifilter probe, a WFP
/// question) where the thing being asked is a driver or a service that can wedge. A doctor
/// run that hangs is worse than a doctor run that says "it did not answer": the user is
/// already trying to find out what is broken, and a stuck console looks like the diagnosis.
///
/// The worker is **detached**, not killed — Rust has no safe way to abort a thread that is
/// inside a syscall, and these callers are processes that exit right after printing. The
/// important half is that the caller is never the one blocked.
pub fn with_deadline<T, F>(budget: std::time::Duration, work: F) -> Result<T, DeadlineError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("blackwall-deadline".to_string())
        .spawn(move || {
            // The receiver may be gone (the caller timed out); that is not an error here.
            let _ = sender.send(work());
        })
        .map_err(|_| DeadlineError::Unavailable)?;
    receiver
        .recv_timeout(budget)
        .map_err(|_| DeadlineError::Timeout {
            budget_ms: budget.as_millis() as u64,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_robust_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn an_empty_file_is_text_with_a_note_not_an_error() {
        let dir = temp_dir("empty");
        let path = dir.join("key_candidates.json");
        std::fs::write(&path, b"").expect("write");

        let artifact = read_artifact_text(&path).expect("read");
        assert_eq!(artifact.bytes, 0);
        assert!(artifact.is_blank());
        assert!(artifact.notes[0].contains("empty"), "{:?}", artifact.notes);

        let problem = parse_json(&artifact.text).expect_err("empty is not JSON");
        assert!(problem.empty);
        assert!(problem.describe().contains("empty"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_utf8_bom_is_stripped_and_reported() {
        let document = br#"{"candidates":[{"key_hex":"00112233445566778899aabbccddeeff"}]}"#;
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(document);

        let artifact = decode_artifact(&bytes);
        assert!(artifact.text.starts_with('{'), "{}", artifact.text);
        assert!(artifact.notes.iter().any(|note| note.contains("BOM")));
        let value = parse_json(&artifact.text).expect("parses after the BOM is gone");
        assert_eq!(
            value["candidates"][0]["key_hex"],
            "00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn a_stray_bom_character_inside_the_text_is_also_handled() {
        // Two BOMs: one as the UTF-8 prefix, one as a U+FEFF character that survived it.
        let text = "\u{feff}\u{feff}{\"pid\":42}";
        let artifact = decode_artifact(text.as_bytes());
        assert_eq!(artifact.text, "{\"pid\":42}");
        assert!(artifact.notes.iter().any(|note| note.contains("BOM")));
        assert!(artifact.notes.iter().any(|note| note.contains("stray")));
        let value = parse_json(&artifact.text).expect("parses");
        assert_eq!(value["pid"], 42);
        assert!(
            parse_json("\u{feff}{\"pid\":42}").is_ok(),
            "parse_json tolerates a leading BOM on its own"
        );
    }

    #[test]
    fn utf16_written_by_powershell_is_decoded_not_rejected() {
        let document = "{\"pid\":7,\"candidates\":[]}";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in document.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let artifact = decode_artifact(&bytes);
        assert!(artifact.notes.iter().any(|note| note.contains("UTF-16LE")));
        assert_eq!(parse_json(&artifact.text).expect("parses")["pid"], 7);
    }

    #[test]
    fn invalid_utf8_is_replaced_and_reported() {
        let mut bytes = b"{\"pid\":1,\"note\":\"".to_vec();
        bytes.extend_from_slice(&[0xFF, 0xFE, 0x41]);
        bytes.extend_from_slice(b"\"}");
        let artifact = decode_artifact(&bytes);
        assert!(artifact
            .notes
            .iter()
            .any(|note| note.contains("invalid UTF-8")));
        assert!(parse_json(&artifact.text).is_ok());
    }

    #[test]
    fn trailing_nul_padding_is_removed() {
        let mut bytes = b"{\"pid\":3}".to_vec();
        bytes.extend_from_slice(&[0u8; 16]);
        let artifact = decode_artifact(&bytes);
        assert!(artifact.notes.iter().any(|note| note.contains("NUL")));
        assert_eq!(parse_json(&artifact.text).expect("parses")["pid"], 3);
    }

    #[test]
    fn a_truncated_document_says_where_it_stopped() {
        let text = r#"{"schema_version":1,"candidates":[{"offset":1024,"key_hex":"aa"#;
        let problem = parse_json(text).expect_err("truncated");
        assert!(!problem.empty);
        assert!(problem.snippet.contains("key_hex"), "{problem:?}");
        assert!(
            problem.offset.is_some_and(|offset| offset > 0),
            "{problem:?}"
        );
        assert!(problem.describe().contains("invalid JSON"), "{problem:?}");
    }

    #[test]
    fn keys_are_salvaged_from_a_document_that_no_longer_parses() {
        let text = concat!(
            r#"{"schema_version":1,"candidates":[{"offset":1024,"#,
            r#""key_hex":"426c61636b57616c6c53696d4b65793236302d64657465726d696e6973746963"},"#,
            r#"{"offset":2048,"key_hex":"00112233445566778899AABBCCDDEEFF"},{"offset":4096,"ke"#
        );
        assert!(parse_json(text).is_err());
        let keys = salvage_hex_values(text, "key_hex");
        assert_eq!(keys.len(), 2, "{keys:?}");
        assert_eq!(keys[0].len(), 64);
        assert_eq!(keys[1], "00112233445566778899aabbccddeeff", "lower-cased");
        assert!(
            salvage_hex_values(text, "other_field").is_empty(),
            "a different field is not the key"
        );
        assert!(
            salvage_hex_values(r#"{"key_hex":"zzzz"}"#, "key_hex").is_empty(),
            "junk is not a key"
        );
        assert_eq!(
            salvage_hex_values(
                r#"{"key_hex":"00112233445566778899aabbccddeeff"}"#,
                "key_hex"
            )
            .len(),
            1,
            "duplicates are collapsed"
        );
    }

    #[test]
    fn io_failures_read_like_instructions() {
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert!(
            describe_io_error(&denied).contains("access denied"),
            "{denied}"
        );

        let sharing = io::Error::from_raw_os_error(32);
        assert!(describe_io_error(&sharing).contains("open in another program"));

        let full = io::Error::from_raw_os_error(112);
        assert!(describe_io_error(&full).contains("disk is full"));

        let long = io::Error::from_raw_os_error(206);
        assert!(describe_io_error(&long).contains("260"));
    }

    #[test]
    fn a_read_only_file_is_recognised_and_can_be_unlocked() {
        let dir = temp_dir("readonly");
        let path = dir.join("report.docx");
        std::fs::write(&path, b"data").expect("write");
        assert!(!is_read_only(&path));

        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).expect("read-only");
        assert!(is_read_only(&path));

        assert!(clear_read_only(&path).expect("clear"));
        assert!(!is_read_only(&path));
        assert!(!clear_read_only(&path).expect("nothing to clear"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn long_paths_are_left_alone_on_this_platform() {
        let path = std::path::Path::new("/tmp/blackwall/a.docx");
        assert_eq!(long_path(path), path);
    }
    #[test]
    fn a_bounded_call_that_answers_in_time_is_returned() {
        let value = with_deadline(std::time::Duration::from_secs(2), || 7u8).expect("answer");
        assert_eq!(value, 7);
    }

    #[test]
    fn a_bounded_call_that_never_answers_is_a_timeout_not_a_hang() {
        let started = std::time::Instant::now();
        let answer = with_deadline(std::time::Duration::from_millis(120), || {
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        match answer {
            Err(DeadlineError::Timeout { budget_ms }) => assert_eq!(budget_ms, 120),
            other => panic!("expected a timeout, got {other:?}"),
        }
        // The caller is back long before the worker finished.
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn a_deadline_error_says_what_happened() {
        let text = DeadlineError::Timeout { budget_ms: 3_000 }.to_string();
        assert!(text.contains("3000 ms"), "{text}");
        assert_eq!(
            DeadlineError::Unavailable.to_string(),
            "cannot start a worker thread"
        );
    }
    #[test]
    fn an_artifact_larger_than_the_ceiling_is_refused_before_it_is_read() {
        let dir = temp_dir("limited");
        let path = dir.join("incident.json");
        std::fs::write(&path, "{\"schema_version\":1}").expect("write");
        // Small files read normally.
        let text = read_artifact_text_limited(&path, 1024).expect("read");
        assert!(text.text.contains("schema_version"));

        // A file over the ceiling is an InvalidData error naming both numbers, and a caller
        // can tell it apart from "missing" without parsing the sentence.
        let big = dir.join("huge.json");
        std::fs::write(&big, vec![b' '; 4096]).expect("write");
        let error = read_artifact_text_limited(&big, 1024).expect_err("too large");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("4096"), "{error}");
        assert!(error.to_string().contains("1024"), "{error}");

        // The production ceiling is four mebibytes, three orders of magnitude over the real
        // documents. A compile-time check, so shrinking it to something an incident file could
        // reach fails the build instead of a test nobody reads.
        const { assert!(MAX_ARTIFACT_BYTES >= 1024 * 1024) };

        // A missing file is still a NotFound, not a size error.
        let absent =
            read_artifact_text_limited(&dir.join("absent.json"), 1024).expect_err("missing");
        assert_eq!(absent.kind(), std::io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_plain_reader_has_the_ceiling_built_in() {
        // Hardening wave 22: the unbounded variant is gone. Every state file the service reads
        // (`crash_state.json`, `host-isolation.json`, the decoy registry, `key_candidates.json`,
        // `recover_checkpoint.json`) goes through this one function, so none of them can read a
        // four gigabyte file into memory because a caller forgot a limit.
        let dir = temp_dir("plain_ceiling");
        let huge = dir.join("crash_state.json");
        let file = std::fs::File::create(&huge).expect("create");
        file.set_len(MAX_ARTIFACT_BYTES + 1).expect("grow");
        drop(file);

        let error = read_artifact_text(&huge).expect_err("too large");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            error.to_string().contains(&MAX_ARTIFACT_BYTES.to_string()),
            "{error}"
        );

        // Exactly at the ceiling is still readable: the limit is a ceiling, not a margin.
        let at_limit = dir.join("at_limit.json");
        let file = std::fs::File::create(&at_limit).expect("create");
        file.set_len(MAX_ARTIFACT_BYTES).expect("grow");
        drop(file);
        let text = read_artifact_text(&at_limit).expect("read");
        assert_eq!(text.bytes, MAX_ARTIFACT_BYTES);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_file_we_cannot_use_is_kept_beside_the_new_one() {
        // The rule from KH-143/KH-144, now in one place for every state file: the bytes of a
        // file we failed to read are moved aside, never deleted, before the fresh document is
        // written. The name says *why* and when.
        let dir = temp_dir("preserve");
        let path = dir.join("crash_state.json");
        std::fs::write(&path, b"not a ledger").expect("write");

        let kept = preserve_aside(&path, "corrupt").expect("kept");
        assert!(!path.exists(), "the original is gone from its name");
        assert!(
            kept.file_name()
                .expect("name")
                .to_string_lossy()
                .starts_with("crash_state.json.corrupt-"),
            "{}",
            kept.display()
        );
        assert_eq!(std::fs::read(&kept).expect("read"), b"not a ledger");
        // The folder is the file's own: nothing wanders off.
        assert_eq!(kept.parent(), Some(dir.as_path()));

        // A second preservation in the same millisecond gets its own name instead of
        // overwriting the first one.
        std::fs::write(&path, b"second").expect("write");
        let kept_again = preserve_aside(&path, "corrupt").expect("kept");
        assert_ne!(kept_again, kept);
        assert_eq!(std::fs::read(&kept).expect("read"), b"not a ledger");
        assert_eq!(std::fs::read(&kept_again).expect("read"), b"second");

        // A file that is not there is nothing to keep.
        assert!(preserve_aside(&dir.join("absent.json"), "corrupt").is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
