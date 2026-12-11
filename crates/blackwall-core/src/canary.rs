//! Canary (decoy) files.
//!
//! BlackWall scatters harmless decoy documents through the folders ransomware walks
//! first. They are named so that an alphabetical traversal hits them at the very top
//! (`!00_bw_canary_01.docx`) or the very bottom (`zzz_bw_canary_03.pdf`) of a
//! directory, and they contain genuine document magic bytes with low-entropy filler so
//! that a write turns into an obvious entropy jump.
//!
//! The four canonical decoys (TDD 3.1.A):
//!
//! | Name | Position | Kind |
//! | :--- | :--- | :--- |
//! | `!00_bw_canary_01.docx` | top | DOCX (ZIP/OOXML) |
//! | `!00_bw_canary_02.xlsx` | top | XLSX (ZIP/OOXML) |
//! | `zzz_bw_canary_03.pdf` | bottom | PDF |
//! | `zzz_bw_canary_04.txt` | bottom | plain text |
//!
//! Writes, renames and deletes of a matching name are the +100 [`Signal::CanaryModify`]
//! signal; reads are ignored (search indexers and cloud sync clients read canaries all
//! day). Names stay matched after ransomware appends its own extension
//! (`!00_bw_canary_01.docx.locked`), which is exactly the tamper we want to catch.

use std::path::Path;

use crate::entropy::shannon_entropy;

/// Prefix of decoys that sort to the top of a directory.
pub const TOP_PREFIX: &str = "!00_bw_canary_";
/// Prefix of decoys that sort to the bottom of a directory.
pub const BOTTOM_PREFIX: &str = "zzz_bw_canary_";
/// Stem shared by every decoy, used by [`is_canary_name`].
pub const MARKER: &str = "bw_canary_";
/// Minimum generated content size in bytes.
pub const MIN_CONTENT_BYTES: usize = 4 * 1024;
/// Maximum generated content size in bytes.
pub const MAX_CONTENT_BYTES: usize = 16 * 1024;
/// Default generated content size in bytes.
pub const DEFAULT_CONTENT_BYTES: usize = 8 * 1024;

/// Where a decoy sorts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanaryPosition {
    /// Sorts before ordinary file names.
    Top,
    /// Sorts after ordinary file names.
    Bottom,
}

impl CanaryPosition {
    /// Filename prefix for this position.
    pub const fn prefix(self) -> &'static str {
        match self {
            CanaryPosition::Top => TOP_PREFIX,
            CanaryPosition::Bottom => BOTTOM_PREFIX,
        }
    }
}

/// Document type of a decoy, which decides its magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanaryKind {
    /// OOXML word-processing document (ZIP container).
    Docx,
    /// OOXML spreadsheet (ZIP container).
    Xlsx,
    /// PDF document.
    Pdf,
    /// Plain text file.
    Txt,
}

impl CanaryKind {
    /// All kinds.
    pub const ALL: [CanaryKind; 4] = [
        CanaryKind::Docx,
        CanaryKind::Xlsx,
        CanaryKind::Pdf,
        CanaryKind::Txt,
    ];

    /// Lower-case extension without the dot.
    pub const fn extension(self) -> &'static str {
        match self {
            CanaryKind::Docx => "docx",
            CanaryKind::Xlsx => "xlsx",
            CanaryKind::Pdf => "pdf",
            CanaryKind::Txt => "txt",
        }
    }

    /// Leading bytes a genuine file of this kind starts with.
    pub const fn magic(self) -> &'static [u8] {
        match self {
            CanaryKind::Docx | CanaryKind::Xlsx => b"PK\x03\x04",
            CanaryKind::Pdf => b"%PDF-1.4",
            CanaryKind::Txt => b"",
        }
    }

    /// Parses an extension (case-insensitive, without the dot).
    pub fn from_extension(extension: &str) -> Option<Self> {
        let lower = extension.to_ascii_lowercase();
        CanaryKind::ALL
            .into_iter()
            .find(|kind| kind.extension() == lower)
    }
}

/// One decoy file to place in a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanarySpec {
    /// Sort position.
    pub position: CanaryPosition,
    /// Two-digit index (`01`..=`99`).
    pub index: u8,
    /// Document kind.
    pub kind: CanaryKind,
}

impl CanarySpec {
    /// Builds a spec.
    pub const fn new(position: CanaryPosition, index: u8, kind: CanaryKind) -> Self {
        Self {
            position,
            index,
            kind,
        }
    }

    /// File name, e.g. `!00_bw_canary_01.docx`.
    pub fn file_name(&self) -> String {
        format!(
            "{}{:02}.{}",
            self.position.prefix(),
            self.index,
            self.kind.extension()
        )
    }

    /// Strictly parses a decoy file name (exact index and known extension).
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        let (position, rest) = if let Some(rest) = lower.strip_prefix(TOP_PREFIX) {
            (CanaryPosition::Top, rest)
        } else {
            let rest = lower.strip_prefix(BOTTOM_PREFIX)?;
            (CanaryPosition::Bottom, rest)
        };

        let (index_part, extension) = rest.split_once('.')?;
        if index_part.len() != 2 || !index_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let index: u8 = index_part.parse().ok()?;
        let kind = CanaryKind::from_extension(extension)?;
        Some(Self {
            position,
            index,
            kind,
        })
    }
}

/// The four decoys BlackWall places in every protected folder.
pub fn default_set() -> [CanarySpec; 4] {
    [
        CanarySpec::new(CanaryPosition::Top, 1, CanaryKind::Docx),
        CanarySpec::new(CanaryPosition::Top, 2, CanaryKind::Xlsx),
        CanarySpec::new(CanaryPosition::Bottom, 3, CanaryKind::Pdf),
        CanarySpec::new(CanaryPosition::Bottom, 4, CanaryKind::Txt),
    ]
}

/// `true` when `name` is a decoy — including renamed variants such as
/// `!00_bw_canary_01.docx.locked` and case variants on case-insensitive file systems.
///
/// Deliberately lenient: anything that keeps the prefix and a two-digit index after
/// `bw_canary_` is treated as ours, because a tampered name is more interesting than a
/// pristine one.
pub fn is_canary_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let rest = if let Some(rest) = lower.strip_prefix(TOP_PREFIX) {
        rest
    } else if let Some(rest) = lower.strip_prefix(BOTTOM_PREFIX) {
        rest
    } else {
        return false;
    };

    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.len() >= 2
}

/// `true` when the final component of `path` is a decoy.
pub fn is_canary_path(path: &Path) -> bool {
    // Both separators are accepted: on Windows the watcher hands over `C:\…` paths while
    // the ETW consumer reports NT device paths (`\Device\HarddiskVolume3\…`), and the
    // unit tests run on Linux where `\` is not a separator at all.
    let text = path.to_string_lossy();
    let file_name = text.rsplit(['\\', '/']).next().unwrap_or("");
    is_canary_name(file_name)
}

/// Two-digit index of a decoy name, if any.
pub fn canary_index(name: &str) -> Option<u8> {
    let lower = name.to_ascii_lowercase();
    let rest = lower
        .strip_prefix(TOP_PREFIX)
        .or_else(|| lower.strip_prefix(BOTTOM_PREFIX))?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() != 2 {
        return None;
    }
    digits.parse().ok()
}

/// Generates low-entropy decoy content of the default size.
pub fn generate_content(spec: CanarySpec) -> Vec<u8> {
    generate_content_sized(spec, DEFAULT_CONTENT_BYTES)
}

/// Generates decoy content with an explicit total size.
///
/// The result starts with the kind's magic bytes, contains a readable marker line and
/// is filled with deterministic lorem-style text so the entropy stays well below the
/// high-entropy threshold while still looking like a document to a naive scanner.
pub fn generate_content_sized(spec: CanarySpec, size: usize) -> Vec<u8> {
    let size = size.clamp(MIN_CONTENT_BYTES, MAX_CONTENT_BYTES);
    let name = spec.file_name();
    let header =
        format!("BlackWall canary decoy ({name}) - harmless test fixture, do not modify.\n");

    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(spec.kind.magic());
    out.extend_from_slice(header.as_bytes());

    let mut state = seed_for(spec);
    let mut column = 0usize;
    while out.len() < size {
        let word = WORDS[(state % WORDS.len() as u64) as usize];
        state = next(state);
        out.extend_from_slice(word.as_bytes());
        column += word.len();

        if column >= 64 {
            out.push(b'\n');
            column = 0;
        } else if state.is_multiple_of(11) {
            out.extend_from_slice(b", ");
            column += 2;
        } else {
            out.push(b' ');
            column += 1;
        }
    }
    out.truncate(size);
    out
}

/// Vocabulary used by the decoy generator. Small and repetitive on purpose: it keeps
/// generated content around 3.5–4.5 bits/byte, far below ciphertext.
const WORDS: [&str; 24] = [
    "quarterly",
    "report",
    "budget",
    "invoice",
    "meeting",
    "notes",
    "project",
    "summary",
    "client",
    "review",
    "schedule",
    "plan",
    "draft",
    "final",
    "archive",
    "record",
    "team",
    "office",
    "document",
    "folder",
    "expense",
    "travel",
    "update",
    "status",
];

fn seed_for(spec: CanarySpec) -> u64 {
    let kind = spec.kind as u64 + 1;
    let position = match spec.position {
        CanaryPosition::Top => 1,
        CanaryPosition::Bottom => 2,
    };
    (u64::from(spec.index) << 16) ^ (kind << 8) ^ position ^ 0x5DEE_CE66_D1CE_1234
}

fn next(mut state: u64) -> u64 {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Entropy of generated content, exposed for tests and calibration.
pub fn content_entropy(spec: CanarySpec) -> f64 {
    shannon_entropy(&generate_content(spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn default_set_matches_the_documented_names() {
        let names: Vec<String> = default_set().iter().map(CanarySpec::file_name).collect();
        assert_eq!(
            names,
            vec![
                "!00_bw_canary_01.docx",
                "!00_bw_canary_02.xlsx",
                "zzz_bw_canary_03.pdf",
                "zzz_bw_canary_04.txt",
            ]
        );
    }

    #[test]
    fn top_and_bottom_prefixes_sort_as_designed() {
        let names: Vec<String> = default_set().iter().map(CanarySpec::file_name).collect();
        assert!(names[0].starts_with('!'));
        assert!(names[1].starts_with('!'));
        assert!(names[2].starts_with("zzz"));
        assert!(names[3].starts_with("zzz"));
        assert!(names[0].as_str() < "a");
        assert!(names[3].as_str() > "zzz9");
    }

    #[test]
    fn strict_parse_round_trips_every_default_spec() {
        for spec in default_set() {
            let name = spec.file_name();
            assert_eq!(CanarySpec::parse(&name), Some(spec));
        }
    }

    #[test]
    fn parse_is_case_insensitive() {
        assert_eq!(
            CanarySpec::parse("!00_BW_CANARY_01.DOCX"),
            Some(CanarySpec::new(CanaryPosition::Top, 1, CanaryKind::Docx))
        );
        assert_eq!(
            CanarySpec::parse("ZZZ_Bw_Canary_03.Pdf"),
            Some(CanarySpec::new(CanaryPosition::Bottom, 3, CanaryKind::Pdf))
        );
    }

    #[test]
    fn tampered_names_are_still_recognized_as_canaries() {
        assert!(is_canary_name("!00_bw_canary_01.docx"));
        assert!(is_canary_name("!00_bw_canary_01.docx.locked"));
        assert!(is_canary_name("zzz_bw_canary_04.txt.enc"));
        assert!(is_canary_name("!00_bw_canary_07"));
        assert!(is_canary_name("!00_BW_CANARY_02.XLSX"));
    }

    #[test]
    fn ordinary_files_are_not_canaries() {
        for name in [
            "report.docx",
            "bw_canary_01.docx",
            "!00_canary_01.docx",
            "!00_bw_canary_.docx",
            "!00_bw_canary_1.docx",
            "important!00_bw_canary_01.docx",
            "",
        ] {
            assert!(!is_canary_name(name), "{name} must not match");
        }
    }

    #[test]
    fn strict_parse_rejects_unknown_extension_and_bad_index() {
        assert_eq!(CanarySpec::parse("!00_bw_canary_01.exe"), None);
        assert_eq!(CanarySpec::parse("!00_bw_canary_1.docx"), None);
        assert_eq!(CanarySpec::parse("!00_bw_canary_aa.docx"), None);
    }

    #[test]
    fn path_matching_uses_the_file_name_only() {
        let path = PathBuf::from("Documents").join("!00_bw_canary_01.docx");
        assert!(is_canary_path(&path));
        assert!(!is_canary_path(Path::new("Documents/report.docx")));
        assert!(!is_canary_path(Path::new(
            "!00_bw_canary_01.docx/report.docx"
        )));
    }

    #[test]
    fn canary_index_is_parsed_from_tampered_names() {
        assert_eq!(canary_index("!00_bw_canary_01.docx"), Some(1));
        assert_eq!(canary_index("zzz_bw_canary_04.txt.locked"), Some(4));
        assert_eq!(canary_index("!00_bw_canary_.docx"), None);
        assert_eq!(canary_index("report.docx"), None);
    }

    #[test]
    fn magic_bytes_match_the_document_kind() {
        for spec in default_set() {
            let content = generate_content(spec);
            let magic = spec.kind.magic();
            if magic.is_empty() {
                assert!(content.starts_with(b"BlackWall canary"), "txt header");
            } else {
                assert!(content.starts_with(magic), "{:?} magic missing", spec.kind);
            }
            assert!(
                content.windows(9).any(|w| w == b"bw_canary"),
                "marker missing"
            );
        }
    }

    #[test]
    fn generated_content_is_low_entropy_and_deterministic() {
        for spec in default_set() {
            let content = generate_content(spec);
            assert_eq!(content.len(), DEFAULT_CONTENT_BYTES);
            let entropy = shannon_entropy(&content);
            assert!(
                (2.5..5.0).contains(&entropy),
                "{:?} entropy {entropy} outside 2.5..5.0",
                spec.kind
            );
            assert!(entropy < crate::entropy::HIGH_ENTROPY_THRESHOLD);
            assert_eq!(
                content,
                generate_content(spec),
                "generator must be deterministic"
            );
        }
    }

    #[test]
    fn explicit_sizes_are_clamped_to_documented_bounds() {
        let spec = default_set()[0];
        assert_eq!(generate_content_sized(spec, 100).len(), MIN_CONTENT_BYTES);
        assert_eq!(
            generate_content_sized(spec, 1_000_000).len(),
            MAX_CONTENT_BYTES
        );
        assert_eq!(generate_content_sized(spec, 6_000).len(), 6_000);
    }

    #[test]
    fn different_decoys_produce_different_content() {
        let set = default_set();
        let first = generate_content(set[0]);
        let second = generate_content(set[1]);
        assert_ne!(first, second);
    }

    #[test]
    fn content_entropy_helper_tracks_generated_content() {
        let spec = default_set()[2];
        assert!(
            (content_entropy(spec) - shannon_entropy(&generate_content(spec))).abs() < f64::EPSILON
        );
    }
}
