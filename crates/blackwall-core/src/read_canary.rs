//! Read-Canary: credential honey-tokens that are only *read*, never modified (Phase 4, Task 4-2).
//!
//! A credential stealer does not encrypt anything: it opens `.env`, SSH keys and wallet seeds
//! and copies them out. The decoys in [`crate::canary`] catch a *writer*; these catch a
//! *reader* — a file whose name no legitimate program touches, whose only purpose is that a
//! recursive scanner (`os.walk`, `glob`, `Get-ChildItem -Recurse`) opens it for data.
//!
//! **The user's real settings are never touched.** Nothing here goes into
//! `%USERPROFILE%\.ssh` or `.aws`; the files are BlackWall-only names (`*.bw_rcanary`) placed
//! beside the decoys, and every one contains [`READ_CANARY_MARKER`] followed by harmless dummy
//! content. The name token [`READ_CANARY_TOKEN`] is the ASCII pattern the minifilter sees in
//! its Pre-Create gate, and the service registers each file's `(volume serial, file id)` so
//! the Post-Create check catches hardlinks and `FILE_OPEN_BY_FILE_ID` opens too.
//!
//! Pure data and pure functions: the Windows layer only feeds identities in and asks
//! [`ReadCanaryTable::contains`].

use std::path::Path;

use sha2::{Digest, Sha256};

/// Marker line at the top of every honey-token (identifies a BlackWall decoy to triage tools).
pub const READ_CANARY_MARKER: &str = "BWLK-READ-CANARY";
/// ASCII token shared by every honey-token name; also the driver's second policy pattern.
pub const READ_CANARY_TOKEN: &str = "bw_rcanary";
/// Upper bound on identities the kernel policy table carries (brief §1 Task 4-2.2: 64).
pub const MAX_READ_CANARIES: usize = 64;

/// One honey-token file name and the "credential" it pretends to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadCanarySpec {
    /// File name inside a protected folder.
    pub name: &'static str,
    /// Dummy format the content imitates (`dotenv`, `ssh_key`, `wallet_seed`).
    pub kind: &'static str,
}

/// The three credential honey-tokens BlackWall places (never a real `.env` or `id_ed25519`).
pub const READ_CANARY_FILES: [ReadCanarySpec; 3] = [
    ReadCanarySpec {
        name: ".env.bw_rcanary",
        kind: "dotenv",
    },
    ReadCanarySpec {
        name: "id_ed25519_bw_rcanary.pem",
        kind: "ssh_key",
    },
    ReadCanarySpec {
        name: "wallet_seed_bw_rcanary.txt",
        kind: "wallet_seed",
    },
];

/// The default set of honey-token specs.
pub fn default_set() -> Vec<ReadCanarySpec> {
    READ_CANARY_FILES.to_vec()
}

/// `true` when the file name carries the Read-Canary token (`*.bw_rcanary`).
///
/// Only the file part is checked, like the driver's pattern match, and the comparison is
/// ASCII case-insensitive.
pub fn is_read_canary_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.contains(READ_CANARY_TOKEN)
}

/// Harmless low-entropy content for one honey-token: marker header + dummy lines.
pub fn content_for(spec: &ReadCanarySpec) -> Vec<u8> {
    let body = format!(
        "{READ_CANARY_MARKER} kind={kind}\n\
         # BlackWall honey-token. This file holds no real credential.\n\
         API_KEY=BWLK-DUMMY-0000-0000-0000\n\
         SECRET=BWLK-DUMMY-1111-1111-1111\n\
         NOTE=read-only decoy; reading it is the tripwire\n",
        kind = spec.kind
    );
    body.into_bytes()
}

/// SHA-256 (lower-case hex) of a honey-token's default content.
pub fn content_sha256(spec: &ReadCanarySpec) -> String {
    let digest = Sha256::digest(content_for(spec));
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Identity of one honey-token file: the volume serial and the file id.
///
/// On NTFS the file id is the 64-bit `FileInternalInformation.IndexNumber` zero-extended into
/// 128 bits (the low 8 bytes), which is what `BY_HANDLE_FILE_INFORMATION`
/// (`nFileIndexHigh`/`nFileIndexLow`) and `FileInternalInformation` both report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadCanaryId {
    /// `VolumeSerialNumber` of the volume holding the file.
    pub volume_serial: u32,
    /// 128-bit file id (little-endian bytes as the kernel hands them over).
    pub file_id: [u8; 16],
}

impl ReadCanaryId {
    /// Builds an identity from a 64-bit NTFS index number (low 8 bytes, rest zero).
    pub const fn from_index(volume_serial: u32, index_number: u64) -> Self {
        let bytes = index_number.to_le_bytes();
        Self {
            volume_serial,
            file_id: [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], 0,
                0, 0, 0, 0, 0, 0, 0,
            ],
        }
    }

    /// Encodes the 24-byte wire entry: `volume_serial u32 LE | file_id[16] | flags u32 LE`.
    pub const fn encode(&self) -> [u8; 24] {
        let serial = self.volume_serial.to_le_bytes();
        [
            serial[0],
            serial[1],
            serial[2],
            serial[3],
            self.file_id[0],
            self.file_id[1],
            self.file_id[2],
            self.file_id[3],
            self.file_id[4],
            self.file_id[5],
            self.file_id[6],
            self.file_id[7],
            self.file_id[8],
            self.file_id[9],
            self.file_id[10],
            self.file_id[11],
            self.file_id[12],
            self.file_id[13],
            self.file_id[14],
            self.file_id[15],
            0,
            0,
            0,
            0,
        ]
    }

    /// Decodes a 24-byte wire entry.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 24 {
            return None;
        }
        let volume_serial = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&bytes[4..20]);
        Some(Self {
            volume_serial,
            file_id,
        })
    }
}

/// Fixed-capacity table of honey-token identities (max [`MAX_READ_CANARIES`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadCanaryTable {
    entries: Vec<ReadCanaryId>,
}

impl ReadCanaryTable {
    /// Empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the table with `ids` (deduplicated, capped at 64; the kernel table is fixed).
    pub fn replace(&mut self, ids: impl IntoIterator<Item = ReadCanaryId>) {
        self.entries.clear();
        for id in ids {
            if self.entries.len() >= MAX_READ_CANARIES {
                break;
            }
            if !self.entries.contains(&id) {
                self.entries.push(id);
            }
        }
    }

    /// Adds one identity; returns `false` when the table is full or it is already present.
    pub fn insert(&mut self, id: ReadCanaryId) -> bool {
        if self.entries.contains(&id) || self.entries.len() >= MAX_READ_CANARIES {
            return false;
        }
        self.entries.push(id);
        true
    }

    /// `true` when this `(volume serial, file id)` is one of the registered honey-tokens.
    pub fn contains(&self, id: &ReadCanaryId) -> bool {
        self.entries.contains(id)
    }

    /// Number of registered identities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when nothing is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Registered identities, in order.
    pub fn entries(&self) -> &[ReadCanaryId] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_honey_tokens_are_blackwall_only_names_with_the_driver_token() {
        let set = default_set();
        assert_eq!(set.len(), 3);
        for spec in &set {
            let path = Path::new(spec.name);
            assert!(is_read_canary_path(path), "{}", spec.name);
            assert!(spec.name.contains(READ_CANARY_TOKEN));
            let content = String::from_utf8(content_for(spec)).expect("utf8");
            assert!(content.starts_with(READ_CANARY_MARKER));
            assert!(content.to_ascii_lowercase().contains("honey-token"));
            assert_eq!(content_sha256(spec).len(), 64);
        }
        // Real credential files are not honey-tokens.
        assert!(!is_read_canary_path(Path::new(".env")));
        assert!(!is_read_canary_path(Path::new(
            r"C:\Users\me\.ssh\id_ed25519"
        )));
        assert!(!is_read_canary_path(Path::new(
            r"C:\Users\me\.aws\credentials"
        )));
        assert!(is_read_canary_path(Path::new(
            r"C:\Docs\WALLET_SEED_BW_RCANARY.TXT"
        )));
    }

    #[test]
    fn the_table_deduplicates_and_is_capped_at_sixty_four() {
        let mut table = ReadCanaryTable::new();
        assert!(table.insert(ReadCanaryId::from_index(7, 100)));
        assert!(!table.insert(ReadCanaryId::from_index(7, 100)));
        for index in 0..100u64 {
            table.insert(ReadCanaryId::from_index(7, index + 1_000));
        }
        assert_eq!(table.len(), MAX_READ_CANARIES);
        assert!(table.contains(&ReadCanaryId::from_index(7, 100)));
        assert!(!table.contains(&ReadCanaryId::from_index(7, 500)));
        let mut replaced = ReadCanaryTable::new();
        replaced.replace((0..100u64).map(|i| ReadCanaryId::from_index(1, i)));
        assert_eq!(replaced.len(), MAX_READ_CANARIES);
    }

    #[test]
    fn the_wire_identity_round_trips_at_the_documented_offsets() {
        let id = ReadCanaryId::from_index(0x1122_3344, 0x0102_0304_0506_0708);
        let bytes = id.encode();
        assert_eq!(&bytes[0..4], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(
            &bytes[4..12],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(&bytes[12..24], &[0u8; 12], "high half + flags are zero");
        assert_eq!(ReadCanaryId::decode(&bytes), Some(id));
        assert!(ReadCanaryId::decode(&bytes[..23]).is_none());
    }
}
