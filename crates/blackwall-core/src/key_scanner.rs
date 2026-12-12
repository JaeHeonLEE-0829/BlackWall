//! AES key-schedule consistency scanner.
//!
//! When a process is frozen mid-encryption, its RAM still holds the expanded AES round
//! keys. An expanded key is a very structured blob (`W[i] = W[i-Nk] ^ SubWord(...)`),
//! so finding one is far stronger evidence than "16 random-looking bytes". This module
//!
//! * expands a raw AES-128/192/256 key exactly like the cipher does,
//! * verifies whether a byte range is a consistent expansion (all round-key
//!   relations, not just the first word),
//! * scans a dump for such ranges and returns the raw key plus its offset, which is
//!   what `key_candidates.json` reports to the user for recovery (TDD 3.2.B).
//!
//! Schedule sizes: AES-128 → 176 B / 44 words, AES-192 → 208 B / 52 words,
//! AES-256 → 240 B / 60 words.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Expanded schedule length of AES-128 in bytes.
pub const AES128_SCHEDULE_LEN: usize = 176;
/// Expanded schedule length of AES-192 in bytes.
pub const AES192_SCHEDULE_LEN: usize = 208;
/// Expanded schedule length of AES-256 in bytes.
pub const AES256_SCHEDULE_LEN: usize = 240;
/// Longest schedule (AES-256); the reader needs that much look-ahead.
pub const MAX_SCHEDULE_LEN: usize = AES256_SCHEDULE_LEN;

/// Prefix of the `key_candidates.json` artifact written next to a dump.
pub const KEY_CANDIDATES_FILE: &str = "key_candidates.json";

pub(crate) const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// AES key size variants and their schedule geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AesVariant {
    /// 128-bit key, 10 rounds, 176-byte schedule.
    Aes128,
    /// 192-bit key, 12 rounds, 208-byte schedule.
    Aes192,
    /// 256-bit key, 14 rounds, 240-byte schedule.
    Aes256,
}

impl AesVariant {
    /// All variants, longest schedule first (used by the scanner).
    pub const ALL: [AesVariant; 3] = [AesVariant::Aes256, AesVariant::Aes192, AesVariant::Aes128];

    /// Raw key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            AesVariant::Aes128 => 16,
            AesVariant::Aes192 => 24,
            AesVariant::Aes256 => 32,
        }
    }

    /// Expanded schedule length in bytes.
    pub const fn schedule_len(self) -> usize {
        match self {
            AesVariant::Aes128 => AES128_SCHEDULE_LEN,
            AesVariant::Aes192 => AES192_SCHEDULE_LEN,
            AesVariant::Aes256 => AES256_SCHEDULE_LEN,
        }
    }

    /// Number of 32-bit words in the raw key (`Nk`).
    pub const fn nk(self) -> usize {
        self.key_len() / 4
    }

    /// Number of rounds (`Nr`).
    pub const fn rounds(self) -> usize {
        self.nk() + 6
    }

    /// Total number of words in the expanded schedule.
    pub const fn total_words(self) -> usize {
        4 * (self.rounds() + 1)
    }

    /// Human-readable name, e.g. `"AES-256"`.
    pub const fn name(self) -> &'static str {
        match self {
            AesVariant::Aes128 => "AES-128",
            AesVariant::Aes192 => "AES-192",
            AesVariant::Aes256 => "AES-256",
        }
    }

    /// Variant for a raw key length.
    pub const fn from_key_len(len: usize) -> Option<Self> {
        match len {
            16 => Some(AesVariant::Aes128),
            24 => Some(AesVariant::Aes192),
            32 => Some(AesVariant::Aes256),
            _ => None,
        }
    }
}

/// A verified key schedule found inside a buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleHit {
    /// Byte offset of the first round-key word.
    pub offset: usize,
    /// Which AES variant the schedule belongs to.
    pub variant: AesVariant,
    /// Raw key recovered from the first `variant.key_len()` bytes.
    pub key: Vec<u8>,
}

impl ScheduleHit {
    /// Raw key as lower-case hex, ready for `key_candidates.json`.
    pub fn key_hex(&self) -> String {
        let mut out = String::with_capacity(self.key.len() * 2);
        for byte in &self.key {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

fn sub_word(mut word: [u8; 4]) -> [u8; 4] {
    for byte in &mut word {
        *byte = SBOX[*byte as usize];
    }
    word
}

fn rot_word(word: [u8; 4]) -> [u8; 4] {
    [word[1], word[2], word[3], word[0]]
}

fn read_word(buf: &[u8], word_index: usize) -> [u8; 4] {
    let start = word_index * 4;
    [buf[start], buf[start + 1], buf[start + 2], buf[start + 3]]
}

/// Word `i` implied by the schedule geometry (`i >= Nk`).
fn expected_word(buf: &[u8], word_index: usize, variant: AesVariant) -> [u8; 4] {
    let nk = variant.nk();
    let previous = read_word(buf, word_index - 1);
    let back = read_word(buf, word_index - nk);

    let core = if word_index.is_multiple_of(nk) {
        let mut temp = sub_word(rot_word(previous));
        temp[0] ^= RCON[(word_index / nk) - 1];
        temp
    } else if nk == 8 && word_index % nk == 4 {
        sub_word(previous)
    } else {
        previous
    };

    [
        core[0] ^ back[0],
        core[1] ^ back[1],
        core[2] ^ back[2],
        core[3] ^ back[3],
    ]
}

/// Expands a raw AES key into its round-key schedule.
///
/// Returns `None` when the key length is not 16, 24 or 32 bytes.
pub fn expand_key(key: &[u8]) -> Option<Vec<u8>> {
    let variant = AesVariant::from_key_len(key.len())?;
    Some(expand_key_with(key, variant))
}

/// Expands `key` using the given variant (the caller guarantees the length).
pub fn expand_key_with(key: &[u8], variant: AesVariant) -> Vec<u8> {
    let mut schedule = Vec::with_capacity(variant.schedule_len());
    schedule.extend_from_slice(key);

    for word_index in variant.nk()..variant.total_words() {
        let word = expected_word(&schedule, word_index, variant);
        schedule.extend_from_slice(&word);
    }
    schedule
}

/// `true` when `buf` starts with a fully consistent expansion of `variant`.
///
/// Every round-key relation is checked, so random bytes essentially never pass
/// (the first relation alone already has a 1 in 2^32 chance).
pub fn schedule_matches(buf: &[u8], variant: AesVariant) -> bool {
    if buf.len() < variant.schedule_len() {
        return false;
    }
    for word_index in variant.nk()..variant.total_words() {
        if read_word(buf, word_index) != expected_word(buf, word_index, variant) {
            return false;
        }
    }
    true
}

/// Cheap first-relation check used to skip the expensive verification.
fn first_relation_holds(buf: &[u8], variant: AesVariant) -> bool {
    let first_derived = variant.nk();
    if buf.len() < (first_derived + 1) * 4 {
        return false;
    }
    read_word(buf, first_derived) == expected_word(buf, first_derived, variant)
}

/// Recovers the raw key from the start of a verified schedule.
pub fn key_from_schedule(schedule: &[u8], variant: AesVariant) -> Vec<u8> {
    schedule[..variant.key_len().min(schedule.len())].to_vec()
}

/// Scans `buf` for embedded AES key schedules, without a hit limit.
pub fn find_schedules(buf: &[u8]) -> Vec<ScheduleHit> {
    find_schedules_limited(buf, usize::MAX)
}

/// Scans `buf` for embedded AES key schedules, stopping after `max_hits`.
///
/// At most one variant is reported per offset (the longest match wins), which keeps a
/// single AES-256 schedule from also being reported as a shorter variant.
pub fn find_schedules_limited(buf: &[u8], max_hits: usize) -> Vec<ScheduleHit> {
    let mut hits = Vec::new();
    if max_hits == 0 || buf.len() < AES128_SCHEDULE_LEN {
        return hits;
    }

    let last_offset = buf.len() - 16;
    for offset in 0..=last_offset {
        if hits.len() >= max_hits {
            break;
        }
        let window = &buf[offset..];
        for variant in AesVariant::ALL {
            if window.len() < variant.schedule_len() {
                continue;
            }
            if !first_relation_holds(window, variant) {
                continue;
            }
            if schedule_matches(window, variant) {
                hits.push(ScheduleHit {
                    offset,
                    variant,
                    key: key_from_schedule(window, variant),
                });
                break;
            }
        }
    }
    hits
}

/// Chunk size used by [`scan_file`]; kept modest so a multi-GB dump never inflates RAM.
pub const SCAN_CHUNK_BYTES: usize = 1024 * 1024;

/// Scans a dump file chunk by chunk, reporting absolute offsets.
///
/// Chunks overlap by `MAX_SCHEDULE_LEN - 1` bytes so a schedule straddling a chunk
/// boundary is still found.
pub fn scan_file(path: &Path, max_hits: usize) -> io::Result<Vec<ScheduleHit>> {
    let mut file = File::open(path)?;
    let overlap = MAX_SCHEDULE_LEN - 1;
    let mut buffer = vec![0u8; SCAN_CHUNK_BYTES + overlap];
    let mut carried = 0usize;
    let mut base_offset = 0usize;
    let mut hits = Vec::new();
    let mut last_reported: Option<usize> = None;

    loop {
        if hits.len() >= max_hits {
            break;
        }
        let read = file.read(&mut buffer[carried..])?;
        if read == 0 {
            break;
        }
        let available = carried + read;

        for hit in find_schedules_limited(&buffer[..available], max_hits - hits.len()) {
            let absolute = base_offset + hit.offset;
            let already_seen = last_reported.is_some_and(|previous| absolute <= previous);
            if already_seen {
                continue;
            }
            last_reported = Some(absolute);
            hits.push(ScheduleHit {
                offset: absolute,
                variant: hit.variant,
                key: hit.key,
            });
            if hits.len() >= max_hits {
                break;
            }
        }

        if available <= overlap {
            break;
        }
        let keep = overlap.min(available);
        buffer.copy_within(available - keep..available, 0);
        carried = keep;
        base_offset += available - keep;
    }

    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0, "odd-length hex");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    /// FIPS-197 test key 000102...0f.
    const KEY128: &str = "000102030405060708090a0b0c0d0e0f";
    /// FIPS-197 test key 000102...17.
    const KEY192: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";
    /// FIPS-197 test key 000102...1f.
    const KEY256: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// Verified against FIPS-197 Appendix A.1 / A.2 / A.3: encrypting
    /// `00112233445566778899aabbccddeeff` with these schedules yields the published
    /// ciphertexts `69c4e0d8...`, `dda97ca4...`, `8ea2b7ca...`.
    const SCHEDULE128: &str = "000102030405060708090a0b0c0d0e0fd6aa74fdd2af72fadaa678f1d6ab76feb692cf0b643dbdf1be9bc5006830b3feb6ff744ed2c2c9bf6c590cbf0469bf4147f7f7bc95353e03f96c32bcfd058dfd3caaa3e8a99f9deb50f3af57adf622aa5e390f7df7a69296a7553dc10aa31f6b14f9701ae35fe28c440adf4d4ea9c02647438735a41c65b9e016baf4aebf7ad2549932d1f08557681093ed9cbe2c974e13111d7fe3944a17f307a78b4d2b30c5";
    const SCHEDULE192: &str = "000102030405060708090a0b0c0d0e0f10111213141516175846f2f95c43f4fe544afef55847f0fa4856e2e95c43f4fe40f949b31cbabd4d48f043b810b7b34258e151ab04a2a5557effb5416245080c2ab54bb43a02f8f662e3a95d66410c08f501857297448d7ebdf1c6ca87f33e3ce510976183519b6934157c9ea351f1e01ea0372a995309167c439e77ff12051edd7e0e887e2fff68608fc842f9dcc154859f5f237a8d5a3dc0c02952beefd63ade601e7827bcdf2ca223800fd8aeda32a4970a331a78dc09c418c271e3a41d5d";
    const SCHEDULE256: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fa573c29fa176c498a97fce93a572c09c1651a8cd0244beda1a5da4c10640badeae87dff00ff11b68a68ed5fb03fc15676de1f1486fa54f9275f8eb5373b8518dc656827fc9a799176f294cec6cd5598b3de23a75524775e727bf9eb45407cf390bdc905fc27b0948ad5245a4c1871c2f45f5a66017b2d387300d4d33640a820a7ccff71cbeb4fe5413e6bbf0d261a7dff01afafee7a82979d7a5644ab3afe6402541fe719bf500258813bbd55a721c0a4e5a6699a9f24fe07e572baacdf8cdea24fc79ccbf0979e9371ac23c6d68de36";

    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            out.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("blackwall-test-{}-{}", std::process::id(), name));
        path
    }

    #[test]
    fn schedule_lengths_follow_the_aes_geometry() {
        assert_eq!(AesVariant::Aes128.schedule_len(), 176);
        assert_eq!(AesVariant::Aes192.schedule_len(), 208);
        assert_eq!(AesVariant::Aes256.schedule_len(), 240);
        assert_eq!(AesVariant::Aes128.total_words(), 44);
        assert_eq!(AesVariant::Aes192.total_words(), 52);
        assert_eq!(AesVariant::Aes256.total_words(), 60);
        assert_eq!(AesVariant::Aes128.rounds(), 10);
        assert_eq!(AesVariant::Aes192.rounds(), 12);
        assert_eq!(AesVariant::Aes256.rounds(), 14);
    }

    #[test]
    fn expansion_matches_fips_197_vectors() {
        let expected128 = hex(SCHEDULE128);
        let expected192 = hex(SCHEDULE192);
        let expected256 = hex(SCHEDULE256);
        assert_eq!(expected128.len(), AES128_SCHEDULE_LEN);
        assert_eq!(expected192.len(), AES192_SCHEDULE_LEN);
        assert_eq!(expected256.len(), AES256_SCHEDULE_LEN);

        assert_eq!(expand_key(&hex(KEY128)).expect("128"), expected128);
        assert_eq!(expand_key(&hex(KEY192)).expect("192"), expected192);
        assert_eq!(expand_key(&hex(KEY256)).expect("256"), expected256);
    }

    #[test]
    fn known_last_round_keys_are_present() {
        let schedule128 = expand_key(&hex(KEY128)).expect("128");
        assert_eq!(
            &schedule128[schedule128.len() - 16..],
            &hex("13111d7fe3944a17f307a78b4d2b30c5")[..]
        );

        let schedule256 = expand_key(&hex(KEY256)).expect("256");
        assert_eq!(
            &schedule256[schedule256.len() - 16..],
            &hex("24fc79ccbf0979e9371ac23c6d68de36")[..]
        );
    }

    #[test]
    fn unsupported_key_lengths_are_rejected() {
        assert_eq!(expand_key(&[0u8; 15]), None);
        assert_eq!(expand_key(&[0u8; 20]), None);
        assert_eq!(expand_key(&[0u8; 33]), None);
        assert_eq!(AesVariant::from_key_len(16), Some(AesVariant::Aes128));
        assert_eq!(AesVariant::from_key_len(17), None);
    }

    #[test]
    fn own_expansion_verifies_but_zero_and_random_buffers_do_not() {
        for variant in [AesVariant::Aes128, AesVariant::Aes192, AesVariant::Aes256] {
            let key =
                pseudo_random_bytes(variant.key_len(), 0xABCD_1234 + variant.key_len() as u64);
            let schedule = expand_key_with(&key, variant);
            assert!(
                schedule_matches(&schedule, variant),
                "{} schedule",
                variant.name()
            );

            assert!(!schedule_matches(
                &vec![0u8; variant.schedule_len()],
                variant
            ));
            assert!(!schedule_matches(
                &pseudo_random_bytes(variant.schedule_len(), 9),
                variant
            ));
        }
    }

    #[test]
    fn truncated_and_tampered_schedules_are_rejected() {
        let schedule = expand_key(&hex(KEY128)).expect("128");
        assert!(!schedule_matches(
            &schedule[..AES128_SCHEDULE_LEN - 1],
            AesVariant::Aes128
        ));

        let mut tampered = schedule.clone();
        tampered[100] ^= 0x01;
        assert!(!schedule_matches(&tampered, AesVariant::Aes128));
        assert!(schedule_matches(&schedule, AesVariant::Aes128));
    }

    #[test]
    fn scanner_finds_aes128_schedule_at_its_offset() {
        let key = pseudo_random_bytes(16, 11);
        let schedule = expand_key(&key).expect("expand");
        let mut buffer = pseudo_random_bytes(4096, 21);
        buffer[100..100 + schedule.len()].copy_from_slice(&schedule);

        let hits = find_schedules(&buffer);
        assert_eq!(hits.len(), 1, "hits: {hits:?}");
        assert_eq!(hits[0].offset, 100);
        assert_eq!(hits[0].variant, AesVariant::Aes128);
        assert_eq!(hits[0].key, key);
        assert_eq!(hits[0].key_hex().len(), 32);
        assert_eq!(
            hits[0].key_hex(),
            hits[0]
                .key
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }

    #[test]
    fn scanner_finds_aes256_schedule_and_prefers_the_longest_variant() {
        let key = pseudo_random_bytes(32, 12);
        let schedule = expand_key(&key).expect("expand");
        let mut buffer = pseudo_random_bytes(8192, 22);
        buffer[313..313 + schedule.len()].copy_from_slice(&schedule);

        let hits = find_schedules(&buffer);
        assert_eq!(hits.len(), 1, "hits: {hits:?}");
        assert_eq!(hits[0].offset, 313);
        assert_eq!(hits[0].variant, AesVariant::Aes256);
        assert_eq!(hits[0].key, key);
    }

    #[test]
    fn multiple_schedules_are_reported_in_ascending_offset_order() {
        let schedule128 = expand_key(&hex(KEY128)).expect("128");
        let schedule256 = expand_key(&hex(KEY256)).expect("256");
        let mut buffer = pseudo_random_bytes(16 * 1024, 31);
        buffer[512..512 + schedule128.len()].copy_from_slice(&schedule128);
        buffer[9000..9000 + schedule256.len()].copy_from_slice(&schedule256);

        let hits = find_schedules(&buffer);
        assert_eq!(hits.len(), 2, "hits: {hits:?}");
        assert_eq!(hits[0].offset, 512);
        assert_eq!(hits[0].variant, AesVariant::Aes128);
        assert_eq!(hits[1].offset, 9000);
        assert_eq!(hits[1].variant, AesVariant::Aes256);
    }

    #[test]
    fn limit_is_respected() {
        let schedule = expand_key(&hex(KEY128)).expect("128");
        let mut buffer = pseudo_random_bytes(64 * 1024, 41);
        for offset in [0usize, 4096, 8192, 16384, 32768] {
            buffer[offset..offset + schedule.len()].copy_from_slice(&schedule);
        }
        assert_eq!(find_schedules(&buffer).len(), 5);
        assert_eq!(find_schedules_limited(&buffer, 2).len(), 2);
        assert_eq!(find_schedules_limited(&buffer, 0).len(), 0);
    }

    #[test]
    fn random_noise_has_no_schedule_hits() {
        let noise = pseudo_random_bytes(256 * 1024, 0xFEED_BEEF);
        assert!(find_schedules(&noise).is_empty());
    }

    #[test]
    fn schedule_at_offset_zero_of_an_exact_sized_buffer_is_found() {
        let schedule = expand_key(&hex(KEY192)).expect("192");
        assert_eq!(schedule.len(), AES192_SCHEDULE_LEN);
        let hits = find_schedules(&schedule);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 0);
        assert_eq!(hits[0].variant, AesVariant::Aes192);
    }

    #[test]
    fn scan_file_reports_absolute_offsets_across_chunk_boundaries() {
        let schedule = expand_key(&hex(KEY256)).expect("256");
        let file_len = SCAN_CHUNK_BYTES + 4096;
        let mut data = pseudo_random_bytes(file_len, 51);
        // One schedule just before the chunk boundary, one straddling it, one after.
        // One schedule before the chunk boundary, one straddling it, one after.
        let before = SCAN_CHUNK_BYTES - 400;
        let straddling = SCAN_CHUNK_BYTES - 60;
        let after = SCAN_CHUNK_BYTES + 2000;
        for offset in [before, straddling, after] {
            data[offset..offset + schedule.len()].copy_from_slice(&schedule);
        }

        let path = temp_path("dump-scan.bin");
        {
            let mut file = File::create(&path).expect("create");
            file.write_all(&data).expect("write");
        }
        let hits = scan_file(&path, 8).expect("scan");
        std::fs::remove_file(&path).ok();

        let offsets: Vec<usize> = hits.iter().map(|hit| hit.offset).collect();
        assert!(offsets.contains(&before), "offsets: {offsets:?}");
        assert!(offsets.contains(&straddling), "offsets: {offsets:?}");
        assert!(offsets.contains(&after), "offsets: {offsets:?}");
        assert!(hits.iter().all(|hit| hit.variant == AesVariant::Aes256));
        assert!(hits.iter().all(|hit| hit.key == hex(KEY256)));
    }

    #[test]
    fn key_candidates_artifact_name_matches_design() {
        assert_eq!(KEY_CANDIDATES_FILE, "key_candidates.json");
    }
}
