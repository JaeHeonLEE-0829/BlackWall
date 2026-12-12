//! Extracted-key file recovery assistant (Phase 3 Milestone 3).
//!
//! When [`key_scanner`](crate::key_scanner) recovers an AES round-key schedule from a
//! frozen process dump, `key_candidates.json` holds raw key candidates — **candidates**,
//! not proof. This module turns them into something a user can act on:
//!
//! 1. **A real AES implementation** (128/192/256, CBC with PKCS#7 and CTR) so a candidate
//!    can actually decrypt a file. It is pure Rust and shares the key expansion with the
//!    scanner, so "the key we found" and "the key we use" can never drift apart and no
//!    C/asm dependency enters the crate (`#![forbid(unsafe_code)]`, KH-024).
//! 2. **A self-describing container** (`BWLK`) that stores the IV, variant, mode, plaintext
//!    length and the plaintext SHA-256. A file in this format can be verified exactly: a
//!    wrong key produces a hash mismatch, never a silent partial write.
//! 3. **A dry-run scan** ([`scan_directory`]) that reports which encrypted file can be
//!    recovered with which candidate key, without touching the disk.
//! 4. **An atomic apply** ([`apply_scan`]) that writes the plaintext to a `.tmp` file,
//!    re-hashes it, and renames it into place. The encrypted original is never deleted;
//!    it is either left alone or moved into a caller-chosen backup directory.
//!
//! ## Honesty about what a match means
//!
//! | Status | Meaning | Applied by default |
//! | :--- | :--- | :---: |
//! | [`RecoveryStatus::Verified`] | The `BWLK` header's SHA-256 matched the decrypted bytes | yes |
//! | [`RecoveryStatus::Probable`] | No container header; guessed CBC/CTR layout plus a plausible file signature and a large entropy drop | no (`--accept-probable`) |
//! | [`RecoveryStatus::Unmatched`] | No candidate key produced a verifiable plaintext | never |
//!
//! The simulator (`blackwall-sim`) writes real `BWLK` files with its known dummy key, which
//! is what lets the Windows smoke test prove the whole chain end to end: key in RAM →
//! dump → `key_candidates.json` → `--recover` → byte-identical original.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::entropy::shannon_entropy;
use crate::key_scanner::{expand_key_with, AesVariant, SBOX};
use crate::robust;

// ---------------------------------------------------------------------------------------
// AES block cipher (FIPS-197)
// ---------------------------------------------------------------------------------------

/// Inverse S-box, derived from the forward table at compile time.
const INV_SBOX: [u8; 256] = invert_sbox(SBOX);

const fn invert_sbox(sbox: [u8; 256]) -> [u8; 256] {
    let mut inverse = [0u8; 256];
    let mut index = 0usize;
    while index < 256 {
        inverse[sbox[index] as usize] = index as u8;
        index += 1;
    }
    inverse
}

const fn xtime(value: u8) -> u8 {
    let shifted = value << 1;
    if value & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

/// Multiplication in GF(2^8) modulo the AES polynomial.
fn multiply(left: u8, right: u8) -> u8 {
    let mut a = left;
    let mut b = right;
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for index in 0..16 {
        state[index] ^= round_key[index];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let mut out = [0u8; 16];
    for row in 0..4 {
        for column in 0..4 {
            out[row + 4 * column] = state[row + 4 * ((column + row) % 4)];
        }
    }
    *state = out;
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let mut out = [0u8; 16];
    for row in 0..4 {
        for column in 0..4 {
            out[row + 4 * ((column + row) % 4)] = state[row + 4 * column];
        }
    }
    *state = out;
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = 4 * column;
        let a0 = state[base];
        let a1 = state[base + 1];
        let a2 = state[base + 2];
        let a3 = state[base + 3];
        state[base] = multiply(a0, 2) ^ multiply(a1, 3) ^ a2 ^ a3;
        state[base + 1] = a0 ^ multiply(a1, 2) ^ multiply(a2, 3) ^ a3;
        state[base + 2] = a0 ^ a1 ^ multiply(a2, 2) ^ multiply(a3, 3);
        state[base + 3] = multiply(a0, 3) ^ a1 ^ a2 ^ multiply(a3, 2);
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = 4 * column;
        let a0 = state[base];
        let a1 = state[base + 1];
        let a2 = state[base + 2];
        let a3 = state[base + 3];
        state[base] = multiply(a0, 14) ^ multiply(a1, 11) ^ multiply(a2, 13) ^ multiply(a3, 9);
        state[base + 1] = multiply(a0, 9) ^ multiply(a1, 14) ^ multiply(a2, 11) ^ multiply(a3, 13);
        state[base + 2] = multiply(a0, 13) ^ multiply(a1, 9) ^ multiply(a2, 14) ^ multiply(a3, 11);
        state[base + 3] = multiply(a0, 11) ^ multiply(a1, 13) ^ multiply(a2, 9) ^ multiply(a3, 14);
    }
}

/// Round keys of one expanded schedule, as `rounds + 1` blocks of 16 bytes.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn round_keys(key: &[u8], variant: AesVariant) -> [[u8; 16]; 15] {
    let schedule = expand_key_with(key, variant);
    let mut keys = [[0u8; 16]; 15];
    for (index, chunk) in schedule.chunks_exact(16).enumerate() {
        keys[index].copy_from_slice(chunk);
    }
    keys
}

/// One expanded key, ready for both directions.
struct Cipher {
    keys: [[u8; 16]; 15],
    rounds: usize,
}

impl Cipher {
    /// Expands `key`; `None` when its length is not 16, 24 or 32 bytes.
    fn new(key: &[u8]) -> Option<Self> {
        let variant = AesVariant::from_key_len(key.len())?;
        Some(Self {
            keys: round_keys(key, variant),
            rounds: variant.rounds(),
        })
    }

    fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = *block;
        add_round_key(&mut state, &self.keys[0]);
        for round_key in &self.keys[1..self.rounds] {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, round_key);
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.keys[self.rounds]);
        state
    }

    fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = *block;
        add_round_key(&mut state, &self.keys[self.rounds]);
        for round_key in self.keys[1..self.rounds].iter().rev() {
            inv_shift_rows(&mut state);
            inv_sub_bytes(&mut state);
            add_round_key(&mut state, round_key);
            inv_mix_columns(&mut state);
        }
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, &self.keys[0]);
        state
    }
}

/// Encrypts one 16-byte block with `key` (whose length selects the variant).
///
/// Returns `None` when the key is not 16, 24 or 32 bytes.
pub fn encrypt_block(key: &[u8], block: &[u8; 16]) -> Option<[u8; 16]> {
    Cipher::new(key).map(|cipher| cipher.encrypt(block))
}

/// Decrypts one 16-byte block with `key` (whose length selects the variant).
///
/// Returns `None` when the key is not 16, 24 or 32 bytes.
pub fn decrypt_block(key: &[u8], block: &[u8; 16]) -> Option<[u8; 16]> {
    Cipher::new(key).map(|cipher| cipher.decrypt(block))
}

// ---------------------------------------------------------------------------------------
// Container format
// ---------------------------------------------------------------------------------------

/// Magic bytes of a BlackWall encrypted file.
pub const CONTAINER_MAGIC: [u8; 4] = *b"BWLK";
/// Current container version.
pub const CONTAINER_VERSION: u8 = 1;
/// `magic(4) + version(1) + variant(1) + mode(1) + flags(1) + iv(16) + len(8) + sha256(32)`.
pub const CONTAINER_HEADER_LEN: usize = 64;
/// IV / CTR nonce length in bytes.
pub const IV_LEN: usize = 16;

/// Suffix of the encrypted twin the simulator (and most lockers) leave behind.
pub const LOCKED_SUFFIX: &str = ".locked";
/// Suffix of a renamed encrypted file.
pub const ENC_SUFFIX: &str = ".enc";
/// Suffix this project's own tooling uses.
pub const BWENC_SUFFIX: &str = ".bwenc";
/// Suffixes [`scan_directory`] treats as encrypted files.
pub const ENCRYPTED_SUFFIXES: [&str; 3] = [LOCKED_SUFFIX, ENC_SUFFIX, BWENC_SUFFIX];
/// Suffix appended when the original name is already taken.
pub const RECOVERED_SUFFIX: &str = ".recovered";

/// Block mode used by a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AesMode {
    /// CBC with PKCS#7 padding.
    Cbc,
    /// CTR, big-endian 128-bit counter starting at the IV.
    Ctr,
}

impl AesMode {
    /// On-disk code (`1` = CBC, `2` = CTR).
    pub const fn code(self) -> u8 {
        match self {
            AesMode::Cbc => 1,
            AesMode::Ctr => 2,
        }
    }

    /// Inverse of [`AesMode::code`].
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(AesMode::Cbc),
            2 => Some(AesMode::Ctr),
            _ => None,
        }
    }

    /// Upper-case name used in reports (`CBC`, `CTR`).
    pub const fn name(self) -> &'static str {
        match self {
            AesMode::Cbc => "CBC",
            AesMode::Ctr => "CTR",
        }
    }
}

/// Parsed `BWLK` header. Everything needed to attempt a decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHeader {
    /// Header version.
    pub version: u8,
    /// AES variant of the key that encrypted the payload.
    pub variant: AesVariant,
    /// Block mode.
    pub mode: AesMode,
    /// IV (CBC) or counter start (CTR).
    pub iv: [u8; IV_LEN],
    /// Plaintext length the writer recorded.
    pub plaintext_len: u64,
    /// SHA-256 of the plaintext, as recorded by the writer.
    pub plaintext_sha256: [u8; 32],
}

/// `true` when `bytes` starts with the `BWLK` magic.
pub fn is_container(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == CONTAINER_MAGIC
}

/// Parses the header of a `BWLK` file, or `None` when the bytes are not one.
pub fn container_header(bytes: &[u8]) -> Option<ContainerHeader> {
    if bytes.len() < CONTAINER_HEADER_LEN || !is_container(bytes) {
        return None;
    }
    let variant = match bytes[5] {
        1 => AesVariant::Aes128,
        2 => AesVariant::Aes192,
        3 => AesVariant::Aes256,
        // An unknown variant code is a newer format, not a corrupt file: the caller
        // reports it through [`decrypt_container`].
        _ => return None,
    };
    let mut iv = [0u8; IV_LEN];
    iv.copy_from_slice(&bytes[8..24]);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&bytes[32..64]);
    let mut length = [0u8; 8];
    length.copy_from_slice(&bytes[24..32]);
    Some(ContainerHeader {
        version: bytes[4],
        variant,
        mode: AesMode::from_code(bytes[6])?,
        iv,
        plaintext_len: u64::from_le_bytes(length),
        plaintext_sha256: digest,
    })
}

fn variant_code(variant: AesVariant) -> u8 {
    match variant {
        AesVariant::Aes128 => 1,
        AesVariant::Aes192 => 2,
        AesVariant::Aes256 => 3,
    }
}

/// Errors raised while encrypting, decrypting or recovering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverError {
    /// The bytes do not start with the `BWLK` magic.
    NotAContainer,
    /// The container version is newer than this build understands.
    UnsupportedVersion(u8),
    /// The container names an AES variant this build does not implement.
    UnsupportedVariant(u8),
    /// The container names a block mode this build does not implement.
    UnsupportedMode(u8),
    /// The supplied key length does not match the container's variant.
    KeyLengthMismatch {
        /// Variant the file needs.
        variant: AesVariant,
        /// Key length that was supplied.
        key_len: usize,
    },
    /// The file is shorter than its header claims.
    Truncated {
        /// Bytes the format needs.
        needed: usize,
        /// Bytes actually present.
        got: usize,
    },
    /// Unpadded plaintext length differs from the length in the header.
    LengthMismatch {
        /// Length recorded in the header.
        declared: u64,
        /// Length actually recovered.
        recovered: usize,
    },
    /// PKCS#7 padding was invalid (wrong key or not CBC with padding).
    InvalidPadding,
    /// The recovered plaintext does not hash to the header's digest.
    HashMismatch,
}

impl std::fmt::Display for RecoverError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoverError::NotAContainer => write!(formatter, "not a BWLK container"),
            RecoverError::UnsupportedVersion(version) => {
                write!(formatter, "unsupported container version {version}")
            }
            RecoverError::UnsupportedVariant(code) => {
                write!(formatter, "unsupported AES variant code {code}")
            }
            RecoverError::UnsupportedMode(code) => {
                write!(formatter, "unsupported block mode code {code}")
            }
            RecoverError::KeyLengthMismatch { variant, key_len } => write!(
                formatter,
                "container needs a {} key but {key_len} bytes were supplied",
                variant.name()
            ),
            RecoverError::Truncated { needed, got } => {
                write!(formatter, "truncated file: needs {needed} bytes, has {got}")
            }
            RecoverError::LengthMismatch {
                declared,
                recovered,
            } => write!(
                formatter,
                "plaintext length mismatch: header says {declared}, decrypted {recovered}"
            ),
            RecoverError::InvalidPadding => write!(formatter, "invalid PKCS#7 padding"),
            RecoverError::HashMismatch => write!(formatter, "plaintext SHA-256 does not match"),
        }
    }
}

impl std::error::Error for RecoverError {}

/// SHA-256 of `bytes`, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Lower-case hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Hex decoding; rejects odd lengths and non-hex characters.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim();
    if !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_digit(bytes[index])?;
        let low = hex_digit(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn pkcs7_pad(plaintext: &[u8]) -> Vec<u8> {
    let padding = 16 - (plaintext.len() % 16);
    let mut padded = Vec::with_capacity(plaintext.len() + padding);
    padded.extend_from_slice(plaintext);
    padded.extend(std::iter::repeat_n(padding as u8, padding));
    padded
}

fn pkcs7_unpad(padded: &[u8]) -> Result<&[u8], RecoverError> {
    let Some(&last) = padded.last() else {
        return Err(RecoverError::InvalidPadding);
    };
    let padding = last as usize;
    if padding == 0 || padding > 16 || padding > padded.len() {
        return Err(RecoverError::InvalidPadding);
    }
    if padded[padded.len() - padding..]
        .iter()
        .any(|byte| *byte != last)
    {
        return Err(RecoverError::InvalidPadding);
    }
    Ok(&padded[..padded.len() - padding])
}

fn increment_counter(counter: &mut [u8; 16]) {
    for index in (0..16).rev() {
        counter[index] = counter[index].wrapping_add(1);
        if counter[index] != 0 {
            return;
        }
    }
}

/// Transforms `data` in place (or into a new vector) with the given mode.
///
/// `decrypt` selects the direction; the container layer is responsible for padding and
/// hashing.
#[allow(clippy::chunks_exact_to_as_chunks)]
pub fn apply_mode(
    key: &[u8],
    mode: AesMode,
    iv: &[u8; IV_LEN],
    data: &[u8],
    decrypt: bool,
) -> Result<Vec<u8>, RecoverError> {
    let cipher = Cipher::new(key).ok_or(RecoverError::KeyLengthMismatch {
        variant: AesVariant::Aes256,
        key_len: key.len(),
    })?;
    // CBC is a block mode: a trailing partial block means the file is truncated (or the
    // caller forgot the padding). CTR is a stream of keystream blocks, so a partial final
    // block is normal.
    if mode == AesMode::Cbc && !data.len().is_multiple_of(16) {
        return Err(RecoverError::Truncated {
            needed: data.len().div_ceil(16) * 16,
            got: data.len(),
        });
    }

    let mut out = Vec::with_capacity(data.len());
    match mode {
        AesMode::Cbc => {
            let mut previous = *iv;
            for chunk in data.chunks_exact(16) {
                let mut block = [0u8; 16];
                block.copy_from_slice(chunk);
                if decrypt {
                    let plain = cipher.decrypt(&block);
                    for index in 0..16 {
                        out.push(plain[index] ^ previous[index]);
                    }
                    previous = block;
                } else {
                    for index in 0..16 {
                        block[index] ^= previous[index];
                    }
                    let encrypted = cipher.encrypt(&block);
                    out.extend_from_slice(&encrypted);
                    previous = encrypted;
                }
            }
        }
        AesMode::Ctr => {
            let mut counter = *iv;
            for chunk in data.chunks(16) {
                let keystream = cipher.encrypt(&counter);
                for index in 0..chunk.len() {
                    out.push(chunk[index] ^ keystream[index]);
                }
                increment_counter(&mut counter);
            }
        }
    }
    Ok(out)
}

/// Wraps `plaintext` in a `BWLK` container encrypted with `key`.
///
/// The variant comes from the key length, so a wrong-length key is rejected before any
/// bytes are written. The plaintext SHA-256 makes the result verifiable: a later
/// [`decrypt_container`] cannot succeed on a wrong key.
pub fn encrypt_container(
    key: &[u8],
    mode: AesMode,
    iv: &[u8; IV_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, RecoverError> {
    let variant = AesVariant::from_key_len(key.len()).ok_or(RecoverError::KeyLengthMismatch {
        variant: AesVariant::Aes256,
        key_len: key.len(),
    })?;

    let payload = match mode {
        AesMode::Cbc => apply_mode(key, mode, iv, &pkcs7_pad(plaintext), false)?,
        AesMode::Ctr => apply_mode(key, mode, iv, plaintext, false)?,
    };

    let mut out = Vec::with_capacity(CONTAINER_HEADER_LEN + payload.len());
    out.extend_from_slice(&CONTAINER_MAGIC);
    out.push(CONTAINER_VERSION);
    out.push(variant_code(variant));
    out.push(mode.code());
    out.push(0);
    out.extend_from_slice(iv);
    out.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    out.extend_from_slice(&Sha256::digest(plaintext));
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Plaintext recovered from a container, with the geometry that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedContainer {
    /// Recovered bytes.
    pub plaintext: Vec<u8>,
    /// Variant the container names.
    pub variant: AesVariant,
    /// Mode the container names.
    pub mode: AesMode,
    /// IV used.
    pub iv: [u8; IV_LEN],
    /// Digest that matched.
    pub plaintext_sha256: [u8; 32],
}

/// Decrypts and fully verifies one `BWLK` container.
pub fn decrypt_container(bytes: &[u8], key: &[u8]) -> Result<DecryptedContainer, RecoverError> {
    if !is_container(bytes) {
        return Err(RecoverError::NotAContainer);
    }
    if bytes.len() >= 8 && bytes[4] != CONTAINER_VERSION {
        return Err(RecoverError::UnsupportedVersion(bytes[4]));
    }
    if bytes.len() >= 8 && !(1..=3).contains(&bytes[5]) {
        return Err(RecoverError::UnsupportedVariant(bytes[5]));
    }
    if bytes.len() >= 8 && AesMode::from_code(bytes[6]).is_none() {
        return Err(RecoverError::UnsupportedMode(bytes[6]));
    }
    let header = container_header(bytes).ok_or(RecoverError::NotAContainer)?;
    if header.version != CONTAINER_VERSION {
        return Err(RecoverError::UnsupportedVersion(header.version));
    }
    if header.variant.key_len() != key.len() {
        return Err(RecoverError::KeyLengthMismatch {
            variant: header.variant,
            key_len: key.len(),
        });
    }
    if bytes.len() < CONTAINER_HEADER_LEN {
        return Err(RecoverError::Truncated {
            needed: CONTAINER_HEADER_LEN,
            got: bytes.len(),
        });
    }

    let payload = &bytes[CONTAINER_HEADER_LEN..];
    let decrypted = apply_mode(key, header.mode, &header.iv, payload, true)?;
    let plaintext = match header.mode {
        AesMode::Cbc => pkcs7_unpad(&decrypted)?.to_vec(),
        AesMode::Ctr => decrypted,
    };

    if plaintext.len() as u64 != header.plaintext_len {
        return Err(RecoverError::LengthMismatch {
            declared: header.plaintext_len,
            recovered: plaintext.len(),
        });
    }
    let digest = Sha256::digest(&plaintext);
    if digest.as_slice() != header.plaintext_sha256 {
        return Err(RecoverError::HashMismatch);
    }

    Ok(DecryptedContainer {
        plaintext,
        variant: header.variant,
        mode: header.mode,
        iv: header.iv,
        plaintext_sha256: header.plaintext_sha256,
    })
}

// ---------------------------------------------------------------------------------------
// Key candidates
// ---------------------------------------------------------------------------------------

/// Where a candidate key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// `key_candidates.json` in the incident directory.
    KeyCandidatesFile,
    /// Supplied on the command line (`--recover-key`).
    CommandLine,
}

/// One candidate key, ready to be tried against files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCandidate {
    /// Zero-based position in the candidate list (what reports print as `key#N`).
    pub index: usize,
    /// Raw key bytes.
    pub key: Vec<u8>,
    /// Variant implied by the key length.
    pub variant: AesVariant,
    /// Lower-case hex form (also what `key_candidates.json` stores).
    pub hex: String,
    /// Where the candidate came from.
    pub source: KeySource,
    /// Offset inside the dump, when the scanner reported one.
    pub offset: Option<u64>,
}

impl KeyCandidate {
    /// Builds a candidate from a hex string.
    pub fn from_hex(
        index: usize,
        hex: &str,
        source: KeySource,
        offset: Option<u64>,
    ) -> Option<Self> {
        let key = hex_decode(hex)?;
        let variant = AesVariant::from_key_len(key.len())?;
        Some(Self {
            index,
            hex: hex_encode(&key),
            key,
            variant,
            source,
            offset,
        })
    }

    /// Short form used in reports: `key#0 aes-256 426c61…`.
    pub fn label(&self) -> String {
        let prefix: String = self.hex.chars().take(8).collect();
        format!("key#{} {} {prefix}…", self.index, self.variant.name())
    }
}

/// Result of loading candidates from an incident directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedKeys {
    /// `key_candidates.json` that was read, when it existed.
    pub path: Option<PathBuf>,
    /// Valid candidates, in file order.
    pub candidates: Vec<KeyCandidate>,
    /// Entries that were skipped, with the reason.
    pub warnings: Vec<String>,
}

/// Loads `key_candidates.json` from `incident_dir`.
///
/// A missing file is not an error at this level (the caller reports it); a malformed
/// entry is skipped and recorded. Duplicate keys are collapsed, because testing the same
/// key twice only costs time.
///
/// A **damaged** file is not an error either: the document is read through
/// [`crate::robust`], so a 0-byte file, a BOM, UTF-16 written by PowerShell 5.1 and a
/// document cut off halfway all produce candidates where they can and a warning that says
/// what is wrong. That is the difference between "the recovery wizard refuses to open" and
/// "the recovery wizard found 1 of the 3 keys and told me the file was truncated" — during
/// an incident the second one is the only useful answer.
pub fn load_candidates(incident_dir: &Path) -> io::Result<LoadedKeys> {
    let path = incident_dir.join(crate::key_scanner::KEY_CANDIDATES_FILE);
    if !path.is_file() {
        return Ok(LoadedKeys::default());
    }
    let text = robust::read_artifact_text(&path)?;
    let mut loaded = LoadedKeys {
        path: Some(path.clone()),
        ..LoadedKeys::default()
    };
    loaded.warnings.extend(
        text.notes
            .iter()
            .map(|note| format!("{}: {note}", file_name(&path))),
    );

    let document = match robust::parse_json(&text.text) {
        Ok(value) => value,
        Err(problem) => {
            // The document is unreadable, but the keys inside it may not be. A truncated
            // `key_candidates.json` is the realistic case: the service was frozen or the
            // disk filled up while it was being written.
            let salvaged = robust::salvage_hex_values(&text.text, "key_hex");
            // An empty file already said so in the notes above; repeating it with
            // "salvaged 0 candidate(s)" would only make the log look broken.
            if !problem.empty || !salvaged.is_empty() {
                loaded.warnings.push(format!(
                    "{}: {}; salvaged {} key candidate(s) from the raw text",
                    file_name(&path),
                    problem.describe(),
                    salvaged.len()
                ));
            }
            let mut candidates = Vec::new();
            for hex in salvaged {
                if let Some(candidate) = KeyCandidate::from_hex(
                    candidates.len(),
                    &hex,
                    KeySource::KeyCandidatesFile,
                    None,
                ) {
                    candidates.push(candidate);
                }
            }
            loaded.candidates = candidates;
            return Ok(loaded);
        }
    };

    // A newer writer may have renamed or reshaped the fields; the version is reported so a
    // support answer can be specific, but the document is still read on a best-effort basis.
    if let Some(version) = document
        .get("schema_version")
        .and_then(|value| value.as_u64())
    {
        if version > KEY_CANDIDATES_SCHEMA {
            loaded.warnings.push(format!(
                "{}: schema_version {version} is newer than {KEY_CANDIDATES_SCHEMA}; reading what is understood",
                file_name(&path)
            ));
        }
    }

    let entries = match document.get("candidates") {
        Some(serde_json::Value::Array(entries)) => entries.clone(),
        Some(_) => {
            loaded.warnings.push(format!(
                "{}: 'candidates' is not an array; no keys were loaded",
                file_name(&path)
            ));
            return Ok(loaded);
        }
        None => {
            loaded.warnings.push(format!(
                "{}: no 'candidates' array; no keys were loaded",
                file_name(&path)
            ));
            return Ok(loaded);
        }
    };

    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    for (position, entry) in entries.iter().enumerate() {
        let key_hex = entry
            .get("key_hex")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        let variant = entry
            .get("variant")
            .and_then(|value| value.as_str())
            .unwrap_or("?");
        let offset = entry.get("offset").and_then(|value| value.as_u64());
        let Some(candidate) = KeyCandidate::from_hex(
            loaded.candidates.len(),
            key_hex,
            KeySource::KeyCandidatesFile,
            offset,
        ) else {
            loaded.warnings.push(format!(
                "candidate {position} skipped: key_hex is not 16/24/32 bytes of hex (variant {variant:?})"
            ));
            continue;
        };
        if seen.insert(candidate.hex.clone(), ()).is_some() {
            loaded
                .warnings
                .push(format!("candidate {position} skipped: duplicate key"));
            continue;
        }
        loaded.candidates.push(candidate);
    }
    Ok(loaded)
}

/// Version of `key_candidates.json` this reader understands.
pub const KEY_CANDIDATES_SCHEMA: u64 = 1;

/// File name of a path for a one-line warning (separator agnostic, KH-030).
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

// ---------------------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------------------

/// Bounds that keep a scan of a huge incident directory predictable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// Files larger than this are skipped (the plaintext hash covers the whole file, so a
    /// partial read would verify nothing).
    pub max_file_bytes: u64,
    /// Upper bound on files examined.
    pub max_files: usize,
    /// Recursion depth under the incident directory.
    pub max_depth: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: 256 * 1024 * 1024,
            max_files: 4_096,
            max_depth: 8,
        }
    }
}

/// How confidently a file can be recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecoveryStatus {
    /// No candidate key produced a verifiable plaintext.
    Unmatched,
    /// Plausible plaintext, but the format carried no digest to prove it.
    Probable,
    /// Container digest matched: the plaintext is exactly what was encrypted.
    Verified,
}

impl RecoveryStatus {
    /// Upper-case name used in the human report.
    pub const fn name(self) -> &'static str {
        match self {
            RecoveryStatus::Unmatched => "UNMATCHED",
            RecoveryStatus::Probable => "PROBABLE",
            RecoveryStatus::Verified => "VERIFIED",
        }
    }
}

/// How the plaintext was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryMethod {
    /// `BWLK` container: exact, digest-checked.
    Container,
    /// CBC with the first ciphertext block treated as the IV (a common locker layout).
    RawCbc,
    /// CTR with a zero nonce.
    RawCtr,
    /// Nothing matched.
    None,
}

impl RecoveryMethod {
    /// Short label for reports.
    pub const fn name(self) -> &'static str {
        match self {
            RecoveryMethod::Container => "container",
            RecoveryMethod::RawCbc => "raw-cbc",
            RecoveryMethod::RawCtr => "raw-ctr",
            RecoveryMethod::None => "none",
        }
    }
}

/// One encrypted file and what the scan found out about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRecovery {
    /// Encrypted file, absolute when the scan directory was absolute.
    pub path: PathBuf,
    /// Size of the encrypted file.
    pub encrypted_bytes: u64,
    /// Confidence of the match.
    pub status: RecoveryStatus,
    /// How the plaintext was produced.
    pub method: RecoveryMethod,
    /// Index of the candidate that worked (`key#N`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_index: Option<usize>,
    /// Variant of that candidate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_variant: Option<String>,
    /// Mode used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Recovered plaintext length.
    pub plaintext_bytes: u64,
    /// SHA-256 of the recovered plaintext (also the file hash after a successful apply).
    pub plaintext_sha256: String,
    /// Recognised file signature of the plaintext (`zip`, `pdf`, ...), when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_magic: Option<String>,
    /// Entropy of the encrypted file (bits/byte).
    pub entropy_before: f64,
    /// Entropy of the recovered plaintext (bits/byte).
    pub entropy_after: f64,
    /// File name the plaintext should be written to.
    pub suggested_name: String,
    /// Why the file is unmatched, or any caveat about the match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Why this file could not even be examined or written (`None` when it was).
    ///
    /// A locked, read-only or vanished file is *evidence*, not a reason to abort: the scan
    /// records the failure here and keeps going, so one unusable file never costs the user
    /// the other fifty in the same folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of one dry-run scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryScan {
    /// Directory that was scanned.
    pub directory: PathBuf,
    /// `key_candidates.json` that was read, when it existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_candidates_path: Option<PathBuf>,
    /// Number of candidate keys tried.
    pub key_candidates: usize,
    /// Encrypted files found.
    pub files_scanned: usize,
    /// Per-file results.
    pub files: Vec<FileRecovery>,
    /// `true` when a scan bound stopped the walk early.
    pub truncated: bool,
    /// Problems met while walking (unreadable directories, skipped files).
    pub warnings: Vec<String>,
}

impl RecoveryScan {
    /// Files verified by digest.
    pub fn verified(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.status == RecoveryStatus::Verified)
            .count()
    }

    /// Files that only look like a plausible plaintext.
    pub fn probable(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.status == RecoveryStatus::Probable)
            .count()
    }

    /// Files no candidate could recover.
    pub fn unmatched(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.status == RecoveryStatus::Unmatched)
            .count()
    }

    /// `true` when at least one file can be written.
    pub fn is_recoverable(&self) -> bool {
        self.verified() + self.probable() > 0
    }
}

/// `true` when `path`'s file name ends with one of [`ENCRYPTED_SUFFIXES`].
pub fn is_encrypted_name(path: &Path) -> bool {
    let name = file_name_text(path).to_ascii_lowercase();
    ENCRYPTED_SUFFIXES
        .iter()
        .any(|suffix| name.ends_with(suffix) && name.len() > suffix.len())
}

/// File name of a path, treating both separators as separators.
///
/// A Windows path stored in a report is `C:\Users\...` even when the code that handles it
/// runs on Linux, where `\` is an ordinary character in a file name (KH-030).
fn file_name_text(path: &Path) -> String {
    path.to_string_lossy()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_string()
}

/// File name the plaintext should be written to (`x.docx.locked` → `x.docx`).
pub fn suggested_name(path: &Path) -> String {
    let name = file_name_text(path);
    let lowered = name.to_ascii_lowercase();
    for suffix in ENCRYPTED_SUFFIXES {
        if lowered.ends_with(suffix) && lowered.len() > suffix.len() {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}{RECOVERED_SUFFIX}")
}

fn magic_of(bytes: &[u8]) -> Option<&'static str> {
    const SIGNATURES: [(&[u8], &str); 8] = [
        (b"PK\x03\x04", "zip"),
        (b"%PDF", "pdf"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xFF\xD8\xFF", "jpeg"),
        (b"GIF8", "gif"),
        (b"RIFF", "riff"),
        (b"\xD0\xCF\x11\xE0", "ole2"),
        (b"{\\rtf", "rtf"),
    ];
    for (signature, name) in SIGNATURES {
        if bytes.len() >= signature.len() && &bytes[..signature.len()] == signature {
            return Some(name);
        }
    }
    // Plain text documents: printable ASCII/UTF-8 is its own signature.
    if !bytes.is_empty()
        && bytes.iter().take(512).all(|byte| {
            *byte == b'\t' || *byte == b'\n' || *byte == b'\r' || (0x20..0x7F).contains(byte)
        })
    {
        return Some("text");
    }
    None
}

fn is_plausible_plaintext(encrypted: &[u8], plaintext: &[u8], name: &str) -> Option<&'static str> {
    let before = shannon_entropy(encrypted);
    let after = shannon_entropy(plaintext);
    if before - after < 0.8 {
        return None;
    }
    let magic = magic_of(plaintext)?;
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    let consistent = match extension.as_str() {
        "docx" | "xlsx" | "pptx" | "zip" => magic == "zip",
        "pdf" => magic == "pdf",
        "png" => magic == "png",
        "jpg" | "jpeg" => magic == "jpeg",
        "gif" => magic == "gif",
        "doc" | "xls" | "ppt" => magic == "ole2",
        "rtf" => magic == "rtf",
        "txt" | "md" | "csv" | "json" | "log" => magic == "text",
        _ => true,
    };
    if consistent {
        Some(magic)
    } else {
        None
    }
}

/// Walks `root` (depth-limited, no symlink following) and yields regular files whose name
/// looks encrypted.
fn walk_encrypted(
    root: &Path,
    depth: usize,
    options: &ScanOptions,
    out: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) -> bool {
    if depth > options.max_depth {
        warnings.push(format!(
            "{}: depth limit {} reached, not descending",
            root.display(),
            options.max_depth
        ));
        return false;
    }
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err) => {
            warnings.push(format!("{}: {err}", root.display()));
            return false;
        }
    };
    let mut truncated = false;
    for entry in entries.flatten() {
        if out.len() >= options.max_files {
            warnings.push(format!(
                "file limit {} reached, stopping the walk",
                options.max_files
            ));
            return true;
        }
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) => {
                warnings.push(format!("{}: {err}", path.display()));
                continue;
            }
        };
        if file_type.is_symlink() {
            // A recovered-file assistant has no business following links out of the
            // incident directory.
            continue;
        }
        if file_type.is_dir() {
            truncated |= walk_encrypted(&path, depth + 1, options, out, warnings);
            continue;
        }
        if file_type.is_file() && is_encrypted_name(&path) {
            out.push(path);
        }
    }
    truncated
}

/// Scans `directory` for encrypted files and reports what each candidate key recovers.
///
/// **Nothing is written.** Every result is in memory; see [`apply_scan`] for the mutating
/// step.
pub fn scan_directory(
    directory: &Path,
    keys: &[KeyCandidate],
    options: &ScanOptions,
) -> io::Result<RecoveryScan> {
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: not a directory", directory.display()),
        ));
    }

    let mut paths = Vec::new();
    let mut warnings = Vec::new();
    let truncated = walk_encrypted(directory, 0, options, &mut paths, &mut warnings);

    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) => {
                // The entry vanished or is not readable at all: keep it in the list with the
                // reason, because the user needs to see *which* file failed.
                files.push(unreadable(&path, robust::describe_io_error(&err)));
                continue;
            }
        };
        if metadata.len() > options.max_file_bytes {
            warnings.push(format!(
                "{}: {} bytes exceeds the {} byte limit",
                path.display(),
                metadata.len(),
                options.max_file_bytes
            ));
            files.push(unreadable(
                &path,
                format!(
                    "{} bytes is larger than the {} byte scan limit",
                    metadata.len(),
                    options.max_file_bytes
                ),
            ));
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                let reason = robust::describe_io_error(&err);
                warnings.push(format!("{}: {reason}", path.display()));
                files.push(unreadable(&path, reason));
                continue;
            }
        };
        files.push(analyse_file(&path, &bytes, keys));
    }

    Ok(RecoveryScan {
        directory: directory.to_path_buf(),
        key_candidates_path: None,
        key_candidates: keys.len(),
        files_scanned: files.len(),
        files,
        truncated,
        warnings,
    })
}

/// A file the scan could not read, kept in the report with the reason.
fn unreadable(path: &Path, reason: String) -> FileRecovery {
    FileRecovery {
        path: path.to_path_buf(),
        encrypted_bytes: 0,
        status: RecoveryStatus::Unmatched,
        method: RecoveryMethod::None,
        key_index: None,
        key_variant: None,
        mode: None,
        plaintext_bytes: 0,
        plaintext_sha256: String::new(),
        plaintext_magic: None,
        entropy_before: 0.0,
        entropy_after: 0.0,
        suggested_name: suggested_name(path),
        note: Some("the file could not be read".to_string()),
        error: Some(reason),
    }
}

/// Analyses one encrypted file against every candidate key.
fn analyse_file(path: &Path, bytes: &[u8], keys: &[KeyCandidate]) -> FileRecovery {
    let name = suggested_name(path);
    let entropy_before = shannon_entropy(bytes);
    let mut result = FileRecovery {
        path: path.to_path_buf(),
        encrypted_bytes: bytes.len() as u64,
        status: RecoveryStatus::Unmatched,
        method: RecoveryMethod::None,
        key_index: None,
        key_variant: None,
        mode: None,
        plaintext_bytes: 0,
        plaintext_sha256: String::new(),
        plaintext_magic: None,
        entropy_before,
        entropy_after: 0.0,
        suggested_name: name.clone(),
        note: None,
        error: None,
    };

    if is_container(bytes) {
        let header = container_header(bytes);
        if header.is_none() {
            result.note = Some(
                "file carries the BWLK magic but its header is unreadable (truncated, or a newer format)"
                    .to_string(),
            );
            return result;
        }
        let variant = header.as_ref().map(|header| header.variant);
        let mut last_error: Option<RecoverError> = None;
        for key in keys {
            if variant.is_some_and(|variant| variant != key.variant) {
                continue;
            }
            match decrypt_container(bytes, &key.key) {
                Ok(decrypted) => {
                    result.status = RecoveryStatus::Verified;
                    result.method = RecoveryMethod::Container;
                    result.key_index = Some(key.index);
                    result.key_variant = Some(decrypted.variant.name().to_string());
                    result.mode = Some(decrypted.mode.name().to_string());
                    result.plaintext_bytes = decrypted.plaintext.len() as u64;
                    result.plaintext_sha256 = hex_encode(&decrypted.plaintext_sha256);
                    result.plaintext_magic = magic_of(&decrypted.plaintext).map(str::to_string);
                    result.entropy_after = shannon_entropy(&decrypted.plaintext);
                    result.note = None;
                    return result;
                }
                Err(err) => last_error = Some(err),
            }
        }
        let reason = if keys.is_empty() {
            "BWLK container, but no candidate keys were supplied".to_string()
        } else if let Some(err) = last_error {
            format!("BWLK container, but no candidate key decrypts it ({err})")
        } else {
            "BWLK container, but no candidate key has a matching key length".to_string()
        };
        result.note = Some(reason);
        return result;
    }

    // No container: try the two layouts lockers use most often and accept only a plausible
    // plaintext for the file's own extension.
    for key in keys {
        if bytes.len() < 32 || !bytes.len().is_multiple_of(16) {
            break;
        }
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&bytes[..IV_LEN]);
        if let Ok(plaintext) = apply_mode(&key.key, AesMode::Cbc, &iv, &bytes[IV_LEN..], true) {
            if let Ok(unpadded) = pkcs7_unpad(&plaintext) {
                if let Some(magic) = is_plausible_plaintext(bytes, unpadded, &name) {
                    result.status = RecoveryStatus::Probable;
                    result.method = RecoveryMethod::RawCbc;
                    result.key_index = Some(key.index);
                    result.key_variant = Some(key.variant.name().to_string());
                    result.mode = Some(AesMode::Cbc.name().to_string());
                    result.plaintext_bytes = unpadded.len() as u64;
                    result.plaintext_sha256 = sha256_hex(unpadded);
                    result.plaintext_magic = Some(magic.to_string());
                    result.entropy_after = shannon_entropy(unpadded);
                    result.note = Some(
                        "no container header: layout guessed (first block = IV), verified only by file signature and entropy drop"
                            .to_string(),
                    );
                    return result;
                }
            }
        }

        let zero_iv = [0u8; IV_LEN];
        if let Ok(plaintext) = apply_mode(&key.key, AesMode::Ctr, &zero_iv, bytes, true) {
            if let Some(magic) = is_plausible_plaintext(bytes, &plaintext, &name) {
                result.status = RecoveryStatus::Probable;
                result.method = RecoveryMethod::RawCtr;
                result.key_index = Some(key.index);
                result.key_variant = Some(key.variant.name().to_string());
                result.mode = Some(AesMode::Ctr.name().to_string());
                result.plaintext_bytes = plaintext.len() as u64;
                result.plaintext_sha256 = sha256_hex(&plaintext);
                result.plaintext_magic = Some(magic.to_string());
                result.entropy_after = shannon_entropy(&plaintext);
                result.note = Some(
                    "no container header: layout guessed (zero nonce), verified only by file signature and entropy drop"
                        .to_string(),
                );
                return result;
            }
        }
    }

    result.note = Some(if keys.is_empty() {
        "no candidate keys were supplied".to_string()
    } else {
        "no candidate key produced a plausible plaintext".to_string()
    });
    result
}

// ---------------------------------------------------------------------------------------
// Applying a scan
// ---------------------------------------------------------------------------------------

/// Where recovered files go and how much confidence is accepted.
///
/// The defaults are the safe ones: write beside the encrypted file, refuse guessed layouts,
/// never move the original.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Write recovered files here (mirroring the incident directory) instead of next to
    /// the encrypted file.
    pub output_dir: Option<PathBuf>,
    /// Also write `Probable` matches. Off by default: a guessed layout can write garbage.
    pub accept_probable: bool,
    /// Move the encrypted original here after a successful, verified write.
    pub backup_dir: Option<PathBuf>,
    /// Replace an existing target instead of picking a `.recovered` name.
    pub overwrite: bool,
}

/// One file that was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedFile {
    /// Encrypted source.
    pub encrypted_path: PathBuf,
    /// Where the plaintext was written.
    pub output_path: PathBuf,
    /// Bytes written.
    pub bytes: u64,
    /// SHA-256 of the written file (re-read from disk).
    pub sha256: String,
    /// Confidence of the match.
    pub status: RecoveryStatus,
    /// Candidate key that worked.
    pub key_index: Option<usize>,
    /// Where the encrypted original was moved, when a backup directory was given.
    pub backup_path: Option<PathBuf>,
}

/// One file that was deliberately left alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    /// Encrypted file.
    pub path: PathBuf,
    /// Why it was not written.
    pub reason: String,
}

/// Result of [`apply_scan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Files written.
    pub recovered: Vec<AppliedFile>,
    /// Files skipped by design (unmatched, or probable without consent).
    pub skipped: Vec<SkippedFile>,
    /// Files that failed while writing.
    pub failed: Vec<(PathBuf, String)>,
    /// Things that happened during the apply that the user should know (an attribute was
    /// cleared, a rename was retried), in the order they happened.
    pub notes: Vec<String>,
}

impl ApplyReport {
    /// `true` when at least one file was written.
    pub fn wrote_anything(&self) -> bool {
        !self.recovered.is_empty()
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(robust::long_path(parent))?;
    // The temporary name is derived from a hash, never from the file name: a recovered
    // Korean document can carry a 200-character name and appending `.bwrecover-<pid>-` and
    // `.tmp` to it would push one path component past the 255-character limit.
    let tag = {
        let mut hasher = Sha256::new();
        hasher.update(path.as_os_str().to_string_lossy().as_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        hex_encode(&hasher.finalize())[..16].to_string()
    };
    let temporary = parent.join(format!(".bwrecover-{tag}.tmp"));
    {
        let mut file = fs::File::create(robust::long_path(&temporary))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    match fs::rename(robust::long_path(&temporary), robust::long_path(path)) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(robust::long_path(&temporary));
            Err(err)
        }
    }
}

/// Writes the plaintext, clearing a read-only attribute once when the user asked to
/// overwrite.
///
/// `--overwrite` is an explicit instruction to replace the file, and a read-only attribute
/// (often left behind by a backup tool or by the user's own protection of a document) would
/// otherwise make it fail for a reason nobody can guess from "access denied". Only with
/// `--overwrite` is the attribute touched; without it the safe new-name path is used.
fn write_with_readonly_retry(path: &Path, bytes: &[u8], overwrite: bool) -> io::Result<bool> {
    match write_atomic(path, bytes) {
        Ok(()) => Ok(false),
        Err(err) => {
            if overwrite && robust::is_read_only(path) && robust::clear_read_only(path).is_ok() {
                write_atomic(path, bytes).map(|()| true)
            } else {
                Err(err)
            }
        }
    }
}

/// `true` when `path` already holds exactly `digest`.
fn already_identical(path: &Path, digest: &str) -> bool {
    match fs::read(robust::long_path(path)) {
        Ok(existing) => sha256_hex(&existing) == digest,
        Err(_) => false,
    }
}

fn target_path(scan_root: &Path, file: &FileRecovery, options: &ApplyOptions) -> PathBuf {
    let parent = target_parent(scan_root, file, options);
    let candidate = parent.join(&file.suggested_name);
    if options.overwrite || !candidate.exists() {
        return candidate;
    }
    let with_suffix = parent.join(format!("{}{RECOVERED_SUFFIX}", file.suggested_name));
    if !with_suffix.exists() {
        return with_suffix;
    }
    for attempt in 2..100 {
        let numbered = parent.join(format!(
            "{}{RECOVERED_SUFFIX}.{attempt}",
            file.suggested_name
        ));
        if !numbered.exists() {
            return numbered;
        }
    }
    with_suffix
}

/// Directory the plaintext belongs in, before any collision handling.
fn target_parent(scan_root: &Path, file: &FileRecovery, options: &ApplyOptions) -> PathBuf {
    if let Some(output_dir) = &options.output_dir {
        let relative = file
            .path
            .parent()
            .and_then(|parent| parent.strip_prefix(scan_root).ok())
            .map(Path::to_path_buf)
            .unwrap_or_default();
        output_dir.join(relative)
    } else {
        file.path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| scan_root.to_path_buf())
    }
}

/// Writes every verified (and, with consent, probable) file from `scan`.
///
/// Each write is atomic (`.tmp` + rename), re-read and re-hashed before it is reported, so
/// `AppliedFile::sha256` is the hash of the bytes that are actually on disk. The encrypted
/// original is only moved when `options.backup_dir` is set, and only after the plaintext
/// verified.
pub fn apply_scan(
    scan: &RecoveryScan,
    keys: &[KeyCandidate],
    options: &ApplyOptions,
) -> ApplyReport {
    let mut report = ApplyReport::default();

    for file in &scan.files {
        // A file the scan could not read is reported once, with its reason, and the rest of
        // the batch continues. This is the single most important line in the loop: during a
        // real incident one file is always locked by the program that encrypted it.
        if let Some(reason) = &file.error {
            report.failed.push((file.path.clone(), reason.clone()));
            continue;
        }
        let accepted = match file.status {
            RecoveryStatus::Verified => true,
            RecoveryStatus::Probable => options.accept_probable,
            RecoveryStatus::Unmatched => false,
        };
        if !accepted {
            report.skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: match file.status {
                    RecoveryStatus::Probable => {
                        "probable match only; re-run with --accept-probable to write it".to_string()
                    }
                    _ => "no candidate key matched".to_string(),
                },
            });
            continue;
        }

        let Some(key_index) = file.key_index else {
            report.skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "matched file has no key index".to_string(),
            });
            continue;
        };
        let Some(key) = keys.iter().find(|key| key.index == key_index) else {
            report.skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: format!("candidate key#{key_index} is no longer available"),
            });
            continue;
        };

        let bytes = match fs::read(robust::long_path(&file.path)) {
            Ok(bytes) => bytes,
            Err(err) => {
                report
                    .failed
                    .push((file.path.clone(), robust::describe_io_error(&err)));
                continue;
            }
        };
        let plaintext = match file.method {
            RecoveryMethod::Container => match decrypt_container(&bytes, &key.key) {
                Ok(decrypted) => decrypted.plaintext,
                Err(err) => {
                    report.failed.push((file.path.clone(), err.to_string()));
                    continue;
                }
            },
            RecoveryMethod::RawCbc => {
                let mut iv = [0u8; IV_LEN];
                if bytes.len() <= IV_LEN {
                    report
                        .failed
                        .push((file.path.clone(), "file too short".to_string()));
                    continue;
                }
                iv.copy_from_slice(&bytes[..IV_LEN]);
                match apply_mode(&key.key, AesMode::Cbc, &iv, &bytes[IV_LEN..], true)
                    .and_then(|padded| pkcs7_unpad(&padded).map(<[u8]>::to_vec))
                {
                    Ok(plaintext) => plaintext,
                    Err(err) => {
                        report.failed.push((file.path.clone(), err.to_string()));
                        continue;
                    }
                }
            }
            RecoveryMethod::RawCtr => {
                let zero_iv = [0u8; IV_LEN];
                match apply_mode(&key.key, AesMode::Ctr, &zero_iv, &bytes, true) {
                    Ok(plaintext) => plaintext,
                    Err(err) => {
                        report.failed.push((file.path.clone(), err.to_string()));
                        continue;
                    }
                }
            }
            RecoveryMethod::None => {
                report.skipped.push(SkippedFile {
                    path: file.path.clone(),
                    reason: "no recovery method".to_string(),
                });
                continue;
            }
        };

        let digest = sha256_hex(&plaintext);
        if digest != file.plaintext_sha256 {
            report.failed.push((
                file.path.clone(),
                format!("re-decryption produced a different digest ({digest})"),
            ));
            continue;
        }

        let output_path = target_path(&scan.directory, file, options);
        if !options.overwrite && already_identical(&output_path, &digest) {
            // The plaintext is already lying there from an earlier run. Writing a
            // `.recovered` twin would only clutter the folder the user has to clean up.
            report.skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: format!(
                    "already recovered: {} holds exactly this plaintext",
                    output_path.display()
                ),
            });
            continue;
        }
        // The same plaintext may already sit under its own name, in which case the
        // collision-safe name is not needed either.
        if !options.overwrite {
            let primary = target_parent(&scan.directory, file, options).join(&file.suggested_name);
            if primary != output_path && already_identical(&primary, &digest) {
                report.skipped.push(SkippedFile {
                    path: file.path.clone(),
                    reason: format!(
                        "already recovered: {} holds exactly this plaintext",
                        primary.display()
                    ),
                });
                continue;
            }
        }
        let cleared_readonly =
            match write_with_readonly_retry(&output_path, &plaintext, options.overwrite) {
                Ok(cleared) => cleared,
                Err(err) => {
                    report.failed.push((
                        file.path.clone(),
                        format!(
                            "writing {} failed: {}",
                            output_path.display(),
                            robust::describe_io_error(&err)
                        ),
                    ));
                    continue;
                }
            };
        if cleared_readonly {
            // Reported, not hidden: the user's own file attribute was changed.
            report.notes.push(format!(
                "the read-only attribute of {} was cleared so --overwrite could replace it",
                output_path.display()
            ));
        }
        // Verify what actually landed on disk, not what we intended to write.
        let written = match fs::read(robust::long_path(&output_path)) {
            Ok(written) => written,
            Err(err) => {
                report.failed.push((
                    file.path.clone(),
                    format!(
                        "reading back {} failed: {}",
                        output_path.display(),
                        robust::describe_io_error(&err)
                    ),
                ));
                continue;
            }
        };
        let written_digest = sha256_hex(&written);
        if written_digest != digest {
            report.failed.push((
                output_path.clone(),
                format!("written file hashes to {written_digest}, expected {digest}"),
            ));
            continue;
        }

        let mut backup_path = None;
        if let Some(backup_dir) = &options.backup_dir {
            let relative = file
                .path
                .strip_prefix(&scan.directory)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| {
                    PathBuf::from(
                        file.path
                            .file_name()
                            .map(|name| name.to_string_lossy().to_string())
                            .unwrap_or_default(),
                    )
                });
            let destination = backup_dir.join(relative);
            if let Some(parent) = destination.parent() {
                let _ = fs::create_dir_all(robust::long_path(parent));
            }
            match fs::rename(
                robust::long_path(&file.path),
                robust::long_path(&destination),
            ) {
                Ok(()) => backup_path = Some(destination),
                Err(err) => report.failed.push((
                    file.path.clone(),
                    format!(
                        "the plaintext was written, but moving the encrypted original to {} failed: {}",
                        destination.display(),
                        robust::describe_io_error(&err)
                    ),
                )),
            }
        }

        report.recovered.push(AppliedFile {
            encrypted_path: file.path.clone(),
            output_path,
            bytes: written.len() as u64,
            sha256: written_digest,
            status: file.status,
            key_index: Some(key_index),
            backup_path,
        });
    }

    report
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 appendix C keys and the appendix B/C known-answer vectors (ECB).
    const FIPS_KEY_128: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const FIPS_KEY_192: [u8; 24] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    ];
    const FIPS_KEY_256: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const FIPS_PLAINTEXT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_core_recover_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn decoy_docx() -> Vec<u8> {
        // Low-entropy, docx-shaped content: the recovery assistant must be able to tell it
        // apart from ciphertext by its signature and entropy.
        let mut bytes = b"PK\x03\x04".to_vec();
        bytes.extend(std::iter::repeat_n(0x41u8, 4_000));
        bytes
    }

    fn candidate(index: usize, key: &[u8]) -> KeyCandidate {
        KeyCandidate::from_hex(index, &hex_encode(key), KeySource::CommandLine, None)
            .expect("candidate")
    }

    #[test]
    fn aes_block_encrypts_the_fips_197_vectors() {
        let vectors: [(&[u8], [u8; 16]); 3] = [
            (
                &FIPS_KEY_128,
                [
                    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                    0xb4, 0xc5, 0x5a,
                ],
            ),
            (
                &FIPS_KEY_192,
                [
                    0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec,
                    0x0d, 0x71, 0x91,
                ],
            ),
            (
                &FIPS_KEY_256,
                [
                    0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b,
                    0x49, 0x60, 0x89,
                ],
            ),
        ];

        for (key, expected) in vectors {
            let cipher = encrypt_block(key, &FIPS_PLAINTEXT).expect("encrypt");
            assert_eq!(cipher, expected, "key length {}", key.len());
            let plain = decrypt_block(key, &cipher).expect("decrypt");
            assert_eq!(plain, FIPS_PLAINTEXT, "key length {}", key.len());
        }
    }

    #[test]
    fn cbc_matches_the_sp800_38a_vector() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plaintext: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let expected: [u8; 16] = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d,
        ];
        let cipher = apply_mode(&key, AesMode::Cbc, &iv, &plaintext, false).expect("encrypt");
        assert_eq!(cipher, expected.to_vec());
        let round = apply_mode(&key, AesMode::Cbc, &iv, &cipher, true).expect("decrypt");
        assert_eq!(round, plaintext.to_vec());
    }

    #[test]
    fn ctr_matches_the_sp800_38a_vector() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let counter: [u8; 16] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let plaintext: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let expected: [u8; 16] = [
            0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d,
            0xb6, 0xce,
        ];
        let cipher = apply_mode(&key, AesMode::Ctr, &counter, &plaintext, false).expect("encrypt");
        assert_eq!(cipher, expected.to_vec());
        let round = apply_mode(&key, AesMode::Ctr, &counter, &cipher, true).expect("decrypt");
        assert_eq!(round, plaintext.to_vec());
    }

    #[test]
    fn container_round_trips_every_variant_and_mode() {
        let plaintext = decoy_docx();
        let keys: [&[u8]; 3] = [&FIPS_KEY_128, &FIPS_KEY_192, &FIPS_KEY_256];
        for key in keys {
            for mode in [AesMode::Cbc, AesMode::Ctr] {
                let iv = [0x11u8; IV_LEN];
                let container = encrypt_container(key, mode, &iv, &plaintext).expect("encrypt");
                assert!(is_container(&container));
                if mode == AesMode::Cbc {
                    assert_eq!(
                        (container.len() - CONTAINER_HEADER_LEN) % 16,
                        0,
                        "a CBC payload is block aligned"
                    );
                }

                let header = container_header(&container).expect("header");
                assert_eq!(header.mode, mode);
                assert_eq!(header.plaintext_len, plaintext.len() as u64);
                assert_eq!(
                    header.variant,
                    AesVariant::from_key_len(key.len()).expect("variant")
                );

                let decrypted = decrypt_container(&container, key).expect("decrypt");
                assert_eq!(decrypted.plaintext, plaintext);
                assert_eq!(decrypted.mode, mode);
            }
        }
    }

    #[test]
    fn a_wrong_key_and_tampering_are_rejected() {
        let plaintext = decoy_docx();
        let iv = [0x22u8; IV_LEN];
        let container =
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &iv, &plaintext).expect("enc");

        let mut wrong = FIPS_KEY_256;
        wrong[0] ^= 0xFF;
        assert!(matches!(
            decrypt_container(&container, &wrong),
            Err(RecoverError::InvalidPadding) | Err(RecoverError::HashMismatch)
        ));

        let mut tampered = container.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            decrypt_container(&tampered, &FIPS_KEY_256),
            Err(RecoverError::InvalidPadding) | Err(RecoverError::HashMismatch)
        ));

        assert_eq!(
            decrypt_container(b"not a container", &FIPS_KEY_256),
            Err(RecoverError::NotAContainer)
        );

        let truncated = &container[..CONTAINER_HEADER_LEN - 1];
        assert_eq!(
            decrypt_container(truncated, &FIPS_KEY_256),
            Err(RecoverError::NotAContainer)
        );

        let short_payload = &container[..CONTAINER_HEADER_LEN + 8];
        assert!(matches!(
            decrypt_container(short_payload, &FIPS_KEY_256),
            Err(RecoverError::Truncated { .. })
        ));
    }

    #[test]
    fn a_container_requires_matching_key_length() {
        let container =
            encrypt_container(&FIPS_KEY_128, AesMode::Ctr, &[0u8; IV_LEN], b"x").expect("encrypt");
        assert_eq!(
            decrypt_container(&container, &FIPS_KEY_256),
            Err(RecoverError::KeyLengthMismatch {
                variant: AesVariant::Aes128,
                key_len: 32
            })
        );
    }

    #[test]
    fn hex_helpers_round_trip_and_reject_junk() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex_decode("000fff"), Some(vec![0x00, 0x0f, 0xff]));
        assert_eq!(hex_decode("000FF"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn key_candidates_json_is_parsed_leniently() {
        let dir = temp_dir("candidates");
        let good = hex_encode(&FIPS_KEY_256);
        let document = format!(
            r#"{{"schema_version":1,"candidate_count":4,"candidates":[
                {{"offset":1024,"variant":"AES-256","key_hex":"{good}"}},
                {{"offset":2048,"variant":"AES-128","key_hex":"aabb"}},
                {{"offset":4096,"variant":"AES-256","key_hex":"{good}"}},
                {{"offset":5120,"variant":"AES-128","key_hex":"{}"}}
            ]}}"#,
            hex_encode(&FIPS_KEY_128)
        );
        fs::write(dir.join("key_candidates.json"), document).expect("write");

        let loaded = load_candidates(&dir).expect("load");
        assert_eq!(
            loaded.candidates.len(),
            2,
            "duplicate and short keys dropped"
        );
        assert_eq!(loaded.candidates[0].variant, AesVariant::Aes256);
        assert_eq!(loaded.candidates[0].offset, Some(1024));
        assert_eq!(loaded.candidates[1].variant, AesVariant::Aes128);
        assert_eq!(loaded.warnings.len(), 2);
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("duplicate")));
    }

    #[test]
    fn a_missing_key_candidates_file_is_not_an_error() {
        let dir = temp_dir("nokeys");
        let loaded = load_candidates(&dir).expect("load");
        assert!(loaded.candidates.is_empty());
        assert!(loaded.path.is_none());
    }

    #[test]
    fn scan_verifies_containers_with_the_right_key_only() {
        let dir = temp_dir("scan");
        let plaintext = decoy_docx();
        fs::write(
            dir.join("!00_bw_canary_01.docx.locked"),
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &[3u8; IV_LEN], &plaintext)
                .expect("encrypt"),
        )
        .expect("write");
        fs::write(
            dir.join("zzz_bw_canary_03.pdf.enc"),
            encrypt_container(
                &FIPS_KEY_128,
                AesMode::Ctr,
                &[4u8; IV_LEN],
                b"%PDF-1.7 decoy",
            )
            .expect("encrypt"),
        )
        .expect("write");
        fs::write(dir.join("notes.txt"), b"not encrypted").expect("write");
        fs::write(
            dir.join("other.docx.locked"),
            encrypt_container(&FIPS_KEY_192, AesMode::Cbc, &[5u8; IV_LEN], &plaintext)
                .expect("encrypt"),
        )
        .expect("write");

        let keys = vec![
            candidate(0, &FIPS_KEY_256),
            candidate(1, &FIPS_KEY_192),
            candidate(2, &FIPS_KEY_128),
        ];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        assert_eq!(scan.files_scanned, 3, "only encrypted names are scanned");
        assert_eq!(scan.verified(), 3);
        assert_eq!(scan.unmatched(), 0);
        assert!(scan.is_recoverable());
        assert!(!scan.truncated);
        assert!(scan.warnings.is_empty());

        let first = scan
            .files
            .iter()
            .find(|file| file.path.ends_with("!00_bw_canary_01.docx.locked"))
            .expect("file");
        assert_eq!(first.status, RecoveryStatus::Verified);
        assert_eq!(first.method, RecoveryMethod::Container);
        assert_eq!(first.key_index, Some(0));
        assert_eq!(first.key_variant.as_deref(), Some("AES-256"));
        assert_eq!(first.mode.as_deref(), Some("CBC"));
        assert_eq!(first.suggested_name, "!00_bw_canary_01.docx");
        assert_eq!(first.plaintext_magic.as_deref(), Some("zip"));
        assert_eq!(first.plaintext_sha256, sha256_hex(&plaintext));
        assert!(first.entropy_before > first.entropy_after);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_reports_containers_no_key_can_open() {
        let dir = temp_dir("unmatched");
        let other_key = [0x77u8; 32];
        fs::write(
            dir.join("photo.jpg.locked"),
            encrypt_container(
                &other_key,
                AesMode::Cbc,
                &[1u8; IV_LEN],
                b"\xFF\xD8\xFFjunk",
            )
            .expect("encrypt"),
        )
        .expect("write");

        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.unmatched(), 1);
        assert!(!scan.is_recoverable());
        let file = &scan.files[0];
        assert_eq!(file.status, RecoveryStatus::Unmatched);
        assert_eq!(file.method, RecoveryMethod::None);
        assert!(file
            .note
            .as_deref()
            .unwrap_or_default()
            .starts_with("BWLK container, but no candidate key decrypts it"));

        let empty = scan_directory(&dir, &[], &ScanOptions::default()).expect("scan");
        assert_eq!(
            empty.files[0].note.as_deref(),
            Some("BWLK container, but no candidate keys were supplied")
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_marks_a_raw_cbc_file_probable_by_signature() {
        let dir = temp_dir("raw");
        let plaintext = decoy_docx();
        let iv = [9u8; IV_LEN];
        let cipher = apply_mode(
            &FIPS_KEY_256,
            AesMode::Cbc,
            &iv,
            &pkcs7_pad(&plaintext),
            false,
        )
        .expect("encrypt");
        let mut file = iv.to_vec();
        file.extend_from_slice(&cipher);
        fs::write(dir.join("raw.docx.locked"), &file).expect("write");

        let scan = scan_directory(
            &dir,
            &[candidate(0, &FIPS_KEY_256)],
            &ScanOptions::default(),
        )
        .expect("scan");
        assert_eq!(scan.probable(), 1);
        assert_eq!(scan.verified(), 0);
        let file = &scan.files[0];
        assert_eq!(file.status, RecoveryStatus::Probable);
        assert_eq!(file.method, RecoveryMethod::RawCbc);
        assert_eq!(file.plaintext_magic.as_deref(), Some("zip"));
        assert_eq!(file.plaintext_sha256, sha256_hex(&plaintext));
        assert!(file.note.as_deref().unwrap_or_default().contains("guessed"));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_dry_run_scan_never_touches_the_disk() {
        let dir = temp_dir("dryrun");
        let path = dir.join("a.docx.locked");
        fs::write(
            &path,
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &[2u8; IV_LEN], &decoy_docx())
                .expect("encrypt"),
        )
        .expect("write");

        let before = fs::read(&path).expect("read");
        let entries_before = fs::read_dir(&dir).expect("read_dir").count();
        let scan = scan_directory(
            &dir,
            &[candidate(0, &FIPS_KEY_256)],
            &ScanOptions::default(),
        )
        .expect("scan");
        assert_eq!(scan.verified(), 1);

        assert_eq!(fs::read(&path).expect("read"), before);
        assert_eq!(
            fs::read_dir(&dir).expect("read_dir").count(),
            entries_before,
            "scan must not create files"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_writes_a_verified_file_and_keeps_the_encrypted_original() {
        let dir = temp_dir("apply");
        let plaintext = decoy_docx();
        let encrypted = dir.join("!00_bw_canary_01.docx.locked");
        fs::write(
            &encrypted,
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &[6u8; IV_LEN], &plaintext)
                .expect("encrypt"),
        )
        .expect("write");
        // The original name is already taken by the locker's garbage overwrite.
        fs::write(dir.join("!00_bw_canary_01.docx"), b"garbage").expect("write");

        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let report = apply_scan(&scan, &keys, &ApplyOptions::default());

        assert_eq!(report.recovered.len(), 1);
        assert!(report.failed.is_empty());
        let applied = &report.recovered[0];
        assert_eq!(
            applied.output_path,
            dir.join("!00_bw_canary_01.docx.recovered")
        );
        assert_eq!(applied.sha256, sha256_hex(&plaintext));
        assert_eq!(fs::read(&applied.output_path).expect("read"), plaintext);
        assert!(encrypted.is_file(), "the encrypted original must survive");
        assert_eq!(
            fs::read(dir.join("!00_bw_canary_01.docx")).expect("read"),
            b"garbage",
            "an unrelated existing file is never overwritten"
        );
        assert!(applied.backup_path.is_none());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_refuses_probable_matches_without_consent() {
        let dir = temp_dir("probable");
        let plaintext = decoy_docx();
        let iv = [7u8; IV_LEN];
        let cipher = apply_mode(
            &FIPS_KEY_256,
            AesMode::Cbc,
            &iv,
            &pkcs7_pad(&plaintext),
            false,
        )
        .expect("encrypt");
        let mut file = iv.to_vec();
        file.extend_from_slice(&cipher);
        fs::write(dir.join("raw.docx.locked"), file).expect("write");

        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.probable(), 1);

        let refused = apply_scan(&scan, &keys, &ApplyOptions::default());
        assert!(refused.recovered.is_empty());
        assert_eq!(refused.skipped.len(), 1);
        assert!(refused.skipped[0].reason.contains("--accept-probable"));
        assert!(!dir.join("raw.docx").exists());

        let accepted = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                accept_probable: true,
                ..ApplyOptions::default()
            },
        );
        assert_eq!(accepted.recovered.len(), 1);
        assert_eq!(
            fs::read(dir.join("raw.docx")).expect("read"),
            plaintext,
            "raw CBC recovery strips the IV block and the padding"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_can_write_into_an_output_directory_and_move_the_original() {
        let dir = temp_dir("output");
        let nested = dir.join("incident").join("protected");
        fs::create_dir_all(&nested).expect("mkdir");
        let plaintext = decoy_docx();
        fs::write(
            nested.join("doc.pdf.locked"),
            encrypt_container(
                &FIPS_KEY_256,
                AesMode::Ctr,
                &[8u8; IV_LEN],
                b"%PDF-1.4 hello",
            )
            .expect("encrypt"),
        )
        .expect("write");
        // A second file with the same suggested name in the same folder exercises the
        // collision path.
        fs::write(
            nested.join("doc.pdf.enc"),
            encrypt_container(
                &FIPS_KEY_256,
                AesMode::Ctr,
                &[9u8; IV_LEN],
                b"%PDF-1.4 second",
            )
            .expect("encrypt"),
        )
        .expect("write");
        let _ = plaintext;

        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan =
            scan_directory(&dir.join("incident"), &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.verified(), 2);

        let out = dir.join("recovered");
        let backup = dir.join("encrypted-backup");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                accept_probable: false,
                backup_dir: Some(backup.clone()),
                overwrite: false,
            },
        );

        assert_eq!(report.recovered.len(), 2);
        assert!(report.failed.is_empty());
        // Separators are normalised: on Windows `strip_prefix` yields `protected\doc.pdf`
        // while the assertion compares the portable form (KH-030).
        let names: Vec<String> = report
            .recovered
            .iter()
            .map(|file| {
                file.output_path
                    .strip_prefix(&out)
                    .expect("under output dir")
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert!(
            names.contains(&"protected/doc.pdf".to_string()),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name.contains("doc.pdf.recovered")),
            "collision resolved with a suffix: {names:?}"
        );
        assert!(out.join("protected/doc.pdf").is_file());
        assert!(backup.join("protected/doc.pdf.locked").is_file());
        assert!(backup.join("protected/doc.pdf.enc").is_file());
        assert!(!nested.join("doc.pdf.locked").exists(), "original moved");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn suggested_names_strip_every_known_suffix() {
        assert_eq!(
            suggested_name(Path::new(r"C:\x\!00_bw_canary_01.docx.locked")),
            "!00_bw_canary_01.docx"
        );
        assert_eq!(
            suggested_name(Path::new("/tmp/a.pdf.ENC")),
            "a.pdf",
            "suffix matching is case-insensitive"
        );
        assert_eq!(suggested_name(Path::new("/tmp/a.bwenc")), "a");
        assert_eq!(
            suggested_name(Path::new("/tmp/plain.txt")),
            "plain.txt.recovered"
        );
        assert!(is_encrypted_name(Path::new("/tmp/a.docx.locked")));
        assert!(!is_encrypted_name(Path::new("/tmp/.locked")));
        assert!(!is_encrypted_name(Path::new("/tmp/a.docx")));
    }

    #[test]
    fn scan_bounds_are_reported_instead_of_silently_ignored() {
        let dir = temp_dir("bounds");
        fs::write(
            dir.join("big.docx.locked"),
            encrypt_container(&FIPS_KEY_256, AesMode::Ctr, &[0u8; IV_LEN], &decoy_docx())
                .expect("encrypt"),
        )
        .expect("write");

        let scan = scan_directory(
            &dir,
            &[],
            &ScanOptions {
                max_file_bytes: 8,
                ..ScanOptions::default()
            },
        )
        .expect("scan");
        assert_eq!(
            scan.files_scanned, 1,
            "the oversized file is listed with the reason instead of vanishing"
        );
        assert_eq!(scan.files.len(), 1);
        assert!(scan.files[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("scan limit")));
        assert!(scan
            .warnings
            .iter()
            .any(|warning| warning.contains("limit")));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scanning_a_missing_directory_is_an_error() {
        let err = scan_directory(
            Path::new("/definitely/not/here/blackwall"),
            &[],
            &ScanOptions::default(),
        )
        .expect_err("must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 1: damaged artifacts and real-world file trouble
    // -----------------------------------------------------------------------------------

    fn candidates_document(hex: &str) -> String {
        format!(
            r#"{{"schema_version":1,"candidate_count":1,"candidates":[{{"offset":1024,"variant":"AES-256","key_hex":"{hex}"}}]}}"#
        )
    }

    #[test]
    fn an_empty_key_candidates_file_is_a_warning_not_a_crash() {
        let dir = temp_dir("keys-empty");
        fs::write(dir.join("key_candidates.json"), b"").expect("write");

        let loaded = load_candidates(&dir).expect("empty file is not an I/O error");
        assert!(loaded.path.is_some(), "the file was there");
        assert!(loaded.candidates.is_empty());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("empty")),
            "{:?}",
            loaded.warnings
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_keys() {
        let dir = temp_dir("keys-bom");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(candidates_document(&hex_encode(&FIPS_KEY_256)).as_bytes());
        fs::write(dir.join("key_candidates.json"), bytes).expect("write");

        let loaded = load_candidates(&dir).expect("read");
        assert_eq!(loaded.candidates.len(), 1);
        assert_eq!(loaded.candidates[0].variant, AesVariant::Aes256);
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("BOM")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn utf16_key_candidates_from_powershell_are_read() {
        let dir = temp_dir("keys-utf16");
        let document = candidates_document(&hex_encode(&FIPS_KEY_256));
        let mut bytes = vec![0xFF, 0xFE];
        for unit in document.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(dir.join("key_candidates.json"), bytes).expect("write");

        let loaded = load_candidates(&dir).expect("read");
        assert_eq!(loaded.candidates.len(), 1, "{:?}", loaded.warnings);
        assert!(loaded.warnings.iter().any(|w| w.contains("UTF-16LE")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_truncated_key_candidates_file_still_yields_its_key() {
        let dir = temp_dir("keys-truncated");
        let document = candidates_document(&hex_encode(&FIPS_KEY_256));
        // Cut the document off in the middle of the second candidate.
        let cut = document.len() - 3;
        fs::write(dir.join("key_candidates.json"), &document.as_bytes()[..cut]).expect("write");

        let loaded = load_candidates(&dir).expect("read");
        assert_eq!(loaded.candidates.len(), 1, "{:?}", loaded.warnings);
        assert_eq!(loaded.candidates[0].hex, hex_encode(&FIPS_KEY_256));
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("salvaged")));
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("invalid JSON")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_newer_schema_or_a_missing_array_is_reported_and_survived() {
        let dir = temp_dir("keys-shapes");
        fs::write(
            dir.join("key_candidates.json"),
            format!(
                r#"{{"schema_version":7,"candidates":[{{"key_hex":"{}"}}]}}"#,
                hex_encode(&FIPS_KEY_256)
            ),
        )
        .expect("write");
        let loaded = load_candidates(&dir).expect("read");
        assert_eq!(loaded.candidates.len(), 1, "a newer file is read anyway");
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("newer than")));

        fs::write(
            dir.join("key_candidates.json"),
            r#"{"schema_version":1,"candidates":"oops"}"#,
        )
        .expect("write");
        let loaded = load_candidates(&dir).expect("read");
        assert!(loaded.candidates.is_empty());
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("not an array")));

        fs::write(dir.join("key_candidates.json"), r#"{"schema_version":1}"#).expect("write");
        let loaded = load_candidates(&dir).expect("read");
        assert!(loaded.candidates.is_empty());
        assert!(loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("no 'candidates'")));
        fs::remove_dir_all(&dir).ok();
    }

    /// One verified container in `dir`.
    fn write_container(dir: &Path, name: &str, plaintext: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(
            &path,
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &[9u8; IV_LEN], plaintext)
                .expect("encrypt"),
        )
        .expect("write");
        path
    }

    #[test]
    fn one_unreadable_file_does_not_stop_the_rest_of_the_batch() {
        let dir = temp_dir("partial");
        let blocked = write_container(&dir, "blocked.docx.locked", &decoy_docx());
        let _ok = write_container(&dir, "fine.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let mut scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.verified(), 2);

        // Stand in for the file another program holds open: the scan saw it, the apply pass
        // cannot read it.
        for file in &mut scan.files {
            if file.path == blocked {
                file.error = Some("the file is open in another program".to_string());
            }
        }

        let out = dir.join("out");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                ..ApplyOptions::default()
            },
        );
        assert_eq!(report.recovered.len(), 1, "the readable file was written");
        assert_eq!(report.failed.len(), 1, "the locked file is reported");
        assert!(report.failed[0].1.contains("open in another program"));
        assert!(out.join("fine.docx").is_file());
        assert!(!out.join("blocked.docx").exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn korean_names_spaces_and_brackets_survive_the_apply_pass() {
        let dir = temp_dir("korean");
        let name = "[신고서] 2026년 예산(안) #1.xlsx.locked";
        write_container(&dir, name, &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.verified(), 1);
        assert_eq!(
            scan.files[0].suggested_name,
            "[신고서] 2026년 예산(안) #1.xlsx"
        );

        let out = dir.join("복구 된 파일");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                ..ApplyOptions::default()
            },
        );
        assert_eq!(report.recovered.len(), 1, "{:?}", report.failed);
        let written = out.join("[신고서] 2026년 예산(안) #1.xlsx");
        assert!(written.is_file(), "{}", written.display());
        assert_eq!(fs::read(&written).expect("read"), decoy_docx());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_existing_identical_file_is_reported_instead_of_duplicated() {
        let dir = temp_dir("identical");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let out = dir.join("out");
        let options = ApplyOptions {
            output_dir: Some(out.clone()),
            ..ApplyOptions::default()
        };

        let first = apply_scan(&scan, &keys, &options);
        assert_eq!(first.recovered.len(), 1);
        let second = apply_scan(&scan, &keys, &options);
        assert!(second.recovered.is_empty(), "nothing was overwritten");
        assert!(second
            .skipped
            .iter()
            .any(|skip| skip.reason.contains("already recovered")));
        assert!(!out.join("a.docx.recovered").exists(), "no clutter");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_different_file_with_the_same_name_is_never_overwritten() {
        let dir = temp_dir("collision");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let out = dir.join("out");
        fs::create_dir_all(&out).expect("out");
        fs::write(out.join("a.docx"), b"the user's own newer draft").expect("write");

        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                ..ApplyOptions::default()
            },
        );
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(
            fs::read(out.join("a.docx")).expect("read"),
            b"the user's own newer draft",
            "the existing file is untouched"
        );
        assert!(out.join("a.docx.recovered").is_file(), "a new name is used");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_output_parent_is_created_and_a_bad_one_is_reported() {
        let dir = temp_dir("parents");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        let deep = dir.join("nested").join("deeper").join("out");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(deep.clone()),
                ..ApplyOptions::default()
            },
        );
        assert_eq!(report.recovered.len(), 1, "{:?}", report.failed);
        assert!(deep.join("a.docx").is_file());

        // A file where a directory must be: per-file failure, no panic.
        let blocked = dir.join("not-a-dir");
        fs::write(&blocked, b"x").expect("write");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(blocked.join("out")),
                ..ApplyOptions::default()
            },
        );
        assert!(report.recovered.is_empty());
        assert_eq!(report.failed.len(), 1);
        fs::remove_dir_all(&dir).ok();
    }
}
