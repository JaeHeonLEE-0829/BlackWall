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
use crate::links;
use crate::robust;
use crate::space;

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

    // Hardening wave 22: the file is written by this product with at most 32 candidates
    // (`artifacts::MAX_KEY_CANDIDATES`), and every candidate is tried against every scanned
    // file — 4,096 files by default. A `key_candidates.json` carrying sixty thousand keys (a
    // 4 MiB file, still inside the read ceiling) would turn the recovery wizard, which a user
    // opens *during an incident*, into a progress bar that never moves. Eight times what the
    // service writes is generous for a hand-edited file and keeps the work bounded; the count
    // that was dropped is said out loud, never silently.
    if entries.len() > MAX_LOADED_CANDIDATES {
        loaded.warnings.push(format!(
            "{}: {} candidates is more than this wizard will try ({}), so the first {} were kept \
             — a file this product wrote holds at most {}",
            file_name(&path),
            entries.len(),
            MAX_LOADED_CANDIDATES,
            MAX_LOADED_CANDIDATES,
            KEY_CANDIDATES_WRITTEN_MAX
        ));
    }

    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    for (position, entry) in entries.iter().take(MAX_LOADED_CANDIDATES).enumerate() {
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

/// Most candidates one `key_candidates.json` may contribute to a recovery run.
///
/// Every candidate is tried against every scanned file, so this number is the length of the
/// wizard's worst case (see [`crate::recover::load_candidates`]).
pub const MAX_LOADED_CANDIDATES: usize = 256;

/// Most candidates the service writes into one incident (`artifacts::MAX_KEY_CANDIDATES`).
///
/// Repeated rather than imported because this crate is the reading half and must not depend on
/// the service; a test in the service asserts the two numbers agree.
pub const KEY_CANDIDATES_WRITTEN_MAX: usize = 32;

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
    /// `true` when a previous run already wrote this plaintext and its digest still matches
    /// the resume checkpoint. The row is kept (the user should see that the file is done)
    /// but it is not written again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub already_recovered: bool,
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
    /// Links (symbolic links, junctions, mount points) that were skipped instead of
    /// followed.
    ///
    /// A number, not only a warning, because "the scan looked at the folder" and "the scan
    /// did not walk out of the folder" are different claims: a recovery pass that quietly
    /// followed a junction into `D:\` would report every file it found there as a candidate
    /// to rewrite. Zero here means every directory in the result is really inside the scan
    /// root (hardening wave 7).
    #[serde(default)]
    pub skipped_links: usize,
    /// Problems met while walking (unreadable directories, skipped files).
    pub warnings: Vec<String>,
}

impl RecoveryScan {
    /// Files the previous run had already recovered (proved by digest, not remembered).
    pub fn already_recovered(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.already_recovered)
            .count()
    }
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

/// `skip_serializing_if` helper: a `false` flag is left out of the document.
fn is_false(value: &bool) -> bool {
    !*value
}

/// Comparison key for a path: lower case, `/` separators, no verbatim (`\\?\`) prefix.
///
/// The same file reaches this module as `C:\Users\…` from `incident.json`, as
/// `\\?\C:\Users\…` after a `canonicalize()`, and with `/` after a JSON round trip
/// (KH-030). A resume checkpoint has to recognise all three as one file, or it would either
/// redo finished work or — worse — skip a *different* file that happens to sort next.
///
/// The implementation lives in [`links::path_key`] because the retention pass needs the same
/// answer for the incident folder it must never delete while the service writes into it.
pub fn normalise_path(path: &Path) -> String {
    links::path_key(path)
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

/// Walks `root` (depth-limited, **no link following**) and yields regular files whose name
/// looks encrypted.
///
/// Two link shapes are refused, and both are counted in `skipped_links`:
///
/// * a symbolic link (`entry.file_type().is_symlink()`) — on Windows this also covers a
///   junction (`mklink /J`) and a volume mount point, which `std` reports as links, and
/// * a reparse point that `std` does *not* call a link (cloud placeholder, deduplicated file,
///   appexeclink) — read from `symlink_metadata`, never from `metadata()`.
///
/// The question is always asked of the entry itself. `fs::metadata()` follows the link and
/// answers about the target, so a walker built on it descends into `loop -> .` forever — the
/// reason the count exists as well as the skip (hardening wave 7).
fn walk_encrypted(
    root: &Path,
    depth: usize,
    options: &ScanOptions,
    out: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
    skipped_links: &mut usize,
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
            *skipped_links += 1;
            warnings.push(links::not_followed_warning(
                &path,
                links::LinkKind::Symbolic,
            ));
            continue;
        }
        if file_type.is_dir() {
            // Asked of the entry itself, without following it: a junction answers "a
            // directory" to `file_type()` and would otherwise be descended into.
            match links::link_at(&path) {
                Ok(Some(kind)) => {
                    *skipped_links += 1;
                    warnings.push(links::not_followed_warning(&path, kind));
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    // Vanished between the listing and the stat: report and carry on; the
                    // same entry will not be a candidate any more either.
                    warnings.push(format!("{}: {err}", path.display()));
                    continue;
                }
            }
            truncated |= walk_encrypted(&path, depth + 1, options, out, warnings, skipped_links);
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
    scan_directory_resumable(directory, keys, options, None)
}

/// [`scan_directory`], but a file the checkpoint proves finished is not read or decrypted
/// again.
///
/// This is the part of a resumed batch that saves the most: a large folder of encrypted
/// documents costs one AES pass per candidate key per file, and a batch that was interrupted
/// at file 900 of 1 000 must not pay for those 900 again.
pub fn scan_directory_resumable(
    directory: &Path,
    keys: &[KeyCandidate],
    options: &ScanOptions,
    checkpoint: Option<&RecoveryCheckpoint>,
) -> io::Result<RecoveryScan> {
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: not a directory", directory.display()),
        ));
    }

    let mut paths = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_links = 0usize;
    let truncated = walk_encrypted(
        directory,
        0,
        options,
        &mut paths,
        &mut warnings,
        &mut skipped_links,
    );

    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        // A proven-finished file skips the read, the decryption and every candidate key.
        if let Some(entry) = checkpoint.and_then(|checkpoint| checkpoint.proof(&path)) {
            files.push(resumed_row(&path, entry));
            continue;
        }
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
        skipped_links,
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
        already_recovered: false,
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
        already_recovered: false,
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
// Resume checkpoint
// ---------------------------------------------------------------------------------------

/// Name of the resume checkpoint written beside the recovered files.
pub const CHECKPOINT_FILE: &str = "recover_checkpoint.json";
/// Schema version of the checkpoint document.
pub const CHECKPOINT_SCHEMA_VERSION: u32 = 1;
/// Upper bound on the entries one checkpoint keeps (`hardening wave 12`).
///
/// The checkpoint is rewritten while a batch runs, so its size is not a detail: it decides
/// how much disk one batch occupies and how much work every rewrite costs. A document folder
/// with 300 000 encrypted files would otherwise produce a checkpoint of tens of megabytes —
/// past the 4 MiB the recovery wizard is willing to read, and rewritten (with `sync_all`) after
/// every single file, which turns a linear batch into a quadratic one.
///
/// Keeping the newest entries is safe by construction: an entry is only ever an optimisation,
/// and every entry is re-proved against the disk before it is trusted (see
/// [`RecoveryCheckpoint::proof`]). Trimming therefore costs *time* — a file whose entry was
/// dropped is simply decrypted again — and never data. 10 000 entries of about 300 bytes keep
/// the document near 3 MB, inside the wizard's read limit.
pub const CHECKPOINT_MAX_ENTRIES: usize = 10_000;
/// How many finished files may be recorded between two checkpoint writes.
///
/// Same reasoning as [`CHECKPOINT_MAX_ENTRIES`]: one `tmp` → `rename` + `sync_all` per file is
/// an fsync per file, which at 5 ms is a minute of pure checkpoint I/O for a 12 000-file batch.
/// Batching the writes loses at most this many entries if the process is killed dead (not
/// stopped: [`ProgressControl::Stop`] forces a write before the batch ends), and a lost entry
/// is re-proved by redoing the file.
pub const CHECKPOINT_SAVE_EVERY_FILES: usize = 32;
/// Longest a run may go without refreshing the checkpoint, in milliseconds.
///
/// This is the wizard's progress bar, not safety: it polls this file while the child runs, so
/// the interval is what the visible "진행 12/40" can lag by.
pub const CHECKPOINT_SAVE_INTERVAL_MS: u64 = 1_000;

/// One file a previous run finished.
///
/// The entry is not a promise: [`RecoveryCheckpoint::proof`] re-checks the encrypted file's
/// size and modification time **and** re-hashes the recovered plaintext before the file is
/// skipped. A checkpoint is therefore an optimisation, never an authority — a stale, edited
/// or half-written one can only cost time, not data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    /// Encrypted file, as it was reported (Windows separators included).
    pub encrypted_path: String,
    /// Size of the encrypted file when it was recovered.
    pub encrypted_bytes: u64,
    /// Modification time of the encrypted file, in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_modified_ms: Option<u64>,
    /// Where the plaintext was written.
    pub output_path: String,
    /// SHA-256 of the plaintext (and therefore of the written file).
    pub plaintext_sha256: String,
    /// Size of the plaintext.
    #[serde(default)]
    pub plaintext_bytes: u64,
    /// Confidence of the match (`verified` / `probable`).
    #[serde(default)]
    pub status: String,
    /// Candidate key that opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_index: Option<usize>,
    /// Where the encrypted original was moved, when a backup directory was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    /// When the row was written (Unix epoch milliseconds).
    #[serde(default)]
    pub completed_at_ms: u64,
}

/// The resume checkpoint of one `--recover` batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCheckpoint {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Directory that was scanned.
    pub scan_dir: String,
    /// Digest of the keys and options the batch ran with.
    ///
    /// A different candidate key can recover a file differently, and a changed output folder
    /// moves every target — so a checkpoint from different inputs must not be trusted.
    pub fingerprint: String,
    /// `true` once a batch ran to the end (a `false` means it was interrupted).
    #[serde(default)]
    pub complete: bool,
    /// Files the batch was asked to handle.
    #[serde(default)]
    pub files_total: usize,
    /// When the checkpoint was last written (Unix epoch milliseconds).
    #[serde(default)]
    pub updated_at_ms: u64,
    /// Finished files.
    #[serde(default)]
    pub entries: Vec<CheckpointEntry>,
}

impl RecoveryCheckpoint {
    /// `<dir>/recover_checkpoint.json`.
    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join(CHECKPOINT_FILE)
    }

    /// A fresh checkpoint for one batch.
    pub fn new(scan_dir: &Path, fingerprint: String, files_total: usize, now_ms: u64) -> Self {
        Self {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            scan_dir: scan_dir.display().to_string(),
            fingerprint,
            complete: false,
            files_total,
            updated_at_ms: now_ms,
            entries: Vec::new(),
        }
    }

    /// Digest of everything that decides *what* a batch writes.
    pub fn fingerprint(keys: &[KeyCandidate], options: &ApplyOptions, scan_dir: &Path) -> String {
        let mut schedules: Vec<String> = keys.iter().map(|key| key.hex.to_lowercase()).collect();
        schedules.sort();
        let mut hasher = Sha256::new();
        hasher.update(scan_dir.as_os_str().to_string_lossy().as_bytes());
        for schedule in schedules {
            hasher.update(b"\0");
            hasher.update(schedule.as_bytes());
        }
        hasher.update([
            u8::from(options.accept_probable),
            u8::from(options.overwrite),
            u8::from(options.output_dir.is_some()),
            u8::from(options.backup_dir.is_some()),
        ]);
        if let Some(output) = &options.output_dir {
            hasher.update(normalise_path(output).as_bytes());
        }
        if let Some(backup) = &options.backup_dir {
            hasher.update(normalise_path(backup).as_bytes());
        }
        hex_encode(&hasher.finalize())
    }

    /// Loads a checkpoint file, never failing: a damaged or future one is reported and
    /// ignored (the batch then simply starts over).
    pub fn load(path: &Path) -> (Option<Self>, Vec<String>) {
        let mut warnings = Vec::new();
        let text = match robust::read_artifact_text(path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return (None, warnings),
            Err(err) => {
                warnings.push(format!(
                    "{}: {}",
                    path.display(),
                    robust::describe_io_error(&err)
                ));
                return (None, warnings);
            }
        };
        warnings.extend(text.notes.iter().cloned());
        let value = match robust::parse_json(&text.text) {
            Ok(value) => value,
            Err(problem) => {
                warnings.push(format!(
                    "the resume checkpoint {} could not be parsed ({}), so the batch starts over",
                    path.display(),
                    problem.message
                ));
                return (None, warnings);
            }
        };
        match serde_json::from_value::<Self>(value) {
            Ok(checkpoint) if checkpoint.schema_version <= CHECKPOINT_SCHEMA_VERSION => {
                (Some(checkpoint), warnings)
            }
            Ok(checkpoint) => {
                warnings.push(format!(
                    "the resume checkpoint {} has schema {} (newer than {}), so the batch starts over",
                    path.display(),
                    checkpoint.schema_version,
                    CHECKPOINT_SCHEMA_VERSION
                ));
                (None, warnings)
            }
            Err(err) => {
                warnings.push(format!(
                    "the resume checkpoint {} is not a checkpoint document ({err}), so the batch starts over",
                    path.display()
                ));
                (None, warnings)
            }
        }
    }

    /// Writes the checkpoint atomically (`tmp` → rename), so a power cut leaves the previous
    /// version in place rather than a truncated one.
    ///
    /// Hardening wave 17: the temporary carries this writer's process id
    /// ([`blackwall_core::atomic::replace_durable`]). The service writes the checkpoint after
    /// every recovered file while `--recover` / `--resume` in another process may write the
    /// same file, and the shared `<file>.json.tmp` let one writer's rename install the other's
    /// half-written body — a resume checkpoint that no longer parses means the batch starts
    /// over, which is the cost this file exists to avoid.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|err| io::Error::other(format!("checkpoint: {err}")))?;
        crate::atomic::replace_durable(&robust::long_path(path), text.as_bytes())
    }

    /// Adds or replaces the entry for one encrypted file.
    ///
    /// When the document is full, the oldest entries are dropped first (see
    /// [`CHECKPOINT_MAX_ENTRIES`]). "Oldest" is `completed_at_ms`, not position, because a
    /// resumed batch appends to a document that was written by an earlier run.
    pub fn record(&mut self, entry: CheckpointEntry) {
        let key = normalise_path(Path::new(&entry.encrypted_path));
        match self
            .entries
            .iter_mut()
            .find(|existing| normalise_path(Path::new(&existing.encrypted_path)) == key)
        {
            Some(existing) => *existing = entry,
            None => self.entries.push(entry),
        }
        if self.entries.len() > CHECKPOINT_MAX_ENTRIES {
            // Partial selection is not worth a dependency: sort once when the cap is crossed,
            // then keep the front. The sort is O(n log n) on 10 000 items and happens once per
            // finished file *after* the cap, which is nothing next to decrypting one file.
            // A checkpoint written by an older binary may be over the cap by more than one;
            // truncation handles that case the same way.
            self.entries
                .sort_by_key(|entry| std::cmp::Reverse(entry.completed_at_ms));
            self.entries.truncate(CHECKPOINT_MAX_ENTRIES);
        }
    }

    /// Number of finished files recorded.
    pub fn done_count(&self) -> usize {
        self.entries.len()
    }

    /// Proof that `encrypted` was already recovered by the run that wrote this checkpoint.
    ///
    /// All three facts must hold, and they are re-read from the disk every time:
    /// the encrypted file is the same size and modification time as when it was recovered,
    /// and the plaintext the entry names exists and still hashes to the recorded digest.
    /// Anything else means "do the work again".
    pub fn proof(&self, encrypted: &Path) -> Option<&CheckpointEntry> {
        let key = normalise_path(encrypted);
        let entry = self
            .entries
            .iter()
            .find(|entry| normalise_path(Path::new(&entry.encrypted_path)) == key)?;
        let metadata = fs::metadata(robust::long_path(encrypted)).ok()?;
        if metadata.len() != entry.encrypted_bytes {
            return None;
        }
        if let (Some(recorded), Some(current)) =
            (entry.encrypted_modified_ms, modified_ms(&metadata))
        {
            if recorded != current {
                return None;
            }
        }
        let output = fs::read(robust::long_path(Path::new(&entry.output_path))).ok()?;
        if sha256_hex(&output) != entry.plaintext_sha256 {
            return None;
        }
        Some(entry)
    }
}

/// Modification time of a file in Unix epoch milliseconds.
fn modified_ms(metadata: &fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis() as u64)
}

/// Current wall-clock milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// The row a resumed file gets: verified by the checkpoint's proof, not re-decrypted.
fn resumed_row(path: &Path, entry: &CheckpointEntry) -> FileRecovery {
    FileRecovery {
        path: path.to_path_buf(),
        encrypted_bytes: entry.encrypted_bytes,
        status: if entry.status.eq_ignore_ascii_case("probable") {
            RecoveryStatus::Probable
        } else {
            RecoveryStatus::Verified
        },
        method: RecoveryMethod::Container,
        key_index: entry.key_index,
        key_variant: None,
        mode: None,
        plaintext_bytes: entry.plaintext_bytes,
        plaintext_sha256: entry.plaintext_sha256.clone(),
        plaintext_magic: None,
        entropy_before: 0.0,
        entropy_after: 0.0,
        suggested_name: suggested_name(path),
        note: Some(format!(
            "already recovered by a previous run: {} still matches this file's digest",
            entry.output_path
        )),
        error: None,
        already_recovered: true,
    }
}

// ---------------------------------------------------------------------------------------
// Applying a scan
// ---------------------------------------------------------------------------------------

/// What to do when the plaintext's own name is already taken.
///
/// The three answers a user can actually want, and the reason each exists:
///
/// * [`ConflictPolicy::Skip`] — "my file is already there, do not touch this folder". The
///   batch reports the file as skipped and writes nothing, which is what someone does when
///   they have already restored from a cloud copy and only want the rest.
/// * [`ConflictPolicy::Rename`] (the default) — write the plaintext under a new, obviously
///   named neighbour (`report (recovered 1).docx`). Nothing is ever replaced: a wrong guess
///   about who owns a name cannot cost the user a file.
/// * [`ConflictPolicy::Overwrite`] — replace what is there. Explicit only (`--overwrite` or
///   `--on-conflict overwrite`), because it is the one answer that can destroy data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Leave the existing file alone and report the file as skipped.
    Skip,
    /// Write to `stem (recovered N).ext` (default).
    #[default]
    Rename,
    /// Replace the existing file.
    Overwrite,
}

impl ConflictPolicy {
    /// The flag value (`skip`, `rename`, `overwrite`).
    pub const fn name(self) -> &'static str {
        match self {
            ConflictPolicy::Skip => "skip",
            ConflictPolicy::Rename => "rename",
            ConflictPolicy::Overwrite => "overwrite",
        }
    }

    /// Parses the `--on-conflict` value (case-insensitive, surrounding space ignored).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "skip" => Some(ConflictPolicy::Skip),
            "rename" => Some(ConflictPolicy::Rename),
            "overwrite" => Some(ConflictPolicy::Overwrite),
            _ => None,
        }
    }

    /// The policy name that is always accepted, for a message that lists the choices.
    pub const CHOICES: &'static str = "skip, rename, overwrite";
}

/// What happened to the name this run wrote to.
///
/// Reported per file and counted in the batch, because "recovered 12 files" means something
/// different when two of them replaced the user's own copies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConflictOutcome {
    /// The plaintext landed under its own name.
    #[default]
    None,
    /// The own name was taken and the plaintext went to `stem (recovered N).ext`.
    Renamed,
    /// An existing file was replaced (explicit `overwrite` only).
    Overwritten,
}

impl ConflictOutcome {
    /// Stable lower-case name for the JSON document and the logs.
    pub const fn name(self) -> &'static str {
        match self {
            ConflictOutcome::None => "none",
            ConflictOutcome::Renamed => "renamed",
            ConflictOutcome::Overwritten => "overwritten",
        }
    }

    /// `true` when the outcome is worth telling the user about.
    pub const fn is_notable(self) -> bool {
        !matches!(self, ConflictOutcome::None)
    }
}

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
    ///
    /// Kept as-is for every existing caller (and for the flags already in the tray and the
    /// smoke script); it is the same instruction as `on_conflict = Some(Overwrite)`.
    pub overwrite: bool,
    /// How to answer a target name that is already taken (`--on-conflict`).
    ///
    /// `None` derives the answer from [`Self::overwrite`]: `Overwrite` when it is set,
    /// [`ConflictPolicy::Rename`] otherwise. An `Option` and not a plain enum because
    /// "the caller said nothing" and "the caller chose rename" must stay distinguishable
    /// for the older flag to keep its exact meaning (hardening wave 11).
    pub on_conflict: Option<ConflictPolicy>,
    /// Write (and refresh) `recover_checkpoint.json` in this directory.
    ///
    /// The checkpoint is what makes an interrupted batch resumable: it is rewritten after
    /// every finished file, so a cancel, a crash or a killed process leaves a record of
    /// exactly which files are on disk and verified.
    pub checkpoint_dir: Option<PathBuf>,
    /// Trust a checkpoint in `checkpoint_dir`: skip the files it proves finished.
    pub resume: bool,
}

impl ApplyOptions {
    /// The conflict answer this batch really uses.
    pub fn conflict_policy(&self) -> ConflictPolicy {
        self.on_conflict.unwrap_or(if self.overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Rename
        })
    }
}

/// How a batch reports progress, and whether it should keep going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressControl {
    /// Process the next file.
    Continue,
    /// Stop after the file that has just been reported (a checkpoint is saved first).
    Stop,
}

/// Which part of the batch an event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPhase {
    /// The batch started (all counters zero except `total`).
    Started,
    /// One file was handled.
    File,
    /// The batch stopped because the caller asked it to.
    Stopped,
    /// The batch ran to the end.
    Finished,
}

impl ProgressPhase {
    /// Lower-case name used in the JSONL progress lines.
    pub const fn name(self) -> &'static str {
        match self {
            ProgressPhase::Started => "started",
            ProgressPhase::File => "file",
            ProgressPhase::Stopped => "stopped",
            ProgressPhase::Finished => "finished",
        }
    }
}

/// One progress report of a running batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEvent {
    /// Which part of the batch this is.
    pub phase: ProgressPhase,
    /// Files handled so far (written + already finished + failed + skipped).
    pub done: usize,
    /// Files written by this run.
    pub written: usize,
    /// Files a previous run had already finished.
    pub already_done: usize,
    /// Files that could not be read or written.
    pub failed: usize,
    /// Files deliberately left alone (unmatched, or probable without consent).
    pub skipped: usize,
    /// Files the batch was asked to handle.
    pub total: usize,
    /// The file just handled, when there is one.
    pub current: Option<String>,
}

impl ProgressEvent {
    /// The JSON object printed by `--progress-jsonl`.
    pub fn to_json(&self, now_ms: u64) -> String {
        serde_json::json!({
            "event": "progress",
            "phase": self.phase.name(),
            "done": self.done,
            "written": self.written,
            "already_done": self.already_done,
            "failed": self.failed,
            "skipped": self.skipped,
            "total": self.total,
            "current": self.current,
            "ts_ms": now_ms,
        })
        .to_string()
    }

    /// One human line (`3/12 … report.docx`).
    pub fn describe(&self) -> String {
        let mut line = format!("{} {}/{}", self.phase.name(), self.done, self.total);
        if let Some(current) = &self.current {
            line.push_str(&format!(" {current}"));
        }
        if self.failed > 0 {
            line.push_str(&format!(" failed={}", self.failed));
        }
        if self.already_done > 0 {
            line.push_str(&format!(" resumed={}", self.already_done));
        }
        line
    }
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
    /// What happened to the target name (own name, renamed neighbour, or replaced file).
    pub conflict: ConflictOutcome,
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
    /// The free-space plan this batch was measured against, when a probe was supplied.
    ///
    /// Present even when the verdict was [`space::SpaceVerdict::Fits`]: the report then says
    /// what the batch needed and what the volume had, which is what the wizard shows next to
    /// the progress bar (hardening wave 10).
    pub space: Option<space::SpaceForecast>,
    /// `true` when the batch refused to start (or stopped) because the volume is too full.
    ///
    /// Separate from [`Self::stopped`] on purpose: `stopped` means "the user asked", this
    /// means "the disk said no", and the two deserve different exit codes and different
    /// sentences in the UI.
    pub space_blocked: bool,
    /// Files skipped by design (unmatched, or probable without consent).
    pub skipped: Vec<SkippedFile>,
    /// Files that failed while writing.
    pub failed: Vec<(PathBuf, String)>,
    /// Things that happened during the apply that the user should know (an attribute was
    /// cleared, a rename was retried), in the order they happened.
    pub notes: Vec<String>,
    /// Encrypted files a previous run had already recovered (proof-checked, not re-read).
    pub already_done: Vec<PathBuf>,
    /// Files left alone because their own name was taken and the conflict policy says not to
    /// touch it (`--on-conflict skip`, or a link where `overwrite` was refused).
    ///
    /// A subset of [`Self::skipped`], counted separately because it answers a different
    /// question: not "could this file be recovered" but "was there nowhere safe to put it".
    pub conflict_skipped: usize,
    /// `true` when the batch stopped because the caller asked it to.
    pub stopped: bool,
    /// Checkpoint file this run wrote, when it wrote one.
    pub checkpoint_path: Option<PathBuf>,
    /// Problems with the checkpoint (it could not be read, written, or belonged to other
    /// inputs). A checkpoint problem never fails a recovery.
    pub checkpoint_warnings: Vec<String>,
}

impl ApplyReport {
    /// `true` when at least one file was written.
    pub fn wrote_anything(&self) -> bool {
        !self.recovered.is_empty()
    }

    /// Files whose plaintext needed no work: proved by the checkpoint, or found on disk
    /// identical to what this run would write.
    ///
    /// The second kind is *not* in [`Self::already_done`] because no checkpoint entry proves
    /// it — but for the user's question ("is my file there?") the two are the same, and the
    /// exit code must say so.
    pub fn already_present(&self) -> usize {
        self.already_done.len()
            + self
                .skipped
                .iter()
                .filter(|skip| skip.reason.starts_with("already recovered:"))
                .count()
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
    // A write that fails (a full volume is the case this exists for) must not leave the
    // temporary behind: the user would see a `.bwrecover-…tmp` next to their document with
    // half the plaintext in it, and would have no way to tell it from a recovered file.
    let written = {
        let mut file = fs::File::create(robust::long_path(&temporary))?;
        file.write_all(bytes).and_then(|()| file.sync_all())
    };
    if let Err(err) = written {
        let _ = fs::remove_file(robust::long_path(&temporary));
        return Err(err);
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

/// Moves the encrypted original into the backup folder, clearing a read-only attribute once.
///
/// The plaintext is already written and verified at this point, so failing to move the
/// source costs the user their original for no reason. Windows refuses to rename a file that
/// carries `FILE_ATTRIBUTE_READONLY` ("access denied"), which a backup tool or the user's own
/// "protect this document" tick leaves behind. The attribute is cleared only after the plain
/// rename fails, and the caller reports that it happened.
fn move_to_backup(source: &Path, destination: &Path) -> io::Result<bool> {
    // `fs::rename` replaces what is at the destination: a second run into the same backup
    // folder must not destroy the encrypted original an earlier run saved under this name.
    if crate::links::path_key(source) != crate::links::path_key(destination)
        && fs::symlink_metadata(robust::long_path(destination)).is_ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the backup folder already holds a file with this name; it was left as it is",
        ));
    }
    match fs::rename(robust::long_path(source), robust::long_path(destination)) {
        Ok(()) => Ok(false),
        Err(err) => {
            if robust::is_read_only(source) && robust::clear_read_only(source).is_ok() {
                fs::rename(robust::long_path(source), robust::long_path(destination)).map(|()| true)
            } else {
                Err(err)
            }
        }
    }
}

/// What is sitting at a path, read **without following links**.
///
/// The distinction is the whole point of the type: `Path::exists()` follows a link and a
/// write to that name would edit whatever the link points at, which is how a recovery pass
/// becomes a write outside the folder the user chose (KH-087).
enum Slot {
    /// Nothing is there: the name is free to take.
    Free,
    /// An ordinary file or directory is there.
    Plain,
    /// A symbolic link, junction, mount point or other reparse point is there.
    Link(links::LinkKind),
    /// The name could not be inspected (permission denied, a parent that is a file, a path
    /// that is too long, ...). Nothing is known to be in the way.
    Unreadable,
}

/// Number of `stem (recovered N).ext` names tried before a file is reported as blocked.
const MAX_CONFLICT_NAMES: usize = 999;
/// How many existing neighbours are read looking for an earlier run's plaintext.
///
/// Only reached when the own name is taken *and* every candidate matched the earlier slot
/// loop, and every read is size-filtered first, so the cost of the search in a normal folder
/// is one `symlink_metadata` per file.
const MAX_IDENTICAL_SCAN: usize = 64;

fn slot_at(path: &Path) -> Slot {
    match fs::symlink_metadata(robust::long_path(path)) {
        Ok(metadata) => match links::link_kind_of(&metadata) {
            Some(kind) => Slot::Link(kind),
            None => Slot::Plain,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Slot::Free,
        Err(_) => Slot::Unreadable,
    }
}

/// `report.docx` + 3 → `report (recovered 3).docx`.
///
/// The number goes before the extension on purpose: a recovered document keeps the extension
/// the user's shell, its preview handler and its "open with" association are looking for,
/// and a `report.docx (recovered 1)` would open in nothing at all.
pub fn numbered_name(name: &str, n: usize) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => {
            format!("{} (recovered {n}).{}", &name[..dot], &name[dot + 1..])
        }
        // No extension (or a trailing dot): the number goes at the end.
        _ => format!("{name} (recovered {n})"),
    }
}

/// First free `stem (recovered N).ext` beside the encrypted file.
///
/// A name that is occupied by a link is skipped rather than used: replacing the link itself
/// would be harmless, but the read-only retry below clears an attribute through the path, and
/// a link would carry that to the target.
fn numbered_free(parent: &Path, name: &str) -> Option<PathBuf> {
    for n in 1..=MAX_CONFLICT_NAMES {
        let candidate = parent.join(numbered_name(name, n));
        if matches!(slot_at(&candidate), Slot::Free) {
            return Some(candidate);
        }
    }
    None
}

/// An existing neighbour that already holds exactly this plaintext, if there is one.
///
/// This is what makes a second `--recover` over the same folder idempotent without a
/// checkpoint: the own name may be taken by the locker's garbage (or a cloud copy), while the
/// plaintext this run would write is already sitting beside it as `report (recovered 1).docx`.
/// Writing a third copy every time the user presses the button is the kind of quiet clutter
/// that makes a recovery tool useless.
fn find_identical(parent: &Path, name: &str, digest: &str, len: u64) -> Option<PathBuf> {
    let mut candidates = vec![parent.join(name)];
    for n in 1..=MAX_IDENTICAL_SCAN {
        candidates.push(parent.join(numbered_name(name, n)));
    }
    for candidate in candidates {
        match slot_at(&candidate) {
            // The numbering is allocated in order, so the first free slot is where a new
            // plaintext would go; anything past it is not from an earlier run of this batch.
            Slot::Free => return None,
            Slot::Plain => {}
            // A link is never "the same file": reading it reads the target, and treating
            // that as proof would silently skip a file the user still needs recovered.
            Slot::Link(_) | Slot::Unreadable => continue,
        }
        let size_matches = fs::metadata(robust::long_path(&candidate))
            .map(|metadata| metadata.len() == len)
            .unwrap_or(false);
        if size_matches && already_identical(&candidate, digest) {
            return Some(candidate);
        }
    }
    None
}

/// Picks the path this file's plaintext goes to, and says what that choice was.
///
/// `Err(reason)` means the file must be skipped under the current policy (a name is taken and
/// the policy says not to touch it, or every numbered name is occupied).
fn resolve_target(
    parent: &Path,
    file: &FileRecovery,
    policy: ConflictPolicy,
    notes: &mut Vec<String>,
) -> Result<(PathBuf, ConflictOutcome), String> {
    let primary = parent.join(&file.suggested_name);
    match policy {
        ConflictPolicy::Overwrite => {
            // Replacing an ordinary file is the explicit instruction. Replacing a *link* is
            // not: the write goes through a temporary file and a rename (so the link itself
            // would go), but the read-only retry reads and clears attributes through the
            // path, which reaches the target. A link at the recovery name is exactly the
            // escape this codebase refuses everywhere else (KH-087).
            match slot_at(&primary) {
                Slot::Link(kind) => Err(format!(
                    "{} is {}, so it was not replaced: --on-conflict overwrite never writes \
                     through a link; remove the link or choose another folder",
                    primary.display(),
                    kind.describe()
                )),
                Slot::Free => Ok((primary, ConflictOutcome::None)),
                // A directory in the way is reported by the write itself, with the OS text.
                Slot::Plain | Slot::Unreadable => Ok((primary, ConflictOutcome::Overwritten)),
            }
        }
        ConflictPolicy::Skip => match slot_at(&primary) {
            Slot::Free => Ok((primary, ConflictOutcome::None)),
            Slot::Plain => Err(format!(
                "{} already exists; --on-conflict skip left it alone",
                primary.display()
            )),
            Slot::Link(kind) => Err(format!(
                "{} is {}; --on-conflict skip does not write through it",
                primary.display(),
                kind.describe()
            )),
            // A name that cannot be inspected is not a *known* conflict: attempt the write
            // and let the OS answer (access denied, not a directory, path too long).
            Slot::Unreadable => Ok((primary, ConflictOutcome::None)),
        },
        ConflictPolicy::Rename => match slot_at(&primary) {
            Slot::Free => Ok((primary, ConflictOutcome::None)),
            // Unreadable: nothing is known to be in the way, so the write attempt is what
            // reports the problem (a parent that is a file, a permission, a long path).
            Slot::Unreadable => Ok((primary, ConflictOutcome::None)),
            taken => {
                if let Slot::Link(kind) = taken {
                    notes.push(format!(
                        "{} is {}: the plaintext was written under a new name rather than \
                         through it",
                        primary.display(),
                        kind.describe()
                    ));
                }
                match numbered_free(parent, &file.suggested_name) {
                    Some(path) => Ok((path, ConflictOutcome::Renamed)),
                    None => Err(format!(
                        "{} and {} numbered names beside it are all taken; nothing was written",
                        primary.display(),
                        MAX_CONFLICT_NAMES
                    )),
                }
            }
        },
    }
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
    apply_scan_with_progress(scan, keys, options, &mut |_| ProgressControl::Continue)
}

/// [`apply_scan`] with a free-space plan: refuses to start when the volume is too full.
///
/// The plaintext sizes are exact (the `BWLK` header carries them), so the requirement is a
/// sum and not an estimate; the margin and the verdict come from [`space`]. A probe that
/// cannot answer (`None`) never blocks the batch — see [`space::SpaceVerdict::Unknown`].
pub fn apply_scan_with_space(
    scan: &RecoveryScan,
    keys: &[KeyCandidate],
    options: &ApplyOptions,
    policy: &space::SpacePolicy,
    probe: &dyn space::SpaceProbe,
) -> ApplyReport {
    apply_scan_guarded(scan, keys, options, policy, probe, &mut |_| {
        ProgressControl::Continue
    })
}

/// Running totals of one batch, and the event built from them.
#[derive(Debug, Clone, Default)]
struct Counters {
    total: usize,
    done: usize,
    written: usize,
    already_done: usize,
    failed: usize,
    skipped: usize,
}

impl Counters {
    fn event(&self, phase: ProgressPhase, current: Option<String>) -> ProgressEvent {
        ProgressEvent {
            phase,
            done: self.done,
            written: self.written,
            already_done: self.already_done,
            failed: self.failed,
            skipped: self.skipped,
            total: self.total,
            current,
        }
    }
}

/// Reports one event; `true` means the caller asked the batch to stop.
fn report_progress(
    notify: &mut dyn FnMut(&ProgressEvent) -> ProgressControl,
    counters: &Counters,
    phase: ProgressPhase,
    current: Option<String>,
) -> bool {
    notify(&counters.event(phase, current)) == ProgressControl::Stop
}

/// How often a running batch re-reads the free-space figure.
///
/// The plan is exact, so this is a safety net for a volume that other processes are filling
/// while the batch runs. Once every 16 files costs one syscall per 16 writes and still
/// catches a batch that is about to run a full disk into a truncated file.
pub const SPACE_RECHECK_EVERY: usize = 16;

/// Sums the plaintext this batch will actually write and measures it against the volume.
///
/// Public so the CLI can put the same plan into the `--json` document **before** a dry run
/// writes anything: the wizard shows "필요 412 MiB / 여유 96 MiB" next to the `[복구]` button
/// instead of letting the user press it and learn the answer from a failure.
///
/// Files that will not be written are left out on purpose: an unmatched file, a probable
/// match without `--accept-probable`, a file the scan could not read, and a file a previous
/// run already finished (proved by the checkpoint) all contribute nothing. Counting them
/// would block a recovery over room it never needed.
pub fn plan_space(
    scan: &RecoveryScan,
    options: &ApplyOptions,
    checkpoint: Option<&RecoveryCheckpoint>,
    policy: &space::SpacePolicy,
    probe: &dyn space::SpaceProbe,
) -> space::SpaceForecast {
    let mut body_bytes = 0u64;
    let mut files = 0usize;
    for file in &scan.files {
        if file.error.is_some() || file.already_recovered {
            continue;
        }
        let accepted = match file.status {
            RecoveryStatus::Verified => true,
            RecoveryStatus::Probable => options.accept_probable,
            RecoveryStatus::Unmatched => false,
        };
        if !accepted || file.key_index.is_none() {
            continue;
        }
        if checkpoint.is_some_and(|checkpoint| checkpoint.proof(&file.path).is_some()) {
            continue;
        }
        body_bytes = body_bytes.saturating_add(file.plaintext_bytes);
        files += 1;
    }
    // The plaintext goes beside the encrypted file unless the caller chose a folder; the
    // scan root is then the best single volume to ask about, and the report names it.
    let target = options
        .output_dir
        .clone()
        .unwrap_or_else(|| scan.directory.clone());
    space::forecast(&target, body_bytes, files, policy, probe)
}

/// When a running batch should write its checkpoint again.
///
/// Pure and injectable (the time is passed in), because the cadence is a decision the tests
/// can state: `32 files or one second, whichever comes first, and always before the batch
/// ends`. The alternative — one `tmp` → `rename` + `fsync` per file — is correct and quadratic
/// in the size of the document, which is exactly what a 12 000-file recovery would feel.
#[derive(Debug)]
struct CheckpointCadence {
    last_save_ms: u64,
    unsaved: usize,
}

impl CheckpointCadence {
    fn new(now_ms: u64) -> Self {
        Self {
            last_save_ms: now_ms,
            unsaved: 0,
        }
    }

    /// One finished file was recorded in memory.
    fn recorded(&mut self) {
        self.unsaved += 1;
    }

    /// `true` when the recorded work is worth a write now.
    fn due(&self, now_ms: u64) -> bool {
        self.unsaved > 0
            && (self.unsaved >= CHECKPOINT_SAVE_EVERY_FILES
                || now_ms.saturating_sub(self.last_save_ms) >= CHECKPOINT_SAVE_INTERVAL_MS)
    }

    /// `true` when something is recorded that is not on disk yet.
    fn pending(&self) -> bool {
        self.unsaved > 0
    }

    /// The checkpoint was written.
    fn saved(&mut self, now_ms: u64) {
        self.unsaved = 0;
        self.last_save_ms = now_ms;
    }
}

/// Writes the checkpoint, downgrading a failure to a warning that is said only once.
fn save_checkpoint(checkpoint: &RecoveryCheckpoint, path: &Path, warnings: &mut Vec<String>) {
    if let Err(err) = checkpoint.save(path) {
        let message = format!(
            "the resume checkpoint {} could not be written ({}): the batch continues, but it cannot be resumed",
            path.display(),
            robust::describe_io_error(&err)
        );
        if !warnings.contains(&message) {
            warnings.push(message);
        }
    }
}

/// [`apply_scan`], with progress reports and a way to stop between files.
///
/// `notify` is called once when the batch starts, once after every file, and once when it
/// stops or finishes. Returning [`ProgressControl::Stop`] stops the batch **after** the file
/// that has just been reported — and by then the checkpoint is already on disk, which is
/// what makes a cancel, a closed window or a killed process resumable.
///
/// The checkpoint contract, in one place:
/// * it is written after every finished file (`tmp` → rename), never after a failure;
/// * it is trusted only when its fingerprint matches this run's keys and options;
/// * every entry is re-proved before it is skipped — same encrypted size and modification
///   time, and the plaintext on disk still hashes to the recorded digest — so a stale
///   checkpoint can cost time but never a silent skip or a duplicate copy;
/// * a checkpoint that cannot be read or written is a warning, never a failed recovery.
pub fn apply_scan_with_progress(
    scan: &RecoveryScan,
    keys: &[KeyCandidate],
    options: &ApplyOptions,
    notify: &mut dyn FnMut(&ProgressEvent) -> ProgressControl,
) -> ApplyReport {
    apply_scan_guarded(
        scan,
        keys,
        options,
        &space::SpacePolicy::default(),
        &space::UnknownSpace,
        notify,
    )
}

/// [`apply_scan_with_progress`] plus the free-space gate and a mid-batch re-check.
///
/// # The two places the disk is consulted
///
/// 1. **Before the first file**: the exact plaintext sum plus the margin is compared with
///    what the volume has. A shortfall ends the batch with `space_blocked` and nothing
///    written — which is the whole point: a truncated file is worse than an untouched one.
/// 2. **Every [`SPACE_RECHECK_EVERY`] files**: the figure is read again. The plan is exact,
///    but the machine keeps working while a large batch runs (logs, Defender, Windows Update),
///    so a volume that was fine at the start can be nearly full at file 8,000. When less than
///    the margin is left the batch stops *between* files, with the checkpoint already saved.
#[allow(clippy::too_many_arguments)]
pub fn apply_scan_guarded(
    scan: &RecoveryScan,
    keys: &[KeyCandidate],
    options: &ApplyOptions,
    policy: &space::SpacePolicy,
    probe: &dyn space::SpaceProbe,
    notify: &mut dyn FnMut(&ProgressEvent) -> ProgressControl,
) -> ApplyReport {
    let mut report = ApplyReport::default();
    let fingerprint = RecoveryCheckpoint::fingerprint(keys, options, &scan.directory);
    let checkpoint_path = options
        .checkpoint_dir
        .as_ref()
        .map(|dir| RecoveryCheckpoint::path_in(dir));
    let mut checkpoint = match &checkpoint_path {
        Some(path) => {
            let previous = if options.resume {
                let (loaded, warnings) = RecoveryCheckpoint::load(path);
                report.checkpoint_warnings.extend(warnings);
                loaded
            } else {
                None
            };
            match previous {
                Some(mut loaded) if loaded.fingerprint == fingerprint => {
                    loaded.files_total = scan.files.len();
                    if loaded.complete && loaded.done_count() > 0 {
                        report.checkpoint_warnings.push(format!(
                            "the checkpoint at {} says an earlier batch finished ({} of {} files); every entry is checked again",
                            path.display(),
                            loaded.done_count(),
                            scan.files.len()
                        ));
                    }
                    Some(loaded)
                }
                Some(_) => {
                    report.checkpoint_warnings.push(format!(
                        "the checkpoint at {} was written for a different key set or output folder, so every file is checked again",
                        path.display()
                    ));
                    Some(RecoveryCheckpoint::new(
                        &scan.directory,
                        fingerprint,
                        scan.files.len(),
                        now_ms(),
                    ))
                }
                None => Some(RecoveryCheckpoint::new(
                    &scan.directory,
                    fingerprint,
                    scan.files.len(),
                    now_ms(),
                )),
            }
        }
        None => None,
    };
    if let Some(path) = &checkpoint_path {
        report.checkpoint_path = Some(path.clone());
    }

    let mut counters = Counters {
        total: scan.files.len(),
        ..Counters::default()
    };

    // The free-space plan comes first: a batch that cannot fit must leave the output folder
    // exactly as it found it — not even a checkpoint file, which would look like an attempt
    // that started (hardening wave 10).
    let plan = plan_space(scan, options, checkpoint.as_ref(), policy, probe);
    report.space = Some(plan.clone());
    if plan.verdict.blocks() {
        report.space_blocked = true;
        report
            .failed
            .push((plan.target.clone(), plan.blocking_message()));
        report_progress(notify, &counters, ProgressPhase::Stopped, None);
        return report;
    }

    // Record the batch's size before the first file: the wizard polls this file for
    // "진행 0/40", and a stop at the very first boundary still leaves a checkpoint that
    // knows how much work is left. It claims no finished file, so it can only save work.
    if let (Some(saved), Some(path)) = (checkpoint.as_ref(), checkpoint_path.as_ref()) {
        save_checkpoint(saved, path, &mut report.checkpoint_warnings);
    }
    let mut cadence = CheckpointCadence::new(now_ms());

    // A stop that arrives before the first file (the user pressed `[복구 중단]` while the
    // folder was still being scanned) has to end the batch here: otherwise one file would be
    // written after the user asked it to stop, which is exactly the kind of "it ignored me"
    // behaviour that makes people kill the process instead.
    let stop_at_start = report_progress(notify, &counters, ProgressPhase::Started, None);

    for file in &scan.files {
        if stop_at_start {
            report.stopped = true;
            report_progress(notify, &counters, ProgressPhase::Stopped, None);
            break;
        }
        let name = file_name_text(&file.path);

        // A file the scan itself proved finished (resumable scan) never touches the disk
        // again; a file the caller scanned without a checkpoint is proved here instead.
        let proved = file.already_recovered
            || checkpoint
                .as_ref()
                .is_some_and(|checkpoint| checkpoint.proof(&file.path).is_some());
        if proved {
            report.already_done.push(file.path.clone());
            counters.already_done += 1;
            counters.done += 1;
            if report_progress(notify, &counters, ProgressPhase::File, Some(name)) {
                report.stopped = true;
                report_progress(notify, &counters, ProgressPhase::Stopped, None);
                break;
            }
            continue;
        }

        let recovered_before = report.recovered.len();
        let failed_before = report.failed.len();
        let skipped_before = report.skipped.len();
        'one: {
            // A file the scan could not read is reported once, with its reason, and the rest of
            // the batch continues. This is the single most important line in the loop: during a
            // real incident one file is always locked by the program that encrypted it.
            if let Some(reason) = &file.error {
                report.failed.push((file.path.clone(), reason.clone()));
                break 'one;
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
                            "probable match only; re-run with --accept-probable to write it"
                                .to_string()
                        }
                        _ => "no candidate key matched".to_string(),
                    },
                });
                break 'one;
            }

            let Some(key_index) = file.key_index else {
                report.skipped.push(SkippedFile {
                    path: file.path.clone(),
                    reason: "matched file has no key index".to_string(),
                });
                break 'one;
            };
            let Some(key) = keys.iter().find(|key| key.index == key_index) else {
                report.skipped.push(SkippedFile {
                    path: file.path.clone(),
                    reason: format!("candidate key#{key_index} is no longer available"),
                });
                break 'one;
            };

            let bytes = match fs::read(robust::long_path(&file.path)) {
                Ok(bytes) => bytes,
                Err(err) => {
                    report
                        .failed
                        .push((file.path.clone(), robust::describe_io_error(&err)));
                    break 'one;
                }
            };
            let plaintext = match file.method {
                RecoveryMethod::Container => match decrypt_container(&bytes, &key.key) {
                    Ok(decrypted) => decrypted.plaintext,
                    Err(err) => {
                        report.failed.push((file.path.clone(), err.to_string()));
                        break 'one;
                    }
                },
                RecoveryMethod::RawCbc => {
                    let mut iv = [0u8; IV_LEN];
                    if bytes.len() <= IV_LEN {
                        report
                            .failed
                            .push((file.path.clone(), "file too short".to_string()));
                        break 'one;
                    }
                    iv.copy_from_slice(&bytes[..IV_LEN]);
                    match apply_mode(&key.key, AesMode::Cbc, &iv, &bytes[IV_LEN..], true)
                        .and_then(|padded| pkcs7_unpad(&padded).map(<[u8]>::to_vec))
                    {
                        Ok(plaintext) => plaintext,
                        Err(err) => {
                            report.failed.push((file.path.clone(), err.to_string()));
                            break 'one;
                        }
                    }
                }
                RecoveryMethod::RawCtr => {
                    let zero_iv = [0u8; IV_LEN];
                    match apply_mode(&key.key, AesMode::Ctr, &zero_iv, &bytes, true) {
                        Ok(plaintext) => plaintext,
                        Err(err) => {
                            report.failed.push((file.path.clone(), err.to_string()));
                            break 'one;
                        }
                    }
                }
                RecoveryMethod::None => {
                    report.skipped.push(SkippedFile {
                        path: file.path.clone(),
                        reason: "no recovery method".to_string(),
                    });
                    break 'one;
                }
            };

            let digest = sha256_hex(&plaintext);
            if digest != file.plaintext_sha256 {
                report.failed.push((
                    file.path.clone(),
                    format!("re-decryption produced a different digest ({digest})"),
                ));
                break 'one;
            }

            let parent = target_parent(&scan.directory, file, options);
            let policy = options.conflict_policy();
            // An earlier run's plaintext is not a conflict, it is the answer. Checked under
            // every policy except overwrite (where the user asked to replace it), and before
            // the name is chosen so the answer does not depend on which name would be picked.
            if policy != ConflictPolicy::Overwrite {
                if let Some(existing) = find_identical(
                    &parent,
                    &file.suggested_name,
                    &digest,
                    plaintext.len() as u64,
                ) {
                    report.skipped.push(SkippedFile {
                        path: file.path.clone(),
                        reason: format!(
                            "already recovered: {} holds exactly this plaintext",
                            existing.display()
                        ),
                    });
                    break 'one;
                }
            }
            let (output_path, conflict) =
                match resolve_target(&parent, file, policy, &mut report.notes) {
                    Ok(resolved) => resolved,
                    Err(reason) => {
                        report.conflict_skipped += 1;
                        report.skipped.push(SkippedFile {
                            path: file.path.clone(),
                            reason,
                        });
                        break 'one;
                    }
                };
            if conflict.is_notable() {
                report.notes.push(format!(
                    "{}: {}",
                    output_path.display(),
                    match conflict {
                        ConflictOutcome::Renamed =>
                            "the plain name was taken, so the plaintext was written under this \
                             new name (--on-conflict rename)",
                        ConflictOutcome::Overwritten =>
                            "an existing file at this name was replaced (--on-conflict overwrite)",
                        ConflictOutcome::None => "",
                    }
                ));
            }
            let cleared_readonly = match write_with_readonly_retry(
                &output_path,
                &plaintext,
                policy == ConflictPolicy::Overwrite,
            ) {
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
                    break 'one;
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
                    break 'one;
                }
            };
            let written_digest = sha256_hex(&written);
            if written_digest != digest {
                report.failed.push((
                    output_path.clone(),
                    format!("written file hashes to {written_digest}, expected {digest}"),
                ));
                break 'one;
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
                match move_to_backup(&file.path, &destination) {
                    Ok(cleared) => {
                        if cleared {
                            report.notes.push(format!(
                                "the read-only attribute of {} was cleared so the encrypted original could be moved to {}",
                                file.path.display(),
                                destination.display()
                            ));
                        }
                        backup_path = Some(destination);
                    }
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
                conflict,
            });
        }

        let wrote = report.recovered.len() > recovered_before;
        counters.failed += report.failed.len() - failed_before;
        counters.skipped += report.skipped.len() - skipped_before;
        if wrote {
            counters.written += 1;
            // Record the finished file *before* anyone is told about it: a stop (or a kill)
            // between these two lines must never leave a file that is on disk but not in the
            // checkpoint.
            if let (Some(path), Some(checkpoint), Some(applied)) = (
                &checkpoint_path,
                checkpoint.as_mut(),
                report.recovered.last(),
            ) {
                let modified = fs::metadata(robust::long_path(&applied.encrypted_path))
                    .ok()
                    .and_then(|metadata| modified_ms(&metadata));
                checkpoint.record(CheckpointEntry {
                    encrypted_path: applied.encrypted_path.display().to_string(),
                    encrypted_bytes: file.encrypted_bytes,
                    encrypted_modified_ms: modified,
                    output_path: applied.output_path.display().to_string(),
                    plaintext_sha256: applied.sha256.clone(),
                    plaintext_bytes: applied.bytes,
                    status: match applied.status {
                        RecoveryStatus::Verified => "verified",
                        RecoveryStatus::Probable => "probable",
                        RecoveryStatus::Unmatched => "unmatched",
                    }
                    .to_string(),
                    key_index: applied.key_index,
                    backup_path: applied
                        .backup_path
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    completed_at_ms: now_ms(),
                });
                checkpoint.updated_at_ms = now_ms();
                // A stop is honoured only after the checkpoint is on disk; a write between
                // files (this cadence) is what makes every interruption resumable.
                cadence.recorded();
                if cadence.due(now_ms()) {
                    save_checkpoint(checkpoint, path, &mut report.checkpoint_warnings);
                    cadence.saved(now_ms());
                }
            }
        }
        counters.done += 1;
        // Mid-batch free-space re-check: stop between files, never inside one.
        if counters.written > 0 && counters.written.is_multiple_of(SPACE_RECHECK_EVERY) {
            if let Some(available) = probe.available_bytes(&plan.target) {
                if available < plan.margin_bytes {
                    report.space_blocked = true;
                    report.notes.push(format!(
                        "stopped after {} file(s): only {} is left on {}, which is less than the {} safety margin; \
                         nothing more was written and the checkpoint holds what is done (re-run with --resume)",
                        counters.written,
                        space::human_bytes(available),
                        plan.target.display(),
                        space::human_bytes(plan.margin_bytes)
                    ));
                    // The note promises the checkpoint holds what is done: write the pending
                    // entries before leaving, or the promise is the batch's last lie.
                    if let (Some(path), Some(checkpoint)) = (&checkpoint_path, checkpoint.as_mut())
                    {
                        if cadence.pending() {
                            save_checkpoint(checkpoint, path, &mut report.checkpoint_warnings);
                            cadence.saved(now_ms());
                        }
                    }
                    report_progress(notify, &counters, ProgressPhase::Stopped, None);
                    break;
                }
            }
        }
        if report_progress(notify, &counters, ProgressPhase::File, Some(name)) {
            report.stopped = true;
            if let (Some(path), Some(checkpoint)) = (&checkpoint_path, checkpoint.as_mut()) {
                if cadence.pending() {
                    save_checkpoint(checkpoint, path, &mut report.checkpoint_warnings);
                    cadence.saved(now_ms());
                }
            }
            report_progress(notify, &counters, ProgressPhase::Stopped, None);
            break;
        }
    }

    if let (Some(path), Some(checkpoint)) = (&checkpoint_path, checkpoint.as_mut()) {
        if !report.stopped {
            checkpoint.complete = true;
            checkpoint.updated_at_ms = now_ms();
            save_checkpoint(checkpoint, path, &mut report.checkpoint_warnings);
        } else if cadence.pending() {
            // The batch stopped between two cadence writes: whatever is recorded but not yet on
            // disk would otherwise be redone by `--resume`, which is exactly the "it forgot"
            // behaviour the checkpoint exists to prevent.
            save_checkpoint(checkpoint, path, &mut report.checkpoint_warnings);
        }
    }
    if !report.stopped {
        report_progress(notify, &counters, ProgressPhase::Finished, None);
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
    fn a_candidate_file_full_of_keys_is_read_up_to_the_cap_and_says_so() {
        // Hardening wave 22: every candidate is tried against every scanned file, so this file
        // decides how long the wizard takes. The service writes at most 32; a 4 MiB document can
        // hold tens of thousands, still inside the read ceiling.
        let dir = temp_dir("manykeys");
        let mut entries = Vec::new();
        for index in 0..(MAX_LOADED_CANDIDATES + 40) {
            // Distinct, valid AES-256 schedules (32 bytes of hex, one nibble apart).
            let hex = format!("{:02x}", index % 256).repeat(32);
            entries.push(format!(
                r#"{{"key_hex":"{hex}","variant":"aes-256","source":"dump"}}"#
            ));
        }
        let document = format!(
            r#"{{"schema_version":1,"candidate_count":{},"candidates":[{}]}}"#,
            entries.len(),
            entries.join(",")
        );
        fs::write(dir.join("key_candidates.json"), document).expect("write");

        let loaded = load_candidates(&dir).expect("load");
        assert_eq!(loaded.candidates.len(), MAX_LOADED_CANDIDATES);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("more than this wizard will try")),
            "{:?}",
            loaded.warnings
        );
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning
                    .contains(&format!("{} candidates", MAX_LOADED_CANDIDATES + 40))),
            "the real count is named: {:?}",
            loaded.warnings
        );
        // The ceiling is a ceiling, not a target: eight times what the service writes, and well
        // inside the number that would make a 4 MiB document of keys.
        const { assert!(MAX_LOADED_CANDIDATES >= 8 * KEY_CANDIDATES_WRITTEN_MAX) };
        fs::remove_dir_all(&dir).ok();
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
            dir.join("!00_bw_canary_01 (recovered 1).docx")
        );
        assert_eq!(applied.conflict, ConflictOutcome::Renamed);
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
                ..ApplyOptions::default()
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
            names
                .iter()
                .any(|name| name.contains("doc (recovered 1).pdf")),
            "collision resolved with a numbered neighbour: {names:?}"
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

    // -----------------------------------------------------------------------------------
    // Hardening wave 11: what happens when the plaintext's own name is already taken
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_numbered_name_keeps_the_extension_where_a_shell_expects_it() {
        assert_eq!(numbered_name("report.docx", 1), "report (recovered 1).docx");
        assert_eq!(numbered_name("a.b.pdf", 12), "a.b (recovered 12).pdf");
        assert_eq!(numbered_name("README", 2), "README (recovered 2)");
        assert_eq!(numbered_name("notes.", 3), "notes. (recovered 3)");
        // A file with no known encrypted suffix gets `.recovered` from `suggested_name`,
        // which must survive the numbering (it is the extension of that name).
        assert_eq!(
            numbered_name(&suggested_name(Path::new("x.blob")), 1),
            "x.blob (recovered 1).recovered"
        );
    }

    #[test]
    fn the_conflict_policy_is_parsed_case_insensitively_and_overwrite_keeps_its_meaning() {
        assert_eq!(ConflictPolicy::parse("skip"), Some(ConflictPolicy::Skip));
        assert_eq!(
            ConflictPolicy::parse(" Rename "),
            Some(ConflictPolicy::Rename)
        );
        assert_eq!(
            ConflictPolicy::parse("OVERWRITE"),
            Some(ConflictPolicy::Overwrite)
        );
        assert_eq!(ConflictPolicy::parse("clobber"), None);

        // `--overwrite` still means what it always meant; nothing said means rename.
        assert_eq!(
            ApplyOptions::default().conflict_policy(),
            ConflictPolicy::Rename
        );
        assert_eq!(
            ApplyOptions {
                overwrite: true,
                ..ApplyOptions::default()
            }
            .conflict_policy(),
            ConflictPolicy::Overwrite
        );
        // An explicit `--on-conflict` wins over the older flag (the CLI refuses the two
        // contradictory combinations before they get here).
        assert_eq!(
            ApplyOptions {
                overwrite: true,
                on_conflict: Some(ConflictPolicy::Skip),
                ..ApplyOptions::default()
            }
            .conflict_policy(),
            ConflictPolicy::Skip
        );
    }

    #[test]
    fn skip_policy_leaves_a_taken_name_alone_and_says_why() {
        let dir = temp_dir("conflict-skip");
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
                on_conflict: Some(ConflictPolicy::Skip),
                ..ApplyOptions::default()
            },
        );

        assert!(report.recovered.is_empty(), "nothing was written");
        assert_eq!(report.skipped.len(), 1);
        assert!(
            report.skipped[0].reason.contains("--on-conflict skip"),
            "the reason names the policy: {}",
            report.skipped[0].reason
        );
        assert_eq!(
            fs::read(out.join("a.docx")).expect("read"),
            b"the user's own newer draft",
            "the existing file is untouched"
        );
        let mut names: Vec<String> = fs::read_dir(&out)
            .expect("read_dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["a.docx".to_string()],
            "no neighbour was created"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn skip_policy_still_writes_a_free_name() {
        let dir = temp_dir("conflict-skip-free");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                on_conflict: Some(ConflictPolicy::Skip),
                ..ApplyOptions::default()
            },
        );
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(report.recovered[0].conflict, ConflictOutcome::None);
        assert!(dir.join("a.docx").is_file());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn overwrite_policy_replaces_the_file_and_says_that_it_did() {
        let dir = temp_dir("conflict-overwrite");
        let plaintext = decoy_docx();
        write_container(&dir, "a.docx.locked", &plaintext);
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        fs::write(dir.join("a.docx"), b"locker garbage").expect("write");

        // `overwrite: true` and `on_conflict: Some(Overwrite)` are the same instruction.
        for options in [
            ApplyOptions {
                overwrite: true,
                ..ApplyOptions::default()
            },
            ApplyOptions {
                on_conflict: Some(ConflictPolicy::Overwrite),
                ..ApplyOptions::default()
            },
        ] {
            fs::write(dir.join("a.docx"), b"locker garbage").expect("write");
            let report = apply_scan(&scan, &keys, &options);
            assert_eq!(report.recovered.len(), 1, "{:?}", report.failed);
            assert_eq!(report.recovered[0].conflict, ConflictOutcome::Overwritten);
            assert_eq!(fs::read(dir.join("a.docx")).expect("read"), plaintext);
            assert!(
                report
                    .notes
                    .iter()
                    .any(|note| note.contains("was replaced")),
                "the report says a file was replaced: {:?}",
                report.notes
            );
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_second_run_over_a_taken_name_writes_no_third_copy() {
        // The own name is taken by something else, so run 1 writes `a (recovered 1).docx`.
        // Run 2 must recognise that neighbour as the answer instead of adding `(recovered 2)`
        // and the batch after that adding `(recovered 3)`: pressing the button twice is not a
        // reason for the user's folder to fill with copies.
        let dir = temp_dir("conflict-idempotent");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        fs::write(dir.join("a.docx"), b"locker garbage").expect("write");
        let options = ApplyOptions::default();

        let first = apply_scan(&scan, &keys, &options);
        assert_eq!(first.recovered.len(), 1);
        assert!(dir.join("a (recovered 1).docx").is_file());

        let second = apply_scan(&scan, &keys, &options);
        assert!(second.recovered.is_empty(), "nothing new was written");
        assert!(second
            .skipped
            .iter()
            .any(|skip| skip.reason.contains("already recovered")));
        assert!(!dir.join("a (recovered 2).docx").exists(), "no third copy");
        assert_eq!(
            fs::read(dir.join("a.docx")).expect("read"),
            b"locker garbage",
            "the taken name is still untouched"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_numbered_name_already_taken_by_garbage_moves_to_the_next_number() {
        let dir = temp_dir("conflict-numbered");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        fs::write(dir.join("a.docx"), b"locker garbage").expect("write");
        fs::write(dir.join("a (recovered 1).docx"), b"an older unrelated copy").expect("write");

        let report = apply_scan(&scan, &keys, &ApplyOptions::default());
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(
            report.recovered[0].output_path,
            dir.join("a (recovered 2).docx")
        );
        assert_eq!(
            fs::read(dir.join("a (recovered 1).docx")).expect("read"),
            b"an older unrelated copy"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_target_name_is_never_a_place_to_write() {
        // Writing "through" a link would edit a file outside the folder the user chose.
        // `rename` takes the next name, `skip` leaves it, and `overwrite` — the one policy
        // that replaces files — refuses outright (KH-087).
        let dir = temp_dir("conflict-link");
        write_container(&dir, "a.docx.locked", &decoy_docx());
        let keys = [candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        let outside = dir.join("outside.txt");
        fs::write(&outside, b"a file outside the recovery folder").expect("write");
        std::os::unix::fs::symlink(&outside, dir.join("a.docx")).expect("symlink");

        let renamed = apply_scan(&scan, &keys, &ApplyOptions::default());
        assert_eq!(renamed.recovered.len(), 1, "{:?}", renamed.failed);
        assert_eq!(
            renamed.recovered[0].output_path,
            dir.join("a (recovered 1).docx")
        );
        assert!(
            renamed
                .notes
                .iter()
                .any(|note| note.contains("rather than through it")),
            "the report says a link was stepped around: {:?}",
            renamed.notes
        );
        assert_eq!(
            fs::read(&outside).expect("read"),
            b"a file outside the recovery folder",
            "the link target is untouched"
        );

        let skipped = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                on_conflict: Some(ConflictPolicy::Skip),
                ..ApplyOptions::default()
            },
        );
        assert!(skipped.recovered.is_empty());
        // "already recovered" wins over "skip": the plaintext the first pass wrote is the
        // answer, and a policy about names has nothing to say about it.
        assert!(skipped.skipped[0].reason.contains("already recovered"));
        fs::remove_file(dir.join("a (recovered 1).docx")).expect("remove");

        let skipped = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                on_conflict: Some(ConflictPolicy::Skip),
                ..ApplyOptions::default()
            },
        );
        assert!(skipped.recovered.is_empty());
        assert!(skipped.skipped[0].reason.contains("does not write through"));

        let overwritten = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                on_conflict: Some(ConflictPolicy::Overwrite),
                ..ApplyOptions::default()
            },
        );
        assert!(overwritten.recovered.is_empty());
        assert!(overwritten.skipped[0]
            .reason
            .contains("never writes through a link"));
        assert_eq!(
            fs::read(&outside).expect("read"),
            b"a file outside the recovery folder",
            "not even --overwrite edits the link target"
        );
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
        assert!(!out.join("a (recovered 1).docx").exists(), "no clutter");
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
        assert!(
            out.join("a (recovered 1).docx").is_file(),
            "a new name is used"
        );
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

    // -----------------------------------------------------------------------------------
    // Hardening wave 3: resumable batches, checkpoints and progress
    // -----------------------------------------------------------------------------------

    /// Three recoverable documents in `dir`, with the one candidate key that opens them.
    fn three_file_batch(name: &str) -> (PathBuf, Vec<PathBuf>, Vec<KeyCandidate>) {
        let dir = temp_dir(name);
        let mut paths = Vec::new();
        for (index, file) in ["one.docx.locked", "two.pdf.locked", "three.xlsx.locked"]
            .into_iter()
            .enumerate()
        {
            let mut plaintext = decoy_docx();
            plaintext.extend([index as u8; 8]);
            paths.push(write_container(&dir, file, &plaintext));
        }
        (dir, paths, vec![candidate(0, &FIPS_KEY_256)])
    }

    /// `output_dir`, `checkpoint_dir` and a trust in the previous checkpoint.
    fn resumable_options(out: &Path) -> ApplyOptions {
        ApplyOptions {
            output_dir: Some(out.to_path_buf()),
            checkpoint_dir: Some(out.to_path_buf()),
            resume: true,
            ..ApplyOptions::default()
        }
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 12: the checkpoint is an optimisation, so it must also stay small
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_checkpoint_of_hundreds_of_thousands_of_files_stays_bounded() {
        // The document is rewritten while a batch runs, so its size is what a year of
        // recoveries would quietly turn into hundreds of megabytes of JSON. Keeping the newest
        // entries costs at most *time* on resume (the dropped entries are re-proved by redoing
        // the file) and never a file.
        let mut checkpoint = RecoveryCheckpoint::new(
            Path::new(r"C:\Users\me\Documents"),
            "fp".to_string(),
            300_000,
            1_700_000_000_000,
        );
        let total = CHECKPOINT_MAX_ENTRIES + 257;
        for index in 0..total {
            checkpoint.record(CheckpointEntry {
                encrypted_path: format!(r"C:\Users\me\Documents\document_{index:06}.docx.locked"),
                encrypted_bytes: 4_096,
                encrypted_modified_ms: Some(1_700_000_000_000 + index as u64),
                output_path: format!(r"C:\Users\me\BlackWall\Recovered\document_{index:06}.docx"),
                plaintext_sha256: "a".repeat(64),
                plaintext_bytes: 4_000,
                status: "verified".to_string(),
                key_index: Some(0),
                backup_path: None,
                completed_at_ms: 1_700_000_000_000 + index as u64,
            });
        }

        assert_eq!(checkpoint.done_count(), CHECKPOINT_MAX_ENTRIES);
        let newest = format!("document_{:06}.docx.locked", total - 1);
        let oldest = "document_000000.docx.locked".to_string();
        assert!(checkpoint
            .entries
            .iter()
            .any(|entry| entry.encrypted_path.ends_with(&newest)));
        assert!(
            checkpoint
                .entries
                .iter()
                .all(|entry| !entry.encrypted_path.ends_with(&oldest)),
            "the oldest entry was trimmed first"
        );

        // And the file it becomes stays inside what the wizard is willing to read.
        let text = serde_json::to_string(&checkpoint).expect("serialise");
        assert!(
            text.len() < 4 * 1024 * 1024,
            "the checkpoint is {} bytes, past the 4 MiB the wizard reads",
            text.len()
        );
    }

    #[test]
    fn the_save_cadence_batches_writes_but_never_loses_the_end_of_a_batch() {
        let mut cadence = CheckpointCadence::new(1_000);
        assert!(!cadence.due(1_000), "nothing recorded yet");
        for _ in 0..(CHECKPOINT_SAVE_EVERY_FILES - 1) {
            cadence.recorded();
        }
        assert!(
            !cadence.due(1_500),
            "fewer files than the batch size, inside the second"
        );
        assert!(cadence.pending());
        cadence.saved(1_500);
        assert!(!cadence.pending());
        assert!(!cadence.due(9_000), "nothing recorded since the write");

        // The clock eventually wins, so the progress bar moves during a slow batch.
        cadence.recorded();
        assert!(
            cadence.due(1_500 + CHECKPOINT_SAVE_INTERVAL_MS),
            "a second passed with one recorded file"
        );

        // The count wins even inside a second.
        for _ in 0..CHECKPOINT_SAVE_EVERY_FILES {
            cadence.recorded();
        }
        assert!(cadence.due(1_501));
    }

    #[test]
    fn a_zero_byte_checkpoint_is_reported_and_the_batch_starts_over() {
        let dir = temp_dir("checkpoint-empty");
        let path = RecoveryCheckpoint::path_in(&dir);
        fs::write(&path, b"").expect("write an empty checkpoint");
        let (checkpoint, warnings) = RecoveryCheckpoint::load(&path);
        assert!(checkpoint.is_none(), "an empty file proves nothing");
        assert!(!warnings.is_empty(), "the user is told why");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_finished_batch_writes_a_checkpoint_that_skips_the_work_next_time() {
        let (dir, _paths, keys) = three_file_batch("checkpoint-ok");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let report = apply_scan(&scan, &keys, &options);
        assert_eq!(report.recovered.len(), 3);
        assert!(report.already_done.is_empty());
        assert!(report.failed.is_empty());

        let path = RecoveryCheckpoint::path_in(&out);
        assert_eq!(report.checkpoint_path.as_deref(), Some(path.as_path()));
        let (checkpoint, warnings) = RecoveryCheckpoint::load(&path);
        let checkpoint = checkpoint.expect("the checkpoint was written");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(checkpoint.schema_version, CHECKPOINT_SCHEMA_VERSION);
        assert_eq!(checkpoint.done_count(), 3);
        assert!(
            checkpoint.complete,
            "a batch that ran to the end is complete"
        );

        // Second run: the scan proves all three without a key, the apply writes nothing.
        let scan =
            scan_directory_resumable(&dir, &keys, &ScanOptions::default(), Some(&checkpoint))
                .expect("scan");
        assert_eq!(scan.already_recovered(), 3);
        let report = apply_scan(&scan, &keys, &options);
        assert!(report.recovered.is_empty(), "nothing is written twice");
        assert_eq!(report.already_done.len(), 3);
        assert!(report.failed.is_empty());

        // No `.recovered` twin, no `.2` twin: exactly three plaintexts beside the checkpoint.
        let mut names: Vec<String> = fs::read_dir(&out)
            .expect("out dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert!(
            names.iter().all(|name| !name.contains(RECOVERED_SUFFIX)),
            "duplicate copies were created: {names:?}"
        );
        assert_eq!(
            names,
            vec![
                "one.docx".to_string(),
                CHECKPOINT_FILE.to_string(),
                "three.xlsx".to_string(),
                "two.pdf".to_string(),
            ]
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_resumed_scan_does_not_need_a_key_at_all() {
        let (dir, _paths, keys) = three_file_batch("checkpoint-nokeys");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        apply_scan(&scan, &keys, &options);
        let (checkpoint, _) = RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(&out));
        let checkpoint = checkpoint.expect("checkpoint");

        // An empty candidate list can only report a file as verified through the digest
        // proof — so this proves the resumed path never decrypts anything.
        let scan = scan_directory_resumable(&dir, &[], &ScanOptions::default(), Some(&checkpoint))
            .expect("scan");
        assert_eq!(scan.files.len(), 3);
        assert_eq!(scan.already_recovered(), 3);
        assert_eq!(scan.verified(), 3);
        assert_eq!(scan.files[0].entropy_before, 0.0, "the file was not read");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_stop_before_the_first_file_writes_nothing_at_all() {
        // The user pressed `[복구 중단]` while the folder was still being scanned. Every file
        // the batch touches would be a file the user asked it not to touch, so the very first
        // `Started` report has to be able to end the run — with a checkpoint, so the plain
        // "이어서 복구" button still knows where it stands.
        let (dir, paths, keys) = three_file_batch("stop-at-start");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        let mut phases = Vec::new();
        let report = apply_scan_with_progress(&scan, &keys, &options, &mut |event| {
            phases.push(event.phase);
            if event.phase == ProgressPhase::Started {
                ProgressControl::Stop
            } else {
                ProgressControl::Continue
            }
        });
        assert!(report.stopped);
        assert!(report.recovered.is_empty(), "nothing may be written");
        assert_eq!(phases, vec![ProgressPhase::Started, ProgressPhase::Stopped]);

        let (checkpoint, warnings) = RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(&out));
        let checkpoint = checkpoint.expect("a checkpoint exists after a stop");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(checkpoint.files_total, paths.len());
        assert_eq!(checkpoint.done_count(), 0);
        assert!(!checkpoint.complete);

        // And the continuation is a normal run: all three files.
        let scan =
            scan_directory_resumable(&dir, &keys, &ScanOptions::default(), Some(&checkpoint))
                .expect("scan");
        let report = apply_scan(&scan, &keys, &options);
        assert_eq!(report.recovered.len(), 3);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_interrupted_batch_resumes_without_redoing_finished_files() {
        let (dir, paths, keys) = three_file_batch("checkpoint-stop");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");

        let mut events = Vec::new();
        let mut files_seen = 0usize;
        let report = apply_scan_with_progress(&scan, &keys, &options, &mut |event| {
            events.push(event.clone());
            if event.phase == ProgressPhase::File {
                files_seen += 1;
                if files_seen == 2 {
                    return ProgressControl::Stop;
                }
            }
            ProgressControl::Continue
        });
        assert!(report.stopped, "the batch honoured the stop request");
        assert_eq!(report.recovered.len(), 2, "one file was finished per event");
        assert_eq!(
            events.first().map(|event| event.phase),
            Some(ProgressPhase::Started)
        );
        assert_eq!(
            events.last().map(|event| event.phase),
            Some(ProgressPhase::Stopped)
        );

        let path = RecoveryCheckpoint::path_in(&out);
        let (checkpoint, warnings) = RecoveryCheckpoint::load(&path);
        let checkpoint = checkpoint.expect("checkpoint");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!checkpoint.complete, "an interrupted batch is not complete");
        assert_eq!(checkpoint.done_count(), 2);
        assert!(
            checkpoint
                .entries
                .iter()
                .all(|entry| entry.completed_at_ms > 0),
            "every entry says when it was written"
        );

        // Resume: the two finished files are proved and skipped, the third is written.
        let scan =
            scan_directory_resumable(&dir, &keys, &ScanOptions::default(), Some(&checkpoint))
                .expect("scan");
        let report = apply_scan(&scan, &keys, &options);
        assert_eq!(report.already_done.len(), 2);
        assert_eq!(report.recovered.len(), 1);
        assert!(report.failed.is_empty());
        for path in &paths {
            let suggested = suggested_name(path);
            assert!(out.join(&suggested).is_file(), "{suggested} is on disk");
            let twin = out.join(format!("{suggested}{RECOVERED_SUFFIX}"));
            assert!(!twin.exists(), "no duplicate copy for {suggested}");
        }
        let (checkpoint, _) = RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(&out));
        assert!(checkpoint.expect("checkpoint").complete);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_changed_plaintext_or_encrypted_file_is_redone_not_skipped() {
        let (dir, paths, keys) = three_file_batch("checkpoint-proof");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(apply_scan(&scan, &keys, &options).recovered.len(), 3);

        // A recovered file the user edited afterwards is no proof of anything.
        let edited = out.join(suggested_name(&paths[0]));
        fs::write(&edited, b"edited by hand").expect("write");
        // An encrypted file that changed after the checkpoint was written is not the file
        // the entry describes.
        fs::write(&paths[1], b"changed ciphertext of a different length").expect("write");

        let (checkpoint, _) = RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(&out));
        let checkpoint = checkpoint.expect("checkpoint");
        let scan =
            scan_directory_resumable(&dir, &keys, &ScanOptions::default(), Some(&checkpoint))
                .expect("scan");
        assert_eq!(
            scan.already_recovered(),
            1,
            "only the untouched file is proved"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_checkpoint_from_another_key_set_is_reported_and_not_trusted() {
        let (dir, _paths, keys) = three_file_batch("checkpoint-keys");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(apply_scan(&scan, &keys, &options).recovered.len(), 3);

        // A second candidate key changes the fingerprint: proof from the first run may not
        // describe what this run would write.
        let mut wider = keys.clone();
        wider.push(candidate(1, &FIPS_KEY_128));
        let scan = scan_directory(&dir, &wider, &ScanOptions::default()).expect("scan");
        let report = apply_scan(&scan, &wider, &options);
        assert!(
            report
                .checkpoint_warnings
                .iter()
                .any(|warning| warning.contains("different key set")),
            "{:?}",
            report.checkpoint_warnings
        );
        assert!(report.already_done.is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_or_future_checkpoint_is_a_warning_not_a_failure() {
        let (dir, _paths, keys) = three_file_batch("checkpoint-damaged");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(apply_scan(&scan, &keys, &options).recovered.len(), 3);

        let path = RecoveryCheckpoint::path_in(&out);
        for damaged in [
            "this is not json".to_string(),
            String::new(),
            r#"{"schema_version":99,"scan_dir":"x","fingerprint":"y","entries":[]}"#.to_string(),
        ] {
            fs::write(&path, &damaged).expect("write");
            let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
            let report = apply_scan(&scan, &keys, &options);
            assert!(
                !report.checkpoint_warnings.is_empty(),
                "a damaged checkpoint is reported: {damaged:?}"
            );
            // The batch still did its job: every plaintext is there and verified.
            assert!(report.failed.is_empty(), "{:?}", report.failed);
            for file in &scan.files {
                assert!(out.join(&file.suggested_name).is_file());
            }
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn progress_events_count_every_file_and_end_with_finished() {
        let (dir, _paths, keys) = three_file_batch("checkpoint-progress");
        let out = dir.join("out");
        let options = resumable_options(&out);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let mut events = Vec::new();
        apply_scan_with_progress(&scan, &keys, &options, &mut |event| {
            events.push(event.clone());
            ProgressControl::Continue
        });

        assert_eq!(events[0].phase, ProgressPhase::Started);
        assert_eq!(events[0].total, 3);
        assert_eq!(events[0].done, 0);
        let files: Vec<&ProgressEvent> = events
            .iter()
            .filter(|event| event.phase == ProgressPhase::File)
            .collect();
        assert_eq!(files.len(), 3);
        assert_eq!(files[2].done, 3);
        assert_eq!(files[2].written, 3);
        assert!(files.iter().all(|event| event.current.is_some()));
        let last = events.last().expect("event");
        assert_eq!(last.phase, ProgressPhase::Finished);
        assert_eq!(last.done, 3);

        // The JSONL line keeps every counter, so a log reader needs no second source.
        let line = last.to_json(1_700_000_000_000);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("json");
        assert_eq!(parsed["event"], "progress");
        assert_eq!(parsed["phase"], "finished");
        assert_eq!(parsed["written"], 3);
        assert_eq!(parsed["total"], 3);
        assert_eq!(parsed["ts_ms"], 1_700_000_000_000u64);
        assert!(last.describe().starts_with("finished 3/3"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_checkpoint_path_normalises_separators_and_the_verbatim_prefix() {
        assert_eq!(
            normalise_path(Path::new(r"C:\Users\me\a.docx.locked")),
            "c:/users/me/a.docx.locked"
        );
        assert_eq!(
            normalise_path(Path::new("/tmp/x/A.DOCX.LOCKED")),
            "/tmp/x/a.docx.locked"
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: the scan must not walk out of the folder (links, junctions, loops)
    // -----------------------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_directory_symlink_is_counted_and_not_walked() {
        let dir = temp_dir("link-skip");
        let scan_root = dir.join("incident");
        fs::create_dir_all(&scan_root).expect("scan root");

        // One real candidate inside the folder: the scan must still see it.
        fs::write(
            scan_root.join("inside.docx.locked"),
            encrypt_container(&FIPS_KEY_256, AesMode::Ctr, &[0u8; IV_LEN], &decoy_docx())
                .expect("encrypt"),
        )
        .expect("write");

        // And a doorway to a folder full of files that are none of this incident's business.
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).expect("outside");
        for index in 0..3 {
            fs::write(
                outside.join(format!("secret{index}.docx.locked")),
                b"not ours",
            )
            .expect("write");
        }
        std::os::unix::fs::symlink(&outside, scan_root.join("door")).expect("symlink");

        let scan = scan_directory(&scan_root, &[], &ScanOptions::default()).expect("scan");

        assert_eq!(scan.skipped_links, 1, "one link, reported as a number");
        assert_eq!(
            scan.files_scanned,
            1,
            "only the file inside the folder: {:?}",
            scan.files.iter().map(|file| &file.path).collect::<Vec<_>>()
        );
        assert!(scan.files[0].path.ends_with("inside.docx.locked"));
        assert!(
            scan.warnings
                .iter()
                .any(|warning| warning.contains("door") && warning.contains("not followed")),
            "the warning must name the link: {:?}",
            scan.warnings
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_terminates_the_scan() {
        let dir = temp_dir("link-loop");
        // `scan/loop -> scan`: a walker that follows it never comes back.
        std::os::unix::fs::symlink(&dir, dir.join("loop")).expect("symlink");

        let scan = scan_directory(&dir, &[], &ScanOptions::default()).expect("scan finished");

        assert_eq!(scan.skipped_links, 1);
        assert_eq!(scan.files_scanned, 0);
        assert!(
            !scan.truncated,
            "the loop is refused, not walked until a limit"
        );
        assert!(scan
            .warnings
            .iter()
            .any(|warning| warning.contains("symbolic link")));

        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_is_not_a_candidate() {
        let dir = temp_dir("link-dangling");
        // Points outside the folder at something that does not exist: reading through it
        // would be a read the user never offered, and writing through it would be worse.
        std::os::unix::fs::symlink(dir.join("missing-target.docx"), dir.join("a.docx.locked"))
            .expect("symlink");

        let scan = scan_directory(&dir, &[], &ScanOptions::default()).expect("scan");
        assert_eq!(scan.skipped_links, 1);
        assert_eq!(scan.files_scanned, 0);
        assert!(scan.files.is_empty());

        fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Free-space gate (hardening wave 10)
    // -----------------------------------------------------------------------------------

    /// One verified encrypted file in `dir`, and the scan that found it.
    fn one_verified_file(dir: &Path, name: &str, iv: u8) -> (Vec<KeyCandidate>, RecoveryScan) {
        fs::write(
            dir.join(name),
            encrypt_container(&FIPS_KEY_256, AesMode::Cbc, &[iv; IV_LEN], &decoy_docx())
                .expect("encrypt"),
        )
        .expect("write");
        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(dir, &keys, &ScanOptions::default()).expect("scan");
        (keys, scan)
    }

    #[test]
    fn a_full_disk_stops_the_batch_before_the_first_file() {
        let dir = temp_dir("space-short");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 11);
        let entries_before = fs::read_dir(&dir).expect("read_dir").count();
        let out = dir.join("out");

        // 1 KiB free against a 32 MiB floor: the batch must not start.
        let report = apply_scan_with_space(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                checkpoint_dir: Some(out.clone()),
                ..ApplyOptions::default()
            },
            &space::SpacePolicy::default(),
            &space::FixedSpace(Some(1024)),
        );

        assert!(report.space_blocked, "the shortfall must be reported");
        assert!(report.recovered.is_empty());
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("not enough free space"));
        let plan = report.space.as_ref().expect("the plan is reported");
        assert!(plan.verdict.blocks());
        assert_eq!(plan.files, 1);
        assert_eq!(
            fs::read_dir(&dir).expect("read_dir").count(),
            entries_before,
            "a blocked batch writes nothing at all — not even a temporary file"
        );
        assert!(
            !out.exists() || fs::read_dir(&out).expect("read_dir").next().is_none(),
            "and nothing in the output folder — not even a checkpoint"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_roomy_disk_recovers_and_reports_the_numbers() {
        let dir = temp_dir("space-fits");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 12);

        let report = apply_scan_with_space(
            &scan,
            &keys,
            &ApplyOptions::default(),
            &space::SpacePolicy::default(),
            &space::FixedSpace(Some(10 * space::MIB * 1024)),
        );

        assert!(!report.space_blocked);
        assert_eq!(report.recovered.len(), 1);
        let plan = report.space.as_ref().expect("the plan is reported");
        assert_eq!(plan.verdict.name(), "fits");
        assert_eq!(plan.body_bytes, report.recovered[0].bytes);
        assert!(plan.to_json()["available_bytes"].as_u64().is_some());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unknown_figure_never_blocks_a_recovery() {
        let dir = temp_dir("space-unknown");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 13);

        let report = apply_scan_with_space(
            &scan,
            &keys,
            &ApplyOptions::default(),
            &space::SpacePolicy::default(),
            &space::UnknownSpace,
        );

        assert!(!report.space_blocked);
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(
            report.space.as_ref().expect("plan").verdict.name(),
            "unknown"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn files_that_will_not_be_written_are_not_counted_against_the_disk() {
        let dir = temp_dir("space-accounting");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 14);
        // A file the scan proved finished is skipped by the batch, so it needs no room.
        let mut resumed = scan.clone();
        resumed.files[0].already_recovered = true;

        let report = apply_scan_with_space(
            &resumed,
            &keys,
            &ApplyOptions::default(),
            &space::SpacePolicy::default(),
            &space::FixedSpace(Some(0)),
        );

        let plan = report.space.as_ref().expect("plan");
        assert_eq!(plan.files, 0);
        assert_eq!(plan.body_bytes, 0);
        assert!(!report.space_blocked, "nothing to write needs no room");
        assert_eq!(report.already_done.len(), 1);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_volume_that_runs_out_mid_batch_stops_between_files() {
        let dir = temp_dir("space-mid-batch");
        // 17 files so the re-check (every 16 written) actually fires.
        for index in 0..17u8 {
            fs::write(
                dir.join(format!("doc{index:02}.docx.locked")),
                encrypt_container(
                    &FIPS_KEY_256,
                    AesMode::Cbc,
                    &[20 + index; IV_LEN],
                    &decoy_docx(),
                )
                .expect("encrypt"),
            )
            .expect("write");
        }
        let keys = vec![candidate(0, &FIPS_KEY_256)];
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.verified(), 17);

        // Plenty at the start, nothing at the re-check: the probe counts calls so the first
        // (the plan) sees room and the second sees a volume that filled up meanwhile.
        struct FillingProbe(std::cell::Cell<usize>);
        impl space::SpaceProbe for FillingProbe {
            fn available_bytes(&self, _path: &Path) -> Option<u64> {
                let calls = self.0.get();
                self.0.set(calls + 1);
                if calls == 0 {
                    Some(1024 * space::MIB)
                } else {
                    Some(1024)
                }
            }
        }
        let probe = FillingProbe(std::cell::Cell::new(0));

        let report = apply_scan_with_space(
            &scan,
            &keys,
            &ApplyOptions::default(),
            &space::SpacePolicy::default(),
            &probe,
        );

        assert!(report.space_blocked);
        assert_eq!(report.recovered.len(), SPACE_RECHECK_EVERY);
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("less than the") && note.contains("safety margin")));
        // Everything written is whole and re-hashed; nothing is half written.
        for applied in &report.recovered {
            let bytes = fs::read(&applied.output_path).expect("read back");
            assert_eq!(sha256_hex(&bytes), applied.sha256);
        }

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_write_that_fails_leaves_no_temporary_behind() {
        let dir = temp_dir("space-temp-cleanup");
        // A directory where the plaintext should go makes `File::create` fail after the
        // temporary name was chosen; the temporary must not survive the failure.
        let target = dir.join("blocked");
        fs::create_dir_all(target.join("doc.docx")).expect("dir");

        let result = write_atomic(&target.join("doc.docx"), b"plaintext");

        assert!(result.is_err());
        let leftovers: Vec<_> = fs::read_dir(&target)
            .expect("read_dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".bwrecover-"))
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_encrypted_original_already_in_the_backup_folder_is_never_replaced() {
        let dir = temp_dir("backup-no-replace");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 15);
        let backup = dir.join("encrypted-backup");
        fs::create_dir_all(&backup).expect("mkdir");
        // What an earlier run saved under the same name: possibly the only copy left.
        fs::write(backup.join("a.docx.locked"), b"earlier encrypted original").expect("write");

        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                backup_dir: Some(backup.clone()),
                ..ApplyOptions::default()
            },
        );

        assert_eq!(
            fs::read(backup.join("a.docx.locked")).expect("read"),
            b"earlier encrypted original"
        );
        assert!(
            dir.join("a.docx.locked").is_file(),
            "the new original stays put"
        );
        assert!(
            !report.failed.is_empty(),
            "the user is told: {:?}",
            report.failed
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_original_can_still_be_moved_to_the_backup_folder() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("space-readonly-backup");
        let (keys, scan) = one_verified_file(&dir, "a.docx.locked", 15);
        let original = dir.join("a.docx.locked");
        let mut permissions = fs::metadata(&original).expect("metadata").permissions();
        permissions.set_mode(0o444);
        fs::set_permissions(&original, permissions).expect("chmod");

        let backup = dir.join("encrypted-backup");
        let report = apply_scan(
            &scan,
            &keys,
            &ApplyOptions {
                backup_dir: Some(backup.clone()),
                ..ApplyOptions::default()
            },
        );

        assert_eq!(report.recovered.len(), 1);
        assert!(
            report.recovered[0]
                .backup_path
                .as_ref()
                .is_some_and(|path| path.is_file()),
            "the read-only original reached the backup folder: {:?}",
            report.failed
        );

        fs::remove_dir_all(&dir).ok();
    }
}
