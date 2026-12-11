//! Sampled Shannon entropy for early ransomware detection.
//!
//! Reading a multi-gigabyte file to score it would blow the resource budget
//! (idle RAM < 25 MB, idle CPU < 0.5 %). Instead we sample at most three 4 KiB
//! chunks — head, middle and tail — for a hard ceiling of 12 KiB per file, which is
//! enough to notice a low-entropy document turning into high-entropy ciphertext
//! (see `docs/KNOWHOW.md` KH-003).
//!
//! Entropy is reported in **bits per byte**: `0.0` for an empty or single-symbol
//! buffer, `8.0` for perfectly uniform random bytes.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Size of one sampled chunk (head / middle / tail).
pub const CHUNK_SIZE: usize = 4 * 1024;

/// Hard ceiling on bytes read per file: `3 * CHUNK_SIZE` = 12 KiB.
pub const MAX_SAMPLE_BYTES: usize = CHUNK_SIZE * 3;

/// Entropy at or above this value is treated as likely encrypted/compressed payload.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// A byte range that is sampled from a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SampleSpan {
    /// Absolute offset of the span in the file / buffer.
    pub start: u64,
    /// Number of bytes in the span (never more than [`CHUNK_SIZE`]).
    pub len: usize,
}

impl SampleSpan {
    /// Exclusive end offset of the span.
    pub fn end(&self) -> u64 {
        self.start + self.len as u64
    }
}

/// Result of sampling one file or in-memory buffer.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropySample {
    /// Shannon entropy over the sampled bytes, in bits per byte.
    pub entropy: f64,
    /// Number of bytes actually sampled (0..=[`MAX_SAMPLE_BYTES`]).
    pub sampled_bytes: usize,
    /// Spans that were sampled, ordered by start offset.
    pub spans: Vec<SampleSpan>,
    /// Total length of the source, in bytes.
    pub file_len: u64,
}

impl EntropySample {
    /// `true` when enough bytes were sampled and the entropy reached
    /// [`HIGH_ENTROPY_THRESHOLD`].
    pub fn is_high_entropy(&self) -> bool {
        self.sampled_bytes > 0 && self.entropy >= HIGH_ENTROPY_THRESHOLD
    }
}

/// Shannon entropy of `bytes` in bits per byte.
///
/// Returns `0.0` for an empty slice.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }

    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in counts.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / total;
        entropy -= p * p.log2();
    }
    entropy
}

/// Planned sample spans for a source of `file_len` bytes.
///
/// * `0` bytes → no spans.
/// * `1..=12 KiB` → one span covering the whole source (cheap and exact).
/// * `> 12 KiB` → head `[0, 4 KiB)`, middle (centered) and tail `(len - 4 KiB, len]`.
///
/// The returned spans never overlap and are sorted by start offset.
pub fn plan_spans(file_len: u64) -> Vec<SampleSpan> {
    if file_len == 0 {
        return Vec::new();
    }
    if file_len <= MAX_SAMPLE_BYTES as u64 {
        return vec![SampleSpan {
            start: 0,
            len: file_len as usize,
        }];
    }

    let head = SampleSpan {
        start: 0,
        len: CHUNK_SIZE,
    };
    let mid_start = (file_len / 2).saturating_sub((CHUNK_SIZE / 2) as u64);
    let middle = SampleSpan {
        start: mid_start,
        len: CHUNK_SIZE,
    };
    let tail = SampleSpan {
        start: file_len - CHUNK_SIZE as u64,
        len: CHUNK_SIZE,
    };

    let mut spans = vec![head, middle, tail];
    spans.sort_by_key(|span| span.start);
    spans
}

/// Samples `data` with the same head/middle/tail policy used for files.
pub fn sample_entropy(data: &[u8]) -> EntropySample {
    let spans = plan_spans(data.len() as u64);
    let mut sampled = Vec::with_capacity(MAX_SAMPLE_BYTES);
    for span in &spans {
        let start = span.start as usize;
        sampled.extend_from_slice(&data[start..start + span.len]);
    }

    EntropySample {
        entropy: shannon_entropy(&sampled),
        sampled_bytes: sampled.len(),
        spans,
        file_len: data.len() as u64,
    }
}

/// Samples a file on disk without ever reading more than 12 KiB.
///
/// A file that shrinks between `metadata()` and the reads is handled gracefully:
/// short reads simply contribute fewer bytes.
pub fn sample_entropy_file(path: &Path) -> io::Result<EntropySample> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let spans = plan_spans(file_len);

    let mut sampled = Vec::with_capacity(spans.iter().map(|span| span.len).sum());
    for span in &spans {
        file.seek(SeekFrom::Start(span.start))?;
        let mut chunk = vec![0u8; span.len];
        let mut filled = 0usize;
        while filled < span.len {
            let read = file.read(&mut chunk[filled..])?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        sampled.extend_from_slice(&chunk[..filled]);
    }

    Ok(EntropySample {
        entropy: shannon_entropy(&sampled),
        sampled_bytes: sampled.len(),
        spans,
        file_len,
    })
}

/// Signed entropy change `after - before` across a modification.
///
/// Ransomware rewrites a document into ciphertext, so a large positive delta on a
/// previously low-entropy file is the interesting direction.
pub fn entropy_delta(before: f64, after: f64) -> f64 {
    after - before
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    /// Deterministic xorshift64* generator so "random" tests never flake on content.
    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let value = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn temp_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("blackwall-test-{}-{}", std::process::id(), name));
        path
    }

    #[test]
    fn empty_buffer_has_zero_entropy_and_no_spans() {
        let sample = sample_entropy(&[]);
        assert_eq!(sample.entropy, 0.0);
        assert_eq!(sample.sampled_bytes, 0);
        assert!(sample.spans.is_empty());
        assert!(!sample.is_high_entropy());
    }

    #[test]
    fn small_buffer_below_12k_is_read_whole() {
        let data = b"BlackWall canary decoy content for a small document.\n";
        let sample = sample_entropy(data);
        assert_eq!(sample.spans.len(), 1);
        assert_eq!(
            sample.spans[0],
            SampleSpan {
                start: 0,
                len: data.len()
            }
        );
        assert_eq!(sample.sampled_bytes, data.len());
        assert_eq!(sample.file_len, data.len() as u64);
        assert!(sample.entropy < 5.0, "text entropy was {}", sample.entropy);
    }

    #[test]
    fn large_buffer_samples_three_non_overlapping_chunks() {
        let data = pseudo_random_bytes(100_000, 0x9E37_79B9_7F4A_7C15);
        let sample = sample_entropy(&data);
        assert_eq!(sample.file_len, 100_000);
        assert_eq!(sample.sampled_bytes, MAX_SAMPLE_BYTES);
        assert_eq!(sample.spans.len(), 3);
        assert_eq!(
            sample.spans[0],
            SampleSpan {
                start: 0,
                len: CHUNK_SIZE
            }
        );
        assert_eq!(
            sample.spans[2],
            SampleSpan {
                start: 100_000 - CHUNK_SIZE as u64,
                len: CHUNK_SIZE
            }
        );
        for pair in sample.spans.windows(2) {
            assert!(pair[0].end() <= pair[1].start, "spans overlap: {:?}", pair);
        }
        assert!(
            sample.entropy >= HIGH_ENTROPY_THRESHOLD,
            "random entropy was {}",
            sample.entropy
        );
        assert!(sample.is_high_entropy());
    }

    #[test]
    fn overlapping_boundary_of_12288_bytes_never_double_counts() {
        let data = pseudo_random_bytes(MAX_SAMPLE_BYTES + 1, 42);
        let sample = sample_entropy(&data);
        assert_eq!(sample.spans.len(), 3);
        assert_eq!(sample.sampled_bytes, MAX_SAMPLE_BYTES);
        let mut total = 0u64;
        for span in &sample.spans {
            assert!(span.end() <= sample.file_len);
            total += span.len as u64;
        }
        assert_eq!(total, MAX_SAMPLE_BYTES as u64);
    }

    #[test]
    fn repeated_text_stays_low_entropy_while_random_bytes_are_high() {
        let text = "invoice total budget meeting notes quarterly report ".repeat(300);
        let text_entropy = shannon_entropy(text.as_bytes());
        assert!(text_entropy < 4.5, "text entropy was {text_entropy}");

        let random = pseudo_random_bytes(12_288, 7);
        let random_entropy = shannon_entropy(&random);
        assert!(random_entropy > 7.0, "random entropy was {random_entropy}");
        assert!(entropy_delta(text_entropy, random_entropy) > 1.5);
    }

    #[test]
    fn single_symbol_has_zero_entropy() {
        assert_eq!(shannon_entropy(&[0u8; 4096]), 0.0);
        assert_eq!(shannon_entropy(&[0xAB]), 0.0);
    }

    #[test]
    fn one_byte_spans_are_planned_for_tiny_files() {
        assert_eq!(plan_spans(0), Vec::new());
        assert_eq!(plan_spans(1), vec![SampleSpan { start: 0, len: 1 }]);
        assert_eq!(plan_spans(MAX_SAMPLE_BYTES as u64)[0].len, MAX_SAMPLE_BYTES);
    }

    #[test]
    fn file_sampling_matches_in_memory_sampling() {
        let data = {
            let mut bytes = pseudo_random_bytes(50_000, 3);
            bytes[..CHUNK_SIZE].fill(0);
            bytes
        };
        let path = temp_path("entropy-sampled.bin");
        {
            let mut file = File::create(&path).expect("create temp file");
            file.write_all(&data).expect("write temp file");
        }

        let from_file = sample_entropy_file(&path).expect("sample file");
        let in_memory = sample_entropy(&data);
        std::fs::remove_file(&path).ok();

        assert_eq!(from_file.file_len, in_memory.file_len);
        assert_eq!(from_file.sampled_bytes, in_memory.sampled_bytes);
        assert_eq!(from_file.spans, in_memory.spans);
        assert!((from_file.entropy - in_memory.entropy).abs() < f64::EPSILON);
    }

    #[test]
    fn empty_file_is_handled() {
        let path = temp_path("entropy-empty.bin");
        File::create(&path).expect("create empty file");
        let sample = sample_entropy_file(&path).expect("sample empty file");
        std::fs::remove_file(&path).ok();

        assert_eq!(sample.file_len, 0);
        assert_eq!(sample.sampled_bytes, 0);
        assert_eq!(sample.entropy, 0.0);
        assert!(sample.spans.is_empty());
    }
}
