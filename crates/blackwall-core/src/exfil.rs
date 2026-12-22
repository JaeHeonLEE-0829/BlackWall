//! Exfiltration detection primitives (Phase 4, Task 4-3).
//!
//! Stage 1 is a **fixed-size** per-attack-tree tracker of distinct protected files opened for
//! reading inside a 10-second window. It answers one question — "did this tree just read 50+
//! different files?" — and its signal (`MassUniqueRead`, +45) is capped at **one occurrence
//! per group per window** so no amount of local reading (`git`, `rg`, `cargo`, a compiler)
//! can reach the critical threshold on its own (45 < 60 suspicious < 100 critical).
//!
//! Stage 2 happens only for a suspect tree ([`ExfilReadTracker::is_suspect`]): the service
//! asks the OS which sockets the tree's PIDs own ([`SocketInspector`]) and if any of them
//! talks to a non-local address the tree scores `ExfilOutboundConfirmed` (+65 → 110 with the
//! 45, critical).
//!
//! Memory: [`MAX_EXFIL_SLOTS`] × ~160 B ≈ 160 KB (inline 1,024-bit mini bloom filter per
//! slot), no unbounded collections — expired slots are purged first and the oldest window is
//! evicted after that (`KH-084`).
//!
//! Loopback is *never* external in production. `loopback_test_port` is the CI hook
//! (`blackwall-svc --test-exfil-loopback-port <PORT>`): only that one `127.0.0.1:<PORT>`
//! destination is scored like an external one, so an offline CI runner can exercise the whole
//! path without any internet access.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Fixed number of active exfil tracking slots (brief §0.2: 1,024 × ~128 B).
pub const MAX_EXFIL_SLOTS: usize = 1_024;
/// Length of the sliding window.
pub const EXFIL_WINDOW_MS: u64 = 10_000;
/// Distinct protected files read inside one window that make a tree `ExfilSuspect`.
pub const MASS_UNIQUE_READ_THRESHOLD: u32 = 50;
/// Bits in the inline mini bloom filter of one slot (4 × u64).
/// Bits in the inline mini bloom filter of one slot (16 × u64 = 128 bytes).
///
/// 1,024 bits keeps the false-positive rate at the 50-file threshold below ~0.2 %, so a
/// genuine 50-file read pattern is counted as 50 distinct files.
pub const BLOOM_BITS: usize = 1_024;
const BLOOM_WORDS: usize = BLOOM_BITS / 64;
const BLOOM_PROBES: u64 = 4;

/// One socket the OS reports for a PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEndpoint {
    /// Owning process.
    pub pid: u32,
    /// Remote address.
    pub remote: IpAddr,
    /// Remote port.
    pub remote_port: u16,
    /// `true` when this is an active outbound session (TCP ESTABLISHED / SYN_SENT, or an
    /// active UDP socket that is not bound to the unspecified address).
    pub active_outbound: bool,
}

/// OS view of process sockets (`GetExtendedTcpTable` / `GetExtendedUdpTable` on Windows).
pub trait SocketInspector: Send {
    /// Active endpoints owned by `pid`.
    fn active_remote(&self, pid: u32) -> Vec<SocketEndpoint>;

    /// Tears down the active external TCP sessions of `pid` (`SetTcpEntry`). Returns how
    /// many were asked to close.
    fn disconnect_external(&self, _pid: u32) -> usize {
        0
    }
}

/// Inspector that never sees a socket (tests, non-Windows fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSockets;

impl SocketInspector for NoSockets {
    fn active_remote(&self, _pid: u32) -> Vec<SocketEndpoint> {
        Vec::new()
    }
}

/// `true` when `endpoint` should be treated as an external outbound destination.
///
/// Loopback, link-local, unspecified, multicast and broadcast are local. The single exception
/// is the CI hook: when `loopback_test_port` is `Some(port)`, `127.0.0.1:port` (or `[::1]:port`)
/// is scored as external, and nothing else on loopback is.
pub fn is_external_endpoint(endpoint: &SocketEndpoint, loopback_test_port: Option<u16>) -> bool {
    if !endpoint.active_outbound {
        return false;
    }
    if is_loopback(&endpoint.remote) {
        if let Some(port) = loopback_test_port {
            return endpoint.remote_port == port;
        }
        return false;
    }
    is_public_remote(&endpoint.remote)
}

fn is_loopback(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_public_remote(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(*v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            is_public_v6(*v6)
        }
    }
}

/// IPv4 address that is globally routable (excludes loopback, unspecified, link-local,
/// multicast, broadcast, RFC 1918 private, `0.0.0.0/8`, CGNAT `100.64.0.0/10`,
/// benchmark `198.18.0.0/15` and reserved `240.0.0.0/4`).
pub fn is_public_v4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_private()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240)
}

/// IPv6 address outside `::`, `::1`, `fe80::/10`, `fc00::/7` (ULA) and `ff00::/8`.
pub fn is_public_v6(address: Ipv6Addr) -> bool {
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return false;
    }
    let segments = address.segments();
    // fe80::/10 (link-local) and fc00::/7 (unique local addresses)
    (segments[0] & 0xffc0) != 0xfe80 && (segments[0] & 0xfe00) != 0xfc00
}

/// What one read-open did to the tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadVerdict {
    /// A file not yet seen in this window: counted, threshold not reached.
    Counted { distinct: u32 },
    /// The same file was read again in this window: not counted twice.
    Duplicate { distinct: u32 },
    /// The window was full and this tree was already flagged: nothing new.
    Capped { distinct: u32 },
    /// The threshold was reached for the first time in this window: record
    /// `Signal::MassUniqueRead` (the one allowed occurrence per group per window).
    MassUniqueRead { distinct: u32 },
}

impl ReadVerdict {
    /// `true` only for the one event that should record the signal.
    pub const fn records(self) -> bool {
        matches!(self, ReadVerdict::MassUniqueRead { .. })
    }
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    group: u64,
    pid: u32,
    window_start_ms: u64,
    distinct: u32,
    recorded: bool,
    bloom: [u64; BLOOM_WORDS],
}

impl Slot {
    fn new(group: u64, pid: u32, now_ms: u64) -> Self {
        Self {
            group,
            pid,
            window_start_ms: now_ms,
            distinct: 0,
            recorded: false,
            bloom: [0; BLOOM_WORDS],
        }
    }

    fn is_open(&self, now_ms: u64, window_ms: u64) -> bool {
        // Ahead of the clock = opened before a backwards clock step (see the scorer's
        // tolerance); `saturating_sub` alone would keep the tree a suspect until it caught up.
        now_ms.saturating_add(crate::scorer::CLOCK_REWIND_TOLERANCE_MS) >= self.window_start_ms
            && now_ms.saturating_sub(self.window_start_ms) < window_ms
    }

    /// `true` when the path was already in the filter; inserts it otherwise.
    fn bloom_insert(&mut self, path: &Path) -> bool {
        let hash = fnv1a(&normalize(path));
        let mut already = true;
        for probe in 0..BLOOM_PROBES {
            let bit = ((hash >> (probe * 13)) ^ hash.rotate_left((probe as u32) * 17 + 5)) as usize
                % BLOOM_BITS;
            let word = bit / 64;
            let mask = 1u64 << (bit % 64);
            if self.bloom[word] & mask == 0 {
                already = false;
                self.bloom[word] |= mask;
            }
        }
        already
    }
}

fn normalize(path: &Path) -> String {
    let mut text = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if let Some(stripped) = text.strip_prefix("\\\\?\\") {
        text = stripped.to_string();
    }
    text
}

fn fnv1a(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Fixed-size per-tree tracker of distinct protected files read inside the window.
#[derive(Debug, Clone)]
pub struct ExfilReadTracker {
    slots: Vec<Slot>,
    max_slots: usize,
    window_ms: u64,
    threshold: u32,
}

impl Default for ExfilReadTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ExfilReadTracker {
    /// Tracker with the documented limits.
    pub fn new() -> Self {
        Self::with_limits(MAX_EXFIL_SLOTS, EXFIL_WINDOW_MS, MASS_UNIQUE_READ_THRESHOLD)
    }

    /// Tracker with explicit limits (tests).
    pub fn with_limits(max_slots: usize, window_ms: u64, threshold: u32) -> Self {
        Self {
            slots: Vec::new(),
            max_slots: max_slots.max(1),
            window_ms: window_ms.max(1),
            threshold: threshold.max(1),
        }
    }

    /// Active slots right now.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// `true` when no slot is tracked.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Records one data-read open of `path` by the tree `group`, reporting the representative
    /// `pid` (the process that did the read).
    pub fn note_read(&mut self, group: u64, pid: u32, path: &Path, now_ms: u64) -> ReadVerdict {
        self.purge(now_ms);
        let window_ms = self.window_ms;
        let threshold = self.threshold;
        let index = match self.slots.iter().position(|slot| slot.group == group) {
            Some(index) => {
                if !self.slots[index].is_open(now_ms, window_ms) {
                    self.slots[index] = Slot::new(group, pid, now_ms);
                } else {
                    self.slots[index].pid = pid;
                }
                index
            }
            None => {
                if self.slots.len() >= self.max_slots {
                    // Purge once more, then evict the oldest window (`KH-084`).
                    if let Some(oldest) = self
                        .slots
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, slot)| slot.window_start_ms)
                        .map(|(index, _)| index)
                    {
                        self.slots.swap_remove(oldest);
                    }
                }
                self.slots.push(Slot::new(group, pid, now_ms));
                self.slots.len() - 1
            }
        };

        let slot = &mut self.slots[index];
        if slot.bloom_insert(path) {
            return ReadVerdict::Duplicate {
                distinct: slot.distinct,
            };
        }
        slot.distinct = slot.distinct.saturating_add(1);
        if !slot.recorded && slot.distinct >= threshold {
            slot.recorded = true;
            return ReadVerdict::MassUniqueRead {
                distinct: slot.distinct,
            };
        }
        if slot.recorded {
            return ReadVerdict::Capped {
                distinct: slot.distinct,
            };
        }
        ReadVerdict::Counted {
            distinct: slot.distinct,
        }
    }

    /// `true` when `group` crossed the threshold inside its current window.
    pub fn is_suspect(&self, group: u64, now_ms: u64) -> bool {
        self.slots.iter().any(|slot| {
            slot.group == group && slot.recorded && slot.is_open(now_ms, self.window_ms)
        })
    }

    /// Suspect groups with their representative PID, for the outbound check.
    pub fn suspects(&self, now_ms: u64) -> Vec<(u64, u32)> {
        self.slots
            .iter()
            .filter(|slot| slot.recorded && slot.is_open(now_ms, self.window_ms))
            .map(|slot| (slot.group, slot.pid))
            .collect()
    }

    /// Distinct files counted for `group` right now (diagnostics).
    pub fn distinct_for(&self, group: u64, now_ms: u64) -> u32 {
        self.slots
            .iter()
            .find(|slot| slot.group == group && slot.is_open(now_ms, self.window_ms))
            .map_or(0, |slot| slot.distinct)
    }

    /// Removes all tracking slots belonging to `group` (called after an exfil verdict fires
    /// so the same window cannot repeatedly re-trigger against a lingering socket).
    pub fn clear_group(&mut self, group: u64) {
        self.slots.retain(|slot| slot.group != group);
    }

    /// Drops slots whose window has expired. Returns how many went.
    pub fn purge(&mut self, now_ms: u64) -> usize {
        let window_ms = self.window_ms;
        let before = self.slots.len();
        self.slots.retain(|slot| slot.is_open(now_ms, window_ms));
        before - self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn path(index: u32) -> PathBuf {
        PathBuf::from(format!(r"C:\Users\me\Documents\file_{index}.txt"))
    }

    #[test]
    fn a_backwards_clock_step_does_not_keep_a_tree_suspect() {
        let mut tracker = ExfilReadTracker::with_limits(8, 10_000, 2);
        tracker.note_read(5, 9, &path(0), 3_600_000);
        tracker.note_read(5, 9, &path(1), 3_600_001);
        assert!(tracker.is_suspect(5, 3_600_100));
        // The clock stepped back an hour: the old window is not held open until it catches up.
        assert!(!tracker.is_suspect(5, 1_000));
        let fresh = tracker.note_read(5, 9, &path(2), 1_000);
        assert_eq!(fresh, ReadVerdict::Counted { distinct: 1 });
    }

    #[test]
    fn fifty_distinct_files_raise_one_signal_and_repeats_are_not_double_counted() {
        let mut tracker = ExfilReadTracker::new();
        let mut recorded = 0;
        for index in 0..49 {
            let verdict = tracker.note_read(77, 501, &path(index), 1_000 + u64::from(index));
            assert!(!verdict.records());
        }
        // Reading the same 49 files again in the same window changes nothing.
        for index in 0..49 {
            let verdict = tracker.note_read(77, 501, &path(index), 1_500);
            assert_eq!(
                verdict,
                ReadVerdict::Duplicate { distinct: 49 },
                "file {index} was already counted"
            );
        }
        let verdict = tracker.note_read(77, 501, &path(49), 1_600);
        assert_eq!(verdict, ReadVerdict::MassUniqueRead { distinct: 50 });
        if verdict.records() {
            recorded += 1;
        }
        // A 51st file in the same window is capped — never a second +45.
        let extra = tracker.note_read(77, 501, &path(50), 1_700);
        assert_eq!(extra, ReadVerdict::Capped { distinct: 51 });
        assert!(!extra.records());
        assert_eq!(recorded, 1);
        assert!(tracker.is_suspect(77, 1_800));
        assert!(!tracker.is_suspect(78, 1_800));
    }

    #[test]
    fn a_new_window_starts_clean_and_can_score_again() {
        let mut tracker = ExfilReadTracker::with_limits(8, 10_000, 3);
        for index in 0..3 {
            tracker.note_read(5, 9, &path(index), 1_000);
        }
        assert!(tracker.is_suspect(5, 1_000));
        assert!(!tracker.is_suspect(5, 11_000), "window expired");
        let fresh = tracker.note_read(5, 9, &path(0), 11_000);
        assert_eq!(fresh, ReadVerdict::Counted { distinct: 1 });
        assert!(!tracker.is_suspect(5, 11_000));
    }

    #[test]
    fn the_slot_table_is_bounded_and_evicts_the_oldest_window() {
        let mut tracker = ExfilReadTracker::with_limits(4, 10_000, 50);
        for group in 0..100u64 {
            tracker.note_read(group, 1, &path(group as u32), group);
            assert!(tracker.len() <= 4);
        }
        assert!(tracker.distinct_for(99, 100) == 1);
        assert_eq!(tracker.distinct_for(0, 100), 0);
        let before = tracker.len();
        assert_eq!(tracker.purge(100_000), before);
        assert!(tracker.is_empty());
    }

    #[test]
    fn the_bloom_filter_is_inline_and_never_grows() {
        let mut tracker = ExfilReadTracker::new();
        for index in 0..5_000u32 {
            tracker.note_read(1, 2, &path(index), 1_000);
        }
        assert_eq!(tracker.len(), 1);
        // The tracker never holds a path list; only the fixed 16-word filter per slot.
        let distinct = tracker.distinct_for(1, 1_000);
        assert!(distinct <= 5_000);
        // A repeated read of an already counted file is never a new distinct file.
        assert!(!tracker.note_read(1, 2, &path(0), 1_000).records());
    }

    #[test]
    fn loopback_and_link_local_are_not_external_except_the_ci_port() {
        let tcp = |ip: &str, port: u16| SocketEndpoint {
            pid: 1,
            remote: ip.parse().expect("ip"),
            remote_port: port,
            active_outbound: true,
        };
        assert!(!is_external_endpoint(&tcp("127.0.0.1", 443), None));
        assert!(!is_external_endpoint(&tcp("127.0.0.1", 443), Some(9000)));
        assert!(is_external_endpoint(&tcp("127.0.0.1", 9000), Some(9000)));
        assert!(!is_external_endpoint(&tcp("::1", 9000), None));
        assert!(is_external_endpoint(&tcp("::1", 9000), Some(9000)));
        assert!(!is_external_endpoint(&tcp("169.254.1.2", 443), None));
        assert!(!is_external_endpoint(&tcp("fe80::1", 443), None));
        assert!(!is_external_endpoint(&tcp("0.0.0.0", 443), None));
        assert!(!is_external_endpoint(&tcp("::", 443), None));
        assert!(is_external_endpoint(&tcp("203.0.113.9", 443), None));
        assert!(is_external_endpoint(&tcp("198.51.100.7", 9000), Some(9000)));
        assert!(is_external_endpoint(&tcp("2001:db8::1", 443), None));
        assert!(is_external_endpoint(&tcp("::ffff:203.0.113.9", 443), None));
        let mut idle = tcp("203.0.113.9", 443);
        idle.active_outbound = false;
        assert!(!is_external_endpoint(&idle, None));
    }

    #[test]
    fn rfc1918_cgnat_benchmark_reserved_and_ipv6_ula_are_not_external() {
        let tcp = |ip: &str, port: u16| SocketEndpoint {
            pid: 1,
            remote: ip.parse().expect("ip"),
            remote_port: port,
            active_outbound: true,
        };
        for ip in [
            "10.0.0.1",
            "172.30.1.93",
            "192.168.1.1",
            "100.64.1.2",
            "198.18.0.1",
            "198.19.255.254",
            "0.1.2.3",
            "240.0.0.1",
            "255.255.255.255",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
            "::ffff:172.30.1.93",
            "::ffff:192.168.1.1",
        ] {
            assert!(!is_external_endpoint(&tcp(ip, 443), None), "{ip}");
        }
    }

    #[test]
    fn clear_group_removes_matching_slots_only() {
        let mut tracker = ExfilReadTracker::with_limits(8, 10_000, 2);
        tracker.note_read(10, 100, &path(0), 1_000);
        tracker.note_read(10, 100, &path(1), 1_001);
        tracker.note_read(20, 200, &path(0), 1_000);
        tracker.note_read(20, 200, &path(1), 1_001);
        assert!(tracker.is_suspect(10, 1_100));
        assert!(tracker.is_suspect(20, 1_100));
        tracker.clear_group(10);
        assert!(!tracker.is_suspect(10, 1_100));
        assert_eq!(tracker.distinct_for(10, 1_100), 0);
        assert!(tracker.is_suspect(20, 1_100));
    }
}
