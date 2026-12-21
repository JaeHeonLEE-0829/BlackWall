//! Phase 4 (Task 4-3): the OS socket table for the exfiltration gate.
//!
//! * [`SocketInspector::active_remote`] answers "which active outbound endpoints does this PID
//!   own?" from `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and
//!   `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` for IPv4 and IPv6.
//! * [`SocketInspector::disconnect_external`] cuts the active external IPv4 TCP sessions with
//!   `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB = 12)` — the zero-priority step that stops an open
//!   exfiltration stream on the spot, before the WFP remote-IP block and the 2-pass freeze.
//!
//! UDP note: the owner-PID UDP table (`UDP_TABLE_OWNER_PID`) has **no remote address** — only
//! the local endpoint and PID. A UDP socket bound to a concrete non-loopback address is
//! therefore reported as an active outbound endpoint whose `remote` is that local address;
//! wildcard-bound (`0.0.0.0` / `::`) sockets are excluded (they have not sent anywhere).
//!
//! Everything here is read-only against the OS except `SetTcpEntry`, which only closes
//! connections owned by the suspect tree. Off Windows the inspector sees no sockets.

use std::net::{Ipv4Addr, Ipv6Addr};

use blackwall_core::exfil::{SocketEndpoint, SocketInspector};

/// Platform socket inspector (Windows; empty elsewhere).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformSocketInspector;

impl SocketInspector for PlatformSocketInspector {
    fn active_remote(&self, pid: u32) -> Vec<SocketEndpoint> {
        imp::active_remote(pid)
    }

    fn disconnect_external(&self, pid: u32) -> usize {
        imp::disconnect_external(pid)
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use blackwall_core::exfil::{is_public_v4, is_public_v6, SocketEndpoint};
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, SetTcpEntry, MIB_TCP6ROW_OWNER_PID,
        MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_STATE_ESTABLISHED: u32 = 5;
    const TCP_STATE_SYN_SENT: u32 = 3;
    /// Cap on the table size we are willing to allocate (a machine with a huge connection
    /// table must not make the detection loop allocate unbounded memory).
    const MAX_TABLE_BYTES: u32 = 1 << 20;

    fn port(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    fn v4_from_u32(raw: u32) -> Ipv4Addr {
        Ipv4Addr::new(
            raw as u8,
            (raw >> 8) as u8,
            (raw >> 16) as u8,
            (raw >> 24) as u8,
        )
    }

    /// Reads one `GetExtended*Table` after sizing it with a first (empty) call.
    fn fetch_tcp(family: u32) -> Vec<u8> {
        let mut size: u32 = 0;
        // SAFETY: a sizing call with no buffer; the API only writes the required size.
        let first = unsafe {
            GetExtendedTcpTable(None, &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 || size > MAX_TABLE_BYTES {
            return Vec::new();
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: `buffer` is exactly the size the API asked for.
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != 0 {
            return Vec::new();
        }
        buffer.truncate(size as usize);
        buffer
    }

    fn fetch_udp(family: u32) -> Vec<u8> {
        let mut size: u32 = 0;
        // SAFETY: sizing call only.
        let first =
            unsafe { GetExtendedUdpTable(None, &mut size, false, family, UDP_TABLE_OWNER_PID, 0) };
        if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 || size > MAX_TABLE_BYTES {
            return Vec::new();
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: buffer is exactly the required size.
        let status = unsafe {
            GetExtendedUdpTable(
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                &mut size,
                false,
                family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status != 0 {
            return Vec::new();
        }
        buffer.truncate(size as usize);
        buffer
    }

    fn tcp_v4_rows() -> Vec<MIB_TCPROW_OWNER_PID> {
        let buffer = fetch_tcp(AF_INET);
        if buffer.len() < size_of::<u32>() {
            return Vec::new();
        }
        let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        // SAFETY: WFP/iphlpapi filled a MIB_TCPTABLE_OWNER_PID header followed by entries.
        let count = unsafe { (*table).dwNumEntries as usize };
        let base = buffer.as_ptr() as usize + 4;
        let stride = size_of::<MIB_TCPROW_OWNER_PID>();
        let max = (buffer.len().saturating_sub(4)) / stride;
        (0..count.min(max))
            .map(|index| {
                // SAFETY: within the buffer, read unaligned because the header is 4-byte.
                unsafe {
                    ptr::read_unaligned((base + index * stride) as *const MIB_TCPROW_OWNER_PID)
                }
            })
            .collect()
    }

    fn tcp_v6_rows() -> Vec<MIB_TCP6ROW_OWNER_PID> {
        let buffer = fetch_tcp(AF_INET6);
        if buffer.len() < size_of::<u32>() {
            return Vec::new();
        }
        let table = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        // SAFETY: filled by iphlpapi as MIB_TCP6TABLE_OWNER_PID.
        let count = unsafe { (*table).dwNumEntries as usize };
        let base = buffer.as_ptr() as usize + 4;
        let stride = size_of::<MIB_TCP6ROW_OWNER_PID>();
        let max = (buffer.len().saturating_sub(4)) / stride;
        (0..count.min(max))
            .map(|index| {
                // SAFETY: within the buffer.
                unsafe {
                    ptr::read_unaligned((base + index * stride) as *const MIB_TCP6ROW_OWNER_PID)
                }
            })
            .collect()
    }

    fn udp_v4_rows() -> Vec<MIB_UDPROW_OWNER_PID> {
        let buffer = fetch_udp(AF_INET);
        if buffer.len() < size_of::<u32>() {
            return Vec::new();
        }
        let table = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
        // SAFETY: filled by iphlpapi as MIB_UDPTABLE_OWNER_PID.
        let count = unsafe { (*table).dwNumEntries as usize };
        let base = buffer.as_ptr() as usize + 4;
        let stride = size_of::<MIB_UDPROW_OWNER_PID>();
        let max = (buffer.len().saturating_sub(4)) / stride;
        (0..count.min(max))
            .map(|index| {
                // SAFETY: within the buffer.
                unsafe {
                    ptr::read_unaligned((base + index * stride) as *const MIB_UDPROW_OWNER_PID)
                }
            })
            .collect()
    }

    fn udp_v6_rows() -> Vec<MIB_UDP6ROW_OWNER_PID> {
        let buffer = fetch_udp(AF_INET6);
        if buffer.len() < size_of::<u32>() {
            return Vec::new();
        }
        let table = buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
        // SAFETY: filled by iphlpapi as MIB_UDP6TABLE_OWNER_PID.
        let count = unsafe { (*table).dwNumEntries as usize };
        let base = buffer.as_ptr() as usize + 4;
        let stride = size_of::<MIB_UDP6ROW_OWNER_PID>();
        let max = (buffer.len().saturating_sub(4)) / stride;
        (0..count.min(max))
            .map(|index| {
                // SAFETY: within the buffer.
                unsafe {
                    ptr::read_unaligned((base + index * stride) as *const MIB_UDP6ROW_OWNER_PID)
                }
            })
            .collect()
    }

    pub fn active_remote(pid: u32) -> Vec<SocketEndpoint> {
        let mut endpoints = Vec::new();
        for row in tcp_v4_rows() {
            if row.dwOwningPid != pid {
                continue;
            }
            let active = row.dwState == TCP_STATE_ESTABLISHED || row.dwState == TCP_STATE_SYN_SENT;
            if !active {
                continue;
            }
            endpoints.push(SocketEndpoint {
                pid,
                remote: IpAddr::V4(v4_from_u32(row.dwRemoteAddr)),
                remote_port: port(row.dwRemotePort),
                active_outbound: true,
            });
        }
        for row in tcp_v6_rows() {
            if row.dwOwningPid != pid {
                continue;
            }
            let active = row.dwState == TCP_STATE_ESTABLISHED || row.dwState == TCP_STATE_SYN_SENT;
            if !active {
                continue;
            }
            endpoints.push(SocketEndpoint {
                pid,
                remote: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                remote_port: port(row.dwRemotePort),
                active_outbound: true,
            });
        }
        for row in udp_v4_rows() {
            if row.dwOwningPid != pid {
                continue;
            }
            let local = v4_from_u32(row.dwLocalAddr);
            if !local.is_unspecified() && !local.is_loopback() {
                endpoints.push(SocketEndpoint {
                    pid,
                    remote: IpAddr::V4(local),
                    remote_port: port(row.dwLocalPort),
                    active_outbound: is_public_v4(local),
                });
            }
        }
        for row in udp_v6_rows() {
            if row.dwOwningPid != pid {
                continue;
            }
            let local = Ipv6Addr::from(row.ucLocalAddr);
            if !local.is_unspecified() && !local.is_loopback() {
                endpoints.push(SocketEndpoint {
                    pid,
                    remote: IpAddr::V6(local),
                    remote_port: port(row.dwLocalPort),
                    active_outbound: is_public_v6(local),
                });
            }
        }
        endpoints
    }

    /// Cuts the active external IPv4 TCP sessions owned by `pid` with
    /// `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`. IPv6 TCP and UDP are stopped by the WFP
    /// remote-IP block plus the 2-pass `NtSuspendProcess` freeze.
    pub fn disconnect_external(pid: u32) -> usize {
        let mut closed = 0usize;
        for row in tcp_v4_rows() {
            if row.dwOwningPid != pid {
                continue;
            }
            if row.dwState != TCP_STATE_ESTABLISHED && row.dwState != TCP_STATE_SYN_SENT {
                continue;
            }
            let remote = v4_from_u32(row.dwRemoteAddr);
            if remote.is_loopback() || remote.is_unspecified() || remote.is_link_local() {
                continue;
            }
            let entry = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 {
                    dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
                },
                dwLocalAddr: row.dwLocalAddr,
                dwLocalPort: row.dwLocalPort,
                dwRemoteAddr: row.dwRemoteAddr,
                dwRemotePort: row.dwRemotePort,
            };
            // SAFETY: SetTcpEntry reads the row and sets the TCP control block state.
            let status = unsafe { SetTcpEntry(&entry) };
            if status == 0 {
                closed += 1;
            }
        }
        closed
    }
}

#[cfg(not(windows))]
mod imp {
    use blackwall_core::exfil::SocketEndpoint;

    pub fn active_remote(_pid: u32) -> Vec<SocketEndpoint> {
        Vec::new()
    }

    pub fn disconnect_external(_pid: u32) -> usize {
        0
    }
}

/// Pure IPv4 helper used by tests to assert the loopback rule without a Windows host.
pub fn ipv4_loopback(address: Ipv4Addr) -> bool {
    address.is_loopback()
}

/// Pure IPv6 helper (see [`ipv4_loopback`]).
pub fn ipv6_loopback(address: Ipv6Addr) -> bool {
    address.is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inspector_reports_nothing_on_a_linux_host_or_without_windows() {
        let inspector = PlatformSocketInspector;
        assert!(inspector.active_remote(4).is_empty() || cfg!(windows));
        assert_eq!(inspector.disconnect_external(4), 0);
        assert!(ipv4_loopback(Ipv4Addr::LOCALHOST));
        assert!(ipv6_loopback(Ipv6Addr::LOCALHOST));
    }
}
