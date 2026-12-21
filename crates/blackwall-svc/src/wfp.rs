//! Windows Filtering Platform network isolation.
//!
//! Two modes (TDD 3.2.C), both implemented with a **dynamic** WFP session
//! (`FWPM_SESSION_FLAG_DYNAMIC`): every filter this process adds disappears when the
//! engine handle closes, so a crash can never leave the machine firewalled.
//!
//! * **Process block** — `FwpmGetAppIdFromFileName0` turns the frozen image into an
//!   ALE app id, then one blocking filter per IP family is added at
//!   `FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `_V6`. Even though the process is suspended, this
//!   stops a restart of the same binary from reaching its C2.
//! * **Host isolation** — blocking filters at the connect and receive-accept layers for
//!   both families, plus **permit** filters that keep the machine usable (TDD 3.2.C):
//!   loopback (`127.0.0.1`, `::1`, matched through
//!   `FWPM_CONDITION_FLAGS & FWP_CONDITION_FLAG_IS_LOOPBACK`) and DHCP (UDP 67/68 for
//!   IPv4, 547/546 for IPv6). Permits carry a heavier weight than the blocks, because WFP
//!   arbitration between a permit and a block at the same weight is not defined.
//!
//! The filter set is described by data ([`FilterSpec`]) built by pure functions
//! ([`process_block_specs`], [`host_isolation_specs`]) that are unit tested on Linux; the
//! Windows layer below only translates those specs into `FWPM_FILTER0` structures. That
//! way the loopback/DHCP exceptions are verified even though WFP itself cannot run here.
//!
//! Every failure is returned as [`OsError`] instead of panicking: network isolation is
//! best effort, and the responder records the error while still keeping the dump.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use blackwall_core::traits::{IsolationState, NetworkIsolator, OsError, ProcessId};

/// `FWP_CONDITION_FLAG_IS_LOOPBACK` — set on traffic that stays on the local machine.
pub const FLAG_IS_LOOPBACK: u32 = 0x0000_0001;
/// `IPPROTO_UDP`.
pub const IPPROTO_UDP: u8 = 17;
/// DHCPv4 server port (client → server).
pub const DHCP_V4_SERVER_PORT: u16 = 67;
/// DHCPv4 client port (server → client).
pub const DHCP_V4_CLIENT_PORT: u16 = 68;
/// DHCPv6 server port (client → server).
pub const DHCP_V6_SERVER_PORT: u16 = 547;
/// DHCPv6 client port (server → client).
pub const DHCP_V6_CLIENT_PORT: u16 = 546;

/// Weight of a permit filter: must beat [`BLOCK_WEIGHT`] so loopback and DHCP survive
/// host isolation.
pub const PERMIT_WEIGHT: u64 = 0x0000_0000_0002_0000;
/// Weight of a block filter.
pub const BLOCK_WEIGHT: u64 = 0x0000_0000_0001_0000;

/// ALE layers BlackWall installs filters at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterLayer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
    ConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
    ConnectV6,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`
    RecvAcceptV4,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`
    RecvAcceptV6,
}

impl FilterLayer {
    /// All four layers, in the order they are installed.
    pub const ALL: [FilterLayer; 4] = [
        FilterLayer::ConnectV4,
        FilterLayer::ConnectV6,
        FilterLayer::RecvAcceptV4,
        FilterLayer::RecvAcceptV6,
    ];

    /// Short name used in log lines and error messages.
    pub const fn name(self) -> &'static str {
        match self {
            FilterLayer::ConnectV4 => "connect_v4",
            FilterLayer::ConnectV6 => "connect_v6",
            FilterLayer::RecvAcceptV4 => "recv_accept_v4",
            FilterLayer::RecvAcceptV6 => "recv_accept_v6",
        }
    }

    /// `true` for the IPv4 layers.
    pub const fn is_v4(self) -> bool {
        matches!(self, FilterLayer::ConnectV4 | FilterLayer::RecvAcceptV4)
    }
}

/// One WFP match condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// `FWPM_CONDITION_ALE_APP_ID` — the image an outbound connection comes from.
    AppId(PathBuf),
    /// `FWPM_CONDITION_FLAGS` has `FWP_CONDITION_FLAG_IS_LOOPBACK`.
    Loopback,
    /// `FWPM_CONDITION_IP_PROTOCOL == IPPROTO_UDP`.
    Udp,
    /// `FWPM_CONDITION_IP_REMOTE_PORT == port`.
    RemotePort(u16),
    /// `FWPM_CONDITION_IP_LOCAL_PORT == port`.
    LocalPort(u16),
    /// Phase 4: `FWPM_CONDITION_IP_REMOTE_ADDRESS` equals one IPv4 address.
    ///
    /// WFP takes an IPv4 remote address as `FWP_UINT32` in **host byte order** (the four
    /// address bytes as they sit in `in_addr.S_addr`, i.e. `u32::from_ne_bytes(octets)`), not
    /// as a big-endian number.
    RemoteIpV4(Ipv4Addr),
    /// Phase 4: `FWPM_CONDITION_IP_REMOTE_ADDRESS` equals one IPv6 address
    /// (`FWP_BYTE_ARRAY16`, 16 bytes in network order).
    RemoteIpV6(Ipv6Addr),
}

/// What a filter does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    /// `FWP_ACTION_BLOCK`
    Block,
    /// `FWP_ACTION_PERMIT`
    Permit,
}

/// Declarative description of one filter, translated to `FWPM_FILTER0` on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    /// Layer the filter lives at.
    pub layer: FilterLayer,
    /// Conditions that must all match (an empty list matches everything at the layer).
    pub conditions: Vec<Condition>,
    /// Block or permit.
    pub action: FilterAction,
    /// Arbitration weight; higher wins.
    pub weight: u64,
    /// Display name (WFP requires one — KH-010).
    pub name: &'static str,
}

/// `true` when it is safe to attach a persistent WFP `AppId` block filter to `image`.
///
/// Empty paths and OS system binaries (including suspendable LOLBins such as `powershell.exe`
/// or `curl.exe`) are refused so a misattribution can never globally cut off networking for
/// the user's system tools.
pub fn is_safe_app_id_target(image: &Path, system_root: &Path) -> bool {
    !image.as_os_str().is_empty() && !blackwall_core::lineage::is_system_binary(image, system_root)
}

/// Filters that block one process image's outbound connections.
pub fn process_block_specs(image: &Path) -> Vec<FilterSpec> {
    let image = image.to_path_buf();
    [FilterLayer::ConnectV4, FilterLayer::ConnectV6]
        .into_iter()
        .map(|layer| FilterSpec {
            layer,
            conditions: vec![Condition::AppId(image.clone())],
            action: FilterAction::Block,
            weight: BLOCK_WEIGHT,
            name: "BlackWall process outbound block",
        })
        .collect()
}

/// Phase 4 (Task 4-3): block one remote IP on its address family, plus the optional
/// image-only block for a non-system binary.
///
/// System LOLBins (`%SystemRoot%\System32\powershell.exe`, `curl.exe`, …) must **not** get an
/// `AppId` filter: that would cut the user's own PowerShell/curl off for good. Their remote IP
/// is blocked and their threads are frozen instead. `app_id` is therefore only passed by the
/// caller when the image is a non-system binary.
pub fn exfil_block_specs(remote: IpAddr, app_id: Option<&Path>) -> Vec<FilterSpec> {
    let mut specs = Vec::with_capacity(3);
    // A loopback remote is only ever reported through the CI hook port; a host-wide block of
    // 127.0.0.1 would break every local TCP service, so only the image block is installed.
    if !remote.is_loopback() {
        match remote {
            IpAddr::V4(v4) => specs.push(FilterSpec {
                layer: FilterLayer::ConnectV4,
                conditions: vec![Condition::RemoteIpV4(v4)],
                action: FilterAction::Block,
                weight: BLOCK_WEIGHT,
                name: "BlackWall exfil remote ip v4 block",
            }),
            IpAddr::V6(v6) => specs.push(FilterSpec {
                layer: FilterLayer::ConnectV6,
                conditions: vec![Condition::RemoteIpV6(v6)],
                action: FilterAction::Block,
                weight: BLOCK_WEIGHT,
                name: "BlackWall exfil remote ip v6 block",
            }),
        }
    }
    if let Some(image) = app_id {
        let image = image.to_path_buf();
        for layer in [FilterLayer::ConnectV4, FilterLayer::ConnectV6] {
            specs.push(FilterSpec {
                layer,
                conditions: vec![Condition::AppId(image.clone())],
                action: FilterAction::Block,
                weight: BLOCK_WEIGHT,
                name: "BlackWall exfil non-system app block",
            });
        }
    }
    specs
}

/// Filters that isolate the whole host while keeping loopback and DHCP alive.
///
/// Permits come first in the list purely for readability; what matters is that
/// [`PERMIT_WEIGHT`] is greater than [`BLOCK_WEIGHT`].
pub fn host_isolation_specs() -> Vec<FilterSpec> {
    let mut specs = Vec::with_capacity(12);

    // 1. Loopback on both directions of both families: local IPC over TCP (a database, a
    //    dev server, the user's own tooling) must keep working during an emergency.
    for layer in FilterLayer::ALL {
        specs.push(FilterSpec {
            layer,
            conditions: vec![Condition::Loopback],
            action: FilterAction::Permit,
            weight: PERMIT_WEIGHT,
            name: "BlackWall host isolation loopback permit",
        });
    }

    // 2. DHCP: a machine that loses its lease cannot recover, and DHCP is broadcast UDP
    //    that never reaches the internet. Requests leave from a wildcard source port to
    //    the server port, replies arrive addressed to the client port.
    specs.push(FilterSpec {
        layer: FilterLayer::ConnectV4,
        conditions: vec![Condition::Udp, Condition::RemotePort(DHCP_V4_SERVER_PORT)],
        action: FilterAction::Permit,
        weight: PERMIT_WEIGHT,
        name: "BlackWall host isolation dhcpv4 request permit",
    });
    specs.push(FilterSpec {
        layer: FilterLayer::RecvAcceptV4,
        conditions: vec![Condition::Udp, Condition::LocalPort(DHCP_V4_CLIENT_PORT)],
        action: FilterAction::Permit,
        weight: PERMIT_WEIGHT,
        name: "BlackWall host isolation dhcpv4 reply permit",
    });
    specs.push(FilterSpec {
        layer: FilterLayer::ConnectV6,
        conditions: vec![Condition::Udp, Condition::RemotePort(DHCP_V6_SERVER_PORT)],
        action: FilterAction::Permit,
        weight: PERMIT_WEIGHT,
        name: "BlackWall host isolation dhcpv6 request permit",
    });
    specs.push(FilterSpec {
        layer: FilterLayer::RecvAcceptV6,
        conditions: vec![Condition::Udp, Condition::LocalPort(DHCP_V6_CLIENT_PORT)],
        action: FilterAction::Permit,
        weight: PERMIT_WEIGHT,
        name: "BlackWall host isolation dhcpv6 reply permit",
    });

    // 3. Everything else, in both directions of both families.
    for layer in FilterLayer::ALL {
        specs.push(FilterSpec {
            layer,
            conditions: Vec::new(),
            action: FilterAction::Block,
            weight: BLOCK_WEIGHT,
            name: "BlackWall host isolation",
        });
    }

    specs
}

/// WFP-backed isolator.
#[derive(Debug, Default)]
pub struct PlatformNetworkIsolator {
    #[cfg(windows)]
    inner: std::sync::Mutex<imp::WfpState>,
}

impl PlatformNetworkIsolator {
    /// Creates an isolator; the WFP engine is opened on first use.
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when host-wide isolation is currently active.
    pub fn host_isolated(&self) -> bool {
        matches!(self.isolation_state(), IsolationState::HostIsolated)
    }
}

impl NetworkIsolator for PlatformNetworkIsolator {
    fn block_process(&self, pid: ProcessId, image_path: &Path) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            self.with_state(|state| state.block_process(pid.as_u32(), image_path))
        }

        #[cfg(not(windows))]
        {
            let _ = (pid, image_path);
            Err(OsError::new("WFP", "network isolation requires Windows"))
        }
    }

    fn block_remote_endpoint(
        &self,
        pid: ProcessId,
        remote: IpAddr,
        image_path: Option<&Path>,
    ) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            self.with_state(|state| state.block_remote(pid.as_u32(), remote, image_path))
        }

        #[cfg(not(windows))]
        {
            let _ = (pid, remote, image_path);
            Err(OsError::new("WFP", "network isolation requires Windows"))
        }
    }

    fn unblock_process(&self, pid: ProcessId) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            self.with_state(|state| state.unblock_process(pid.as_u32()))
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(OsError::new("WFP", "network isolation requires Windows"))
        }
    }

    fn isolate_host(&self) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            self.with_state(imp::WfpState::isolate_host)
        }

        #[cfg(not(windows))]
        {
            Err(OsError::new("WFP", "host isolation requires Windows"))
        }
    }

    fn unisolate_host(&self) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            self.with_state(imp::WfpState::unisolate_host)
        }

        #[cfg(not(windows))]
        {
            Err(OsError::new("WFP", "host isolation requires Windows"))
        }
    }

    fn isolation_state(&self) -> IsolationState {
        #[cfg(windows)]
        {
            match self.inner.lock() {
                Ok(state) => state.state(),
                Err(_) => IsolationState::Normal,
            }
        }

        #[cfg(not(windows))]
        {
            IsolationState::Normal
        }
    }
}

#[cfg(windows)]
impl PlatformNetworkIsolator {
    fn with_state<T>(
        &self,
        action: impl FnOnce(&mut imp::WfpState) -> Result<T, OsError>,
    ) -> Result<T, OsError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OsError::new("WFP", "isolator state poisoned"))?;
        action(&mut state)
    }
}

/// `true` when this platform can install WFP filters.
pub const fn available() -> bool {
    cfg!(windows)
}

/// Removes **every** WFP filter BlackWall owns, whoever installed it.
///
/// This is the emergency escape hatch (`blackwall-svc --unisolate`): it opens a *static*
/// engine session so it can see and delete objects created by another session (a wedged
/// service, a console copy from an older build), enumerates every filter in the system,
/// keeps the ones whose `subLayerKey` is BlackWall's, deletes them, then deletes the
/// sub-layer itself so nothing of ours is left to explain later.
///
/// Enumeration rather than remembered ids on purpose: the ids a running service holds in
/// memory die with it, and the whole point is to clean up after a process that is gone or
/// stuck.
#[cfg(windows)]
pub fn purge_blackwall_filters(dry_run: bool) -> Result<crate::isolation::PurgeOutcome, OsError> {
    imp::purge(dry_run)
}

/// Host isolation is a Windows feature; elsewhere there is never anything to remove.
#[cfg(not(windows))]
pub fn purge_blackwall_filters(dry_run: bool) -> Result<crate::isolation::PurgeOutcome, OsError> {
    Ok(crate::isolation::PurgeOutcome {
        dry_run,
        ..Default::default()
    })
}

#[cfg(windows)]
mod imp {
    use std::net::{IpAddr, Ipv6Addr};
    use std::path::Path;

    use blackwall_core::traits::{IsolationState, OsError};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
        FwpmSubLayerGetByKey0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
        FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS_V4, FWPM_CONDITION_IP_REMOTE_ADDRESS_V6,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_FILTER_ENUM_TEMPLATE0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
        FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_FILTER_ENUM_TYPE, FWP_MATCH_EQUAL,
        FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_VALUE0,
        FWP_VALUE0_0,
    };

    use super::{
        exfil_block_specs, host_isolation_specs, process_block_specs, Condition, FilterAction,
        FilterLayer, FilterSpec, FLAG_IS_LOOPBACK, IPPROTO_UDP,
    };

    /// Sub-layer that owns BlackWall's filters.
    const SUBLAYER_KEY: GUID = GUID::from_u128(0x4b57_9f4d_1c4a_4c11_9a2e_6d1f_8b3c_7d50);
    /// `RPC_C_AUTHN_WINNT`.
    const RPC_C_AUTHN_WINNT: u32 = 10;
    /// `FWP_E_ALREADY_EXISTS`
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
    /// `FWP_E_FILTER_NOT_FOUND`
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    /// `FWP_E_SUBLAYER_NOT_FOUND`
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
    /// `FWP_E_IN_USE`
    const FWP_E_IN_USE: u32 = 0x8032_004a;
    /// `FWP_FILTER_ENUM_FULL` (the C enum's first value) as windows-rs names it.
    const FWP_FILTER_ENUM_FULL: FWP_FILTER_ENUM_TYPE = FWP_FILTER_ENUM_TYPE(0);
    /// `FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED`: also find filters someone disabled by hand.
    const FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED: u32 = 0x0000_0010;
    /// How many filters one `FwpmFilterEnum0` round returns.
    const ENUM_BATCH: u32 = 128;
    /// Upper bound on enumeration rounds per layer (128 filters each; a machine with
    /// thousands of firewall rules is still far below this).
    const MAX_ENUM_ROUNDS: usize = 512;

    /// How the enumeration template is filled in.
    ///
    /// `actionMask = 0xFFFFFFFF` means "ignore the filter's action type". A zero mask means
    /// *no filter matches*, and `FwpmFilterCreateEnumHandle0` then answers
    /// `FWP_E_NEVER_MATCH` (0x80320033) — which is exactly what run 48993061486 reported.
    /// The published structure has no `providerData` member (fwpmtypes.h); an earlier attempt
    /// to "fix" the binding by adding one made the call crash with 0xC0000005, because every
    /// field after it landed at the wrong offset (KH-067).
    const ACTION_MASK_IGNORE: u32 = 0xFFFF_FFFF;

    struct Engine {
        handle: HANDLE,
    }

    impl std::fmt::Debug for Engine {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Engine").finish_non_exhaustive()
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            if !self.handle.is_invalid() {
                // SAFETY: the handle was returned by FwpmEngineOpen0 and is owned here.
                unsafe {
                    let _ = FwpmEngineClose0(self.handle);
                }
            }
        }
    }

    /// One process whose outbound traffic is blocked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ProcessFilters {
        pid: u32,
        filter_ids: Vec<u64>,
    }

    /// WFP state kept behind a mutex for the whole service lifetime.
    #[derive(Debug, Default)]
    pub struct WfpState {
        engine: Option<Engine>,
        processes: Vec<ProcessFilters>,
        host_filters: Vec<u64>,
        host_isolated: bool,
    }

    // The raw engine handle is only dereferenced while the owning mutex is held.
    unsafe impl Send for WfpState {}

    impl WfpState {
        /// Current isolation state reported to the tray.
        pub fn state(&self) -> IsolationState {
            if self.host_isolated {
                return IsolationState::HostIsolated;
            }
            if !self.processes.is_empty() {
                return IsolationState::ProcessBlocked(
                    self.processes.iter().map(|entry| entry.pid).collect(),
                );
            }
            IsolationState::Normal
        }

        /// Blocks outbound connections for one process image.
        pub fn block_process(&mut self, pid: u32, image: &Path) -> Result<(), OsError> {
            let system_root = crate::freezer::platform_system_root();
            if !super::is_safe_app_id_target(image, &system_root) {
                return Err(OsError::new(
                    "WFP",
                    "refused global AppId block for empty or system binary",
                ));
            }
            if self.processes.iter().any(|entry| entry.pid == pid) {
                return Ok(());
            }

            let handle = self.ensure_engine()?;
            // An external `--unisolate` deletes the sub-layer; re-adding it is idempotent
            // (FWP\_E\_ALREADY\_EXISTS is tolerated) and keeps a later block working.
            add_sublayer(handle)?;
            let specs = process_block_specs(image);

            let mut filter_ids = Vec::with_capacity(specs.len());
            let mut failure = None;
            for spec in &specs {
                match add_spec(handle, spec) {
                    Ok(id) => filter_ids.push(id),
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                }
            }

            if let Some(err) = failure {
                for id in filter_ids {
                    // SAFETY: ids were returned by FwpmFilterAdd0 in this session.
                    unsafe {
                        let _ = FwpmFilterDeleteById0(handle, id);
                    }
                }
                return Err(err);
            }

            self.processes.push(ProcessFilters { pid, filter_ids });
            Ok(())
        }

        /// Removes the block for one process.
        pub fn unblock_process(&mut self, pid: u32) -> Result<(), OsError> {
            let Some(engine) = self.engine.as_ref() else {
                self.processes.retain(|entry| entry.pid != pid);
                return Ok(());
            };
            let mut kept = Vec::with_capacity(self.processes.len());
            for entry in self.processes.drain(..) {
                if entry.pid == pid {
                    for id in entry.filter_ids {
                        // SAFETY: id came from FwpmFilterAdd0 in this session.
                        unsafe {
                            let _ = FwpmFilterDeleteById0(engine.handle, id);
                        }
                    }
                } else {
                    kept.push(entry);
                }
            }
            self.processes = kept;
            Ok(())
        }

        /// Phase 4 (Task 4-3): blocks one remote IP (and the image, when given).
        pub fn block_remote(
            &mut self,
            pid: u32,
            remote: IpAddr,
            app_id: Option<&Path>,
        ) -> Result<(), OsError> {
            let handle = self.ensure_engine()?;
            add_sublayer(handle)?;
            let specs = exfil_block_specs(remote, app_id);
            let mut filter_ids = Vec::with_capacity(specs.len());
            let mut failure = None;
            for spec in &specs {
                match add_spec(handle, spec) {
                    Ok(id) => filter_ids.push(id),
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                }
            }
            if let Some(err) = failure {
                for id in filter_ids {
                    // SAFETY: ids were returned by FwpmFilterAdd0 in this session.
                    unsafe {
                        let _ = FwpmFilterDeleteById0(handle, id);
                    }
                }
                return Err(err);
            }
            self.processes.push(ProcessFilters { pid, filter_ids });
            Ok(())
        }

        /// Blocks all connect / accept traffic except loopback and DHCP (TDD 3.2.C).
        pub fn isolate_host(&mut self) -> Result<(), OsError> {
            if self.host_isolated {
                return Ok(());
            }
            let handle = self.ensure_engine()?;
            add_sublayer(handle)?;

            for spec in &host_isolation_specs() {
                match add_spec(handle, spec) {
                    Ok(id) => self.host_filters.push(id),
                    Err(err) => {
                        // Roll back every filter of this attempt: a half-isolated host
                        // (blocks without permits) is worse than none.
                        for id in self.host_filters.drain(..) {
                            // SAFETY: ids were returned by FwpmFilterAdd0 above.
                            unsafe {
                                let _ = FwpmFilterDeleteById0(handle, id);
                            }
                        }
                        return Err(err);
                    }
                }
            }

            self.host_isolated = true;
            Ok(())
        }

        /// Removes host-wide isolation (permits included).
        pub fn unisolate_host(&mut self) -> Result<(), OsError> {
            let Some(engine) = self.engine.as_ref() else {
                self.host_isolated = false;
                return Ok(());
            };
            for id in self.host_filters.drain(..) {
                // SAFETY: id came from FwpmFilterAdd0 in this session.
                unsafe {
                    let _ = FwpmFilterDeleteById0(engine.handle, id);
                }
            }
            self.host_isolated = false;
            Ok(())
        }

        fn ensure_engine(&mut self) -> Result<HANDLE, OsError> {
            if self.engine.is_none() {
                let engine = open_engine()?;
                add_sublayer(engine.handle)?;
                self.engine = Some(engine);
            }
            Ok(self
                .engine
                .as_ref()
                .map(|engine| engine.handle)
                .unwrap_or_default())
        }
    }

    fn open_engine() -> Result<Engine, OsError> {
        open_engine_with(FWPM_SESSION_FLAG_DYNAMIC)
    }

    /// Opens the WFP engine with explicit session flags.
    ///
    /// `FWPM_SESSION_FLAG_DYNAMIC` ties every object to this process (the normal case).
    /// `0` opens a static session, which is what the emergency cleanup needs: it must be
    /// able to see and delete objects that belong to somebody else's session.
    fn open_engine_with(flags: u32) -> Result<Engine, OsError> {
        let session = FWPM_SESSION0 {
            flags,
            ..Default::default()
        };

        let mut handle = HANDLE::default();
        // SAFETY: `session` is live and `handle` is a valid out-parameter.
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        if status != 0 {
            return Err(OsError::new(
                "FwpmEngineOpen0",
                format!("WFP engine open failed: {status:#x} (administrator required)"),
            ));
        }
        Ok(Engine { handle })
    }

    fn add_sublayer(handle: HANDLE) -> Result<(), OsError> {
        // WFP rejects a sub-layer without a display name with FWP_E_NULL_DISPLAY_NAME
        // (0x80320023), which is exactly what the first CI smoke run hit (KH-010).
        let mut name: Vec<u16> = "BlackWall".encode_utf16().collect();
        name.push(0);

        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_ptr() as *mut u16),
                description: PWSTR::null(),
            },
            weight: 0x8000,
            ..Default::default()
        };

        // SAFETY: the display name outlives the call and the structure is fully initialised.
        let status = unsafe { FwpmSubLayerAdd0(handle, &sublayer, None) };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            return Err(OsError::new("FwpmSubLayerAdd0", format!("{status:#x}")));
        }
        Ok(())
    }

    /// Deletes every filter in BlackWall's sub-layer and then the sub-layer itself.
    ///
    /// Runs in a static session so it also sees filters owned by another process. Each
    /// deletion is attempted independently: one object that refuses to go must not stop the
    /// rest, because the user's internet access is the thing being restored.
    pub fn purge(dry_run: bool) -> Result<crate::isolation::PurgeOutcome, OsError> {
        use std::ffi::c_void;

        // Progress goes to stderr (the report owns stdout): this command is run by a user
        // who is cut off from the internet, and a silent two-second pause is indistinguishable
        // from a freeze. It also makes a crash point visible in the service log.
        eprintln!("[unisolate] opening the WFP engine (static session)");
        let started = std::time::Instant::now();
        let engine = open_engine_with(0)?;
        let mut outcome = crate::isolation::PurgeOutcome {
            dry_run,
            ..Default::default()
        };
        // One budget for the whole conversation with the engine: a wedged filter driver
        // blocks each call, and the escape hatch must finish saying "I could not" instead of
        // hanging with it (hardening wave 10, `isolation::PURGE_BUDGET_MS`).
        let budget = std::time::Duration::from_millis(crate::isolation::PURGE_BUDGET_MS);
        let expired = |started: std::time::Instant| started.elapsed() >= budget;

        // 1. Every filter of ours, enumerated layer by layer.
        //
        //    A template with a null layer key is meant to mean "all layers", but that
        //    behaviour is not documented as guaranteed, so the four layers this build installs
        //    filters at are enumerated explicitly. Ids are deduplicated in case a filter is
        //    reported under more than one layer.
        for layer in FilterLayer::ALL {
            if expired(started) {
                outcome.budget_exceeded = true;
                outcome.failures.push(format!(
                    "the WFP engine stopped answering after {} ms; {} layer(s) were not examined",
                    started.elapsed().as_millis(),
                    FilterLayer::ALL.len()
                ));
                break;
            }
            eprintln!("[unisolate] enumerating {} filters", layer.name());
            let mut ids = collect_filter_ids(engine.handle, layer)?;
            eprintln!(
                "[unisolate] {}: {} BlackWall filter(s) at this layer",
                layer.name(),
                ids.len()
            );
            for id in ids.drain(..) {
                if !outcome.filter_ids.contains(&id) {
                    outcome.filter_ids.push(id);
                }
            }
        }

        // 2. The sub-layer, before deleting its filters (so "present" is reported even when
        //    the filter list is empty).
        let mut sublayer: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
        // SAFETY: a static engine handle, our key and an out-parameter.
        let present = unsafe { FwpmSubLayerGetByKey0(engine.handle, &SUBLAYER_KEY, &mut sublayer) };
        outcome.sublayer_present = present == 0;
        if !sublayer.is_null() {
            let mut raw = sublayer.cast::<c_void>();
            // SAFETY: the structure was allocated by WFP for us.
            unsafe {
                FwpmFreeMemory0(&mut raw);
            }
        } else if present != 0 && present != FWP_E_SUBLAYER_NOT_FOUND {
            outcome
                .failures
                .push(format!("sub-layer lookup failed: {present:#x}"));
        }

        if dry_run {
            return Ok(outcome);
        }

        // 3. Delete the filters.
        eprintln!(
            "[unisolate] deleting {} filter(s)",
            outcome.filter_ids.len()
        );
        for id in outcome.filter_ids.clone() {
            if expired(started) {
                outcome.budget_exceeded = true;
                outcome.failures.push(format!(
                    "the WFP engine stopped answering while deleting filters ({} removed of {})",
                    outcome.removed,
                    outcome.filter_ids.len()
                ));
                break;
            }
            // SAFETY: the id came from a filter WFP listed in this session.
            let status = unsafe { FwpmFilterDeleteById0(engine.handle, id) };
            if status == 0 || status == FWP_E_FILTER_NOT_FOUND {
                outcome.removed += 1;
            } else {
                outcome.failures.push(format!("filter {id}: {status:#x}"));
            }
        }

        // 4. Delete the sub-layer. FWP_E_IN_USE means a filter survived step 3 and the
        //    next attempt (or the reboot) takes it; that is reported, not hidden.
        if outcome.sublayer_present {
            eprintln!("[unisolate] deleting the BlackWall sub-layer");
            // SAFETY: the key is ours and the handle is live.
            let status = unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &SUBLAYER_KEY) };
            if status == 0 || status == FWP_E_SUBLAYER_NOT_FOUND {
                outcome.sublayer_removed = true;
            } else if status == FWP_E_IN_USE {
                outcome.failures.push(
                    "the sub-layer is still in use: a filter above could not be removed"
                        .to_string(),
                );
            } else {
                outcome
                    .failures
                    .push(format!("sub-layer delete failed: {status:#x}"));
            }
        }

        outcome.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(outcome)
    }

    /// Filter ids in BlackWall's sub-layer at one layer.
    fn collect_filter_ids(handle: HANDLE, layer: FilterLayer) -> Result<Vec<u64>, OsError> {
        use std::ffi::c_void;

        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: std::ptr::null_mut(),
            layerKey: layer_key(layer),
            enumType: FWP_FILTER_ENUM_FULL,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            providerContextTemplate: std::ptr::null_mut(),
            numFilterConditions: 0,
            filterCondition: std::ptr::null_mut(),
            actionMask: ACTION_MASK_IGNORE,
            calloutKey: std::ptr::null_mut(),
        };
        let mut enum_handle = HANDLE::default();
        // SAFETY: a live engine handle and a fully initialised template; the enumerator is
        // destroyed on every path out of the loop below.
        let status =
            unsafe { FwpmFilterCreateEnumHandle0(handle, Some(&template), &mut enum_handle) };
        if status != 0 {
            return Err(OsError::new(
                "FwpmFilterCreateEnumHandle0",
                format!("{status:#x} at {} (administrator required)", layer.name()),
            ));
        }

        let mut ids = Vec::new();
        // A bounded loop: the enumerator is documented to advance, but "documented" is not a
        // reason to spin forever inside the command a locked-out user runs (KH-021).
        for _round in 0..MAX_ENUM_ROUNDS {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned: u32 = 0;
            // SAFETY: valid engine/enumer handles and out-parameters WFP fills in.
            let status = unsafe {
                FwpmFilterEnum0(handle, enum_handle, ENUM_BATCH, &mut entries, &mut returned)
            };
            if status != 0 {
                // SAFETY: the enumerator came from FwpmFilterCreateEnumHandle0; it is
                // destroyed here, exactly once.
                unsafe {
                    let _ = FwpmFilterDestroyEnumHandle0(handle, enum_handle);
                }
                return Err(OsError::new(
                    "FwpmFilterEnum0",
                    format!("{status:#x} at {}", layer.name()),
                ));
            }
            if returned == 0 || entries.is_null() {
                break;
            }
            // Defensive: never read past what we asked for, whatever the call reported.
            let returned = returned.min(ENUM_BATCH);
            if !entries.is_null() {
                for index in 0..returned as usize {
                    // SAFETY: WFP returned `returned` pointers, each valid for this round.
                    let filter = unsafe { *entries.add(index) };
                    if filter.is_null() {
                        continue;
                    }
                    // SAFETY: `filter` is a live FWPM_FILTER0 owned by WFP for this round.
                    if unsafe { (*filter).subLayerKey } == SUBLAYER_KEY {
                        // SAFETY: same as above.
                        ids.push(unsafe { (*filter).filterId });
                    }
                }
                let mut raw = entries.cast::<c_void>();
                // SAFETY: the array was allocated by WFP and is freed exactly once.
                unsafe {
                    FwpmFreeMemory0(&mut raw);
                }
            }
            if returned < ENUM_BATCH {
                break;
            }
        }
        // SAFETY: destroying the enumerator once, after the last round.
        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(handle, enum_handle);
        }
        Ok(ids)
    }

    fn layer_key(layer: FilterLayer) -> GUID {
        match layer {
            FilterLayer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterLayer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FilterLayer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FilterLayer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    fn app_id_for(image: &Path) -> Result<*mut FWP_BYTE_BLOB, OsError> {
        let mut wide: Vec<u16> = image.to_string_lossy().encode_utf16().collect();
        wide.push(0);

        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: NUL-terminated path and a valid out-parameter.
        let status = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
        if status != 0 || blob.is_null() {
            return Err(OsError::new(
                "FwpmGetAppIdFromFileName0",
                format!("{status:#x} for {}", image.display()),
            ));
        }
        Ok(blob)
    }

    fn free_blob(blob: *mut FWP_BYTE_BLOB) {
        if blob.is_null() {
            return;
        }
        let mut raw = blob.cast::<std::ffi::c_void>();
        // SAFETY: the pointer was allocated by WFP's app-id helper and freed once here.
        unsafe {
            FwpmFreeMemory0(&mut raw);
        }
    }

    /// Owned storage for the values a `FWPM_FILTER0` points at.
    ///
    /// WFP copies conditions and weights while `FwpmFilterAdd0` runs, but every pointer
    /// must stay valid for the whole call, so each value is boxed (stable address) and
    /// kept alive until the filter has been added.
    struct OwnedValues {
        weight: Option<Box<u64>>,
        app_id: Option<*mut FWP_BYTE_BLOB>,
        address_v6: Option<Box<FWP_BYTE_ARRAY16>>,
    }

    impl OwnedValues {
        fn new() -> Self {
            Self {
                weight: None,
                app_id: None,
                address_v6: None,
            }
        }

        /// Boxes one IPv6 address for the lifetime of the add call.
        fn address_v6(&mut self, address: Ipv6Addr) -> *mut FWP_BYTE_ARRAY16 {
            let boxed = Box::new(FWP_BYTE_ARRAY16 {
                byteArray16: address.octets(),
            });
            let pointer = boxed.as_ref() as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
            self.address_v6 = Some(boxed);
            pointer
        }

        /// Boxes one weight so the pointer handed to WFP stays valid for the add call.
        fn weight(&mut self, value: u64) -> *mut u64 {
            let boxed = Box::new(value);
            let pointer = boxed.as_ref() as *const u64 as *mut u64;
            self.weight = Some(boxed);
            pointer
        }
    }

    impl Drop for OwnedValues {
        fn drop(&mut self) {
            if let Some(app_id) = self.app_id {
                free_blob(app_id);
            }
        }
    }

    fn condition_for(
        condition: &Condition,
        layer: FilterLayer,
        values: &mut OwnedValues,
    ) -> Result<FWPM_FILTER_CONDITION0, OsError> {
        let _ = layer;
        let (field, match_type, value) = match condition {
            Condition::AppId(path) => {
                // WFP copies the blob into the filter, so the free happens in
                // `OwnedValues::drop` after the add call returns.
                let blob = app_id_for(path)?;
                values.app_id = Some(blob);
                (
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                    },
                )
            }
            Condition::Loopback => (
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FLAG_IS_LOOPBACK,
                    },
                },
            ),
            Condition::Udp => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                },
            ),
            Condition::RemotePort(port) => (
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            ),
            Condition::LocalPort(port) => (
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            ),
            Condition::RemoteIpV4(address) => (
                FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    // WFP expects the address in host byte order: the four octets as they
                    // sit in in_addr.S_addr.
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: u32::from_ne_bytes(address.octets()),
                    },
                },
            ),
            Condition::RemoteIpV6(address) => {
                let pointer = values.address_v6(*address);
                (
                    FWPM_CONDITION_IP_REMOTE_ADDRESS_V6,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_ARRAY16_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteArray16: pointer,
                        },
                    },
                )
            }
        };

        Ok(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: match_type,
            conditionValue: value,
        })
    }

    /// Translates one [`FilterSpec`] into WFP structures and adds the filter.
    fn add_spec(handle: HANDLE, spec: &FilterSpec) -> Result<u64, OsError> {
        let mut values = OwnedValues::new();

        let mut conditions = Vec::with_capacity(spec.conditions.len());
        for condition in &spec.conditions {
            conditions.push(condition_for(condition, spec.layer, &mut values)?);
        }

        let weight_pointer = values.weight(spec.weight);
        let mut wide: Vec<u16> = spec.name.encode_utf16().collect();
        wide.push(0);

        // WFP takes `*mut` here, but it only reads the structure; the Vec is not moved
        // and stays alive until the add call returns.
        let mut filter = FWPM_FILTER0 {
            layerKey: layer_key(spec.layer),
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: weight_pointer,
                },
            },
            action: FWPM_ACTION0 {
                r#type: match spec.action {
                    FilterAction::Block => FWP_ACTION_BLOCK,
                    FilterAction::Permit => FWP_ACTION_PERMIT,
                },
                ..Default::default()
            },
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(wide.as_ptr() as *mut u16),
                description: PWSTR::null(),
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            ..Default::default()
        };

        let mut id: u64 = 0;
        // SAFETY: the filter, its condition array, the boxed weight and the display name
        // all stay alive until this call returns, and WFP copies what it needs.
        #[allow(clippy::unnecessary_mut_passed)]
        // SAFETY: see the comment above the structure: every pointer stays valid.
        let status = unsafe { FwpmFilterAdd0(handle, &mut filter, None, Some(&mut id)) };
        if status != 0 {
            return Err(OsError::new(
                "FwpmFilterAdd0",
                format!("{status:#x} at {} ({})", spec.layer.name(), spec.name),
            ));
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_windows_platform_reports_normal_and_errors_cleanly() {
        let isolator = PlatformNetworkIsolator::new();
        assert_eq!(isolator.isolation_state(), IsolationState::Normal);
        assert!(!isolator.host_isolated());

        if available() {
            return;
        }
        let err = isolator
            .block_process(ProcessId(1), Path::new("C:\\x.exe"))
            .expect_err("must fail without Windows");
        assert!(err.message.contains("Windows"), "{err}");
        assert!(!isolator.host_isolated());
    }

    #[test]
    fn process_block_targets_the_image_on_both_connect_layers() {
        let specs = process_block_specs(Path::new(r"C:\BlackWallSandbox\sim.exe"));
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].layer, FilterLayer::ConnectV4);
        assert_eq!(specs[1].layer, FilterLayer::ConnectV6);
        for spec in &specs {
            assert_eq!(spec.action, FilterAction::Block);
            assert_eq!(
                spec.conditions,
                vec![Condition::AppId(PathBuf::from(
                    r"C:\BlackWallSandbox\sim.exe"
                ))]
            );
        }
    }

    #[test]
    fn host_isolation_blocks_every_layer() {
        let specs = host_isolation_specs();
        for layer in FilterLayer::ALL {
            let block = specs
                .iter()
                .find(|spec| spec.layer == layer && spec.action == FilterAction::Block)
                .unwrap_or_else(|| panic!("{} has no block filter", layer.name()));
            assert!(block.conditions.is_empty(), "the block must match all");
            assert_eq!(block.weight, BLOCK_WEIGHT);
        }
    }

    #[test]
    fn host_isolation_permits_loopback_on_every_layer_with_a_heavier_weight() {
        let specs = host_isolation_specs();
        for layer in FilterLayer::ALL {
            let permit = specs
                .iter()
                .find(|spec| {
                    spec.layer == layer
                        && spec.action == FilterAction::Permit
                        && spec.conditions.contains(&Condition::Loopback)
                })
                .unwrap_or_else(|| panic!("{} has no loopback permit", layer.name()));
            assert!(
                permit.weight > BLOCK_WEIGHT,
                "a permit at the block weight would be ambiguous in WFP arbitration"
            );
        }
    }

    #[test]
    fn host_isolation_permits_dhcp_for_both_families() {
        let specs = host_isolation_specs();

        let has = |layer: FilterLayer, condition: Condition| {
            specs.iter().any(|spec| {
                spec.layer == layer
                    && spec.action == FilterAction::Permit
                    && spec.conditions.contains(&Condition::Udp)
                    && spec.conditions.contains(&condition)
            })
        };

        assert!(has(
            FilterLayer::ConnectV4,
            Condition::RemotePort(DHCP_V4_SERVER_PORT)
        ));
        assert!(has(
            FilterLayer::RecvAcceptV4,
            Condition::LocalPort(DHCP_V4_CLIENT_PORT)
        ));
        assert!(has(
            FilterLayer::ConnectV6,
            Condition::RemotePort(DHCP_V6_SERVER_PORT)
        ));
        assert!(has(
            FilterLayer::RecvAcceptV6,
            Condition::LocalPort(DHCP_V6_CLIENT_PORT)
        ));
    }

    #[test]
    fn every_permit_outweighs_every_block() {
        let specs = host_isolation_specs();
        let max_block = specs
            .iter()
            .filter(|spec| spec.action == FilterAction::Block)
            .map(|spec| spec.weight)
            .max()
            .expect("blocks exist");
        let min_permit = specs
            .iter()
            .filter(|spec| spec.action == FilterAction::Permit)
            .map(|spec| spec.weight)
            .min()
            .expect("permits exist");
        assert!(min_permit > max_block);
        assert_eq!(PERMIT_WEIGHT, min_permit);
    }

    #[test]
    fn layer_helpers_are_stable() {
        assert_eq!(FilterLayer::ALL.len(), 4);
        assert!(FilterLayer::ConnectV4.is_v4());
        assert!(FilterLayer::RecvAcceptV4.is_v4());
        assert!(!FilterLayer::ConnectV6.is_v4());
        assert_eq!(FilterLayer::RecvAcceptV6.name(), "recv_accept_v6");
        assert_eq!(IPPROTO_UDP, 17);
        assert_eq!(FLAG_IS_LOOPBACK, 0x1);
    }

    #[test]
    fn exfil_blocks_target_the_remote_ip_and_only_non_system_images() {
        let v4: IpAddr = "203.0.113.9".parse().expect("ip");
        let specs = exfil_block_specs(v4, None);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].layer, FilterLayer::ConnectV4);
        assert_eq!(specs[0].action, FilterAction::Block);
        assert_eq!(specs[0].weight, BLOCK_WEIGHT);
        assert_eq!(
            specs[0].conditions,
            vec![Condition::RemoteIpV4("203.0.113.9".parse().expect("ip"))]
        );

        let v6: IpAddr = "2001:db8::1".parse().expect("ip");
        let specs = exfil_block_specs(v6, Some(Path::new(r"C:\Temp\stealer.exe")));
        assert_eq!(
            specs.len(),
            3,
            "remote IPv6 block + image blocks on both families"
        );
        assert_eq!(specs[0].layer, FilterLayer::ConnectV6);
        assert_eq!(
            specs[0].conditions,
            vec![Condition::RemoteIpV6("2001:db8::1".parse().expect("ip"))]
        );
        assert!(specs[1..]
            .iter()
            .all(|spec| spec.conditions
                == vec![Condition::AppId(PathBuf::from(r"C:\Temp\stealer.exe"))]));

        // The CI loopback hook never installs a host-wide 127.0.0.1 block: only the image
        // filter for the non-system process, so other local TCP services keep working.
        let loopback: IpAddr = "127.0.0.1".parse().expect("ip");
        let specs = exfil_block_specs(loopback, Some(Path::new(r"C:\Temp\stealer.exe")));
        assert_eq!(specs.len(), 2);
        assert!(specs
            .iter()
            .all(|spec| spec.conditions
                == vec![Condition::AppId(PathBuf::from(r"C:\Temp\stealer.exe"))]));
        assert!(exfil_block_specs(loopback, None).is_empty());
    }

    #[test]
    fn every_exfil_filter_stays_inside_the_purged_sublayer_and_layers() {
        // `--unisolate` enumerates FilterLayer::ALL inside SUBLAYER_KEY; a new filter layer or
        // sub-layer would leave a filter behind and make the sub-layer delete fail with
        // FWP_E_IN_USE.
        let specs = exfil_block_specs(
            "198.51.100.7".parse().expect("ip"),
            Some(Path::new("x.exe")),
        );
        for spec in specs {
            assert!(FilterLayer::ALL.contains(&spec.layer));
        }
        assert_eq!(
            FilterLayer::ALL,
            [
                FilterLayer::ConnectV4,
                FilterLayer::ConnectV6,
                FilterLayer::RecvAcceptV4,
                FilterLayer::RecvAcceptV6
            ]
        );
    }

    #[test]
    fn app_id_block_guard_rejects_empty_and_system_binaries() {
        let root = Path::new(r"C:\Windows");
        assert!(!is_safe_app_id_target(Path::new(""), root));
        assert!(!is_safe_app_id_target(
            Path::new(r"C:\Windows\System32\powershell.exe"),
            root
        ));
        assert!(!is_safe_app_id_target(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            root
        ));
        assert!(is_safe_app_id_target(
            Path::new(r"C:\BlackWallSandbox\blackwall-sim.exe"),
            root
        ));
    }
}
