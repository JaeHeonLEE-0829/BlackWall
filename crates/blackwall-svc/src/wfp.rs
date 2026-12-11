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
//! * **Host isolation** — block filters at the connect and receive-accept layers for both
//!   families. Loopback, DHCP and update traffic are *not* exempted in Phase 1; the
//!   limitation is recorded in `docs/KNOWHOW.md` (`KH-010`).
//!
//! Every failure is returned as [`OsError`] instead of panicking: network isolation is
//! best effort, and the responder records the error while still keeping the dump.

use std::path::Path;

use blackwall_core::traits::{IsolationState, NetworkIsolator, OsError, ProcessId};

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

#[cfg(windows)]
mod imp {
    use std::path::Path;

    use blackwall_core::traits::{IsolationState, OsError};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
        FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
        FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_VALUE0, FWP_VALUE0_0,
    };

    /// Sub-layer that owns BlackWall's filters.
    const SUBLAYER_KEY: GUID = GUID::from_u128(0x4b57_9f4d_1c4a_4c11_9a2e_6d1f_8b3c_7d50);
    /// `RPC_C_AUTHN_WINNT`.
    const RPC_C_AUTHN_WINNT: u32 = 10;
    /// `FWP_E_ALREADY_EXISTS`
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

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
            if self.processes.iter().any(|entry| entry.pid == pid) {
                return Ok(());
            }

            let handle = self.ensure_engine()?;
            let app_id = app_id_for(image)?;

            let mut filter_ids = Vec::with_capacity(2);
            let mut failure = None;
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                match add_app_filter(handle, layer, app_id) {
                    Ok(id) => filter_ids.push(id),
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                }
            }

            // WFP copies the blob into the filter, so it can be released now.
            free_blob(app_id);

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
            let Some(index) = self.processes.iter().position(|entry| entry.pid == pid) else {
                return Ok(());
            };
            let entry = self.processes.remove(index);
            let Some(engine) = self.engine.as_ref() else {
                return Ok(());
            };
            for id in entry.filter_ids {
                // SAFETY: id came from FwpmFilterAdd0 in this session.
                unsafe {
                    let _ = FwpmFilterDeleteById0(engine.handle, id);
                }
            }
            Ok(())
        }

        /// Blocks all connect / accept traffic (emergency host isolation).
        pub fn isolate_host(&mut self) -> Result<(), OsError> {
            if self.host_isolated {
                return Ok(());
            }
            let handle = self.ensure_engine()?;

            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                match add_block_all_filter(handle, layer) {
                    Ok(id) => self.host_filters.push(id),
                    Err(err) => {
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

        /// Removes host-wide isolation.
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
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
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

    fn base_filter(layer: GUID) -> FWPM_FILTER0 {
        FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            },
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            },
            ..Default::default()
        }
    }

    fn add_app_filter(
        handle: HANDLE,
        layer: GUID,
        app_id: *mut FWP_BYTE_BLOB,
    ) -> Result<u64, OsError> {
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
            },
        };

        let mut filter = base_filter(layer);
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut condition;

        add_filter(handle, &mut filter, "BlackWall process outbound block")
    }

    fn add_block_all_filter(handle: HANDLE, layer: GUID) -> Result<u64, OsError> {
        let mut filter = base_filter(layer);
        add_filter(handle, &mut filter, "BlackWall host isolation")
    }

    /// Adds one filter. `name` must be non-empty: WFP rejects a filter whose
    /// `displayData.name` is null with FWP_E_NULL_DISPLAY_NAME (KH-010).
    fn add_filter(handle: HANDLE, filter: &mut FWPM_FILTER0, name: &str) -> Result<u64, OsError> {
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        wide.push(0);
        filter.displayData.name = PWSTR(wide.as_ptr() as *mut u16);

        let mut id: u64 = 0;
        // SAFETY: `filter`, its condition array and the display name stay alive for the
        // whole call.
        let status = unsafe { FwpmFilterAdd0(handle, filter, None, Some(&mut id)) };
        if status != 0 {
            return Err(OsError::new(
                "FwpmFilterAdd0",
                format!("{status:#x} at layer {:?}", filter.layerKey),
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
}
