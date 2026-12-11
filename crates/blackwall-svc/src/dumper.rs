//! Fast private read/write memory dump (`fast_rw_dump.bin`).
//!
//! Only `MEM_COMMIT` + `MEM_PRIVATE` + `PAGE_READWRITE`/`PAGE_WRITECOPY` regions are
//! captured. Those are the dynamically allocated heap, stack and crypto buffers that
//! hold key material; skipping mapped images and shared sections keeps the dump at a few
//! MB instead of hundreds and keeps the whole step inside the 500 ms budget (TDD 3.2.B).
//!
//! The dump is written sequentially and capped by the caller, then handed to
//! [`crate::artifacts`] which scans it for AES key schedules.

use std::path::Path;

use blackwall_core::traits::{DumpReport, OsError, ProcessId};

/// Dump file name written into the quarantine directory.
pub const FAST_DUMP_FILE: &str = blackwall_core::pipeline::FAST_DUMP_FILE;
/// `ReadProcessMemory` chunk size.
pub const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Dumps the private read/write memory of `pid` into `out_dir/fast_rw_dump.bin`.
pub fn dump_private_readwrite(
    pid: ProcessId,
    out_dir: &Path,
    max_bytes: u64,
) -> Result<DumpReport, OsError> {
    #[cfg(windows)]
    {
        imp::dump_private_readwrite(pid, out_dir, max_bytes)
    }

    #[cfg(not(windows))]
    {
        let _ = (pid, out_dir, max_bytes);
        Err(OsError::new(
            "dump_private_readwrite",
            "memory dumping requires Windows",
        ))
    }
}

/// `true` when the process memory dump path returns real data on this platform.
pub const fn available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{BufWriter, Write};
    use std::mem::size_of;
    use std::path::Path;

    use blackwall_core::traits::{DumpReport, OsError, ProcessId};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_GUARD,
        PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    use super::{FAST_DUMP_FILE, READ_CHUNK_BYTES};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: the handle was returned by OpenProcess and is owned by this value.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn dump_private_readwrite(
        pid: ProcessId,
        out_dir: &Path,
        max_bytes: u64,
    ) -> Result<DumpReport, OsError> {
        let started = std::time::Instant::now();

        // SAFETY: plain Win32 call with an inherited-handle flag of FALSE.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                false,
                pid.as_u32(),
            )
        }
        .map_err(|err| OsError::new("OpenProcess", err.to_string()))?;
        let handle = OwnedHandle(handle);

        std::fs::create_dir_all(out_dir)
            .map_err(|err| OsError::new("create_dir_all", err.to_string()))?;
        let path = out_dir.join(FAST_DUMP_FILE);
        let file =
            File::create(&path).map_err(|err| OsError::new("create_dump_file", err.to_string()))?;
        let mut writer = BufWriter::with_capacity(READ_CHUNK_BYTES, file);

        let mut address: usize = 0;
        let mut regions: u32 = 0;
        let mut written: u64 = 0;
        let mut chunk = vec![0u8; READ_CHUNK_BYTES];

        while written < max_bytes {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `info` is a live, correctly sized out-parameter and `address` is a
            // candidate address inside the target's address space.
            let queried = unsafe {
                VirtualQueryEx(
                    handle.0,
                    Some(address as *const c_void),
                    &mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 {
                break;
            }

            let base = info.BaseAddress as usize;
            let size = info.RegionSize;
            if size == 0 {
                break;
            }

            if is_candidate_region(&info) {
                regions = regions.saturating_add(1);
                let mut offset = 0usize;
                while offset < size && written < max_bytes {
                    let want = READ_CHUNK_BYTES
                        .min(size - offset)
                        .min((max_bytes - written) as usize);
                    if want == 0 {
                        break;
                    }
                    let mut read = 0usize;
                    // SAFETY: the destination buffer is `want` bytes and the source range
                    // lies inside the region the OS just reported as committed.
                    let ok = unsafe {
                        ReadProcessMemory(
                            handle.0,
                            (base + offset) as *const c_void,
                            chunk.as_mut_ptr() as *mut c_void,
                            want,
                            Some(&mut read),
                        )
                    };
                    if ok.is_err() || read == 0 {
                        break;
                    }
                    writer
                        .write_all(&chunk[..read])
                        .map_err(|err| OsError::new("write_dump", err.to_string()))?;
                    written += read as u64;
                    offset += read;
                }
            }

            let next = base.saturating_add(size);
            if next <= address {
                break;
            }
            address = next;
        }

        writer
            .flush()
            .map_err(|err| OsError::new("flush_dump", err.to_string()))?;

        Ok(DumpReport {
            pid,
            path,
            bytes_written: written,
            regions,
            elapsed_ms: started.elapsed().as_millis() as u64,
            full_dump: false,
        })
    }

    /// Heap / stack / crypto buffers live in committed, private, writable pages.
    fn is_candidate_region(info: &MEMORY_BASIC_INFORMATION) -> bool {
        if info.State != MEM_COMMIT || info.Type != MEM_PRIVATE {
            return false;
        }
        let protect = info.Protect.0;
        if protect & PAGE_GUARD.0 != 0 {
            return false;
        }
        let base = protect & 0xFF;
        base == PAGE_READWRITE.0 || base == PAGE_WRITECOPY.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_file_name_matches_the_documented_artifact() {
        assert_eq!(FAST_DUMP_FILE, "fast_rw_dump.bin");
    }

    #[test]
    fn unsupported_platform_reports_a_clean_error() {
        if available() {
            return;
        }
        let err = dump_private_readwrite(ProcessId(0), Path::new("."), 1024)
            .expect_err("must fail without Windows");
        assert!(err.message.contains("Windows"), "{err}");
    }
}
