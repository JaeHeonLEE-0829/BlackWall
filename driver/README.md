# `blackwall_flt.sys` — BlackWall minifilter (Phase 3, Milestone 1)

The kernel half of BlackWall. It is small on purpose (TDD 6.1 "minimal kernel
principle"): it recognises the canary decoys, names the exact writer and asks the
user-mode service for a verdict **before** the operation completes. Scoring,
YARA, SQLite lookups and the freeze/dump/isolate pipeline all stay in
`blackwall-svc`.

```text
write()/CreateFile(WRITE) on !00_bw_canary_01.docx
        │
        ▼
IRP_MJ_CREATE / IRP_MJ_WRITE / IRP_MJ_SET_INFORMATION pre-operation
        │  name contains "bw_canary_"?          (kernel, spin-lock policy)
        │  FltGetRequestorProcessId             (exact PID, never inferred)
        ▼
FltSendMessage(\BlackWallFltPort, BW_EVENT)  ── waits ≤ 500 ms ──►  blackwall-svc
        │                                                            │
        │   BLOCK ── STATUS_ACCESS_DENIED  ◄──  FilterReplyMessage(BW_VERDICT)
        │   ALLOW ── I/O continues
        ▼
service scores CanaryModify (+100) → suspend tree → WFP block → fast_rw_dump.bin
```

## Contents

| File | Role |
| :--- | :--- |
| `blackwall_flt.c` | `DriverEntry`, unload, filter registration, the three pre/post callbacks |
| `blackwall_policy.c` | enforcement policy: canary name tokens, protected PIDs, timeout (KSPIN_LOCK) |
| `blackwall_comm.c` | `\BlackWallFltPort`: `FltCreateCommunicationPort`, policy message, verdict round-trip |
| `blackwall_selfprotect.c` | `ObRegisterCallbacks`: strips `PROCESS_TERMINATE`/`VM_WRITE`/`SUSPEND_RESUME`/`CREATE_THREAD`/`SET_INFORMATION`/`SET_QUOTA`/`VM_OPERATION` |
| `blackwall_protocol.h` | the wire format, frozen with `C_ASSERT`; mirrored by `crates/blackwall-svc/src/flt_port.rs` |
| `blackwall_flt.inf` | minifilter INF (FSFilter Activity Monitor, altitude `370030`) |
| `blackwall_flt.vcxproj` | the WDK/MSBuild project for a machine that has the WDK installed |
| `../build-driver.ps1` | the build CI uses, and the one to use without a WDK install |

## Build

```powershell
# CI path: Windows SDK from Visual Studio + WDK headers from nuget.org. No WDK install needed.
.\driver\build-driver.ps1                 # -> driver\build\release\blackwall_flt.sys

# A machine with the WDK and the "Windows Driver Kit Visual Studio Extension":
msbuild .\driver\blackwall_flt\blackwall_flt.vcxproj /p:Configuration=Release /p:Platform=x64
```

`build-driver.ps1` exists because GitHub's `windows-latest` image (Windows Server
2025) deliberately ships neither the standalone WDK nor its `km` headers
(`actions/runner-images` #13071; Microsoft's replacement is the
`Microsoft.Windows.WDK.x64` NuGet package). The script:

1. finds `vcvarsall.bat` through `vswhere`,
2. uses installed WDK `km` headers if present, otherwise downloads and unpacks the
   WDK NuGet package whose version matches the installed SDK,
3. takes `shared`/`ucrt` from the installed Windows SDK (the WDK package only
   carries `km`),
4. compiles with `cl /c /W4 /GS- /O2` and links with
   `link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB ntoskrnl.lib fltMgr.lib`,
5. prints size and SHA-256 (current build: ~a few tens of KiB).

Exit codes: `0` built, `3` no toolchain/headers on this machine (the CI smoke
script reports that as SKIP), `1` compilation failed (CI FAIL).

## Load it in a VM (test signing)

```powershell
bcdedit /set testsigning on      # once; reboot afterwards. Secure Boot must be off.
.\driver\build-driver.ps1
.\scripts\vm-test\driver-verify.ps1      # installs, loads, attacks, asserts, uninstalls
```

Manual equivalent of what the script does:

```powershell
Copy-Item .\driver\build\release\blackwall_flt.sys C:\Windows\System32\drivers\ -Force
sc.exe create BlackWallFlt type= filesystem start= demand error= normal `
    binPath= \SystemRoot\System32\drivers\blackwall_flt.sys "DisplayName=" "BlackWall File Filter"
New-Item "HKLM:\SYSTEM\CurrentControlSet\Services\BlackWallFlt\Instances\BlackWallFlt Instance" -Force
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\BlackWallFlt\Instances" DefaultInstance "BlackWallFlt Instance"
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\BlackWallFlt\Instances\BlackWallFlt Instance" Altitude 370030
fltmc load BlackWallFlt
fltmc filters                     # BlackWallFlt 370030
blackwall-svc.exe --console --watch-dir C:\BlackWallSandbox --quarantine-dir C:\Temp\bwq
```

Unload and remove:

```powershell
fltmc unload BlackWallFlt
sc.exe delete BlackWallFlt
Remove-Item C:\Windows\System32\drivers\blackwall_flt.sys -Force
```

## What it guarantees, and what it does not

Guaranteed once a service is connected:

* the **first** canary modification is refused, not merely observed: the pre-create
  check refuses a write-capable open of a canary (`STATUS_ACCESS_DENIED`), so a
  truncate-and-encrypt loop cannot even open the decoy;
* renames/deletes of a canary (`IRP_MJ_SET_INFORMATION`) and writes on an already
  open handle (`IRP_MJ_WRITE`) are refused the same way;
* the writer PID is the kernel's own (`FltGetRequestorProcessId`), not a guess from
  I/O counters, so the service never freezes an innocent process because of this
  path (KH-023);
* `taskkill /F`/`TerminateProcess`/`NtSuspendProcess` against `blackwall-svc` fails
  in kernel mode, while `sc stop` (SCM, `services.exe`) keeps working.

Deliberately not covered in Milestone 1 (tracked in `docs/PROGRESS.md`):

* **thread** handles (`TerminateThread`, `SuspendThread`) are not stripped; only
  process handles are. `ObRegisterCallbacks` would take a second operation entry.
* a canary opened **before** the filter applied its policy and then written through
  a name-less `FILE_OBJECT` (`IRP_MJ_WRITE` fast paths) is not intercepted; the
  create-time gate and the user-mode watcher cover the realistic cases.
* no quarantine/copy-on-write, no per-volume policy, no driver-side signature or
  hash check - those are user-mode decisions by design.
* no WHQL/attestation signing: the driver is test-signed only, which is why it is
  not part of the MSI yet (Phase 3 Milestone 2 owns the signing pipeline).
* verified here: compilation and unit tests of both sides. **Loading it on a real
  Windows 11 VM with `testsigning on`, Driver Verifier enabled and the
  `driver-verify.ps1` assertions is `[PENDING_WINDOWS_HOST_VERIFY]`** - the
  development workspace is Linux only.

## IRQL / pool rules the code follows

| Context | IRQL | Rule |
| :--- | :--- | :--- |
| `DriverEntry`, `BwUnload` | PASSIVE | paged code (`#pragma alloc_text(INIT/PAGE, ...)`) |
| connect/disconnect/message notify | PASSIVE | user buffers only inside `try/except`, policy copied to non-paged pool |
| pre-op CREATE / WRITE / SET_INFORMATION | usually PASSIVE | non-paged callback code; `KeGetCurrentIrql()` is checked before `FltSendMessage` |
| post-op | ≤ DISPATCH | counters only, no allocation, no wait |
| `ObRegisterCallbacks` pre-op | PASSIVE/APC | PID table read under a KSPIN_LOCK, one `ACCESS_MASK` rewrite |

All allocations are `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)`: nothing in the I/O
path may fault on the volume currently being filtered.
