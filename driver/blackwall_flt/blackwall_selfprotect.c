/*==============================================================================
  BlackWall minifilter  --  blackwall_selfprotect.c

  Handle-level self defence with ObRegisterCallbacks (TDD 3.1 / 6.4).

  A ransomware operator's first move against a security agent is usually
  `taskkill /F` or `net stop`. The service's DACL and SCM restart policy are the
  user-mode answers; this file is the kernel answer: every handle *operation* on a
  protected process or thread object is inspected and the dangerous rights are
  removed before the handle is created.

    Process rights stripped: PROCESS_TERMINATE, PROCESS_VM_WRITE,
    PROCESS_VM_OPERATION, PROCESS_SUSPEND_RESUME, PROCESS_CREATE_THREAD,
    PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA.

    Thread rights stripped: THREAD_TERMINATE, THREAD_SUSPEND_RESUME,
    THREAD_SET_CONTEXT, THREAD_SET_INFORMATION, THREAD_SET_THREAD_TOKEN.

  Why threads as well as processes: `TerminateProcess` is not the only way to stop
  the service. An attacker with a thread handle can `TerminateThread` the thread
  that owns the watchdog loop, `SuspendThread` it and leave the process alive but
  mute (which no SCM restart policy notices), rewrite its execution with
  `SetThreadContext` (process hollowing in place), and `SetThreadToken` to borrow
  its SYSTEM identity. Each of those needs exactly one of the thread rights above,
  so stripping them at handle creation closes the whole family, not one member of
  it. The target thread's owner is resolved with `IoThreadToProcess`, so the
  protection follows the protected PID list and a forked/restarted service is
  covered without any extra state.

  Deliberate exceptions (without them the product breaks itself):

    * the protected process opening a handle to its own process or its own threads
      - `blackwall-svc` queries and manages itself;
    * `services.exe` - the Service Control Manager must still be able to stop and
      restart the service (`sc stop`, MSI uninstall, crash recovery). Anything
      that can impersonate the SCM is already SYSTEM.

  Which PIDs are protected is not decided here: the service names itself in the
  policy message (BW_POLICY.ProtectedPids), so a restart of the service does not
  leave a stale PID behind. Decoys are intentionally *not* protected - their
  death is the signal (`KilledProcessCanary`), and protecting them would blind the
  watchdog.

  IRQL: the pre-operation callbacks run at PASSIVE_LEVEL or APC_LEVEL and may not
  block. They only read the PID table under a spin lock and rewrite an ACCESS_MASK
  field, so they are safe at either. No allocation, no I/O, no logging on the hot
  path.
==============================================================================*/

#include "blackwall_flt.h"

/* Not in the public headers, but exported by ntoskrnl since Windows XP and used by
   every kernel component that needs to compare an image name. Declared here so the
   comparison needs no allocation in a handle callback. */
extern PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

/* OB_CALLBACK_REGISTRATION.Version: `wdm.h` defines OB_FLT_REGISTRATION_VERSION as
   OB_FLT_REGISTRATION_VERSION_0100 (0x0100), and Microsoft's documentation for the
   structure says drivers "should specify OB_FLT_REGISTRATION_VERSION"; the WDK
   `general/obcallback` sample does exactly that. ObGetFilterVersion() answers the same
   value at run time.

   The value is not optional and zero is not a supported version: ObRegisterCallbacks
   answers anything else with STATUS_INVALID_PARAMETER (0xC000000D), which is what the
   clean-VM run measured while an invented macro name (`ObCallbackRegistrationVersion`)
   made a #ifndef fallback insert 0 here (issue #12, KH-181). If a future WDK moves the
   name, the fallback below keeps the documented value so self-protection can never be
   silently disabled by a missing macro again - and the C_ASSERT keeps the fallback from
   drifting into 0. */
#ifndef OB_FLT_REGISTRATION_VERSION
#define OB_FLT_REGISTRATION_VERSION 0x0100
#endif
C_ASSERT(OB_FLT_REGISTRATION_VERSION != 0);

/* Process access rights. `wdm.h` exposes the file/generic masks but not the
   PROCESS_* bits (they live in the user-mode `winnt.h`), so the documented values
   are defined here when the build does not provide them. Keep the #ifndef guards:
   if a future WDK moves them into the kernel headers, ours disappear. */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif
#ifndef PROCESS_SET_QUOTA
#define PROCESS_SET_QUOTA 0x0100
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION 0x0200
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

/* Thread access rights. Same reason as above: `wdm.h` has no THREAD_* bits, and
   `um\winnt.h` must not be pulled into a kernel build (KH-038). */
#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE 0x0001
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME 0x0002
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT 0x0010
#endif
#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION 0x0020
#endif
#ifndef THREAD_SET_THREAD_TOKEN
#define THREAD_SET_THREAD_TOKEN 0x0080
#endif
#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800
#endif

/* Rights an attacker needs to stop, mute or hollow out the service process. */
#define BW_STRIPPED_PROCESS_ACCESS                                            \
    (PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |             \
     PROCESS_SUSPEND_RESUME | PROCESS_CREATE_THREAD | PROCESS_SET_INFORMATION | \
     PROCESS_SET_QUOTA)

/* Rights an attacker needs to stop, mute, retarget or impersonate one of its
   threads. THREAD_SET_CONTEXT is the `SetThreadContext` / `Wow64SetThreadContext`
   path, THREAD_SET_INFORMATION covers `TerminateThread`'s sibling
   `NtSetInformationThread` tricks, THREAD_SET_THREAD_TOKEN the
   `SetThreadToken`/`ImpersonateLoggedOnUser` path. */
#define BW_STRIPPED_THREAD_ACCESS                                             \
    (THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT |          \
     THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN)

/* Rights that stay available to a stripped caller: enough to query state, wait and
   read metrics, which monitoring tools, the debugger and the task manager need. */
#define BW_SURVIVING_PROCESS_ACCESS \
    (PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL)
#define BW_SURVIVING_THREAD_ACCESS \
    (THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL)

static WCHAR BwUpperAscii(_In_ CHAR Value)
{
    if (Value >= 'a' && Value <= 'z') {
        return (WCHAR)(Value - ('a' - 'A'));
    }
    return (WCHAR)Value;
}

/* Case-insensitive ASCII compare of a PCHAR image name against a wide literal. */
static BOOLEAN BwImageNameEquals(_In_opt_ PCHAR ImageName, _In_ PCWSTR Expected)
{
    ULONG index = 0;

    if (ImageName == NULL) {
        return FALSE;
    }
    while (Expected[index] != L'\0') {
        if (ImageName[index] == '\0') {
            return FALSE;
        }
        if (BwUpperAscii(ImageName[index]) != Expected[index]) {
            return FALSE;
        }
        index++;
    }
    return ImageName[index] == '\0';
}

/* The SCM is allowed to manage the service. */
static BOOLEAN BwIsServiceControlManager(_In_ PEPROCESS Process)
{
    if (Process == NULL) {
        return FALSE;
    }
    if ((ULONG)(ULONG_PTR)PsGetProcessId(Process) == 4) {
        return TRUE;    /* System: nothing to protect against at that level. */
    }
    return BwImageNameEquals(PsGetProcessImageFileName(Process), L"SERVICES.EXE");
}

static BOOLEAN BwIsProtectedProcess(_In_ PEPROCESS Process)
{
    ULONG pid;

    if (Process == NULL) {
        return FALSE;
    }
    pid = (ULONG)(ULONG_PTR)PsGetProcessId(Process);
    return BwPolicyIsProtectedPid(pid);
}

/* The ACCESS_MASK both handle operations carry; NULL for anything else. */
static ACCESS_MASK *BwDesiredAccessPointer(_In_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    if (OperationInformation == NULL || OperationInformation->Parameters == NULL) {
        return NULL;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        return &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        return &OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
    }
    return NULL;
}

/* Removes the dangerous rights, including through the generic aliases that would
   otherwise be mapped back to them later by the object manager. `Surviving` is what a
   caller who asked for MAXIMUM_ALLOWED or GENERIC_* is left with: process handles and
   thread handles keep different query rights, so it is a parameter rather than a
   constant (KH-041). */
static ACCESS_MASK BwReduceAccess(
    _In_ ACCESS_MASK DesiredAccess,
    _In_ ACCESS_MASK Stripped,
    _In_ ACCESS_MASK Surviving)
{
    ACCESS_MASK access = DesiredAccess;

    if ((access & MAXIMUM_ALLOWED) != 0) {
        access &= ~(ACCESS_MASK)MAXIMUM_ALLOWED;
        access |= Surviving;
    }
    if ((access & GENERIC_ALL) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_ALL;
        access |= Surviving;
    }
    if ((access & GENERIC_WRITE) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_WRITE;
    }
    if ((access & GENERIC_READ) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_READ;
        access |= Surviving;
    }
    if ((access & GENERIC_EXECUTE) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_EXECUTE;
        access |= Surviving;
    }

    access &= ~Stripped;
    return access;
}

/* TRUE when this requestor must never be filtered: the protected process itself or
   the SCM. */
static BOOLEAN BwIsExemptRequestor(_In_ PEPROCESS Target)
{
    PEPROCESS requestor = PsGetCurrentProcess();

    if (requestor == Target) {
        return TRUE;
    }
    return BwIsServiceControlManager(requestor);
}

OB_PREOP_CALLBACK_STATUS BwProcessPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PEPROCESS target;
    ACCESS_MASK *desiredAccess;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation == NULL || OperationInformation->Object == NULL) {
        return OB_PREOP_SUCCESS;
    }
    /* Belt and braces: the registration names the object type, but a future
       registration sharing this callback must not treat a file object as a process.
       `PsProcessType`/`PsThreadType` are pointers to the type object, so the field
       (an OBJECT_TYPE) is compared against the dereferenced value - writing
       `!= PsProcessType` compiles with C4047 and compares the wrong thing. */
    if (OperationInformation->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }

    target = (PEPROCESS)OperationInformation->Object;
    if (!BwIsProtectedProcess(target)) {
        return OB_PREOP_SUCCESS;
    }
    if (BwIsExemptRequestor(target)) {
        return OB_PREOP_SUCCESS;
    }

    desiredAccess = BwDesiredAccessPointer(OperationInformation);
    if (desiredAccess != NULL && (*desiredAccess & BW_STRIPPED_PROCESS_ACCESS) != 0) {
        *desiredAccess = BwReduceAccess(
            *desiredAccess, BW_STRIPPED_PROCESS_ACCESS, BW_SURVIVING_PROCESS_ACCESS);
        InterlockedIncrement(&g_Bw.RightsStripped);
        BW_TRACE(DPFLTR_INFO_LEVEL, "stripped process handle rights on protected pid=%lu",
                 (ULONG)(ULONG_PTR)PsGetProcessId(target));
    }

    return OB_PREOP_SUCCESS;
}

OB_PREOP_CALLBACK_STATUS BwThreadPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PETHREAD target;
    PEPROCESS owner;
    ACCESS_MASK *desiredAccess;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation == NULL || OperationInformation->Object == NULL) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->ObjectType != *PsThreadType) {
        return OB_PREOP_SUCCESS;
    }

    target = (PETHREAD)OperationInformation->Object;
    /* `IoThreadToProcess` is the documented (and allocation-free) way to ask which
       process owns a thread; a terminated thread still reports its process until the
       thread object goes away, and PsGetProcessId of a dead process is harmless. */
    owner = IoThreadToProcess(target);
    if (owner == NULL) {
        return OB_PREOP_SUCCESS;
    }
    if (!BwIsProtectedProcess(owner)) {
        return OB_PREOP_SUCCESS;
    }
    if (BwIsExemptRequestor(owner)) {
        return OB_PREOP_SUCCESS;
    }

    desiredAccess = BwDesiredAccessPointer(OperationInformation);
    if (desiredAccess != NULL && (*desiredAccess & BW_STRIPPED_THREAD_ACCESS) != 0) {
        *desiredAccess = BwReduceAccess(
            *desiredAccess, BW_STRIPPED_THREAD_ACCESS, BW_SURVIVING_THREAD_ACCESS);
        InterlockedIncrement(&g_Bw.ThreadRightsStripped);
        BW_TRACE(DPFLTR_INFO_LEVEL,
                 "stripped thread handle rights on protected pid=%lu tid=%lu",
                 (ULONG)(ULONG_PTR)PsGetProcessId(owner),
                 (ULONG)(ULONG_PTR)PsGetThreadId(target));
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS BwSelfProtectStart(VOID)
{
    /* One registration covers both object types: ObRegisterCallbacks is all-or-nothing,
       so either the process and thread callbacks are both live or neither is. */
    OB_OPERATION_REGISTRATION operations[2];
    OB_CALLBACK_REGISTRATION registration;
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"321000");
    NTSTATUS status;

    g_Bw.ObRegistration = NULL;
    g_Bw.SelfProtectStatus = STATUS_NOT_SUPPORTED;
    g_Bw.ThreadProtected = FALSE;

    RtlZeroMemory(operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = BwProcessPreOperation;
    operations[0].PostOperation = NULL;

    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = BwThreadPreOperation;
    operations[1].PostOperation = NULL;

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = 2;
    registration.Altitude = altitude;
    registration.RegistrationContext = NULL;
    registration.OperationRegistration = operations;

    BW_TRACE(DPFLTR_INFO_LEVEL, "self-protection registration version 0x%04X altitude %wZ",
             (ULONG)registration.Version, &altitude);

    status = ObRegisterCallbacks(&registration, &g_Bw.ObRegistration);
    g_Bw.SelfProtectStatus = status;
    if (!NT_SUCCESS(status)) {
        /* Defence in depth only: the file filter and the port keep working, and the
           policy acknowledgement tells the service that this layer is missing. */
        g_Bw.ObRegistration = NULL;
        BW_TRACE(DPFLTR_WARNING_LEVEL, "ObRegisterCallbacks failed 0x%08X", status);
        return status;
    }

    g_Bw.ThreadProtected = TRUE;
    BW_TRACE(DPFLTR_INFO_LEVEL,
             "process and thread handle protection registered handle=%p",
             g_Bw.ObRegistration);
    return STATUS_SUCCESS;
}

VOID BwSelfProtectStop(VOID)
{
    if (g_Bw.ObRegistration != NULL) {
        ObUnRegisterCallbacks(g_Bw.ObRegistration);
        g_Bw.ObRegistration = NULL;
        g_Bw.SelfProtectStatus = STATUS_NOT_SUPPORTED;
        g_Bw.ThreadProtected = FALSE;
    }
}
