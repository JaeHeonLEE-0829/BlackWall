/*==============================================================================
  BlackWall minifilter  --  blackwall_selfprotect.c

  Handle-level self defence with ObRegisterCallbacks (TDD 3.1 / 6.4).

  A ransomware operator's first move against a security agent is usually
  `taskkill /F` or `net stop`. The service's DACL and SCM restart policy are the
  user-mode answers; this file is the kernel answer: every handle *operation* on a
  protected process object is inspected and the dangerous rights are removed
  before the handle is created.

    Process rights stripped: PROCESS_TERMINATE, PROCESS_VM_WRITE,
    PROCESS_VM_OPERATION, PROCESS_SUSPEND_RESUME, PROCESS_CREATE_THREAD,
    PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA.

  Deliberate exceptions (without them the product breaks itself):

    * the protected process opening a handle to itself - `blackwall-svc` queries
      and manages its own process;
    * `services.exe` - the Service Control Manager must still be able to stop and
      restart the service (`sc stop`, MSI uninstall, crash recovery). Anything
      that can impersonate the SCM is already SYSTEM.

  Which PIDs are protected is not decided here: the service names itself in the
  policy message (BW_POLICY.ProtectedPids), so a restart of the service does not
  leave a stale PID behind. Decoys are intentionally *not* protected - their
  death is the signal (`KilledProcessCanary`), and protecting them would blind the
  watchdog.

  IRQL: the pre-operation callback runs at PASSIVE_LEVEL or APC_LEVEL and may not
  block. It only reads the PID table under a spin lock and rewrites an ACCESS_MASK
  field, so it is safe at either.
==============================================================================*/

#include "blackwall_flt.h"

/* Not in the public headers, but exported by ntoskrnl since Windows XP and used by
   every kernel component that needs to compare an image name. Declared here so the
   comparison needs no allocation in a handle callback. */
extern PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

/* WDK 10.0.26100 does not export ObCallbackRegistrationVersion in the kernel headers
   even though OB_CALLBACK_REGISTRATION.Version is documented to take that value; 0 is
   the only supported version (OB_CALLBACK_REGISTRATION_VERSION_0100). */
#ifndef ObCallbackRegistrationVersion
#define ObCallbackRegistrationVersion 0
#endif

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

/* Rights an attacker needs to stop or hollow out the service. */
#define BW_STRIPPED_PROCESS_ACCESS                                            \
    (PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |             \
     PROCESS_SUSPEND_RESUME | PROCESS_CREATE_THREAD | PROCESS_SET_INFORMATION | \
     PROCESS_SET_QUOTA)

/* Rights that stay available to a stripped caller: enough to query state, wait and
   read memory metrics, which monitoring tools and the task manager need. */
#define BW_SURVIVING_PROCESS_ACCESS \
    (PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL)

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
    if ((ULONG)(ULONG_PTR)PsGetProcessId(Process) == 4) {
        return TRUE;    /* System: nothing to protect against at that level. */
    }
    return BwImageNameEquals(PsGetProcessImageFileName(Process), L"SERVICES.EXE");
}

static BOOLEAN BwIsProtectedProcess(_In_ PEPROCESS Process)
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(Process);

    return BwPolicyIsProtectedPid(pid);
}

/* Removes the dangerous rights, including through the generic aliases that would
   otherwise be mapped back to them later by the object manager. */
static ACCESS_MASK BwReduceAccess(_In_ ACCESS_MASK DesiredAccess)
{
    ACCESS_MASK access = DesiredAccess;

    if ((access & MAXIMUM_ALLOWED) != 0) {
        access &= ~(ACCESS_MASK)MAXIMUM_ALLOWED;
        access |= BW_SURVIVING_PROCESS_ACCESS;
    }
    if ((access & GENERIC_ALL) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_ALL;
        access |= BW_SURVIVING_PROCESS_ACCESS;
    }
    if ((access & GENERIC_WRITE) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_WRITE;
    }
    if ((access & GENERIC_READ) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_READ;
        access |= BW_SURVIVING_PROCESS_ACCESS;
    }
    if ((access & GENERIC_EXECUTE) != 0) {
        access &= ~(ACCESS_MASK)GENERIC_EXECUTE;
        access |= BW_SURVIVING_PROCESS_ACCESS;
    }

    access &= ~(ACCESS_MASK)BW_STRIPPED_PROCESS_ACCESS;
    return access;
}

OB_PREOP_CALLBACK_STATUS BwProcessPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PEPROCESS target;
    PEPROCESS requestor;
    ACCESS_MASK *desiredAccess = NULL;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation == NULL || OperationInformation->Object == NULL) {
        return OB_PREOP_SUCCESS;
    }

    target = (PEPROCESS)OperationInformation->Object;
    if (!BwIsProtectedProcess(target)) {
        return OB_PREOP_SUCCESS;
    }

    requestor = PsGetCurrentProcess();
    if (requestor == target) {
        return OB_PREOP_SUCCESS;
    }
    if (BwIsServiceControlManager(requestor)) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE &&
        OperationInformation->Parameters != NULL) {
        desiredAccess = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE &&
               OperationInformation->Parameters != NULL) {
        desiredAccess = &OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
    }

    if (desiredAccess != NULL && (*desiredAccess & BW_STRIPPED_PROCESS_ACCESS) != 0) {
        *desiredAccess = BwReduceAccess(*desiredAccess);
        InterlockedIncrement(&g_Bw.RightsStripped);
        BW_TRACE(DPFLTR_INFO_LEVEL, "stripped handle rights on protected pid=%lu",
                 (ULONG)(ULONG_PTR)PsGetProcessId(target));
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS BwSelfProtectStart(VOID)
{
    OB_OPERATION_REGISTRATION operations[1];
    OB_CALLBACK_REGISTRATION registration;
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"321000");
    NTSTATUS status;

    g_Bw.ObRegistration = NULL;
    g_Bw.SelfProtectStatus = STATUS_NOT_SUPPORTED;

    RtlZeroMemory(operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = BwProcessPreOperation;
    operations[0].PostOperation = NULL;

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = ObCallbackRegistrationVersion;
    registration.OperationRegistrationCount = 1;
    registration.Altitude = altitude;
    registration.RegistrationContext = NULL;
    registration.OperationRegistration = operations;

    status = ObRegisterCallbacks(&registration, &g_Bw.ObRegistration);
    g_Bw.SelfProtectStatus = status;
    if (!NT_SUCCESS(status)) {
        /* Defence in depth only: the file filter and the port keep working, and the
           policy acknowledgement tells the service that this layer is missing. */
        g_Bw.ObRegistration = NULL;
        BW_TRACE(DPFLTR_WARNING_LEVEL, "ObRegisterCallbacks failed 0x%08X", status);
        return status;
    }

    BW_TRACE(DPFLTR_INFO_LEVEL, "process handle protection registered handle=%p", g_Bw.ObRegistration);
    return STATUS_SUCCESS;
}

VOID BwSelfProtectStop(VOID)
{
    if (g_Bw.ObRegistration != NULL) {
        ObUnRegisterCallbacks(g_Bw.ObRegistration);
        g_Bw.ObRegistration = NULL;
        g_Bw.SelfProtectStatus = STATUS_NOT_SUPPORTED;
    }
}
