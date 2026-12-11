/*==============================================================================
  BlackWall minifilter  --  blackwall_flt.c

  Entry point, filter registration and the three file pre-operation callbacks.

  What this driver does, and what it deliberately does not:

    * It recognises a canary decoy by name (policy pattern `bw_canary_`), obtains
      the exact writer PID from FltMgr and asks the service for a verdict before
      the operation completes. A BLOCK returns STATUS_ACCESS_DENIED, so the first
      byte of an encryption wave never reaches the volume (TDD 6.3, Phase 3 DoD).
    * It never scores, hashes, scans, freezes or decides policy. All of that is
      user mode, where a bug is a crash instead of a bug check (TDD 6.1).
    * It polices only writes, write-opens, renames and deletes. Reads of a canary
      by the indexer, antivirus or Explorer must stay untouched, which is also the
      cheapest possible fast path.
    * When no service is connected there is no policy, so every callback returns
      immediately: a machine without `blackwall-svc` running behaves exactly as if
      the filter were not installed.

  Performance: the hot path is one comparison of the enforcement flag, one access
  mask test, one PID table lookup under a spin lock and - for names that do not
  contain the pattern - one arithmetic substring scan. FltGetFileNameInformation
  (the only expensive call) runs only for names that already matched, plus for
  creates whose FILE_OBJECT carries no name at all.
==============================================================================*/

#include "blackwall_flt.h"

/* The WDK's `DRIVER_INITIALIZE` annotation macro is not part of this kit's kernel
   headers, so the entry point is declared explicitly; `#pragma alloc_text` below
   needs this prototype before the definition. */
NTSTATUS DriverEntry(_Inout_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);

#ifdef ALLOC_PRAGMA
/* Only the entry point is INIT (discardable after load); every callback in this file
   can be reached while the filtered volume is busy, so it stays resident. */
#pragma alloc_text(INIT, DriverEntry)
#endif

static NTSTATUS BwUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

static FLT_PREOP_CALLBACK_STATUS
BwPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext);

static FLT_PREOP_CALLBACK_STATUS
BwPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext);

static FLT_PREOP_CALLBACK_STATUS
BwPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext);

static FLT_POSTOP_CALLBACK_STATUS
BwPostOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);

BW_GLOBALS g_Bw;

/* Suffix marker handed to the post-operation callback so it knows which counter to
   touch. Values are opaque to FltMgr. */
#define BW_COMPLETION_CREATE ((PVOID)(ULONG_PTR)1)
#define BW_COMPLETION_WRITE  ((PVOID)(ULONG_PTR)2)
#define BW_COMPLETION_SETINFO ((PVOID)(ULONG_PTR)3)

static const FLT_OPERATION_REGISTRATION BwCallbacks[] = {
    { IRP_MJ_CREATE, 0, BwPreCreate, BwPostOperation },
    /* Paging I/O is written by the memory manager, never by the process that owns
       the handle; policing it would only add latency to the whole system. */
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, BwPreWrite, BwPostOperation },
    { IRP_MJ_SET_INFORMATION, 0, BwPreSetInformation, BwPostOperation },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION BwFilterRegistration = {
    .Size = sizeof(FLT_REGISTRATION),
    .Version = FLT_REGISTRATION_VERSION,
    .Flags = 0,
    .ContextRegistration = NULL,
    .OperationRegistration = BwCallbacks,
    .FilterUnloadCallback = BwUnload,
    .InstanceSetupCallback = NULL,
    .InstanceQueryTeardownCallback = NULL,
    .InstanceTeardownStartCallback = NULL,
    .InstanceTeardownCompleteCallback = NULL,
    .GenerateFileNameCallback = NULL,
    .NormalizeNameComponentCallback = NULL,
    .NormalizeContextCleanupCallback = NULL,
};

/* Picks the FILE_OBJECT for this callback: FltObjects normally has it, but a
   create issued without one still carries it in the I/O parameter block. */
static PFILE_OBJECT BwTargetFileObject(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    if (FltObjects != NULL && FltObjects->FileObject != NULL) {
        return FltObjects->FileObject;
    }
    return Data->Iopb->TargetFileObject;
}

BOOLEAN BwClassifyTarget(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ BOOLEAN AllowSlowPath,
    _Out_ PUNICODE_STRING *Path,
    _Out_ PFLT_FILE_NAME_INFORMATION *NameInfo)
{
    PFILE_OBJECT fileObject;
    PFLT_FILE_NAME_INFORMATION info = NULL;
    NTSTATUS status;

    *Path = NULL;
    *NameInfo = NULL;

    fileObject = BwTargetFileObject(Data, FltObjects);
    if (fileObject != NULL && fileObject->FileName.Length >= sizeof(WCHAR)) {
        /* Fast path: the name the I/O manager already holds, no allocation. A name
           that does not contain the pattern cannot name a canary. */
        if (!BwPolicyNameMayMatch(&fileObject->FileName)) {
            return FALSE;
        }
    } else if (!AllowSlowPath) {
        /* No name in the FILE_OBJECT (opened by ID or before the filter loaded).
           The write path does not pay for a normalized-name query per I/O; the
           create path does, because that is where a new write handle is born. */
        InterlockedIncrement(&g_Bw.NamelessWrites);
        return FALSE;
    }

    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement(&g_Bw.NameLookupFailures);
        return FALSE;
    }

    status = FltParseFileNameInformation(info);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(info);
        InterlockedIncrement(&g_Bw.NameLookupFailures);
        return FALSE;
    }

    if (!BwPolicyNameMayMatch(&info->Name)) {
        FltReleaseFileNameInformation(info);
        return FALSE;
    }

    *Path = &info->Name;
    *NameInfo = info;
    return TRUE;
}

/* Shared tail: ask the service and either complete the operation with
   STATUS_ACCESS_DENIED or let it through. `counter` is the deny counter to bump. */
static FLT_PREOP_CALLBACK_STATUS BwVerdict(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Operation,
    _In_ ULONG ProcessId,
    _In_opt_ PUNICODE_STRING Path,
    _In_opt_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ PVOID *CompletionContext,
    _In_ PVOID CompletionContextValue,
    _In_ volatile LONG *DeniedCounter,
    _In_ volatile LONG *ObservedCounter)
{
    BOOLEAN block = TRUE;
    NTSTATUS status;

    status = BwCommAskVerdict(Operation, ProcessId, Path, &block);

    if (NameInfo != NULL) {
        FltReleaseFileNameInformation(NameInfo);
    }

    if (NT_SUCCESS(status) && block) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        if (DeniedCounter != NULL) {
            InterlockedIncrement(DeniedCounter);
        }
        BW_TRACE(DPFLTR_INFO_LEVEL, "blocked op=%lu pid=%lu", Operation, ProcessId);
        return FLT_PREOP_COMPLETE;
    }

    if (ObservedCounter != NULL) {
        InterlockedIncrement(ObservedCounter);
    }
    /* Only the calls that really asked for a verdict get a post-operation callback,
       which keeps the common path free of extra work. */
    if (NT_SUCCESS(status) && CompletionContext != NULL) {
        *CompletionContext = CompletionContextValue;
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS
BwPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext)
{
    ACCESS_MASK desired;
    ULONG pid;
    PUNICODE_STRING path = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    *CompletionContext = BW_COMPLETION_CREATE;

    if (!BwPolicyEnforced() || Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if ((desired & BW_WRITE_ACCESS_MASK) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (BwPolicyIsProtectedPid(pid)) {
        InterlockedIncrement(&g_Bw.ProtectedSkipped);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!BwClassifyTarget(Data, FltObjects, TRUE, &path, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return BwVerdict(Data, BW_OP_CREATE_WRITE, pid, path, nameInfo, CompletionContext,
                     BW_COMPLETION_CREATE, &g_Bw.CreateDenied, NULL);
}

static FLT_PREOP_CALLBACK_STATUS
BwPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext)
{
    ULONG pid;
    PUNICODE_STRING path = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    *CompletionContext = BW_COMPLETION_WRITE;

    if (!BwPolicyEnforced() || Data->Iopb->Parameters.Write.Length == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0 || BwPolicyIsProtectedPid(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* A write on an existing handle: the name must already match, otherwise this is
       one of the millions of ordinary writes and it costs one substring scan. */
    if (!BwClassifyTarget(Data, FltObjects, FALSE, &path, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return BwVerdict(Data, BW_OP_WRITE, pid, path, nameInfo, CompletionContext,
                     BW_COMPLETION_WRITE, &g_Bw.WriteDenied, &g_Bw.WritesObserved);
}

static FLT_PREOP_CALLBACK_STATUS
BwPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass;
    ULONG operation;
    ULONG pid;
    PUNICODE_STRING path = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    *CompletionContext = BW_COMPLETION_SETINFO;

    if (!BwPolicyEnforced()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    switch (infoClass) {
    case FileRenameInformation:
    case FileRenameInformationEx:
        operation = BW_OP_SETINFO_RENAME;
        break;
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        operation = BW_OP_SETINFO_DELETE;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0 || BwPolicyIsProtectedPid(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!BwClassifyTarget(Data, FltObjects, FALSE, &path, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return BwVerdict(Data, operation, pid, path, nameInfo, CompletionContext,
                     BW_COMPLETION_SETINFO, &g_Bw.SetInfoDenied, NULL);
}

static FLT_POSTOP_CALLBACK_STATUS
BwPostOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    /* Runs only for operations that received a verdict (the pre-operation callback
       returns FLT_PREOP_SUCCESS_WITH_CALLBACK just for those), and therefore at
       <= DISPATCH_LEVEL: counters only, no allocation, no waits. */
    if (Data->IoStatus.Status == STATUS_ACCESS_DENIED) {
        if (CompletionContext == BW_COMPLETION_CREATE) {
            InterlockedIncrement(&g_Bw.CreateDenied);
        } else if (CompletionContext == BW_COMPLETION_WRITE) {
            InterlockedIncrement(&g_Bw.WriteDenied);
        } else if (CompletionContext == BW_COMPLETION_SETINFO) {
            InterlockedIncrement(&g_Bw.SetInfoDenied);
        }
    } else if (CompletionContext == BW_COMPLETION_WRITE) {
        InterlockedIncrement(&g_Bw.WritesObserved);
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS BwUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    PAGED_CODE();

    UNREFERENCED_PARAMETER(Flags);

    /* Order matters: stop taking new callbacks' worth of users, then the port, then
       the filter itself, so no callback can run against freed state. */
    BwSelfProtectStop();
    BwCommClose();
    if (g_Bw.Filter != NULL) {
        FltUnregisterFilter(g_Bw.Filter);
        g_Bw.Filter = NULL;
    }
    BwPolicyTeardown();
    BW_TRACE(DPFLTR_INFO_LEVEL, "unloaded port=%p", g_Bw.ServerPort);
    return 0;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING portName;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_Bw, sizeof(g_Bw));
    g_Bw.SelfProtectStatus = STATUS_NOT_SUPPORTED;

    status = BwPolicyInitialize();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltRegisterFilter(DriverObject, &BwFilterRegistration, &g_Bw.Filter);
    if (!NT_SUCCESS(status)) {
        BwPolicyTeardown();
        return status;
    }

    status = FltStartFiltering(g_Bw.Filter);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_Bw.Filter);
        g_Bw.Filter = NULL;
        BwPolicyTeardown();
        return status;
    }

    /* The port must exist before the service starts; if it cannot be created the
       filter is useless, so the load fails and the service falls back to ETW/WFP. */
    status = BwCommCreate(g_Bw.Filter);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_Bw.Filter);
        g_Bw.Filter = NULL;
        BwPolicyTeardown();
        return status;
    }

    /* Self-protection is defence in depth: if another product owns the altitude, or
       the OS refuses the callback registration, the file filter is still worth
       loading. The failure is reported to the service through BW_ACK_FLAG_*. */
    status = BwSelfProtectStart();
    if (!NT_SUCCESS(status)) {
        BW_TRACE(DPFLTR_WARNING_LEVEL, "self-protection unavailable 0x%08X", status);
    }

    RtlInitUnicodeString(&portName, BW_COMM_PORT_NAME);
    BW_TRACE(DPFLTR_INFO_LEVEL, "loaded port=%wZ self_protect=0x%08X", &portName, status);
    return STATUS_SUCCESS;
}


