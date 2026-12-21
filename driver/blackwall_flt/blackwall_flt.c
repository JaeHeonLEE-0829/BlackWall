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

static FLT_PREOP_CALLBACK_STATUS
BwPreFileSystemControl(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext);

static FLT_POSTOP_CALLBACK_STATUS
BwPostOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);

BW_GLOBALS g_Bw;

/* Suffix marker handed to the post-operation callback so it knows which counter to
   touch. Values are opaque to FltMgr. */
#define BW_COMPLETION_CREATE ((PVOID)(ULONG_PTR)1)
#define BW_COMPLETION_WRITE  ((PVOID)(ULONG_PTR)2)
#define BW_COMPLETION_SETINFO ((PVOID)(ULONG_PTR)3)
/* Phase 4 (Task 4-2): the create passed the data-read pre-gate; Post-Create confirms the
   file id against the registered Read-Canary table. */
#define BW_COMPLETION_READ_CANARY ((PVOID)(ULONG_PTR)4)

static const FLT_OPERATION_REGISTRATION BwCallbacks[] = {
    { IRP_MJ_CREATE, 0, BwPreCreate, BwPostOperation },
    /* Paging I/O is written by the memory manager, never by the process that owns
       the handle; policing it would only add latency to the whole system. */
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, BwPreWrite, BwPostOperation },
    { IRP_MJ_SET_INFORMATION, 0, BwPreSetInformation, BwPostOperation },
    /* Phase 4 (Task 4-4): FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME by an untrusted process. */
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, BwPreFileSystemControl, NULL },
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

/* Phase 4 helpers: ASCII-only folding, a prefix test over a UNICODE_STRING, and the
   volume-device-name test that recognises a direct volume open (\Device\HarddiskVolumeN). */
static WCHAR BwFoldChar(_In_ WCHAR Value)
{
    if (Value >= L'a' && Value <= L'z') {
        return (WCHAR)(Value - (L'a' - L'A'));
    }
    return Value;
}

static BOOLEAN BwNameStartsWith(_In_ PCUNICODE_STRING Name, _In_ PCWSTR Prefix, _In_ ULONG PrefixChars)
{
    ULONG index;

    if (Name->Buffer == NULL || Name->Length < PrefixChars * sizeof(WCHAR)) {
        return FALSE;
    }
    for (index = 0; index < PrefixChars; index++) {
        if (BwFoldChar(Name->Buffer[index]) != BwFoldChar(Prefix[index])) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOLEAN BwIsVolumeDeviceOpen(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PFILE_OBJECT fileObject = BwTargetFileObject(Data, FltObjects);
    PCUNICODE_STRING name;
    ULONG prefixChars;
    ULONG length;
    ULONG index;

    if (fileObject == NULL) {
        return FALSE;
    }
    name = &fileObject->FileName;
    if (name->Buffer == NULL || name->Length < sizeof(WCHAR)) {
        return FALSE;
    }
    if (BwNameStartsWith(name, L"\\device\\harddiskvolume", 22)) {
        prefixChars = 22;
    } else if (BwNameStartsWith(name, L"\\device\\harddisk", 15)) {
        prefixChars = 15;
    } else if (BwNameStartsWith(name, L"\\device\\cdrom", 12)) {
        prefixChars = 12;
    } else if (BwNameStartsWith(name, L"\\device\\volume{", 14)) {
        prefixChars = 14;
    } else {
        return FALSE;
    }
    length = (ULONG)(name->Length / sizeof(WCHAR));
    /* Any character after the device name other than a trailing backslash or a GUID
       suffix (for \Device\Volume{...}) means a file path inside the volume, not the
       volume device itself. */
    if (prefixChars == 14) {
        return TRUE;
    }
    for (index = prefixChars; index < length; index++) {
        if (name->Buffer[index] == L'\\' || name->Buffer[index] == L'/') {
            return FALSE;
        }
    }
    return TRUE;
}

/* Phase 4 (Task 4-2): reads (volume serial, file id) of the opened handle. */
BOOLEAN BwFileIdentity(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_writes_(16) UCHAR *FileId,
    _Out_ PULONG VolumeSerial)
{
    PFILE_OBJECT fileObject;
    FILE_INTERNAL_INFORMATION internalInfo;
    FILE_FS_VOLUME_INFORMATION volumeInfo;
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;
    ULONG returned = 0;

    if (FileId == NULL || VolumeSerial == NULL) {
        return FALSE;
    }
    RtlZeroMemory(FileId, 16);
    *VolumeSerial = 0;
    if (Data == NULL || FltObjects == NULL || FltObjects->Instance == NULL) {
        return FALSE;
    }
    /* Both queries may page and are documented at PASSIVE_LEVEL. The create post-operation
       runs at PASSIVE_LEVEL; a higher IRQL is skipped and counted rather than risking a bug
       check. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        InterlockedIncrement(&g_Bw.IrqlSkips);
        return FALSE;
    }
    fileObject = BwTargetFileObject(Data, FltObjects);
    if (fileObject == NULL) {
        return FALSE;
    }

    RtlZeroMemory(&internalInfo, sizeof(internalInfo));
    status = FltQueryInformationFile(FltObjects->Instance, fileObject, &internalInfo,
                                     sizeof(internalInfo), FileInternalInformation, &returned);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement(&g_Bw.NameLookupFailures);
        return FALSE;
    }
    RtlCopyMemory(FileId, &internalInfo.IndexNumber, sizeof(LONGLONG));

    RtlZeroMemory(&volumeInfo, sizeof(volumeInfo));
    status = FltQueryVolumeInformation(FltObjects->Instance, &iosb, &volumeInfo,
                                       sizeof(volumeInfo), FileFsVolumeInformation);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    *VolumeSerial = volumeInfo.VolumeSerialNumber;
    return TRUE;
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
    ULONG options;
    ULONG pid;
    PUNICODE_STRING path = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    *CompletionContext = BW_COMPLETION_CREATE;

    if (!BwPolicyEnforced() || Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    options = Data->Iopb->Parameters.Create.Options;

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (BwPolicyIsProtectedPid(pid)) {
        InterlockedIncrement(&g_Bw.ProtectedSkipped);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Phase 4 (Task 4-4): a direct write open of the volume device (\Device\HarddiskVolumeN)
       is a wiper clearing sectors. Deny it and report BW_OP_VOLUME_TAMPER. */
    if ((desired & BW_VOLUME_WRITE_MASK) != 0 && BwIsVolumeDeviceOpen(Data, FltObjects)) {
        InterlockedIncrement(&g_Bw.VolumeTamperTrips);
        return BwVerdict(Data, BW_OP_VOLUME_TAMPER, pid, NULL, NULL, NULL, NULL,
                         &g_Bw.VolumeTamperDenied, NULL);
    }

    if ((desired & BW_WRITE_ACCESS_MASK) != 0) {
        if (!BwClassifyTarget(Data, FltObjects, TRUE, &path, &nameInfo)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        return BwVerdict(Data, BW_OP_CREATE_WRITE, pid, path, nameInfo, CompletionContext,
                         BW_COMPLETION_CREATE, &g_Bw.CreateDenied, NULL);
    }

    /* Phase 4 (Task 4-2), Pre-Create gate: only a data-read intent enters. Attribute-only
       opens (FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE: Explorer listing, icon
       lookup) never match BW_READ_DATA_MASK, so they pay nothing. Data reads proceed only
       when the name carries a honey-token pattern or the open is by file id; every other
       open exits here without a Post-Create callback (zero extra IRPs). */
    if ((desired & BW_READ_DATA_MASK) != 0 && (options & FILE_DIRECTORY_FILE) == 0) {
        if ((options & FILE_OPEN_BY_FILE_ID) != 0) {
            *CompletionContext = BW_COMPLETION_READ_CANARY;
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        if (BwClassifyTarget(Data, FltObjects, TRUE, &path, &nameInfo)) {
            FltReleaseFileNameInformation(nameInfo);
            *CompletionContext = BW_COMPLETION_READ_CANARY;
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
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
    case FileLinkInformation:
    case FileLinkInformationEx:
        operation = BW_OP_HARDLINK_DENY;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0 || BwPolicyIsProtectedPid(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Phase 4 (Task 4-2): a hardlink on a Read-Canary would give it a second name and
       defeat the Pre-Create name gate, so it is denied outright and reported. The target is
       recognised by the honey-token name or (for a by-id open) by its file id. */
    if (operation == BW_OP_HARDLINK_DENY) {
        BOOLEAN targeted;
        BOOLEAN ignoredBlock = TRUE;

        targeted = BwClassifyTarget(Data, FltObjects, TRUE, &path, &nameInfo);
        if (!targeted) {
            UCHAR fileId[16];
            ULONG serial = 0;
            targeted = BwFileIdentity(Data, FltObjects, fileId, &serial) &&
                       BwPolicyIsReadCanary(serial, fileId);
        }
        if (!targeted) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        InterlockedIncrement(&g_Bw.HardlinkDenied);
        (void)BwCommAskVerdict(BW_OP_HARDLINK_DENY, pid, path, &ignoredBlock);
        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }
        BW_TRACE(DPFLTR_INFO_LEVEL, "hardlink on read-canary denied pid=%lu", pid);
        return FLT_PREOP_COMPLETE;
    }

    if (!BwClassifyTarget(Data, FltObjects, FALSE, &path, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return BwVerdict(Data, operation, pid, path, nameInfo, CompletionContext,
                     BW_COMPLETION_SETINFO, &g_Bw.SetInfoDenied, NULL);
}

/* Phase 4 (Task 4-4): deny FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME from an untrusted
   process and report BW_OP_VOLUME_TAMPER. FltMgr minifilters only see mounted volumes
   (not raw \\PhysicalDriveN sector I/O from a storage driver), which is the layer this
   callback can speak for (docs/TDD.md §7.4). */
static FLT_PREOP_CALLBACK_STATUS
BwPreFileSystemControl(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PVOID *CompletionContext)
{
    ULONG fsctl;
    ULONG pid;
    NTSTATUS status;
    BOOLEAN block = TRUE;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (!BwPolicyEnforced()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    fsctl = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    if (fsctl != FSCTL_LOCK_VOLUME && fsctl != FSCTL_DISMOUNT_VOLUME) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)FltGetRequestorProcessId(Data);
    if (pid == 0 || BwPolicyIsProtectedPid(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    InterlockedIncrement(&g_Bw.VolumeTamperTrips);
    status = BwCommAskVerdict(BW_OP_VOLUME_TAMPER, pid, NULL, &block);
    if (NT_SUCCESS(status) && block) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        InterlockedIncrement(&g_Bw.VolumeTamperDenied);
        BW_TRACE(DPFLTR_INFO_LEVEL, "blocked volume fsctl=0x%08lX pid=%lu", fsctl, pid);
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS
BwPostOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    /* Phase 4 (Task 4-2), Post-Create: the open succeeded and its name passed the pre-gate
       (or it was opened by file id). Compare the file id with the registered Read-Canary
       table; a match is the read tripwire — report it and deny the handle. */
    if (CompletionContext == BW_COMPLETION_READ_CANARY) {
        if (NT_SUCCESS(Data->IoStatus.Status) && FltObjects != NULL) {
            UCHAR fileId[16];
            ULONG serial = 0;
            if (BwFileIdentity(Data, FltObjects, fileId, &serial) &&
                BwPolicyIsReadCanary(serial, fileId)) {
                ULONG pid = (ULONG)FltGetRequestorProcessId(Data);
                if (pid != 0 && !BwPolicyIsProtectedPid(pid)) {
                    BOOLEAN block = TRUE;
                    NTSTATUS status = BwCommAskVerdict(BW_OP_READ_CANARY, pid, NULL, &block);
                    InterlockedIncrement(&g_Bw.ReadCanaryTrips);
                    if (NT_SUCCESS(status) && block) {
                        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                        Data->IoStatus.Information = 0;
                        InterlockedIncrement(&g_Bw.ReadCanaryDenied);
                        BW_TRACE(DPFLTR_INFO_LEVEL, "read-canary denied pid=%lu", pid);
                    }
                }
            }
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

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


