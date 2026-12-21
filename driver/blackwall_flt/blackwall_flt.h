/*==============================================================================
  BlackWall minifilter  --  blackwall_flt.h

  Shared declarations for the driver. The filter is deliberately small (TDD 6.1
  "minimal kernel principle"): it recognises one class of file - the canary decoys
  in an activity-monitor minifilter - names the exact writer, and asks the
  user-mode service for a verdict *before* the operation is allowed to complete.
  Scoring, YARA, hashing, database lookups and the freeze/dump/isolate pipeline
  all stay in `blackwall-svc`.

  IRQL rules that the code in this directory follows (see KNOWHOW KH-040):

    * DriverEntry / Unload / communication callbacks / instance setup run at
      PASSIVE_LEVEL and are marked PAGED_CODE() + #pragma alloc_text(PAGE, ...).
    * File pre-operation callbacks for IRP_MJ_CREATE, IRP_MJ_WRITE and
      IRP_MJ_SET_INFORMATION normally run at PASSIVE_LEVEL and may call
      FltSendMessage (which requires IRQL <= APC_LEVEL and blocks while waiting
      for the verdict). Because that is not guaranteed for every fast path, each
      callback re-checks KeGetCurrentIrql() and skips the wait above PASSIVE.
    * Callback code itself is non-paged: it can be reached with the page file busy
      on the very volume being filtered, and a page fault there is a deadlock.
    * Everything shared is protected by a KSPIN_LOCK (policy) or by
      InterlockedXxx on the client port pointer / counters, so the same structures
      are safe at DISPATCH_LEVEL.
    * The spin lock guards the policy table only, never a file name: `Name->Buffer`
      can be paged pool, so the pattern table is copied out under the lock and the
      name is scanned after it is released (issue #1-1, KNOWHOW KH-153).
    * Pool: non-paged only (POOL_FLAG_NON_PAGED). Nothing in the I/O path may
      rely on a pageable section.
==============================================================================*/

#ifndef BLACKWALL_FLT_H
#define BLACKWALL_FLT_H

#include <fltKernel.h>
#include "blackwall_protocol.h"

/* Pool tag: 'lPwB' ("BwPl" in memory order). */
#define BW_POOL_TAG 'lPwB'

/* Trace helper: visible in WinDbg / DebugView, free when no debugger is attached.
   `DbgPrint` is used rather than `DbgPrintEx` so the driver does not depend on the
   DPFLTR_* level constants, which differ between WDK releases. */
#define BW_TRACE(_level, _fmt, ...) DbgPrint("BlackWallFlt: " _fmt "\n", __VA_ARGS__)

/* Write-oriented access rights on a create. A canary is only interesting when the
   caller intends to change it: plain read opens (indexer, antivirus, Explorer
   preview) must stay untouched (TDD 3.1.A "canary readability"). */
#define BW_WRITE_ACCESS_MASK                                                  \
    (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | \
     DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_WRITE |       \
     GENERIC_ALL | MAXIMUM_ALLOWED)

/* Size of the canary pattern buffer, in WCHARs, including the terminator. */
#define BW_PATTERN_WCHARS BW_MAX_PATTERN_CHARS

/* Phase 4 (Task 4-2): data-read intent on a create. Attribute-only opens (Explorer folder
   listing, icon lookup: FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE) do not match,
   so the read gate is never entered for them. */
#define BW_READ_DATA_MASK \
    (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED)

/* Phase 4 (Task 4-4): access rights that make a volume-device open a direct write. */
#define BW_VOLUME_WRITE_MASK \
    (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)

/* Driver-wide state. One instance, zero-initialised by the loader. */
typedef struct _BW_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT   ServerPort;
    PFLT_PORT   ClientPort;        /* published with InterlockedCompareExchangePointer; the
                                      address of THIS field is what FltSendMessage and
                                      FltCloseClientPort are given, because FltMgr nulls it
                                      to synchronise a send against a close (issue #1-2) */

    KSPIN_LOCK  PolicyLock;
    BOOLEAN     PolicyInitialized;

    /* Policy snapshot, written only under PolicyLock. */
    LONG        Enforce;           /* 0 = pass-through */
    LONG        VerdictTimeoutMs;
    ULONG       PatternCount;
    WCHAR       Patterns[BW_MAX_PATTERNS][BW_MAX_PATTERN_CHARS];
    ULONG       PatternLengths[BW_MAX_PATTERNS];   /* WCHARs, terminator excluded */
    ULONG       ProtectedPidCount;
    ULONG       ProtectedPids[BW_MAX_PROTECTED_PIDS];

    /* Phase 4 Read-Canary identity table (Task 4-2), written only under PolicyLock. */
    ULONG       ReadCanaryCount;
    BW_READ_CANARY_ENTRY ReadCanaries[BW_MAX_READ_CANARIES];

    /* Self-protection (ObRegisterCallbacks): one registration covers process and
       thread handles, so `ThreadProtected` only repeats the success of that call for
       the policy acknowledgement. */
    PVOID       ObRegistration;
    NTSTATUS    SelfProtectStatus;
    BOOLEAN     ThreadProtected;

    /* Counters; 32-bit InterlockedIncrement, read with InterlockedCompareExchange. */
    volatile LONG Connects;
    volatile LONG Disconnects;
    volatile LONG PolicyApplied;
    volatile LONG PolicyRejected;
    volatile LONG EventsSent;
    volatile LONG VerdictsReceived;
    volatile LONG Blocks;
    volatile LONG Allows;
    volatile LONG Timeouts;
    volatile LONG SendFailures;
    volatile LONG BadReplies;
    volatile LONG NameLookupFailures;
    volatile LONG ProtectedSkipped;
    volatile LONG RightsStripped;
    volatile LONG ThreadRightsStripped;
    volatile LONG IrqlSkips;
    volatile LONG NamelessWrites;
    volatile LONG WritesObserved;
    volatile LONG CreateDenied;
    volatile LONG SetInfoDenied;
    volatile LONG WriteDenied;
    volatile LONG NextDecisionId;
    volatile LONG ReadCanaryTrips;
    volatile LONG ReadCanaryDenied;
    volatile LONG HardlinkDenied;
    volatile LONG VolumeTamperTrips;
    volatile LONG VolumeTamperDenied;
} BW_GLOBALS;

extern BW_GLOBALS g_Bw;

/* ---------------------------------------------------------------- policy (blackwall_policy.c) */

NTSTATUS BwPolicyInitialize(VOID);
VOID     BwPolicyTeardown(VOID);

/* Replaces the policy. Returns STATUS_SUCCESS and fills Ack, or an error status. */
NTSTATUS BwPolicyApply(_In_ const BW_POLICY *Request, _Out_ BW_POLICY_ACK *Ack);

/* TRUE when enforcement is on and at least one pattern is installed. */
BOOLEAN BwPolicyEnforced(VOID);

/* Verdict timeout in milliseconds (clamped when the policy was applied). */
ULONG BwPolicyTimeoutMs(VOID);

/* TRUE when this PID must never be policed (the service). */
BOOLEAN BwPolicyIsProtectedPid(_In_ ULONG ProcessId);

/* Phase 4: TRUE when the policy carries at least one Read-Canary identity. */
BOOLEAN BwPolicyHasReadCanaries(VOID);

/* Phase 4: TRUE when (VolumeSerial, FileId[16]) is a registered Read-Canary. */
BOOLEAN BwPolicyIsReadCanary(_In_ ULONG VolumeSerial, _In_reads_(16) const UCHAR *FileId);

/* Cheap, IRQL-safe name test: could `Name` be a canary?
   `Name` is either FileObject->FileName (fast, no allocation) or a normalized
   FltGetFileNameInformation path. Matching is case-insensitive on the file part.
   `Name->Buffer` may be paged, so it is only read at the caller's IRQL: the policy
   lock copies the pattern table and is released before the name is scanned. */
BOOLEAN BwPolicyNameMayMatch(_In_opt_ PCUNICODE_STRING Name);

/* ---------------------------------------------------------------- port (blackwall_comm.c) */

NTSTATUS BwCommCreate(_In_ PFLT_FILTER Filter);
VOID     BwCommClose(VOID);

/* Sends one event and waits for the service's verdict.
   `*Block` is only written on success; the caller decides its safe default first. */
NTSTATUS BwCommAskVerdict(
    _In_ ULONG Operation,
    _In_ ULONG ProcessId,
    _In_ PCUNICODE_STRING Path,
    _Out_ PBOOLEAN Block);

/* ---------------------------------------------------------------- self defence (blackwall_selfprotect.c) */

NTSTATUS BwSelfProtectStart(VOID);
VOID     BwSelfProtectStop(VOID);

/* ---------------------------------------------------------------- helpers (blackwall_flt.c) */

ULONGLONG BwUnixTimeMs(VOID);

/* True when the file object's name (or the normalized name, when the fast name is
   empty and `AllowSlowPath` is set) may be a canary. On a hit, `*NameInfo` holds a
   FltGetFileNameInformation reference the caller must release with
   FltReleaseFileNameInformation, and `*Path` points at the normalized name. */
BOOLEAN BwClassifyTarget(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ BOOLEAN AllowSlowPath,
    _Out_ PUNICODE_STRING *Path,
    _Out_ PFLT_FILE_NAME_INFORMATION *NameInfo);

/* Phase 4 (Task 4-2): reads the opened file's (volume serial, file id) with
   FltQueryInformationFile(FileInternalInformation). Returns FALSE above PASSIVE_LEVEL,
   for a non-create, or when the query fails. Must be called at PASSIVE_LEVEL. */
BOOLEAN BwFileIdentity(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_writes_(16) UCHAR *FileId,
    _Out_ PULONG VolumeSerial);

#endif /* BLACKWALL_FLT_H */
