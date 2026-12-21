/*==============================================================================
  BlackWall minifilter  --  blackwall_comm.c

  The communication port (`\BlackWallFltPort`) between the filter and
  `blackwall-svc.exe`.

  Two directions, two mechanisms:

    * Policy: the service calls FilterSendMessage(); FltMgr invokes
      BwMessageNotify() at PASSIVE_LEVEL with user-mode buffers that must only be
      touched inside a try/except. The answer (BW_POLICY_ACK) is written into the
      caller's output buffer, so the service learns synchronously whether
      enforcement started and whether self-protection is active.

    * Events: the filter calls FltSendMessage() with a BW_EVENT and waits for the
      service's BW_VERDICT. That wait is what makes this a *pre*-write block: the
      I/O is still pending in the filter when the verdict arrives, so a BLOCK
      fails the operation with STATUS_ACCESS_DENIED and the bytes never reach the
      volume.

  Failure policy (documented, tested by review - TDD 6.1 "safe fallback"):
    - No service connected            -> STATUS_PORT_DISCONNECTED, caller allows I/O.
      There is no policy then either, so nothing is being policed.
    - Service connected but silent    -> STATUS_TIMEOUT after the policy's timeout.
      The caller BLOCKS a canary modification and counts it: a hung service must not
      become an open door for the one file class that no real program touches.
    - Malformed or foreign verdict    -> treated as BLOCK and counted as BadReplies.

  Two rules from the FltMgr documentation that this file follows literally
  (BlackWall issue #1-2, KNOWHOW KH-154):

    * FltSendMessage takes the *address* of the variable that holds the client
      port, because "FltCloseClientPort sets this variable to NULL" to synchronise
      an in-flight send with a disconnect. A local copy is a different variable, so
      FltMgr cannot see the close through it: the address of g_Bw.ClientPort is
      passed instead.
    * FltCloseClientPort is then called with that same address, which is how the
      variable the send path reads becomes NULL.
==============================================================================*/

#include "blackwall_flt.h"

static ULONGLONG BwSystemTimeToUnixMs(_In_ PLARGE_INTEGER SystemTime)
{
    /* 116444736000000000 = 100ns intervals between 1601-01-01 and 1970-01-01. */
    const ULONGLONG epochDelta = 116444736000000000ULL;
    ULONGLONG value = (ULONGLONG)SystemTime->QuadPart;

    if (value <= epochDelta) {
        return 0;
    }
    return (value - epochDelta) / 10000ULL;
}

ULONGLONG BwUnixTimeMs(VOID)
{
    LARGE_INTEGER now;

    KeQuerySystemTimePrecise(&now);
    return BwSystemTimeToUnixMs(&now);
}

/* Client port read: never held across a wait, always a fresh snapshot. */
static PFLT_PORT BwGetClientPort(VOID)
{
    return (PFLT_PORT)InterlockedCompareExchangePointer(
        (PVOID volatile *)&g_Bw.ClientPort, NULL, NULL);
}

/* Copies at most `Capacity` WCHARs of `Source` into the event, reporting truncation. */
static VOID BwSetEventPath(_In_ PBW_EVENT Event, _In_opt_ PCUNICODE_STRING Source)
{
    ULONG available;
    ULONG chars;

    Event->PathChars = 0;
    if (Source == NULL || Source->Buffer == NULL || Source->Length < sizeof(WCHAR)) {
        return;
    }

    available = (ULONG)(Source->Length / sizeof(WCHAR));
    chars = available;
    if (chars > BW_MAX_PATH_CHARS) {
        chars = BW_MAX_PATH_CHARS;
        Event->Flags |= BW_EVENT_FLAG_PATH_TRUNCATED;
    }

    RtlCopyMemory(Event->Path, Source->Buffer, (SIZE_T)chars * sizeof(WCHAR));
    Event->PathChars = chars;
}

_Function_class_(PFLT_CONNECT_NOTIFY)
NTSTATUS BwConnectNotify(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_opt_ PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    if (ConnectionPortCookie != NULL) {
        *ConnectionPortCookie = NULL;
    }

    /* One service owns the port. MaxConnections is 1, so this is a safety net rather
       than the primary limit (a second connection attempt fails in FltMgr). */
    if (InterlockedCompareExchangePointer(
            (PVOID volatile *)&g_Bw.ClientPort, ClientPort, NULL) != NULL) {
        BW_TRACE(DPFLTR_WARNING_LEVEL, "second service connection refused count=%lu", (ULONG)(ULONG_PTR)ClientPort);
        return STATUS_CONNECTION_COUNT_LIMIT;
    }

    InterlockedIncrement(&g_Bw.Connects);
    BW_TRACE(DPFLTR_INFO_LEVEL, "service connected pid=%lu", (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
    return STATUS_SUCCESS;
}

_Function_class_(PFLT_DISCONNECT_NOTIFY)
VOID BwDisconnectNotify(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    /* The same variable, by address: FltCloseClientPort nulls it, which is the signal
       an in-flight FltSendMessage watches for (issue #1-2). */
    if (g_Bw.ClientPort != NULL) {
        FltCloseClientPort(g_Bw.Filter, &g_Bw.ClientPort);
    }
    /* Fail open: the source is gone, so nothing can answer verdicts. The watcher,
       ETW and the polling paths keep protecting the decoys. */
    if (g_Bw.PolicyInitialized) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
        g_Bw.Enforce = 0;
        KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);
    }
    InterlockedIncrement(&g_Bw.Disconnects);
    BW_TRACE(DPFLTR_INFO_LEVEL, "service disconnected; enforcement paused");
}

_Function_class_(PFLT_MESSAGE_NOTIFY)
NTSTATUS BwMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_opt_ PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_opt_ PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    PBW_POLICY request;
    BW_POLICY_ACK ack;
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(PortCookie);

    if (ReturnOutputBufferLength == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < BW_POLICY_HEADER_BYTES) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InputBufferLength > BW_POLICY_PHASE4_BYTES) {
        return STATUS_INVALID_BUFFER_SIZE;
    }

    /* ExAllocatePool2 zeroes the block unless POOL_FLAG_UNINITIALIZED is passed, so a
       short request (the legacy 344-byte BW_POLICY) leaves zeroed (ignored) trailing slots
       - including the Phase 4 CanaryCount - instead of garbage. */
    request = (PBW_POLICY)ExAllocatePool2(POOL_FLAG_NON_PAGED, BW_POLICY_PHASE4_BYTES, BW_POOL_TAG);
    if (request == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    __try {
        RtlCopyMemory(request, InputBuffer, InputBufferLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_USER_BUFFER;
    }

    if (NT_SUCCESS(status)) {
        status = BwPolicyApply(request, &ack);
        if (NT_SUCCESS(status) && OutputBuffer != NULL && OutputBufferLength >= BW_POLICY_ACK_LEGACY_BYTES) {
            /* Copy what fits. A 24-byte caller (a service built before issue #10) gets the
               legacy prefix with Size=24 and simply cannot read SelfProtectStatus; a 32-byte
               caller gets the whole answer. Writing sizeof(ack) unconditionally would make a
               short buffer an error and lose the enforcement flags too. */
            BW_POLICY_ACK reply = ack;
            ULONG bytes = (ULONG)sizeof(reply);

            if (OutputBufferLength < bytes) {
                bytes = OutputBufferLength;
            }
            reply.Size = bytes;
            __try {
                RtlCopyMemory(OutputBuffer, &reply, bytes);
                *ReturnOutputBufferLength = bytes;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = STATUS_INVALID_USER_BUFFER;
            }
        }
    }

    ExFreePoolWithTag(request, BW_POOL_TAG);
    return status;
}

NTSTATUS BwCommCreate(_In_ PFLT_FILTER Filter)
{
    UNICODE_STRING portName = RTL_CONSTANT_STRING(BW_COMM_PORT_NAME);
    OBJECT_ATTRIBUTES objectAttributes;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    NTSTATUS status;

    /* FLT_PORT_ALL_ACCESS is granted to LocalSystem and Administrators only, so an
       unprivileged process cannot configure the filter or steal the service's port. */
    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    InitializeObjectAttributes(
        &objectAttributes,
        &portName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        securityDescriptor);

    status = FltCreateCommunicationPort(
        Filter,
        &g_Bw.ServerPort,
        &objectAttributes,
        NULL,
        BwConnectNotify,
        BwDisconnectNotify,
        BwMessageNotify,
        1);

    FltFreeSecurityDescriptor(securityDescriptor);

    if (!NT_SUCCESS(status)) {
        g_Bw.ServerPort = NULL;
        BW_TRACE(DPFLTR_ERROR_LEVEL, "FltCreateCommunicationPort failed 0x%08X", status);
        return status;
    }

    BW_TRACE(DPFLTR_INFO_LEVEL, "port %wZ created", &portName);
    return STATUS_SUCCESS;
}

VOID BwCommClose(VOID)
{
    /* The same address FltSendMessage reads: FltCloseClientPort nulls it on return. */
    if (g_Bw.ClientPort != NULL) {
        FltCloseClientPort(g_Bw.Filter, &g_Bw.ClientPort);
    }
    if (g_Bw.ServerPort != NULL) {
        FltCloseCommunicationPort(g_Bw.ServerPort);
        g_Bw.ServerPort = NULL;
    }
}

/* Decodes one verdict at `Offset` in the reply buffer. Every field is validated, so a
   wrong layout cannot produce a plausible-looking answer. */
static BOOLEAN BwTryDecodeVerdict(
    _In_reads_bytes_(Length) PUCHAR Buffer,
    _In_ ULONG Length,
    _In_ ULONG Offset,
    _In_ ULONG DecisionId,
    _Out_ PBOOLEAN Block)
{
    PBW_VERDICT verdict;

    if (Length < Offset + (ULONG)sizeof(BW_VERDICT)) {
        return FALSE;
    }
    verdict = (PBW_VERDICT)(Buffer + Offset);
    if (verdict->Size != (ULONG)sizeof(BW_VERDICT) ||
        verdict->ProtocolVersion != BW_PROTOCOL_VERSION ||
        verdict->DecisionId != DecisionId ||
        (verdict->Action != BW_ACTION_ALLOW && verdict->Action != BW_ACTION_BLOCK)) {
        return FALSE;
    }
    *Block = (verdict->Action == BW_ACTION_BLOCK);
    return TRUE;
}

/* Reads the verdict out of the buffer FltMgr filled in.

   The documented layout is `FILTER_REPLY_HEADER` + body: the user-mode side hands
   FilterReplyMessage one contiguous frame (16-byte header + 16-byte BW_VERDICT) and
   FltSendMessage's Remarks say to locate the payload with `offsetof(REPLY_STRUCT, Data)`
   and to read ReplyLength for the number of bytes written (BlackWall issue #1-4,
   KNOWHOW KH-155). The body-only layout is accepted as well - validated field by field,
   exactly like the documented one - so that a reply format change cannot silently turn
   every verdict into "unusable", which this driver treats as BLOCK (a fail-closed
   outage: every canary write denied with only the BadReplies counter as a clue).

   The two layouts cannot be confused: the first four bytes of a documented reply are the
   header's NTSTATUS (0), never the verdict's Size (16). */
static BOOLEAN BwDecodeReply(
    _In_reads_bytes_(Length) PUCHAR Buffer,
    _In_ ULONG Length,
    _In_ ULONG DecisionId,
    _Out_ PBOOLEAN Block)
{
    if (BwTryDecodeVerdict(Buffer, Length, (ULONG)FIELD_OFFSET(BW_REPLY_PACKET, Verdict), DecisionId, Block)) {
        return TRUE;
    }
    if (BwTryDecodeVerdict(Buffer, Length, 0, DecisionId, Block)) {
        BW_TRACE(DPFLTR_WARNING_LEVEL,
                 "verdict arrived without FILTER_REPLY_HEADER reply_length=%lu", Length);
        return TRUE;
    }
    return FALSE;
}

NTSTATUS BwCommAskVerdict(
    _In_ ULONG Operation,
    _In_ ULONG ProcessId,
    _In_ PCUNICODE_STRING Path,
    _Out_ PBOOLEAN Block)
{
    PBW_EVENT event;
    PBW_REPLY_PACKET reply;
    LARGE_INTEGER timeout;
    ULONG replyLength;
    ULONG timeoutMs;
    ULONG decisionId;
    NTSTATUS status;

    if (Block == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *Block = FALSE;

    if (BwGetClientPort() == NULL) {
        return STATUS_PORT_DISCONNECTED;
    }

    /* FltSendMessage may wait, which requires PASSIVE_LEVEL. A pre-operation callback
       is normally passive, but this is the one place where guessing would mean a
       BSOD, so the IRQL is checked instead. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        InterlockedIncrement(&g_Bw.IrqlSkips);
        return STATUS_INVALID_DEVICE_STATE;
    }

    event = (PBW_EVENT)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(BW_EVENT), BW_POOL_TAG);
    reply = (PBW_REPLY_PACKET)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(BW_REPLY_PACKET), BW_POOL_TAG);
    if (event == NULL || reply == NULL) {
        if (event != NULL) {
            ExFreePoolWithTag(event, BW_POOL_TAG);
        }
        if (reply != NULL) {
            ExFreePoolWithTag(reply, BW_POOL_TAG);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    decisionId = (ULONG)InterlockedIncrement(&g_Bw.NextDecisionId);

    event->Size = sizeof(BW_EVENT);
    event->ProtocolVersion = BW_PROTOCOL_VERSION;
    event->Operation = Operation;
    event->ProcessId = ProcessId;
    event->DecisionId = decisionId;
    event->Flags = 0;
    event->AtUnixMs = BwUnixTimeMs();
    event->Reserved = 0;
    BwSetEventPath(event, Path);

    RtlZeroMemory(reply, sizeof(BW_REPLY_PACKET));
    replyLength = sizeof(BW_REPLY_PACKET);

    timeoutMs = BwPolicyTimeoutMs();
    timeout.QuadPart = -10000LL * (LONGLONG)timeoutMs;

    InterlockedIncrement(&g_Bw.EventsSent);
    /* &g_Bw.ClientPort, not a copy: FltCloseClientPort nulls that variable, and FltMgr
       uses it to keep a send safe while the client port is closing (issue #1-2). */
    status = FltSendMessage(
        g_Bw.Filter,
        &g_Bw.ClientPort,
        event,
        sizeof(BW_EVENT),
        reply,
        &replyLength,
        &timeout);

    if (status == STATUS_TIMEOUT) {
        /* The service is connected but did not answer in time. A canary write is never
           legitimate, so the safe fallback is to refuse it (TDD 6.1 / 3.1.A). */
        InterlockedIncrement(&g_Bw.Timeouts);
        *Block = TRUE;
        status = STATUS_SUCCESS;
    } else if (!NT_SUCCESS(status)) {
        if (status == STATUS_PORT_DISCONNECTED) {
            /* The service vanished between the port read and the send: allow. */
            *Block = FALSE;
        }
        InterlockedIncrement(&g_Bw.SendFailures);
    } else {
        BOOLEAN block = FALSE;

        if (BwDecodeReply((PUCHAR)reply, replyLength, decisionId, &block)) {
            *Block = block;
            InterlockedIncrement(&g_Bw.VerdictsReceived);
            if (*Block) {
                InterlockedIncrement(&g_Bw.Blocks);
            } else {
                InterlockedIncrement(&g_Bw.Allows);
            }
        } else {
            /* A verdict we cannot attribute to this decision is not usable. A canary
               modification defaults to blocked, and the status stays successful so the
               caller applies that decision (the counter records the malformed reply). */
            InterlockedIncrement(&g_Bw.BadReplies);
            *Block = TRUE;
            status = STATUS_SUCCESS;
        }
    }

    ExFreePoolWithTag(reply, BW_POOL_TAG);
    ExFreePoolWithTag(event, BW_POOL_TAG);
    return status;
}
