/*==============================================================================
  BlackWall minifilter  --  blackwall_policy.c

  The enforcement policy: which file-name tokens mark a canary, which PIDs the
  kernel must never police, whether enforcement is on, and how long a verdict may
  take.

  Design notes
  ------------
  * One KSPIN_LOCK guards the whole snapshot. Callers may be in a pre-operation
    callback at PASSIVE_LEVEL or, defensively, above it, so the lock is a spin
    lock and every field it protects is read inside it.
  * The lock never covers the *name*: a file name (`Name->Buffer`, or a
    FltGetFileNameInformation result) can live in paged pool, and a spin lock
    raises IRQL to DISPATCH_LEVEL, where touching paged memory is a bug check
    (IRQL_NOT_LESS_OR_EQUAL). The lock only copies the bounded pattern table into
    a stack buffer (BW_MAX_PATTERNS * BW_MAX_PATTERN_CHARS WCHARs, 272 bytes at
    the shipped sizes); the matching runs after the lock is released, at the
    caller's IRQL (BlackWall issue #1-1, KNOWHOW KH-153).
  * The match is a case-insensitive substring search over the *file part* of the
    name only. `!00_bw_canary_01.docx` and `zzz_bw_canary_04.txt` both contain
    `bw_canary_`, and so does an already renamed `!00_bw_canary_01.docx.locked`,
    which is what a ransomware attack on a decoy looks like.
  * Patterns are ASCII (validated on apply) so the folding is a local arithmetic
    compare instead of a locale call: this runs on every create/write.
  * Lists are bounded (BW_MAX_PATTERNS, BW_MAX_PROTECTED_PIDS) and a request that
    does not fit is rejected with a status, never truncated silently.
==============================================================================*/

#include "blackwall_flt.h"

/* ASCII upper-case for the pattern/name comparison. Names on disk can contain any
   Unicode, but a canary token is ASCII; non-ASCII code units simply never match. */
static WCHAR BwFoldAscii(_In_ WCHAR Value)
{
    if (Value >= L'a' && Value <= L'z') {
        return (WCHAR)(Value - (L'a' - L'A'));
    }
    return Value;
}

/* Offset of the file part: everything after the last '\' or '/'. */
static ULONG BwFilePartOffset(_In_ PCUNICODE_STRING Name)
{
    ULONG index;
    ULONG length = (ULONG)(Name->Length / sizeof(WCHAR));
    ULONG offset = 0;

    for (index = 0; index < length; index++) {
        WCHAR value = Name->Buffer[index];
        if (value == L'\\' || value == L'/') {
            offset = index + 1;
        }
    }
    return offset;
}

/* Case-insensitive "does Haystack contain Needle" over the file part only.
   `Needle` is already upper-cased. Both lengths are WCHAR counts. */
static BOOLEAN BwFilePartContains(
    _In_ PCUNICODE_STRING Name,
    _In_ ULONG Start,
    _In_ const WCHAR *Needle,
    _In_ ULONG NeedleLength)
{
    ULONG length = (ULONG)(Name->Length / sizeof(WCHAR));
    ULONG position;

    if (NeedleLength == 0 || NeedleLength > (length - Start)) {
        return FALSE;
    }

    for (position = Start; position + NeedleLength <= length; position++) {
        ULONG index;
        BOOLEAN matched = TRUE;

        /* One-character pre-filter: every documented token starts with an ASCII
           letter, so most positions are rejected on the first compare. */
        if (BwFoldAscii(Name->Buffer[position]) != Needle[0]) {
            continue;
        }
        for (index = 1; index < NeedleLength; index++) {
            if (BwFoldAscii(Name->Buffer[position + index]) != Needle[index]) {
                matched = FALSE;
                break;
            }
        }
        if (matched) {
            return TRUE;
        }
    }
    return FALSE;
}

NTSTATUS BwPolicyInitialize(VOID)
{
    RtlZeroMemory(&g_Bw.Patterns, sizeof(g_Bw.Patterns));
    RtlZeroMemory(g_Bw.PatternLengths, sizeof(g_Bw.PatternLengths));
    RtlZeroMemory(g_Bw.ProtectedPids, sizeof(g_Bw.ProtectedPids));
    RtlZeroMemory(g_Bw.ReadCanaries, sizeof(g_Bw.ReadCanaries));
    g_Bw.PatternCount = 0;
    g_Bw.ProtectedPidCount = 0;
    g_Bw.ReadCanaryCount = 0;
    g_Bw.Enforce = 0;
    g_Bw.VerdictTimeoutMs = BW_DEFAULT_VERDICT_MS;
    KeInitializeSpinLock(&g_Bw.PolicyLock);
    g_Bw.PolicyInitialized = TRUE;
    return STATUS_SUCCESS;
}

VOID BwPolicyTeardown(VOID)
{
    KIRQL oldIrql;

    if (!g_Bw.PolicyInitialized) {
        return;
    }
    KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
    g_Bw.Enforce = 0;
    g_Bw.PatternCount = 0;
    g_Bw.ProtectedPidCount = 0;
    g_Bw.ReadCanaryCount = 0;
    KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);
    g_Bw.PolicyInitialized = FALSE;
}

/* Validates one pattern and copies it upper-cased into `Destination`. */
static ULONG BwCopyPattern(_In_ const WCHAR *Source, _Out_writes_(BW_PATTERN_WCHARS) WCHAR *Destination)
{
    ULONG index = 0;

    /* Source is NUL-terminated and lives inside the fixed BW_POLICY buffer. */
    while (index < (BW_PATTERN_WCHARS - 1) && Source[index] != L'\0') {
        WCHAR value = Source[index];
        /* Only printable ASCII: the kernel comparison is byte-folded, and a token
           the service could not describe exactly is a bug, not a silent skip. */
        if (value < 0x20 || value > 0x7E) {
            return 0;
        }
        Destination[index] = BwFoldAscii(value);
        index++;
    }
    Destination[index] = L'\0';
    return index;
}

NTSTATUS BwPolicyApply(_In_ const BW_POLICY *Request, _Out_ BW_POLICY_ACK *Ack)
{
    WCHAR patterns[BW_MAX_PATTERNS][BW_MAX_PATTERN_CHARS];
    ULONG lengths[BW_MAX_PATTERNS];
    ULONG pids[BW_MAX_PROTECTED_PIDS];
    BW_READ_CANARY_ENTRY canaries[BW_MAX_READ_CANARIES];
    ULONG patternCount;
    ULONG pidCount;
    ULONG canaryCount = 0;
    ULONG index;
    LONG timeout;
    KIRQL oldIrql;
    BOOLEAN legacySize;

    RtlZeroMemory(Ack, sizeof(*Ack));
    Ack->Size = sizeof(*Ack);
    Ack->ProtocolVersion = BW_PROTOCOL_VERSION;
    Ack->Status = BW_STATUS_OK;
    /* BlackWall issue #10: the acknowledgement carries the NTSTATUS of the self-protection
       registration, so a failed ObRegisterCallbacks can be diagnosed from the service log
       (self_protect_status=0x...) without a kernel debugger. It is filled before the
       validation below, because a rejected policy still has to describe this layer. */
    Ack->SelfProtectStatus = (ULONG)g_Bw.SelfProtectStatus;

    legacySize = (Request->Size == BW_POLICY_LEGACY_BYTES) ? TRUE : FALSE;
    if ((Request->Size != sizeof(BW_POLICY) && !legacySize) ||
        Request->ProtectedPidCount > BW_MAX_PROTECTED_PIDS) {
        Ack->Status = (Request->Size != sizeof(BW_POLICY) && !legacySize) ? BW_STATUS_BAD_LAYOUT : BW_STATUS_TOO_MANY_PIDS;
        InterlockedIncrement(&g_Bw.PolicyRejected);
        return STATUS_INVALID_PARAMETER;
    }
    if (Request->ProtocolVersion != BW_PROTOCOL_VERSION) {
        Ack->Status = BW_STATUS_BAD_VERSION;
        InterlockedIncrement(&g_Bw.PolicyRejected);
        return STATUS_REVISION_MISMATCH;
    }
    if (Request->PatternCount > BW_MAX_PATTERNS) {
        Ack->Status = BW_STATUS_TOO_MANY_PATTERNS;
        InterlockedIncrement(&g_Bw.PolicyRejected);
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(patterns, sizeof(patterns));
    RtlZeroMemory(lengths, sizeof(lengths));
    RtlZeroMemory(pids, sizeof(pids));
    RtlZeroMemory(canaries, sizeof(canaries));

    /* Phase 4 Read-Canary identity table, present only in a sizeof(BW_POLICY) request. */
    if (!legacySize && Request->Size == sizeof(BW_POLICY)) {
        const BW_POLICY_PHASE4 *phase4 = (const BW_POLICY_PHASE4 *)Request;
        if (phase4->CanaryCount > BW_MAX_READ_CANARIES) {
            Ack->Status = BW_STATUS_TOO_MANY_CANARIES;
            InterlockedIncrement(&g_Bw.PolicyRejected);
            return STATUS_INVALID_PARAMETER;
        }
        canaryCount = phase4->CanaryCount;
        if (canaryCount > 0) {
            RtlCopyMemory(canaries, phase4->ReadCanaries,
                          (SIZE_T)canaryCount * sizeof(BW_READ_CANARY_ENTRY));
        }
    }

    patternCount = 0;
    for (index = 0; index < Request->PatternCount; index++) {
        ULONG length = BwCopyPattern(Request->Patterns[index], patterns[patternCount]);

        if (length == 0) {
            /* An empty slot is padding for a shorter request; a non-empty but
               invalid one is a broken sender. */
            if (Request->Patterns[index][0] != L'\0') {
                Ack->Status = BW_STATUS_BAD_PATTERN;
                InterlockedIncrement(&g_Bw.PolicyRejected);
                return STATUS_INVALID_PARAMETER;
            }
            continue;
        }
        lengths[patternCount] = length;
        patternCount++;
    }

    pidCount = 0;
    for (index = 0; index < Request->ProtectedPidCount; index++) {
        ULONG pid = Request->ProtectedPids[index];
        if (pid == 0) {
            continue;
        }
        pids[pidCount] = pid;
        pidCount++;
    }

    timeout = (LONG)Request->VerdictTimeoutMs;
    if (timeout < (LONG)BW_MIN_VERDICT_MS) {
        timeout = (LONG)BW_MIN_VERDICT_MS;
    }
    if (timeout > (LONG)BW_MAX_VERDICT_MS) {
        timeout = (LONG)BW_MAX_VERDICT_MS;
    }

    KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
    RtlCopyMemory(g_Bw.Patterns, patterns, sizeof(patterns));
    RtlCopyMemory(g_Bw.PatternLengths, lengths, sizeof(lengths));
    RtlCopyMemory(g_Bw.ProtectedPids, pids, sizeof(pids));
    RtlCopyMemory(g_Bw.ReadCanaries, canaries, sizeof(canaries));
    g_Bw.PatternCount = patternCount;
    g_Bw.ProtectedPidCount = pidCount;
    g_Bw.ReadCanaryCount = canaryCount;
    g_Bw.VerdictTimeoutMs = timeout;
    /* Enforcement without a pattern would police nothing; treat it as off. */
    g_Bw.Enforce = ((Request->Flags & BW_POLICY_FLAG_ENFORCE) != 0 && patternCount > 0) ? 1 : 0;
    KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);

    Ack->ActivePatterns = patternCount;
    Ack->ActivePids = pidCount;
    if (g_Bw.Enforce != 0) {
        Ack->Flags |= BW_ACK_FLAG_ENFORCING | BW_ACK_FLAG_BLOCKS_CREATE;
    }
    if (NT_SUCCESS(g_Bw.SelfProtectStatus) && g_Bw.ObRegistration != NULL) {
        Ack->Flags |= BW_ACK_FLAG_SELF_PROTECTED;
    }
    if (g_Bw.ThreadProtected) {
        Ack->Flags |= BW_ACK_FLAG_THREAD_PROTECTED;
    }

    InterlockedIncrement(&g_Bw.PolicyApplied);
    BW_TRACE(DPFLTR_INFO_LEVEL, "policy applied patterns=%lu pids=%lu canaries=%lu timeout_ms=%ld enforce=%ld",
             patternCount, pidCount, canaryCount, timeout, g_Bw.Enforce);
    return STATUS_SUCCESS;
}

BOOLEAN BwPolicyHasReadCanaries(VOID)
{
    if (!g_Bw.PolicyInitialized || g_Bw.Enforce == 0) {
        return FALSE;
    }
    return (g_Bw.ReadCanaryCount != 0);
}

BOOLEAN BwPolicyIsReadCanary(_In_ ULONG VolumeSerial, _In_reads_(16) const UCHAR *FileId)
{
    BOOLEAN found = FALSE;
    KIRQL oldIrql;
    ULONG index;
    ULONG count;

    if (!g_Bw.PolicyInitialized || FileId == NULL || g_Bw.Enforce == 0) {
        return FALSE;
    }

    KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
    count = g_Bw.ReadCanaryCount;
    if (count > BW_MAX_READ_CANARIES) {
        count = BW_MAX_READ_CANARIES;
    }
    for (index = 0; index < count; index++) {
        if (g_Bw.ReadCanaries[index].VolumeSerial == VolumeSerial &&
            RtlCompareMemory(g_Bw.ReadCanaries[index].FileId, FileId, 16) == 16) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);
    return found;
}

BOOLEAN BwPolicyEnforced(VOID)
{
    if (!g_Bw.PolicyInitialized) {
        return FALSE;
    }
    /* A single aligned LONG read: enforcement is only turned on inside the lock and
       a stale "off" simply lets one I/O through, which the watcher still sees. */
    return (g_Bw.Enforce != 0);
}

ULONG BwPolicyTimeoutMs(VOID)
{
    LONG timeout = g_Bw.VerdictTimeoutMs;

    if (timeout < (LONG)BW_MIN_VERDICT_MS) {
        return BW_MIN_VERDICT_MS;
    }
    if (timeout > (LONG)BW_MAX_VERDICT_MS) {
        return BW_MAX_VERDICT_MS;
    }
    return (ULONG)timeout;
}

BOOLEAN BwPolicyIsProtectedPid(_In_ ULONG ProcessId)
{
    BOOLEAN found = FALSE;
    KIRQL oldIrql;
    ULONG index;

    if (!g_Bw.PolicyInitialized || ProcessId == 0) {
        return FALSE;
    }

    KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
    for (index = 0; index < g_Bw.ProtectedPidCount; index++) {
        if (g_Bw.ProtectedPids[index] == ProcessId) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);
    return found;
}

BOOLEAN BwPolicyNameMayMatch(_In_opt_ PCUNICODE_STRING Name)
{
    /* Snapshot of what the lock protects, small enough to live on the stack (a
       callback stack is non-paged, so reading it at DISPATCH_LEVEL is safe). */
    WCHAR patterns[BW_MAX_PATTERNS][BW_MAX_PATTERN_CHARS];
    ULONG lengths[BW_MAX_PATTERNS];
    ULONG patternCount;
    BOOLEAN matched = FALSE;
    KIRQL oldIrql;
    ULONG start;
    ULONG index;

    if (Name == NULL || Name->Buffer == NULL || Name->Length < sizeof(WCHAR)) {
        return FALSE;
    }
    if (!g_Bw.PolicyInitialized || g_Bw.Enforce == 0 || g_Bw.PatternCount == 0) {
        return FALSE;
    }

    /* Only the policy table is read under the lock; the file name is not touched
       until the lock is released, because it may be paged memory and the lock
       raises IRQL to DISPATCH_LEVEL (issue #1-1). BwPolicyApply writes the table
       under the same lock, and PatternCount is clamped there, so the defensive
       clamp below can only ever shrink the copy. */
    KeAcquireSpinLock(&g_Bw.PolicyLock, &oldIrql);
    patternCount = g_Bw.PatternCount;
    if (patternCount > BW_MAX_PATTERNS) {
        patternCount = BW_MAX_PATTERNS;
    }
    RtlCopyMemory(patterns, g_Bw.Patterns, (SIZE_T)patternCount * sizeof(patterns[0]));
    RtlCopyMemory(lengths, g_Bw.PatternLengths, (SIZE_T)patternCount * sizeof(lengths[0]));
    KeReleaseSpinLock(&g_Bw.PolicyLock, oldIrql);

    if (patternCount == 0) {
        return FALSE;
    }

    start = BwFilePartOffset(Name);
    for (index = 0; index < patternCount; index++) {
        if (BwFilePartContains(Name, start, patterns[index], lengths[index])) {
            matched = TRUE;
            break;
        }
    }
    return matched;
}
