/*==============================================================================
  BlackWall minifilter wire protocol  --  blackwall_protocol.h

  This header is one half of a specification; the other half is
  crates/blackwall-svc/src/flt_port.rs. Both sides encode field by field at the
  offsets noted below, and the C side freezes the layout with C_ASSERT so a
  mistake is a compile error instead of a silent misinterpretation.

  Message classes
  ---------------
    * BW_POLICY     user -> kernel, synchronous: FilterSendMessage()
                    kernel answers in the same call with BW_POLICY_ACK.
    * BW_EVENT      kernel -> user, with a mandatory reply: FltSendMessage()
                    user answers with FilterReplyMessage() carrying BW_VERDICT.
    * BW_VERDICT    user -> kernel: allow or block one BW_EVENT.

  All values are little-endian and naturally aligned; the driver is x64 only
  (WDK build /arch:AMD64), which is what makes the fixed offsets valid.
==============================================================================*/

#ifndef BLACKWALL_PROTOCOL_H
#define BLACKWALL_PROTOCOL_H

/* The protocol is used inside the driver only: FltMgr supplies FILTER_REPLY_HEADER,
   wdm.h supplies C_ASSERT and the WCHAR/ULONG types. */
#include <fltKernel.h>

#define BW_PROTOCOL_VERSION      1u
#define BW_COMM_PORT_NAME        L"\\BlackWallFltPort"
#define BW_FILTER_NAME           L"BlackWallFlt"
#define BW_FILTER_ALTITUDE       L"370030"   /* FSFilter Activity Monitor range */

#define BW_MAX_PATH_CHARS        260         /* one MAX_PATH worth of WCHARs */
#define BW_MAX_PATTERNS          4
#define BW_MAX_PATTERN_CHARS     32
#define BW_MAX_PROTECTED_PIDS    16

#define BW_DEFAULT_VERDICT_MS    500
#define BW_MIN_VERDICT_MS        50
#define BW_MAX_VERDICT_MS        5000

/* Operation codes sent in BW_EVENT.Operation (mirrors FileOperation in Rust). */
#define BW_OP_CREATE_WRITE       0u          /* IRP_MJ_CREATE asking for write access */
#define BW_OP_WRITE              1u          /* IRP_MJ_WRITE on an existing handle */
#define BW_OP_SETINFO_RENAME     2u          /* IRP_MJ_SET_INFORMATION rename */
#define BW_OP_SETINFO_DELETE     3u          /* IRP_MJ_SET_INFORMATION delete */
#define BW_OP_READ_CANARY        4u          /* Phase 4: data read open of a Read-Canary */
#define BW_OP_HARDLINK_DENY      5u          /* Phase 4: hardlink on a Read-Canary denied */
#define BW_OP_VOLUME_TAMPER      6u          /* Phase 4: volume lock/dismount/direct write denied */

/* Verdict actions sent in BW_VERDICT.Action. */
#define BW_ACTION_ALLOW          0u
#define BW_ACTION_BLOCK          1u

/* BW_EVENT.Flags */
#define BW_EVENT_FLAG_PATH_TRUNCATED 0x1u

/* BW_POLICY_ACK.Flags (bit 2 and 3 are only set when the matching call succeeded; see
   BW_POLICY_ACK.SelfProtectStatus for the value that decided it) */
#define BW_ACK_FLAG_ENFORCING        0x1u
#define BW_ACK_FLAG_BLOCKS_CREATE    0x2u
#define BW_ACK_FLAG_SELF_PROTECTED   0x4u
#define BW_ACK_FLAG_THREAD_PROTECTED 0x8u   /* thread handle rights are stripped too */

/* BW_POLICY.Flags */
#define BW_POLICY_FLAG_ENFORCE       0x1u

/* Status values carried in BW_POLICY_ACK.Status (0 = success, everything else is a
   rejection reason so the service log says why enforcement did not start). */
#define BW_STATUS_OK                 0u
#define BW_STATUS_BAD_LAYOUT         1u
#define BW_STATUS_BAD_VERSION        2u
#define BW_STATUS_TOO_MANY_PATTERNS  3u
#define BW_STATUS_TOO_MANY_PIDS      4u
#define BW_STATUS_BAD_PATTERN        5u

/*--------------------------------------------------------------------------------
  BW_EVENT - one intercepted operation, kernel -> user.

    offset  size  field
    0       4     Size            sizeof(BW_EVENT) = 560
    4       4     ProtocolVersion BW_PROTOCOL_VERSION
    8       4     Operation       BW_OP_*
    12      4     ProcessId       FltGetRequestorProcessId (exact, never inferred)
    16      4     DecisionId      echoed by BW_VERDICT
    20      4     Flags           BW_EVENT_FLAG_*
    24      8     AtUnixMs        wall clock, milliseconds since 1970 (UTC)
    32      4     PathChars       WCHARs in Path, without a terminator
    36      4     Reserved        must be 0
    40      520   Path            normalized NT path, not NUL-terminated
  -- total 560 bytes
--------------------------------------------------------------------------------*/
typedef struct _BW_EVENT {
    ULONG     Size;
    ULONG     ProtocolVersion;
    ULONG     Operation;
    ULONG     ProcessId;
    ULONG     DecisionId;
    ULONG     Flags;
    ULONGLONG AtUnixMs;
    ULONG     PathChars;
    ULONG     Reserved;
    WCHAR     Path[BW_MAX_PATH_CHARS];
} BW_EVENT, *PBW_EVENT;

/*--------------------------------------------------------------------------------
  BW_VERDICT - the service's answer to one BW_EVENT.

    offset  size  field
    0       4     Size            sizeof(BW_VERDICT) = 16
    4       4     ProtocolVersion
    8       4     DecisionId      must equal the BW_EVENT.DecisionId
    12      4     Action          BW_ACTION_ALLOW | BW_ACTION_BLOCK
  -- total 16 bytes
--------------------------------------------------------------------------------*/
typedef struct _BW_VERDICT {
    ULONG Size;
    ULONG ProtocolVersion;
    ULONG DecisionId;
    ULONG Action;
} BW_VERDICT, *PBW_VERDICT;

/* The kernel's ReplyBuffer must be one contiguous FILTER_REPLY_HEADER + BW_VERDICT and
   its length must be sizeof(BW_REPLY_PACKET), padding included (FltSendMessage
   documentation: "ReplyLength should be set to sizeof(REPLY_STRUCT)"). The verdict is
   read at FIELD_OFFSET(BW_REPLY_PACKET, Verdict) - the documented
   `offsetof(REPLY_STRUCT, Data)` - and blackwall_comm.c also accepts a body-only reply
   (validated field by field) so a change in what FltMgr copies back cannot turn every
   verdict into "unusable", which the driver treats as BLOCK (issue #1-4 / KNOWHOW KH-155). */
typedef struct _BW_REPLY_PACKET {
    FILTER_REPLY_HEADER Header;
    BW_VERDICT          Verdict;
} BW_REPLY_PACKET, *PBW_REPLY_PACKET;

/*--------------------------------------------------------------------------------
  BW_POLICY - enforcement policy, user -> kernel (FilterSendMessage input).

    offset  size   field
    0       4      Size            sizeof(BW_POLICY) = 344
    4       4      ProtocolVersion
    8       4      Flags           BW_POLICY_FLAG_*
    12      4      VerdictTimeoutMs clamped to [BW_MIN_VERDICT_MS, BW_MAX_VERDICT_MS]
    16      4      PatternCount    0..BW_MAX_PATTERNS
    20      4      ProtectedPidCount 0..BW_MAX_PROTECTED_PIDS
    24      256    Patterns[4][32]  ASCII, case-insensitive, NUL terminated
    280     64     ProtectedPids[16]
  -- total 344 bytes
--------------------------------------------------------------------------------*/
#define BW_POLICY_HEADER_BYTES  24u
#define BW_POLICY_PATTERN_BYTES (BW_MAX_PATTERNS * BW_MAX_PATTERN_CHARS * 2u)
#define BW_POLICY_PID_BYTES     (BW_MAX_PROTECTED_PIDS * 4u)
#define BW_POLICY_BYTES         (BW_POLICY_HEADER_BYTES + BW_POLICY_PATTERN_BYTES + BW_POLICY_PID_BYTES)

typedef struct _BW_POLICY {
    ULONG Size;
    ULONG ProtocolVersion;
    ULONG Flags;
    ULONG VerdictTimeoutMs;
    ULONG PatternCount;
    ULONG ProtectedPidCount;
    WCHAR Patterns[BW_MAX_PATTERNS][BW_MAX_PATTERN_CHARS];
    ULONG ProtectedPids[BW_MAX_PROTECTED_PIDS];
} BW_POLICY, *PBW_POLICY;

/*--------------------------------------------------------------------------------
  Phase 4 Read-Canary identity table, appended to BW_POLICY (Task 4-2).

    offset  size  field
    344     4     CanaryCount     0..BW_MAX_READ_CANARIES
    348     24*N  ReadCanaries[]  VolumeSerial(4) + FileId[16] + Flags(4)
  -- total 1884 bytes

  Layout compatibility mirrors BW_POLICY_ACK (issue #10): the first 344 bytes are the
  pre-Phase-4 request unchanged. A service that does not know this table sends Size=344,
  which the driver still accepts and treats as "no Read-Canary identities".
--------------------------------------------------------------------------------*/
#define BW_MAX_READ_CANARIES          64
#define BW_READ_CANARY_BYTES          24u
#define BW_POLICY_LEGACY_BYTES        344u
#define BW_POLICY_CANARY_COUNT_OFFSET BW_POLICY_LEGACY_BYTES
/* The Phase 4 request (BW_POLICY_PHASE4): legacy 344 + CanaryCount 4 + 64 * 24 = 1884. */
#define BW_POLICY_PHASE4_BYTES        (BW_POLICY_LEGACY_BYTES + 4u + BW_MAX_READ_CANARIES * BW_READ_CANARY_BYTES)

#define BW_STATUS_TOO_MANY_CANARIES   6u

typedef struct _BW_READ_CANARY_ENTRY {
    ULONG VolumeSerial;
    UCHAR FileId[16];
    ULONG Flags;
} BW_READ_CANARY_ENTRY, *PBW_READ_CANARY_ENTRY;

/* The Phase 4 request is the legacy struct followed by the canary table. */
typedef struct _BW_POLICY_PHASE4 {
    BW_POLICY Legacy;
    ULONG CanaryCount;
    BW_READ_CANARY_ENTRY ReadCanaries[BW_MAX_READ_CANARIES];
} BW_POLICY_PHASE4, *PBW_POLICY_PHASE4;

/*--------------------------------------------------------------------------------
  BW_POLICY_ACK - the driver's answer to BW_POLICY (FilterSendMessage output).

    offset  size  field
    0       4     Size            sizeof(BW_POLICY_ACK) = 28
    4       4     ProtocolVersion
    8       4     Status          BW_STATUS_*
    12      4     ActivePatterns
    16      4     ActivePids
    20      4     Flags           BW_ACK_FLAG_*
    24      4     SelfProtectStatus  NTSTATUS of ObRegisterCallbacks
  -- total 28 bytes

  `SelfProtectStatus` is the value the layer that the flags summarise was built from:
  STATUS_SUCCESS (0) means the process/thread callbacks are live, anything else is the
  NTSTATUS of the call that failed (STATUS_ACCESS_DENIED 0xC0000022, STATUS_ALREADY_COMMITTED
  / altitude already owned 0xC0000024, ...). BlackWall issue #10: without the value in the
  acknowledgement the failure was only visible to a kernel debugger through BW_TRACE, so a
  VM run could say self_protected=false but never why.

  Layout compatibility: the first 24 bytes are the pre-#10 acknowledgement, unchanged and
  at the same offsets, so a service can still read an older driver's answer (it then has no
  SelfProtectStatus and says so) and an older service reading this one sees the same fields
  it knew. `Size` is what tells the two apart; the service accepts exactly 24 or 28.
--------------------------------------------------------------------------------*/
typedef struct _BW_POLICY_ACK {
    ULONG Size;
    ULONG ProtocolVersion;
    ULONG Status;
    ULONG ActivePatterns;
    ULONG ActivePids;
    ULONG Flags;
    ULONG SelfProtectStatus;
} BW_POLICY_ACK, *PBW_POLICY_ACK;

/* The pre-#10 acknowledgement: bytes 0..24 of the struct above, same field order. A caller
   whose output buffer is only this long still gets a truthful answer (BwMessageNotify copies
   what fits and sets Size to the number of bytes it wrote), it just cannot say why the
   self-protection flags are off. */
#define BW_POLICY_ACK_LEGACY_BYTES 24u
C_ASSERT(BW_POLICY_ACK_LEGACY_BYTES == FIELD_OFFSET(BW_POLICY_ACK, SelfProtectStatus));

/*--------------------------------------------------------------------------------
  Layout guards. A change to any size above must be made on both sides at once.
--------------------------------------------------------------------------------*/
C_ASSERT(sizeof(BW_EVENT) == 560);
C_ASSERT(FIELD_OFFSET(BW_EVENT, ProtocolVersion) == 4);
C_ASSERT(FIELD_OFFSET(BW_EVENT, Operation) == 8);
C_ASSERT(FIELD_OFFSET(BW_EVENT, ProcessId) == 12);
C_ASSERT(FIELD_OFFSET(BW_EVENT, DecisionId) == 16);
C_ASSERT(FIELD_OFFSET(BW_EVENT, Flags) == 20);
C_ASSERT(FIELD_OFFSET(BW_EVENT, AtUnixMs) == 24);
C_ASSERT(FIELD_OFFSET(BW_EVENT, PathChars) == 32);
C_ASSERT(FIELD_OFFSET(BW_EVENT, Path) == 40);

C_ASSERT(sizeof(BW_VERDICT) == 16);
C_ASSERT(FIELD_OFFSET(BW_VERDICT, DecisionId) == 8);
C_ASSERT(FIELD_OFFSET(BW_VERDICT, Action) == 12);

C_ASSERT(sizeof(BW_POLICY) == BW_POLICY_BYTES);
C_ASSERT(FIELD_OFFSET(BW_POLICY, Patterns) == BW_POLICY_HEADER_BYTES);
C_ASSERT(FIELD_OFFSET(BW_POLICY, ProtectedPids) == (BW_POLICY_HEADER_BYTES + BW_POLICY_PATTERN_BYTES));
C_ASSERT(BW_POLICY_BYTES == BW_POLICY_LEGACY_BYTES);
C_ASSERT(sizeof(BW_READ_CANARY_ENTRY) == BW_READ_CANARY_BYTES);
C_ASSERT(sizeof(BW_POLICY_PHASE4) == BW_POLICY_PHASE4_BYTES);
C_ASSERT(BW_POLICY_PHASE4_BYTES == 1884u);
C_ASSERT(FIELD_OFFSET(BW_POLICY_PHASE4, CanaryCount) == BW_POLICY_CANARY_COUNT_OFFSET);
C_ASSERT(FIELD_OFFSET(BW_POLICY_PHASE4, ReadCanaries) == (BW_POLICY_LEGACY_BYTES + 4u));

C_ASSERT(sizeof(BW_POLICY_ACK) == 28);
C_ASSERT(FIELD_OFFSET(BW_POLICY_ACK, Flags) == 20);
C_ASSERT(FIELD_OFFSET(BW_POLICY_ACK, SelfProtectStatus) == 24);
C_ASSERT(FIELD_OFFSET(BW_REPLY_PACKET, Verdict) == sizeof(FILTER_REPLY_HEADER));

#endif /* BLACKWALL_PROTOCOL_H */
