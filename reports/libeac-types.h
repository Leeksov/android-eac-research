/* libeac-types.h — recovered structures of Fortnite Android 43.11 libeac.so
 * SHA-256 a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191, IDA base 0x0.
 *
 * Consolidates docs/08 (objects), docs/02 (context), docs/05+07 (records/crypto),
 * docs/06 (transport). Offsets are from static analysis + synthetic runs; fields
 * marked /* ? *\/ are unresolved. Not device-verified. ARM64 LP64.
 */
#ifndef LIBEAC_TYPES_H
#define LIBEAC_TYPES_H
#include <stdint.h>

/* ------------------------------------------------------------------ *
 * Protected-handler register context (0x340 bytes, base = X20).
 * Saved by prologue 0xC816C, restored by epilogue 0xC800C.
 * Most slots are scratch register storage; the named ones have meaning.
 * ------------------------------------------------------------------ */
typedef struct eac_ctx {              /* 0x340 bytes */
    uint64_t slot0;                   /* +0x000 checksum lane / general scratch   */
    uint64_t image_delta;             /* +0x008 = (0xC817C-0xC8CDE) image base ref */
    uint8_t  _pad10[0x58-0x10];
    uint64_t checksum_seed0;          /* +0x080 pass-1 Kt_0 / pass-2 Kh            */
    uint8_t  _pad88[0x110-0x88];
    uint64_t lane_seed_110;           /* +0x110 checksum start value               */
    uint64_t lane_seed_118;           /* +0x118                                     */
    uint8_t  _pad120[0x148-0x120];
    uint64_t checksum_acc_148;        /* +0x148 checksum accumulator (encoded)     */
    uint8_t  _pad150[0x168-0x150];
    uint32_t flag168;                 /* +0x168 encoded 24-bit flag; bit0 = native-hash-called-in-range */
    uint8_t  _pad16c[0x1C0-0x16C];
    uint64_t restored_x1;             /* +0x1C0 slot X1 is restored from           */
    uint8_t  _pad1c8[0x1D8-0x1C8];
    uint64_t restored_x0;             /* +0x1D8 slot X0 is restored from; native-call result */
    uint8_t  _pad1e0[0x200-0x1E0];
    uint64_t ref_key_200;             /* +0x200 per-pass checksum K (written, not read by dispatch) */
    uint8_t  _pad208[0x238-0x208];
    uint64_t lane_seed_238;           /* +0x238                                     */
    uint64_t lane_seed_240;           /* +0x240                                     */
    uint8_t  _pad248[0x2B0-0x248];
    uint64_t checksum_K_2b0;          /* +0x2B0 checksum multiplier K               */
    uint64_t native_ret_2b8;          /* +0x2B8 return addr after BLR X16 in a gateway */
    uint8_t  _pad2c0[0x2C0-0x2C0];
    uint64_t checksum_acc_2c0;        /* +0x2C0 fold input A (encoded)              */
    uint8_t  _pad2c8[0x2D0-0x2C8];
    uint64_t checksum_acc_2d0;        /* +0x2D0 fold input B (encoded); also saved X8 for SVC gateways */
    uint8_t  _pad2d8[0x310-0x2D8];
    uint64_t state;                   /* +0x310 protection STATE WORD / initial X0 copy (selects next block) */
    uint64_t state_x1;                /* +0x318 initial X1 copy                     */
    uint8_t  _pad320[0x340-0x320];
} eac_ctx;                            /* sizeof = 0x340 */

/* ------------------------------------------------------------------ *
 * Background worker and its task (scheduler).
 * ------------------------------------------------------------------ */
typedef struct eac_task {             /* 0x90 bytes; built by sub_52028 */
    uint8_t  func[0x40];              /* +0x00 std::function<bool(void*)>, vtable 0xB9470, cb @+0x08 */
    void    *reporter_this;           /* +0x40 */
    uint8_t  cancel_flag;             /* +0x48 */
    uint32_t u4c;                     /* +0x4C */
    uint32_t u50;                     /* +0x50 */
    uint64_t node;                    /* +0x58 -> scheduler node */
    uint32_t one;                     /* +0x60 = 1 */
    uint64_t u68;                     /* +0x68 */
    uint32_t reporter_id;             /* +0x70 0x46..0x4A (70..74) */
    uint32_t delay_ms;                /* +0x80 cfg[0]: enqueue delay (3 or 8 ms stagger) */
    uint32_t period_ms;              /* +0x84 cfg[1]: period; 300000 = 5 min */
    uint32_t u88;                     /* +0x88 */
} eac_task;

typedef struct eac_background_worker { /* 0x178 bytes, vtable 0xBA210 */
    void    *vptr;                     /* +0x00 */
    uint8_t  _pad8[0x98-0x08];
    uint8_t  due_ordered_multiset[0xDC]; /* +0x98 tasks ordered by due time */
    uint8_t  stop_byte;                /* +0x174 */
} eac_background_worker;

/* ------------------------------------------------------------------ *
 * ISimpleCheatScan base + the cEAC singleton.
 * ------------------------------------------------------------------ */
typedef struct eac_reporter_base {    /* RTTI ISimpleCheatScan, ctor 0x51C58 */
    void    *vptr;                    /* slot0 ret1, slot1 set-stop, slot2 scheduler, slot3 ret */
    uint8_t  stop_flag;               /* +0x08 */
    uint32_t id;                      /* +0x0C reporter id */
} eac_reporter_base;

typedef struct cEAC {                 /* 0x1D88 bytes, vtable 0xB9180, singleton @ g_cEAC 0xC29E0 */
    void    *vptr;                    /* +0x00 */
    uint8_t  hydra[0x1A78-0x08];      /* +0x08 cGameClientHydra (EMBEDDED) */
    uint32_t epoch;                   /* +0x16C enqueue/epoch counter */
    eac_background_worker worker_a;   /* +0x1A78 gets HardwareId one-shot */
    eac_background_worker worker_b;   /* +0x1BF0 */
    uint8_t  parked_tasks[0x1D88-0x1D68]; /* +0x1D68 vector<eac_task>: Root/Sandbox/Integrity/Memory */
} cEAC;

/* cGameClientHydra (embedded at cEAC+0x08), vtable 0xB9850, ctor 0x4BE28 */
typedef struct cGameClientHydra {
    void    *vptr;                    /* +0x00 */
    uint8_t  proto_v5[0x9D8-0x18];    /* +0x18 cGameClientProtocol v5 (vtable 0xB9A98) */
    uint8_t  proto_v6[0x14A0-0x9D8];  /* +0x9D8 cGameClientProtocol v6 (vtable 0xB9B68, ctor 0x5E86C) */
    uint8_t  outbound_queue[0x1638-0x14A0]; /* +0x14A0 (0x5BB90) */
    uint8_t  worker[0x1638];          /* +0x1638 own worker (0x6B810) */
    /* session key: 16 bytes at (v6 object)+0x1D0 */
} cGameClientHydra;

/* ------------------------------------------------------------------ *
 * Reporter record (the telemetry unit). Report struct 0x40.
 * ------------------------------------------------------------------ */
enum eac_record_type {
    EAC_REC_HARDWARE  = 0x3FE8E969,   /* 14-field device fingerprint */
    EAC_REC_ROOT      = 0x9591F867,   /* only on positive finding */
    EAC_REC_MEMORY    = 0xA6BB9CB5,   /* executable /proc/self/maps lines */
    EAC_REC_SANDBOX   = 0x6023FF3E,   /* app paths */
    EAC_REC_INTEGRITY = 0xB906C148,   /* ELF-vs-live discrepancies */
};

typedef struct eac_report {           /* 0x40 bytes; ctor 0x50FD4 */
    uint32_t type;                    /* +0x00 enum eac_record_type */
    uint16_t seq;                     /* +0x04 process-wide sequence counter */
    uint8_t  _pad6[0x08-0x06];
    uint8_t  payload_vec[0x20-0x08];  /* +0x08 std::vector<u8> (header+TLV body, stage-1 then stage-2 encrypted) */
    uint8_t  trailer[0x20];           /* +0x20 32-byte nonce = 4 PRNG words (stage-2 RC4+ key, sent in clear) */
} eac_report;

/* On-wire record payload (after decryption):
 *   bytes 0..36  : header template; [12..15] = body length/count, [28..31] = content digest
 *   bytes 37..   : body = sequence of { u8 len; u8 value[len]; }  (empty optional field = single 0x00)
 *   NUL-padded to a 64-byte multiple.
 * Per-reporter field order is in reports/libeac-reporters3-fields.json. */

/* ------------------------------------------------------------------ *
 * Transport (docs/06). 24-byte header, big field = u64.
 * ------------------------------------------------------------------ */
typedef struct eac_transport_hdr {    /* 24 bytes, little-endian */
    uint16_t version;                 /* = 2 */
    uint16_t flags;
    uint64_t connection_id;
    uint64_t sequence;
    uint32_t crc32c;                  /* CRC-32C over the packet */
} eac_transport_hdr;

typedef struct eac_record_envelope {  /* 18 bytes, builder 0xCA7E0 */
    uint32_t c04;                     /* = 0x04 */
    uint32_t c07;                     /* = 0x07 */
    uint32_t c00;                     /* = 0x00 */
    uint16_t record_seq;
    uint32_t record_type;
    /* followed by: record body after stage-1 (stage-2 reversed at flush) */
} eac_record_envelope;

/* ------------------------------------------------------------------ *
 * Key globals (addresses, IDA base 0x0).
 * ------------------------------------------------------------------ */
#define EAC_G_CEAC              0xC29E0  /* void* cEAC* (accessor 0x36128)             */
#define EAC_LISTENER_VECTOR     0xC29F0  /* vector<shared_ptr<ISimpleCheatScan>> (5)   */
#define EAC_PENDING_REPORT_QUEUE 0xC2A30 /* vector<eac_report> (64B), mutex @+0x18      */
#define EAC_SESSION_MODE        0xC2AB0  /* u32: 1=ClientServer 2=PeerToPeer           */
#define EAC_MSG_TO_SERVER_CB    0xC2A80  /* mode-1 MessageToServer sink (EOS 0x9B3554) */
#define EAC_CLIENT_DATA         0xC2AB8  /* EOS ClientData (service*)                  */
#define EAC_PROTECTOR           0xC2AC0  /* AES-256-GCM protector (ctor 0x62914); default key @0x1758B */

/* Crypto constants (docs/07):
 *   checksum mix:   mix(a,w,K)=K*g(K*(a^w)), g(y)=y^((y>>32)>>(y>>60))
 *   record stage-1: Weyl X'=X+0x206B2E6C99E77DAF; S nonlinear, mul 0x12FD3B7B, add 0x86E664E0
 *   record stage-2: RC4+ keyed by the 32-byte trailer nonce
 *   Protect/Unprotect: AES-256-GCM (mbed TLS); session key = MODP-2048 DH (RFC 3526 grp 14) */
#endif /* LIBEAC_TYPES_H */
