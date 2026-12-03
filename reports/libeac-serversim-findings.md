# serversim: driving a synthetic server exchange toward report serialization

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256
`a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0.

This note documents message structure and control flow only. It is not bypass guidance and contains
no key bytes.

## Evidence and honesty

- **[synthetic]**: unmodified `libeac` code run in the relocated Unicorn model (`scripts/model_probe.py`,
  `Model`), continued from `scripts/reporters2_snapshot_after_begin_session_mode1.pkl` and
  `…_after_handshake_mode1.pkl`. Every server packet is **forged** by the scripts; libc/JNI/syscall/clock
  are modelled.
- **[forced]**: synthetic, plus `hydra` fields written by hand (active protocol, traffic state, timers,
  protocol key). Weaker than plain [synthetic]; each forced write is listed.
- **[static]**: IDA MCP on the live `libeac` database (`c922717633bc`, read-only) or capstone over the
  relocated image.

Nothing here was seen on a device or against a real server. **Any session key reached here would come
from a forged exchange, not a real one; none was in fact installed (see §3).** Scripts are
`scripts/serversim_*.py`; machine-readable results are `reports/libeac-serversim-*.json`
(`…-summary.json` is the index).

## 1. How far the exchange got

The transport is the 24-byte-header "version 2" protocol (reporters2). Header:

```
+0 u16 version=2 | +2 u16 flags | +4 u64 connection_id | +12 u64 sequence
+20 u32 CRC-32C(packet with this field zeroed, init 0, no final xor) | +24 fragment (<= 0x200)
```

**[synthetic]** The forged transport handshake completes (same as reporters2, re-driven here through raw
slot `+0x30` inbound and `+0x08` outbound). Artificial connection id `0x1122334455667788`:

| Step | server → client (forged) | client → server |
| --- | --- | --- |
| connect `0x8` | `02000800…7f8cb904` | `0x13` + client nonce `0xe121665bc9d42443` |
| accept `0x20` (seq = nonce) | `02002000…b49e8d61` | `0x47`; client stores conn id |
| data `0x3` (msg type 0) | `02000300…` | ack `0x07`; transport **established** (`queue+0x98 = 1`) |

That is as far as it gets. **The v2 protocol connection never comes up offline**:

- The active-connection container at `hydra+0x1620 / +0x1628` (a begin/end pair) stays `0/0` — empty. It
  is read by `0x4d390/0x4d398` immediately before the reset, and its emptiness is why protocol messages
  reset (§2).
- The active-protocol pointer `hydra+0x10` is never set by any forged packet; no readable code writes it
  (it is set only in VM code). Forcing traffic state (`+0x13CC` = 1/2) and refreshing the inbound timer
  `+0x13F0` did not make the client emit a protocol hello or a DH public value.
- Consequently the flush never emits a report transport packet on its own. To observe serialization at
  all, `hydra+0x10` had to be **forced** (§4).

## 2. Inbound message handling and layout

Inbound ABI (eos2): raw slot `+0x30` (`0x4B768`), options `{i32 ApiVersion=1, u32 DataLengthBytes@+4,
const void* Data@+8}` → transport parse `0x4CDF0` → protected worker `sub_4D79C`.

**[static]** `sub_4D79C` is a thunk into the VM (`sub_D41E8`); the message type is the `u32` at
**message-body + 4**. Message framing inside a fragment: `u32 total_len | u32 word1 | u32 CRC-32C(field
zeroed) | body`, body ≥ 8.

**[synthetic]** `sub_4E7E4` (readable stub `b 0xC899C`, i.e. VM) is the **universal inbound-message
handler**: it runs for every forged DATA message, for every type scanned (0..39, `0x100`, `0x1000`,
`0xFFFFFFFF`). Behaviour by type (see `…-msgscan.json`, `…-trace.json`, `…-keyexchange.json`):

| Types | Offline behaviour |
| --- | --- |
| 0–8, 11, 13, 14, 16–39 | accepted and dropped (≈12 VM transitions, no effect) |
| 9 | once `hydra+0x10` is forced: queries protocol version (v6 slot16 `0x62124` → 6); no reset |
| 10 | reads a byte flag via `0x49504` (`*(obj+0x1949)`); no reset |
| 12, 15, 20 | engage the protocol machinery (≈90–115 funcs) then log `NoConnectionResetV2{B,D,E}` because the connection container `hydra+0x1620` is empty |

Forcing `hydra+0x10` to the v5 (`hydra+0x18`) or v6 (`hydra+0x9D8`) object did **not** satisfy 12/15/20
— the object they require is a per-connection entry in `hydra+0x1620`, which neither the transport
handshake, nor types 9/10, nor any forced field created. No type/word0/body combination changed this.

## 3. Session-key install (`0x4BBB4` / `sub_4E7E4`)

**[static]** `0x4BBB4(X0 = key_ptr, X1 = len)` is a small readable wrapper:

```
if ([0xC4810] & 1)            ; protector already built
    tail-call 0x62AA0(protector 0xC2AC0, key_ptr, len)   ; install session key
else
    build protector (pthread_once-like 0x96500 / ctor 0x62914(obj,1)), then install
```

It accepts 16..32-byte keys; 16-byte keys are expanded via `0x51C88`; the session-key context lands at
protector `+0x40` (eos2). **[static, IDA]** The only *static* caller of `0x4BBB4` is `0x4C294` inside
the transport reset `sub_4C120`, which *clears* the key (`NULL, 0`). The *install* caller is
`sub_4E7E4` through a VM `call_state_target`, so it has no static xref — consistent with the emulator
result below.

**[synthetic] The install trigger could not be isolated offline, and no key was installed.** Across
every configuration — all message types, trivial 24-byte and structured 300-byte bodies, `word0`
sweeps, with and without `hydra+0x10` forced to v5/v6 — `0x4BBB4`/`0x62AA0` were never reached and the
protector context (`+0x40`) stayed empty.

Why, and what the trigger actually is:

- The session key is **derived, not carried**: BeginSession sets up a 2048-bit MODP (RFC 3526 group 14;
  prime at `0x12e3c`) Diffie-Hellman. `sub_4E7E4` computes the shared secret inside the VM and hands the
  result to `0x4BBB4`; the server message supplies a public value, not the key.
- The derivation is gated behind the **v2 protocol connection** (`hydra+0x1620`), which is never
  established offline (§1). So the real trigger is a **protocol key-exchange message delivered on an
  established connection** — which a forged offline server cannot complete (DH, and presumably an
  authentication of the server value).
- The `0x4BBB4` protector key (`0xC2AC0+0x40`, used by EOS `ProtectMessage`/`UnprotectMessage`) is
  **distinct** from the v5/v6 report-encryption key (§4): directly installing a synthetic protector key
  via `0x4BBB4` did not unblock report serialization.

So the precise layout of the key-exchange message body could not be recorded offline; what is recorded
is the dispatch (type at body+4), the handler (`sub_4E7E4`), the install ABI (`0x4BBB4`), the gate (the
connection container), and the DH nature of the key.

## 4. Report serialization framing (v5/v6)

The outbound flush uses `hydra+0x10` directly and is independent of the inbound connection container, so
it is reachable with a **[forced]** active protocol. Setup (`scripts/serversim_serialize.py`): transport
established, then forced `hydra+0x10 = v5(+0x18)/v6(+0x9D8)`, `hydra+0x13CC = 2`, fresh 120 s timers; six
real reporter records queued at `0xC2A30`; flush `0x4CCF8 → 0xCDBEC`.

**[forced] Per-record envelope** (builder `0xca7e0`; the bare body is built by `0xd24bc`). An 18-byte
header precedes each record body:

```
+0x00 u32 0x00000004      (constant across all records)
+0x04 u32 0x00000007      (constant across all records)
+0x08 u32 0x00000000
+0x0C u16 record_seq       (process-wide record sequence: 1,2,3,4,5,6)
+0x0E u32 record_type      (0x4201BDDC, 0x3FE8E969, 0x9591F867, 0xA6BB9CB5, 0x6023FF3E)
+0x12 …   record body      (length = the record's payload length: 64 / 128 bytes here)
```

Captured headers (all six records): `04000000 07000000 00000000 <seq> <type>`. The `0x04`/`0x07`
constants are fixed regardless of record type or size; they are most plausibly a report-container tag
and a message opcode (they are not the protocol version 6 that slot16 returns, nor the 3/15 slot17
returns). This matches the 18-byte header seen in `model2` run C, re-derived here from a fresh flush.

**Cipher layering (where stage-1 / stage-2 sit relative to transport encryption):**

1. **Stage-1** — per-byte XOR against a nonlinear, MBA-obfuscated chained state, applied **inside the
   reporter's protected handler before the constructor** (innermost, per record).
2. **Stage-2** — RC4+-style stream keyed by the record's own 32-byte trailer, applied in the record
   constructor (`0x51240 → 0xCEC1C`). This is an **at-rest obfuscation only**: the flush **reverses**
   it, so it is not on the wire. Verified here — the envelope body equals the `0xd24bc` body equals the
   bytes originally handed to the record constructor `0x50FD4` (the stage-1 output).
3. **Protocol (v5/v6)** — would encrypt the 18-byte-framed envelope. The serializer reads a **16-byte
   key at the protocol object `+0x1d0`** (byte-by-byte) plus state at `+0xb0/+0xf0/+0x130/+0x170`.
4. **Transport** — the protocol message is fragmented (`0x5BB90/0x5C2CC`) into ≤ `0x200`-byte packets,
   each wrapped in the 24-byte header with the **outermost CRC-32C** (integrity, not secrecy).

So the on-wire order is: transport(24-byte header + CRC) ⊃ protocol-encrypted( per-record[18-byte header
+ stage-1 body] ). Stage-2 never leaves the process.

**[forced] The protocol encryption step did not complete offline.** With `+0x1d0` zero the protocol
produces nothing and the envelopes are freed with no transport packet (matching `model2` C). Forcing a
synthetic 16-byte key at `+0x1d0` (and `+0x1e0`, and state at `+0xb0/+0xf0/+0x130/+0x170`) still produced
**no transport packet**, called **no AES-GCM** (`0x53310/0x53638` untouched), and reached no new
readable functions; the synthetic key was consumed by obfuscated arithmetic (observed wiped as
`1c3dfffffffffffe3011111111111110`) but serialization did not finish. The protocol-to-transport step
needs genuine connection/session state that a forged offline server cannot create.

## 5. Forged inputs and assumptions (every input is artificial)

- Connection id `0x1122334455667788`; client nonce read back from `queue+0x30`
  (`0xe121665bc9d42443`); all CRC-32C fields computed by `scripts/reporters2_crc.py`.
- "Established" is reached by a single forged type-0 data packet after accept; real sessions may require
  more.
- `hydra+0x10` (active protocol = v5/v6), `hydra+0x13CC = 2`, the 120 s timers, and the protocol key at
  object `+0x1d0`/`+0x1e0`/state are **forced**; normally they come from VM/protected code driven by a
  real connection and key exchange.
- Reporter inputs are the same artificial detections as earlier streams (a `libzygisk` native-bridge
  property; a `/data/local/tmp/sample.so` executable mapping) so that records are produced.
- The clock, JNI, syscalls and files are the model's synthetic values.

## 6. What still needs a real server

1. A genuine v2 protocol connect/accept that inserts an entry into `hydra+0x1620`; offline it stays
   empty and protocol messages (types 12/15/20) reset with `NoConnectionResetV2{B,D,E}`.
2. The 2048-bit-MODP Diffie-Hellman completed against a real server public value (and whatever
   authentication of it exists), so `sub_4E7E4` derives and installs the real session key via `0x4BBB4`
   and the v6-object `+0x1d0` report key is set. The key-exchange **message body layout** remains
   unknown because the exchange cannot be driven offline.
3. The protocol/session state that lets `0xCDBEC` actually encrypt and queue a v5/v6 report transport
   packet — never produced offline, even with forced keys. The 18-byte per-record envelope and the
   stage-1/stage-2 layering are, however, fully characterised above.

## 7. Files

Scripts (`scripts/`): `serversim_probe.py` (message-type scan + key/proto hooks), `serversim_trace.py`
(per-message readable-function coverage), `serversim_connect.py` (client-initiated connect attempts),
`serversim_keyexchange.py` (established + forced-protocol matrix), `serversim_type9.py` (type 9/10
drill), `serversim_connslot.py` (connection-container read trace), `serversim_serialize.py` and
`serversim_serialize2.py` (flush serialization capture, forced protocol/key).

Data (`reports/`): `libeac-serversim-{msgscan,trace,connect,keyexchange,type9,connslot,serialize,
serialize2}.json` and `libeac-serversim-summary.json`.
