# Reporters, stream 2: scheduling, record crypto, transport, BeginSession and integrity

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This note documents what the client collects and how it packages it. It contains no bypass guidance.

Evidence labels used below:
- **[static]**: IDA/Hex-Rays, capstone or relocated ELF bytes.
- **[synthetic]**: unmodified code run in the relocated Unicorn model (`scripts/model_probe.py`). The model was restored from `model_snapshot_after_*` and given artificial libc, JNI, syscall, file and EOS inputs.
- **[forced]**: synthetic, with hydra fields written by hand. This is weaker evidence than [synthetic].

Nothing here was observed on a device or against a real server.

New model pieces, all in `scripts/reporters2_session.py`:
- GetInterface and BeginSession called with the EOS-derived option layouts.
- A cBackgroundWorker drain. It runs the unmodified loop `0x6BF10` and only forces the loop to exit.
- A clock offset.
- Extra syscall results.
- `reporters2_integrity.py` adds pread64, fstat, lseek, process_vm_readv, `/proc/self/mem` and two `sscanf` formats.

## Item 1: who enqueues the reporter tasks, and what 3 and 8 mean

**[synthetic]** (`reports/libeac-reporters2-enqueue-trace.json`, `reporters2_scan_after.py`)
- The scheduler is protected function `sub_52028`, reached through `call_state_target` from `sub_36548` in the JNI_OnLoad tree. It has no static reference.
- It calls `0x36D60` to get the listener vector, reserves a local `vector<Task>` (`0x52488`), and calls each reporter's slot 2 from handler `0x1730C8` (LR `0xD6164`). The order is Root, Sandbox, Integrity, HardwareId, Memory.
- It then splits the tasks:
  - **HardwareId** (params `0,0`) goes immediately to worker `cEAC+0x1A78` (`0x7501B08`), via `0x6B978` → `Enqueue(flag=1, delay=0, period=0)` from handler `0x1218A8`.
  - **Root, Sandbox, Integrity and Memory** are moved (`0x529F8`) into a **deferred vector at `cEAC+0x1D68`** (heap object `0x7500090`, size 0x1D88). Each stores `(+0x80, +0x84) = (3, 300000)` for Root and Sandbox, and `(8, 300000)` for Integrity and Memory.
  - Task `+0x70` holds the reporter ID: 0x46 to 0x4A.

**[static]** Task and node layouts, and the worker loop:
- Task layout (`0x37898`/`0x38870`): `std::function` `+0x00..0x30`, `shared_ptr` `+0x30/+0x38`, `this` `+0x40`, flag `+0x48`, delay `+0x4C`, period `+0x50`, `+0x58`, `+0x60=1`, `+0x68`, ID `+0x70`. The vector element is 0x90 bytes, with `u32 +0x80`, `u32 +0x84`, `u32 +0x88`.
- Worker node (`0x6BD60`): due time = `CLOCK_MONOTONIC + delay_ms·10⁶`.
- **Correction to the stream-1 note.** In loop `0x6BF10` at `0x6C064..0x6C0AC`, the task's `std::function` (`0x38808` → `fn(this)`) is called and the result combined with the flag:
  - If the result is **true** and the flag is 0, the task is re-enqueued with `delay = period`.
  - If the result is **false**, or the flag is set, the task is marked done.
  - All reporter wrappers return 0, so **the worker does not reschedule them**. Repetition has to come from whoever drains the deferred vector.

**Not found [synthetic negative].** No code read `cEAC+0x1D68` in any of these runs:
- JNI_OnLoad, GetInterface, BeginSession (mode 1 and mode 2), poll, worker drains;
- the synthetic transport handshake, inbound message types 0..39, the forced flush.

So the consumer of the deferred vector, and with it the meaning of 3 and 8, is **still open**. 300000 is very likely the period/delay in ms, because it travels in the same pair that `Enqueue` uses as `(delay, period)`. The value 3/8 is not a delay. It is plausibly a session or protocol state threshold that a server message has to reach first. This is a hypothesis.

## Item 2: record payload: stages, trailer, sequence field, plaintext

Files: `reports/libeac-reporters2-record-crypto.json`, `…-payload-trace-root_zygisk.json`, `scripts/reporters2_rc4plus.py`, `reporters2_rc4_tap.py`, `reporters2_cipher_tap.py`, `reporters2_xor_locate.py`, `reporters2_stage1_*.py`.

### Record object `+0x04`

**[synthetic]** The `u16` at `+0x04` is **a process-wide record sequence counter**, not a sub-type:
- the JNI_OnLoad startup record `0x4201BDDC` is 1;
- later records are 2, 3, 4, 5 in push order.

The constructor call is `0x50FD4(this, type, seq, data, len)`. Stream 1 always saw 1 because every run was a fresh process.

### Trailer

**[synthetic]** The 32-byte trailer is **4 fresh `0x6E340` PRNG words (little-endian)**, drawn inside the constructor path `0x51120` → `0x51240`. It is a per-record random nonce, sent in clear in the Report.
- In the payload-trace runs, trailer bytes 0..23 equal the three captured PRNG words; `trailer_first_24_bytes_equal_prng_outputs_2_to_4 = true`.
- Stream 1's "constant" trailer came from the same seeding: fixed clock in every fresh run.
- The transport nonce at `hydra+0x14D0` comes from the same generator.

### Stage 2: `0x51240` → protected `0xCEC1C`

**[synthetic, verified on all 4 tested records]** Stage 2 is an RC4+-style variant keyed with the trailer:
- KSA: standard RC4, key = trailer. The S-box is on the stack.
- PRGA, per byte:
  - `i+=1; j+=S[i]; swap`
  - `t=S[i]+S[j]`
  - `t2=S[i<<5^j>>3]+S[j<<5^i>>3]`
  - `out=(S[t]+S[t2^0xAA]) ^ S[j+S[i]]`
- The payload is XORed with `out`.
- The third index `j+S[i]` differs from published RC4+ (`j+S[j]`). It was found by tapping the S-box reads at `0x2F06D8..0x2F070C`.
- `reporters2_rc4plus.crypt(pre_ctor_payload, trailer)` reproduces the queued payload byte-for-byte for Root (64 B), Memory (2 variants, 128 B) and HardwareId (128 B).
- The keystream does not depend on the data, the type or the session mode.
- **Consequence:** anyone holding a queued Report (payload + trailer) can remove stage 2, so stage 2 adds no secrecy.

### Stage 1: inside the reporter's protected handlers, before the constructor

**[synthetic]** Stage 1 is a per-byte XOR, `c = p ^ K_pos`.
- `K_pos` = byte `(pos mod 4)` of a 32-bit **chained state**.
- The state update is nonlinear. It feeds in the previous plaintext byte and is MBA-obfuscated: a multiply in 10-bit limbs, assembled by `bfi wD,wS,#0x14,#0xC`, with the low part `x·0x…d3b7b + 0x86e664e0` and a constant loaded from a context slot.
- Changing one byte changes every following byte. The state is not affine in the plaintext byte (XOR-affinity test 0/128 in `reporters2_stage1_samples.json`).
- The closed form of the mixer and the initial state were **not recovered**. 141 `bfi` sites exist [static], but only the path loop uses this recognisable form.

### Plaintext recovered so far

**[synthetic]** Memory record (`0xA6BB9CB5`):
- The path loop, a single handler block in transition 33888, exposes `p` (`0x222C48`/x12) and `c` (`0x222D04`/x22).
- **Bytes 40.. hold the module path verbatim.** For example `/data/local/tmp/sample.so` sits at 40..64, followed by padding to a 64-byte multiple.
- Byte 39 = `0x20`.
- Byte 38 is written in the loop and **rewritten afterwards** (ciphertext at the constructor differs), which fits a patched length or flag field.
- Region bounds (`5f0000000-5f0001000` versus `…2000`) do **not** change the record. The path does.
- Bytes 0..37 (header, a content-dependent field at 28..31) are produced by other inlined code and are not decrypted.

**[synthetic]** Root record (`0x9591F867`, 64 B):
- The trigger string (`libzygisk.so` versus `libzygisk.sp`) does **not** appear: the stage-1 output is identical for both.
- The record is therefore a flag/ID record. Its stage-1 plaintext is not recovered.

## Item 3: flush, protocol, transport framing

**[static]** Transport packets: hydra outbound/inbound queue `hydra+0x14A0`; functions `0x5C2CC`, `0x5C4B8`, `0x5C7A4`, `0x5CAD4`, `0x5BEC8`.

Packet format:
```
+0  u16 version = 2
+2  u16 flags
+4  u64 connection id
+12 u64 sequence
+20 u32 CRC-32C(packet with this field zeroed, init 0, no final xor)
+24 fragment            (max packet = hydra+0x1498 = 0x200)
```

The CRC table at `0x1694C` is CRC-32C (`table[1]=0xF26B8303`, verified against all 256 entries; `reporters2_crc.py`).

Flags:

| Flag | Meaning |
| --- | --- |
| `0x1` | first fragment |
| `0x2` | last fragment |
| `0x4` | ack |
| `0x8` | server connect request |
| `0x10` | ack-type control |
| `0x20` | accept (sequence must equal client nonce `queue+0x30`) |
| `0x40` | close |

- Fragments carry a per-connection sequence number `queue+0x50`.
- Unacked fragments are kept in a tree and retransmitted after `queue+0x20` = 2500 ms.
- A 24-byte control packet is resent every `queue+0x00` = 3000 ms.

**[static]** Message format (`0x4CDF0`): `u32 total_len (≤1 MiB) | u32 word1 | u32 CRC-32C(field zeroed) | body (≥8)`. Errors go to `Analytics::LogEventsAsync` with names such as `CorruptedData`, `MessageTooSmallA/B/C`, `MessageTooLarge`, `MMCorruptedData`.

**[synthetic]** (`reports/libeac-reporters2-transport.json`, artificial server packets)
- Handshake:
  1. Server connect (`0x8`).
  2. Client answers flags `0x13` + its random nonce, through the mode-1 callback: `0200 1300 <conn> 4324d4c95b6621e1 <crc>`.
  3. Server accept (`0x20`, sequence = nonce). The client stores the connection id (`queue+0x28`) and answers `0x47`.
  4. Server data (`0x3`). The client acks with `0x07`.
- These 24-byte packets are exactly what the mode-1 callback receives as `{ClientData, ptr, size}`.
- Protected `0x4D79C` (worker task) reads `u32 body[4..8]` as the message type. Types 9, 10, 12, 15 and 20 are recognised. Without an active protocol object they log `NoConnectionResetV2E/B/D`. Type 10 calls the byte getter `0x49504` (`*(arg+0x1949)`).

**[static]** `hydra+0x13CC` is a traffic state:
- 1 = burst: `0x4E6B4` sets a 64 KiB / 2 s budget for 30 s.
- 2 = steady: 4 KiB / 2 s.
- 0 = initial.
- `0x4C73C` and `0x4C120` reset it.

**[static]** In `0x4C928`, the timer flush condition is `(now − hydra+0x13E8) > 120 s` **and** `(now − hydra+0x13F0) < 120 s`. That means some inbound traffic within the last 2 minutes. **Correction to stream 1**, which read this as "both timers elapsed".

**[forced]** (`reports/libeac-reporters2-flush-forced.json`)
- Setup: after the synthetic handshake plus one data packet (transport established flag `queue+0x98 = 1`), and with 5 real queued records, the hydra fields were forced to `+0x13CC = 2`, `+0x10 = &v5 / &v6`, and fresh timers.
- Calling flush `0x4CCF8` runs protected `sub_4dc2c` once per record (it writes `+0x13E8`).
- It queries protocol vtable slot 16 (`0x60D00` → **5** for v5, `0x62124` → **6** for v6, i.e. the protocol version) and slot 17 (`0x60D08` → 3; v6 `0x6212C` → 3, or 15 when its argument is 13; likely a message type).
- **No transport packet was produced and the report queue was not consumed.** Serialization into v5/v6 messages therefore needs protocol state that only a real server exchange creates (presumably keys or session parameters). It stays **open**.

## Item 4: who writes the stored callbacks

**[synthetic]** (`reports/libeac-reporters2-begin-session.json`)

EOS-derived inputs:
- `GetInterface` options (version pair `0x6_00000002`, size 240).
- BeginSession called through the EOS bridge calling convention `raw+0x10(public_options, raw_options)`. Public options are `{3, ProductUserId*, Mode@+0x10}`. Raw options follow `0x9989F0`:

| Offset | Field |
| --- | --- |
| `+0x08` | mode-1 callback |
| `+0x28` | ClientData |
| `+0x30` / `+0x38` | UTF-8 user id and length |
| `+0x40` / `+0x48` | mode-2 callbacks |
| `+0x50` | µs timestamp |

Result: BeginSession **returns 0** in both modes after 70 protected transitions. All writes happen inside protected `sub_4b57c` (handler `0x1324AC`/`0x1102AC` chain):

| Global | Writer PC | Value |
| --- | --- | --- |
| `0xC2A80` | `0x1107A8` | raw `+0x08` (mode-1 MessageToServer callback), written in **both** modes |
| `0xC2A88` | `0x1109F0` | raw `+0x10` (0) |
| `0xC2AB0` | `0x110A8C` | mode (public `+0x10`) |
| `0xC2A90` | `0x110AC8` | 0 |
| `0xC2A98` | `0x110E88` | 0 |
| `0xC2AA0` | `0x111030` | raw `+0x40` (mode-2 callback A) |
| `0xC2AA8` | `0x111040` | raw `+0x48` (mode-2 callback B) |
| `0xC2AB8` | `0x111218` | raw `+0x28` (ClientData) |

Side effects:
- `hydra+0xC` = mode (1 or 2) and `hydra+0x8` = 1.
- GetInterface strings are copied to `hydra+0x1960..`.
- The transport nonce is re-drawn.
- The third worker (`hydra+0x1638`) thread is started.

## Item 5: integrity comparator `0x4313C` and an integrity record type

**[static]** `0x4313C` has no xrefs. It is reached by `call_state_target` from protected `sub_3d754` (the integrity body):
- handler `0x1F74E8`, state `0xBEDCEDCE4DE7BD4B` (return thunk `0x2EF260` of call gateway `0xD5B08`), through gateway `0xD66EC`;
- also handler `0x12A9D8`, state `0xC21A5AE65BA04585`.

What it compares:
- PT_LOAD segments with `(p_flags & 6) == 4` (R or RX, not writable), and PT_GNU_RELRO.
- File bytes (`0x415B8`) against live bytes (`0x44AD4`: `/proc/self/mem` or `process_vm_readv`), 4 KiB at a time.
- Each byte difference adds an entry: kind `0x28`, live address, file offset, up to 32 file and live bytes (`0x44130`).
- In RELRO, every 8-byte word is checked by `0x44618`. That function resolves the expected import target with **`dlsym`** and records mismatches (**GOT/PLT slot check**).
- Read failures are reported as codes through `0x43CA8`.

**[synthetic]** (`reports/libeac-reporters2-integrity-matrix.json`)

| Case | Result |
| --- | --- |
| smaps **with** `Swap:` lines (real-kernel field set) | comparator **reached** (564 transitions); 768 live page reads; **record type `0xB906C148`** pushed |
| minimal smaps without `Swap:` (the stream-1 template) | stops after 71 transitions; no comparison, no record |
| `dlsym` returns the true import targets, clean image | 1 append (the model's `__sF` slot); record 128 B |
| `dlsym` matched + 1 flipped `.text` byte (`0x80000`) | 2 appends (`0x43AF4`: addr `0x80000`); record 192 B |
| `dlsym` matched + 1 GOT slot redirected | 2 appends; record 192 B |
| `dlsym` returns NULL | 129 RELRO/GOT mismatch entries |

Notes on the matrix:
- In the reaching case, the patch location (`.text`, protected segment) changes the discrepancy list.
- Record size: 128 B with 1 entry and 192 B with 2. With 129 or 130 entries it is 768 B or 704 B, so large lists are capped or compacted.
- `Anonymous:`, `Private_Dirty:` and `Swap:` values do not gate the comparison.
- So the gating condition stream 1 missed was **successful parsing of the module's smaps entries**: the parser keys on `Anonymous:` and `Swap:`. With realistic smaps, the comparison runs on every integrity pass in this model.
- The integrity record type exists: `0xB906C148`. It is encrypted with the same two stages as the other records.

## Open questions

1. The consumer of the deferred task vector `cEAC+0x1D68`, and the meaning of 3 and 8.
2. The stage-1 state mixer: closed form and initial state. Without them, header plaintext of every record type is out of reach, and so are the Root and HardwareId bodies.
3. The v5/v6 serialization of reports. It needs protocol state created by a genuine server exchange, which is not available offline.
4. Whether integrity records are pushed even with zero discrepancies (likely an inventory record; the minimum observed was 1 model-artifact entry).
5. Android runtime confirmation of everything above.
