# libeac crypto stream: Protect/Unprotect AEAD and the record stage-1 cipher

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This documents cryptographic primitives and the shape of collected data. It contains no bypass, key-extraction, or evasion guidance. Embedded/default key material is referred to by address and length only, never reproduced.

Evidence labels:
- **[static]** IDA/Hex-Rays (live DB `c922717633bc`) and capstone/ELF reads of the real bytes (`scripts/crypto_common.py`).
- **[z3]** a property proven/refuted by a solver over the sampled data.
- **[machine]** unmodified real native bytes executed in Unicorn.
- **[synthetic]** unmodified code run in the relocated Unicorn model (reporters2) on artificial inputs.

Nothing here was observed on a device or against a real server.

---

## Task 1 — Protect/UnprotectMessage AEAD at 0x53310 / 0x53638

**Result: AES-256-GCM, implemented with mbed TLS.** Not a custom primitive.

### Identification [static]
C++ RTTI/type strings in `.rodata` name the construction directly:

| VA | String (demangled) |
| --- | --- |
| 0x168ee | `cAES_GCM_mbedtls` |
| 0x16908 | `Epic::OnlineServices::anticheat::IAES_GCM` |
| 0x16933 | `cResourcePool<mbedtls_gcm_context, 8ul>` |
| 0x1693b | `mbedtls_gcm_context` |

Supporting negatives, all [static] over the real bytes (`scripts/crypto_sigscan.py`): no static AES S-box or `Te`/`Td` tables, no Rijndael `Rcon`, no ChaCha `"expand 32-byte k"` sigma, and **no ARMv8 crypto instructions** (`aese/aesmc/pmull/sha*`) anywhere in the image. This is consistent with mbed TLS software AES, which generates its forward tables at runtime, and rules out a table-AES or a plaintext-sigma ChaCha.

### Call structure [static] (live-DB decompile of 0x53310)
```
v16 = sub_53414(obj+8);                     // acquire one of 8 pooled mbedtls_gcm_context
sub_7DD50(v16, 1, iv=a2, iv_len=12, 0, 0);  // mbedtls_gcm_starts(mode=ENCRYPT, 12-byte IV)
sub_7E248(v16, aad, ...);                   // AAD / update
sub_7E554(v16, in, out);                    // finish + 16-byte tag
pthread_mutex_unlock(pool_lock + 40*((v16-base)/0x1A0));
```
- 0x53638 is the matching decrypt/verify path (`sub_7E81C`).
- Context pool: `cResourcePool<mbedtls_gcm_context, 8>` — 8 contexts, **stride 0x1A0 = 416 B = `sizeof(mbedtls_gcm_context)`**, each with a 40-byte lock slot in the array at protector`+0xD08`. `setkey` (0x52FC0 → 0x7DB48 = `mbedtls_gcm_setkey`) installs the same key into all 8.
- Cipher registry 0x7EB00 over a table at 0xBA538 keyed by `(alg_id, key_bits, field)`; the selected descriptor reports **block size 0x10 (128-bit block)**. Block cipher entry `0x7ECE0` (AES-ECB one block) is virtualized (→0xD50A0); AES key setup `0x7EC74`.
- Default key: 32 bytes at **VA 0x1758b** (value withheld); `setkey` computes `key_bits = len*8 = 256` ⇒ **AES-256**. Session key context at protector`+0x40` (set via 0x4BBB4, accepts 16..32 bytes); default-key context at `+0xED8`.
- Output framing (from eos2): `ciphertext || u32 counter || u8 format(=1) || u8 session_key_flag || 16-byte tag` (22-byte overhead), 12-byte GCM IV, counter transmitted in 4 bytes.

### Confirmation on real bytes [machine] (`scripts/crypto_ghash_machine.py`)
`mbedtls_gcm_setkey` (0x7DB48) encrypts the zero block to get `H = E_K(0^128)` and then builds the GHASH multiply table. I computed `H = AES-256-ECB(default_key, 0)` with pyca `cryptography`, fed it into the **native** table-build snippet (0x7DBF0..0x7DD1C) in Unicorn, and captured the context at `+0x50..+0x168`:

- **All 35 context words match mbed TLS `gcm_gen_table(H)` exactly.** `ctx+0x58..+0xd0 = HL[0..15]`, `ctx+0xd8..+0x150 = HH[0..15]`, built with the GCM reduction constant `0xE1000000000000000000000000000000`.

AES-256 block + GHASH-over-`E_K(0)` with the `0xE1` polynomial is, by definition, **AES-256-GCM**. Combined with the mbed TLS type names this is conclusive.

---

## Task 2 — Record payload stage-1 cipher (the `0xCEC1C` running-state XOR)

Record encryption is two stages on the payload: **stage 1** (this section, inside the reporter byte loop) then **stage 2** (RC4+ variant keyed by the 32-byte record trailer, already recovered in reporters2). Queued bytes `= stage2( stage1(plaintext), trailer )`.

### Generator structure [synthetic] (`scripts/crypto_stage1_wide.py`)
Stage 1 is a two-layer keystream generator living in two adjacent context slots:

1. **64-bit Weyl counter** `X` at ctx slot **0x7100840**:
   `X_{n+1} = (X_n + 0x206B2E6C99E77DAF) mod 2^64`.
   The stride is identical (`0x206B2E6C99E77DAF`) across every step of all 6 synthetic runs [z3/empirical], and `X` is **plaintext-independent** (identical across equal-length runs). The per-record seed is deterministic in the model (fixed clock/PRNG); its on-device derivation is not pinned.

2. **32-bit chained state** `S` at ctx slot **0x7100838** (stored as `(S<<32)|pos`):
   `S_n = MIX(S_{n-1}, X_n, plaintext)` — a **nonlinear multiply+xorshift finalizer**. The multiplier **0x12FD3B7B** and additive **0x86E664E0** appear in the real code (confirmed in the devirtualized trace, `madd w25,w0,w13,w27` with `w13=0x12FD3B7B`), computed in 10-bit limbs reassembled by `bfi w,w,#20,#12`. `S` **is plaintext-dependent**: changing byte `p[i]` leaves `S` unchanged up to position `i` and perturbs it from `i+1` onward (self-synchronizing).

Why it resisted a 32-bit closed form (all [z3], `scripts/crypto_stage1_*.py`): the update is **neither arithmetic-affine** `A·S+D·p+B mod 2^32` (UNSAT), **nor arithmetic-affine once the counter X is added** `A·S+B·Xlo+C·Xhi+D·p+E` (UNSAT), **nor GF(2)-affine** (UNSAT), **nor per-limb affine** (20/12 split, UNSAT). It is a genuine mul+xorshift mixer of three inputs `(S, X, p)`.

### Keystream law [z3, 151/151]
`K[pos] = byte(pos mod 4) of the updated state S[pos]`, and `c[pos] = p[pos] ^ K[pos]`.
This reproduced every tapped byte across 6 synthetic runs (151/151). It matches and now substantiates the reporters2 statement “K_pos = byte(pos mod 4) of a 32-bit chained state.”

### End-to-end validation [synthetic/machine] (`scripts/crypto_stage1_repro.py`)
- **Stage 1:** using the captured per-byte state and the keystream law, the reconstructed stage-1 ciphertext matches the real memory record’s `stage1_output_at_ctor` for **25/25** body positions, and decrypts to the expected module path ` /data/local/tmp/sample.s…`.
- **Stage 2:** `reporters2_rc4plus.crypt(stage1_output, trailer)` reproduces `queued_payload` byte-for-byte for the **root (64 B), memory (128 B ×2) and hardware (128 B)** records.
- Together the full pipeline `queued = stage2(stage1(plaintext), trailer)` is reproduced.

### Recovered plaintext field tables

**Memory record** (type `0xA6BB9CB5`), body recovered via the keystream law [synthetic]:

| Record byte range | Field | Value / note |
| --- | --- | --- |
| 0–27 | header | not covered by this loop (produced by other inlined code); undecrypted here |
| 28–31 | content-dependent field | varies with the scanned content (per reporters2) |
| 32–37 | header | undecrypted here |
| 38 | length/flag | written in the loop then **rewritten** afterward (ciphertext at ctor differs) |
| 39 | separator | `0x20` (space) |
| 40 … | module path | ASCII, verbatim, NUL-padded to a 64-byte multiple (e.g. `/data/local/tmp/sample.so`) |

Region bounds (e.g. `5f0000000-5f0001000`) do not change the record; the module path does.

**Root record** (type `0x9591F867`, 64 B): stage-1 body is a flag/ID record; the `libzygisk.so` vs `libzygisk.sp` trigger does not appear in the stage-1 output (identical) — body semantics not recovered. The keystream law applies but the state sequence for this reporter was not separately captured.

**Hardware-ID record** (type, 128 B) and **Integrity record** (`0xB906C148`): same two-stage encryption; bodies not separately captured here. The keystream law and generator are shared across record types (keystream is content/type/mode-independent).

### Header bytes 0–37
These are emitted by other inlined code, not by the tapped byte loop, so their plaintext is still out of reach from this path (unchanged from reporters2). The content-dependent field at 28–31 is the only header variation observed.

---

## Open questions
1. Exact one-line algebraic reduction of the `MIX` finalizer (structure, constants 0x12FD3B7B / 0x86E664E0 / Weyl γ 0x206B2E6C99E77DAF and the lane law are known; the full MBA → closed form is not). A concolic replay of the ~505-instruction update block (capture in `scripts/crypto_stage1_iter_50.pkl`) is the route to it.
2. On-device derivation of the Weyl seed per record (deterministic in the offline model).
3. Header plaintext (bytes 0–37) of every record type, and the root/hardware/integrity bodies, which need captures on their own reporter paths.
4. The 12-byte GCM IV construction inside the protector from the 4-byte counter (format covered in eos2; exact derivation not re-traced here).
5. Android runtime confirmation of everything above.

## Files
- `scripts/crypto_common.py` — VA↔file map, capstone disassembly, raw reads.
- `scripts/crypto_sigscan.py` — crypto-signature scan (negatives + mbedTLS strings).
- `scripts/crypto_ghash_machine.py` — [machine] GHASH-table confirmation.
- `scripts/crypto_stage1_wide.py` — per-byte (pos,p,c,X,S) capture across runs.
- `scripts/crypto_stage1_fit2.py`, `crypto_stage1_gf2.py`, `crypto_stage1_explore.py`, `crypto_stage1_limbfit.py` — [z3] linearity refutations.
- `scripts/crypto_stage1_repro.py` — end-to-end reproduction + field recovery.
- `scripts/crypto_stage1_capture.py` / `crypto_stage1_iter_50.pkl` — single-iteration instruction trace (for the remaining MBA reduction).
- `reports/libeac-crypto-primitive.json`, `reports/libeac-crypto-stage1.json` — machine-readable summaries.
