# libeac crypto stream: Protect/Unprotect AEAD and the record stage-1 cipher

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This documents cryptographic primitives and the shape of collected data. It contains no bypass or evasion guidance. This is the owner's private research copy of a binary they possess; at the owner's request all concrete byte values (embedded default key, H, GHASH tables, trailers, plaintext/ciphertext pairs) are written out in full (see the "Full byte values" appendix).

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
- Default key: 32 bytes at **VA 0x1758b** = `70748db6439e4e4c36ef91d43d3745734a5142b7b93bebe10ba367a1eac7353a` (full value in the appendix); `setkey` computes `key_bits = len*8 = 256` ⇒ **AES-256**. Session key context at protector`+0x40` (set via 0x4BBB4, accepts 16..32 bytes); default-key context at `+0xED8`.
- Output framing (from eos2): `ciphertext || u32 counter || u8 format(=1) || u8 session_key_flag || 16-byte tag` (22-byte overhead), 12-byte GCM IV, counter transmitted in 4 bytes.

### Confirmation on real bytes [machine] (`scripts/crypto_ghash_machine.py`)
`mbedtls_gcm_setkey` (0x7DB48) encrypts the zero block to get `H = E_K(0^128)` and then builds the GHASH multiply table. I computed `H = AES-256-ECB(default_key, 0)` with pyca `cryptography`, fed it into the **native** table-build snippet (0x7DBF0..0x7DD1C) in Unicorn, and captured the context at `+0x50..+0x168`:

- `H = AES-256-ECB(default_key, 0^128) = 8154ce166547d6aa9eceb866d910264c`.
- **All 35 context words match mbed TLS `gcm_gen_table(H)` exactly.** `ctx+0x58..+0xd0 = HL[0..15]`, `ctx+0xd8..+0x150 = HH[0..15]`, built with the GCM reduction constant `0xE1000000000000000000000000000000`. First table words (full tables in the appendix): `HL[1]=53d9d70cdb2204c9`, `HH[1]=f12a99c2cca8fad5`; `HL[8]=9eceb866d910264c`, `HH[8]=8154ce166547d6aa` (= the two halves of H).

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
   `S_n = MIX(S_{n-1}, X_n, plaintext)` — a **nonlinear multiply+xorshift finalizer**. The multiplier **0x12FD3B7B** and additive **0x86E664E0** appear in the real code (confirmed in the devirtualized trace, `madd w25,w0,w13,w27` with `w13=0x12FD3B7B`), computed in 10-bit limbs reassembled by `bfi w,w,#20,#12`. `S` **is plaintext-dependent with a 2-byte feedback delay**: comparing `sample.so` vs `Yample.so` (which differ only at the filename char, record pos 55), `X` is byte-identical at every position while `S` is identical through pos 56 and first diverges at **pos 57** (i.e. `p[i]` first perturbs `S[i+2]`), then propagates to all later positions (chained, self-synchronizing).

Why it resisted a 32-bit closed form (all [z3], `scripts/crypto_stage1_*.py`): the update is **neither arithmetic-affine** `A·S+D·p+B mod 2^32` (UNSAT), **nor arithmetic-affine once the counter X and both prior states and the 2-step-delayed plaintext are added** `A·S_{n-1}+A'·S_{n-2}+B·Xlo+C·Xhi+D·p_{n-1}+E·p_{n-2}+F` (UNSAT), **nor GF(2)-affine** (UNSAT), **nor per-limb affine** (20/12 split, UNSAT). It is a genuine mul+xorshift mixer.

**Exact MIX one-liner — proven vs. not reduced (answer to the "finish it" request).** What is **proven [z3]**: the keystream law (151/151); and the four non-linearity refutations above, so no affine/GF(2)/limb closed form over the 32-bit observable exists. What is **observed in the real code [static/machine]**: the multiplier `0x12FD3B7B`, additive `0x86E664E0`, the 10-bit-limb schoolbook multiply reassembled via `bfi #20,#12`, and the Weyl counter stride `0x206B2E6C99E77DAF`. What is **machine/empirical**: the two-layer decomposition and the 2-byte feedback delay. What is **NOT reduced**: the exact one-line algebra of `MIX(S_{n-1}, X_n, plaintext)`. The obstacle is concrete: within the loop the inputs `S` and `X` are **carried in registers**, never re-loaded from their slots inside any single clean window (only the plaintext byte and the final `S'` store appear in a one-iteration window, `scripts/crypto_stage1_iter_50.pkl`), so isolating `MIX` as a standalone function requires a full symbolic trace over the register-carried loop (several thousand MBA instructions). That reduction was not completed and is the one remaining open item for stage 1.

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

**Reachability of other bodies and the header [synthetic], `scripts/crypto_stage1_fullcap.py`.** I logged every write to the state slot 0x7100838 across full reporter runs:
- **Memory reporter:** the slot is written **only for positions 38..64** — exactly the module-path field. So the "running-state XOR" I recovered is specifically the **memory reporter's path-field encryptor**, not a record-wide cipher.
- **Header bytes 0–37:** **not reachable offline.** No state-slot writes occur for positions 0–37, so no keystream is available; the header is emitted by other inlined code. The header ciphertext is present (`stage1_ciphertext[0:38]`, in the appendix) but cannot be decrypted without first locating and tapping the header producer.
- **Root (0x9591F867), Hardware-ID (0x3FE8E969), Integrity (0xB906C148):** running the root and hardware reporters produced **zero writes to 0x7100838**. Their pre-ctor payloads are built by different handlers; the per-byte state XOR does not apply to them in this build. Decrypting those bodies requires reversing each reporter's own payload builder — not done here. (Consistent with reporters2: the root record's `libzygisk.so`/`libzygisk.sp` trigger did not appear in its stage-1 output.)

---

## Open questions
1. Exact one-line algebraic reduction of the `MIX` finalizer (structure, constants 0x12FD3B7B / 0x86E664E0 / Weyl γ 0x206B2E6C99E77DAF, the 2-byte feedback delay and the lane law are known and the non-linearity is z3-proven; the full MBA → closed form is not). Blocked by the register-carried inputs; needs a full symbolic trace over the loop (not just the one-iteration window in `scripts/crypto_stage1_iter_50.pkl`).
2. On-device derivation of the Weyl seed per record (deterministic in the offline model).
3. Header plaintext (bytes 0–37) and the root/hardware/integrity bodies: shown **not reachable via the memory-path tap** (no state-slot writes); each needs its own payload-builder reversed/tapped.
4. The 12-byte GCM IV construction inside the protector from the 4-byte counter (format covered in eos2; exact derivation not re-traced here).
5. Android runtime confirmation of everything above.

## Files
- `scripts/crypto_common.py` — VA↔file map, capstone disassembly, raw reads.
- `scripts/crypto_sigscan.py` — crypto-signature scan (negatives + mbedTLS strings).
- `scripts/crypto_ghash_machine.py` — [machine] GHASH-table confirmation.
- `scripts/crypto_stage1_wide.py` — per-byte (pos,p,c,X,S) capture across runs.
- `scripts/crypto_stage1_fit2.py`, `crypto_stage1_gf2.py`, `crypto_stage1_explore.py`, `crypto_stage1_limbfit.py` — [z3] linearity refutations.
- `scripts/crypto_stage1_repro.py` — end-to-end reproduction + field recovery.
- `scripts/crypto_stage1_fullcap.py` — full per-position state capture per reporter (reachability of header/other bodies).
- `scripts/crypto_key_H_dump.json` — default key, H, and HL/HH GHASH tables in full hex.
- `scripts/crypto_stage1_capture.py` / `crypto_stage1_iter_50.pkl` — single-iteration instruction trace (for the remaining MBA reduction).
- `reports/libeac-crypto-primitive.json`, `reports/libeac-crypto-stage1.json` — machine-readable summaries.

---

## Full byte values (appendix) [owner's private research copy]
### AES-256-GCM default key and GHASH tables
- **Embedded default AES-256 key** (VA 0x1758b, 32 bytes) — used to Protect messages when no server session key is installed (format byte 1, key_flag 0):
  `70748db6439e4e4c36ef91d43d3745734a5142b7b93bebe10ba367a1eac7353a`
- **H = AES-256-ECB(default_key, 0^128)** = `8154ce166547d6aa9eceb866d910264c`
- **GHASH HL[0..15]** (little-endian u64 at ctx+0x58, [machine]-matched):
  - HL[0..3]: 0000000000000000  53d9d70cdb2204c9  a7b3ae19b6440993  f46a79156d660d5a
  - HL[4..7]: 4f675c336c881326  1cbe8b3fb7aa17ef  e8d4f22adacc1ab5  bb0d252601ee1e7c
  - HL[8..11]: 9eceb866d910264c  cd176f6a02322285  397d167f6f542fdf  6aa4c173b4762b16
  - HL[12..15]: d1a9e455b598356a  827033596eba31a3  761a4a4c03dc3cf9  25c39d40d8fe3830
- **GHASH HH[0..15]** (little-endian u64 at ctx+0xd8, [machine]-matched):
  - HH[0..3]: 0000000000000000  f12a99c2cca8fad5  205533859951f5aa  d17faa4755f90f7f
  - HH[4..7]: 40aa670b32a3eb55  b180fec9fe0b1180  60ff548eabf21eff  91d5cd4c675ae42a
  - HH[8..11]: 8154ce166547d6aa  707e57d4a9ef2c7f  a101fd93fc162300  502b645130bed9d5
  - HH[12..15]: c1fea91d57e43dff  30d430df9b4cc72a  e1ab9a98ceb5c855  1081035a021d3280

> Note: the session key context (protector+0x40, 16..32 bytes) is installed only by protected inbound code from a real server message; no such key was produced offline, so only the default key is known.

### Stage-1 cipher constants
- 64-bit Weyl counter stride (γ): `0x206B2E6C99E77DAF` (ctx slot 0x7100840)
- MIX multiplier: `0x12FD3B7B`  additive: `0x86E664E0`  (32-bit state at ctx slot 0x7100838)

### Record trailers (per-record 32-byte nonces) and stage1/stage2 byte pairs
All synthetic runs share one trailer (deterministic model PRNG/clock); on device each record draws a fresh random 32-byte trailer.

**root root_zygisk** — type 0x9591f867, 64 bytes
- trailer (32B): `c5e57893bf1eb9aae11ec754ba24b550b6f5dfeca96e60ca2d9b4a1288b9fa86`
- stage-1 ciphertext (plaintext XOR running-state; = input to stage 2): `a684cef1c0e15374def6b83d648ab0f256c6fc102ab1cf65e858c8a00bc2cbd989bf1f72f3742be8ff7f1c98629ef7b7ec1c9f66a00d1c76cabf9d3784995b14`
- stage-2 queued (RC4+ variant keyed by trailer): `2759fbed4d9e0b9c32c60fcbd83a09b1d738b7dc1bcec9035484c5f6a9260f48ce62871cd97a3638832c0397e736009dc3c8234540f91e246671286e3a3553dc`

**memory memory_one** — type 0xa6bb9cb5, 128 bytes
- trailer (32B): `c5e57893bf1eb9aae11ec754ba24b550b6f5dfeca96e60ca2d9b4a1288b9fa86`
- stage-1 ciphertext (plaintext XOR running-state; = input to stage 2): `f10f4646075806355618e7f417f25918e416a3e944b2e69c73b454463202aceb7daded91d1f7ea48b295b71495003061557d70ae5fe1665993da60194dc237339e4232e35920c12e748f9906e43f2cfb8e17af60b484d2d9fe6688c052317ec62c23e58f93b2b118fe354443867c949a8a4593c5b8b02c5417c0c36d342f4d08`
- stage-2 queued (RC4+ variant keyed by trailer): `70d2735a8a275eddba285002ab42e05b65e8e82575cde0facf68591090e6687a3a7075fffbf9f798cec6a81b10a8c74b7aa9cc8dbf15640b3f14d540f36e3ffb46995a6bf5c0ab904cd44ae46974736a9f0d8b0c9c95cea8613061b31cef5e3449d7b201b1ca8ec07c6cc2896d427866c9f48994edc0b76ab47ad54fc52161b2`

**memory memory_one_b** — type 0xa6bb9cb5, 128 bytes
- trailer (32B): `c5e57893bf1eb9aae11ec754ba24b550b6f5dfeca96e60ca2d9b4a1288b9fa86`
- stage-1 ciphertext (plaintext XOR running-state; = input to stage 2): `f10f4646075806355618e7f417f25918e416a3e944b2e69c73b4544655a7e4da7caded91d1f7ea48b295b71495003061557d70ae5fe1665993da60194dc2416ce61daa7f14263c4ed93be78a44ee719014d2ea9aef48eea0370216079c905c765290633c97b170486cacbad973881c8c342aaf6202d0cd6f854a2fefe91e018b`
- stage-2 queued (RC4+ variant keyed by trailer): `70d2735a8a275eddba285002ab42e05b65e8e82575cde0facf685910f743204b3b7075fffbf9f798cec6a81b10a8c74b7aa9cc8dbf15640b3f14d540f36e49a43ec6c2f7b8c656f0e1603468c9a52e0105c8cef6c759f2d1a854ff74d24e7c84376434b2b5c94f90eef53c1398b6f070779bb53357a0565126f039cd18102d31`

**hardware hardware** — type 0x3fe8e969, 128 bytes
- trailer (32B): `c5e57893bf1eb9aae11ec754ba24b550b6f5dfeca96e60ca2d9b4a1288b9fa86`
- stage-1 ciphertext (plaintext XOR running-state; = input to stage 2): `e8a5a9a9742f67dcf9576b73642013d46ab024cf437b66ecf9636dbcfa4a0c1e0c9fa91253d6ea63b006d9aa6345b4354cc9a49714ea9c51a156fd47178bdd18d38b31309eb3e561cb2b154f05b36799742f9367afd5172fded0b7d4f8e261a4d8cd3cea79721563663b3ca909f7e01f70a10b348af13a06974566487f22c40f`
- stage-2 queued (RC4+ variant keyed by trailer): `69789cb5f9503f341567dc85d890aa97eb4e6f037204608a45bf60ea58aec88f4b42317c79d8f7b3cc55c6a5e6ed431f631d18b4f41e9e030d98481ea927d5d00b5059b832538fdff370c6ad88f838086535b70b87c40b5e41865ea7b63c4156bd396b645b0a2abbe462ba63e2c90ce333101165df81a13834ff706a8e2ce8b5`

### Memory record: recovered plaintext (body) [synthetic, keystream law, 25/25]
- record byte 39 = `0x20` (space); bytes 40.. = module path ASCII `/data/local/tmp/sample.so`, NUL-padded to a 64-byte multiple.
- recovered body plaintext bytes 39..64 hex: `202f646174612f6c6f63616c2f746d702f73616d706c652e736f`
- header bytes 0..37 ciphertext (not decryptable offline; see reachability): `f10f4646075806355618e7f417f25918e416a3e944b2e69c73b454463202aceb7daded91d1f7`

Reproduce: `queued = stage2( stage1_ciphertext , trailer )` via `scripts/reporters2_rc4plus.crypt`; stage-1 body via `scripts/crypto_stage1_repro.py` and the per-byte state in `scripts/crypto_stage1_wide.json`.
