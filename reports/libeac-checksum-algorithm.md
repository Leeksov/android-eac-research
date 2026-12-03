# `JNI_OnLoad` code checksums: algorithm, coverage and reference comparison

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This report extends [the RX checksum note](libeac-jni-text-checksum.md). It documents how the checks behave. It is not a method for getting around them.

Evidence levels:
**[static]** ELF bytes, disassembly, Hex-Rays text;
**[z3]** bit-vector proof over Hex-Rays expressions;
**[machine]** unmodified code run in Unicorn from a captured synthetic frame or a dumped synthetic machine state;
**[synthetic]** full `JNI_OnLoad` replay under the artificial JNI/libc model.
None of this is Android runtime evidence.

## 1. Per-stripe update (`0x1DEA88`, first pass)

There are four independent 64-bit lanes. Each iteration reads one 32-byte stripe at `p` and updates every lane with the same mixing function:

```
mix(acc, w, K) = K * (y ^ ((y >> 32) >> (y >> 60))),   y = K * (acc ^ w)      (all mod 2^64)
```

`K = ctx[0x2B0] = 0xC7A70E11B1D5A9F7`. The loop only reads this slot (Hex-Rays `v53 = v4[86]`).

| Lane slot | Word | Seed (plain) | Loop encoding `slot = C·acc` | Exit encoding |
|---|---|---|---|---|
| `0x2D0` | `[p+0]` | `0x69D05A721035876C` | `0x7B2CDE1998B0BDD5` | `0xDD528E0450B0D42B` |
| `0x2C0` | `[p+8]` | `0x4722772A6BF19AC9` | `0x47687F04E5D4F333` | `0x134733C721EADDFB` |
| `0x148` | `[p+16]` | `0xBD2EB90707E57EEF` | `−0x158C63CB13586D5` | `0x5B5B30F19F8EF019` |
| `0x0E0` | `[p+24]` | `0xCE36B956164E2A2B` | `0x2BC17536C038AC89` | `0x0A283CB5EB41E9BD` |

* **Encodings [z3].** The store lines `0x1E0BAC..0x1E0BFC` reduce to `slot = C·value` under `v689 = 1` and `v692 = v761 = 0`. The constant is the loop encoding when `v682 = 1` and the exit encoding when `v682 = 0`. All 8 cases return `unsat` for the negation. Every constant is odd, so each encoding is a bijection.
* **Decode on the read side [static].** For example, `0x1DED54` computes `v35 = 0x53B40637B0EA937D·ctx[0x2D0]`, and `0x53B4…·0x7B2C… ≡ 1`.
* **Seeds [static]/[machine].** The plain seeds are also present in `ctx+0x110/0x118/0x238/0x240` and as raw bytes in `.rodata` at `0x12670` and `0x127C0`. The instruction that loads them was not identified.
* **Lane update [machine].** In each lane, the limb arithmetic of Hex-Rays lines `0x1DED78..0x1DF3F0` computes `acc ^ w` (`v46`), a 12-bit-limb multiply by `ctx[0x2B0]`, a data-dependent shift `>> (32 + top nibble)`, an XOR and a second multiply.
* **Validation [machine].**
  * One iteration with random `K`, random accumulators and random loaded words (forced into the load registers) gave 0 mismatches in 200 trials.
  * A pure-Python free run matches Unicorn after 1, 100, 1 000 and 16 724 entries, and the exit-encoded slots at `0xD4D50` match too.
  * It also matches synthetic frames 1..31 **[synthetic]**.
* **Native twin [static].** The unprotected function `0x36BD8(state*, data, len)` uses the same lane order and contains the same mix with `K` hard-coded (`MOVZ/MOVK` at `0x36BE0..0x36BF4`). The protected loop is an obfuscated inline copy of it.

Counter and pointer: `v750 = 0x89BFE1D53611BDA1·ctx[0]` (bytes remaining, from `0x82AB0`) and `p = 0x8ED089C818728915·ctx[0x1C0]` (from `0x35550`), as in the earlier note.

## 2. Exit iteration and tail

The exit entry, at `v750 = 0x30`, still processes the stripe `[0xB7FD0, 0xB7FF0)` and then writes the exit encodings. 16 725 stripes therefore cover `[0x35550, 0xB7FF0)`.

The last 16 bytes `[0xB7FF0, 0xB8000)` are **never read**. Neither the loop nor `0x266344`/`0x124120`/`0x15E750` touches them: there was no image read in that range during the full chain replay **[machine]**. So there is no tail or length finalisation. The second `0x266344` entry merely records `ctx[0] = 0x10` and `ctx[0x1C0] = 0xB7FD0`.

## 3. What happens between the loop and the dispatch **[machine]**/**[synthetic]**

1. **`0x266344`, entry 1.** It reads `.rodata 0x12990` and `0xBE388`. It transforms each exit-encoded lane with a lane-wise bijection-like map `T` and writes the result to a 4-qword buffer at `ctx+0x360`, which is `0x7102EB0` in the model.
   * A byte change at `0x80000` (lane `0x148`) changes only buffer word 2.
   * `T(0) = 0`, `T(1) = 0xC4961B911ADD3371`, `T(2) = 0x5571540CC449B322`.
   * `T` is not linear. It is not `mix(0, ·, K)` for `K` ∈ {K1, K2, `0x9B83…`}, and no `K` of that form was found by search. **Closed form open.**
2. **`0x266344`, entry 2.** It calls the native `0x36BD8(buf, 0xC8000, 0x23C000)`. This continues the same four lanes with K1 over **`[0xC8000, 0x304000)`**: the protected handler segment, `0x23C000` bytes, a whole number of stripes, so no tail.
   * State in: `9F824AB832C0325A 5B2288F2E099D300 67CFA31A0517414C 8BC0DC72F39DD1A9`.
   * State out: `163BEB28A63FD153 AB596A0BFE5E09D4 9A48F017B308E494 49A7E37A14F2B1AD`.
3. **`0x124120`.** Its entry frame holds the native output lanes 0..2 in `ctx+0x2C0/0x148/0xE0`.
4. **`0x266344`, entry 3.** It produces `ctx+0x2C0/0x2D0`, which are read by `0x15E750`. A change at `0x100000` (native lane 0) changes only `A`. A change at `0x80000` (lane 2) changes only `B`. The exact fold of the four lanes into `A`/`B` was not derived.

**Correction to the earlier note:** the earlier note said the protected segment was not in the checked range. It is not in the protected loop's range, but it **is** hashed by the native helper in the same chain. A one-byte change at `0x100000` switches the dispatch to the mismatch target (§5).

## 4. The comparison in `0x15E750..0x16059C`

The block is branch-free (1 940 instructions ending in `BR X0`) **[static]**.

```
A = 0xEB8339E556F5883D · ctx[0x2C0]          (MUL 0x15E7B8)                         [static]
B = 0xDB3B4DE2FAB16E6F · ctx[0x2D0]          (MUL 0x15E788)                         [static]
X = A ^ B                                     (25/25/14-bit limb XOR)                [machine]
R = qword at .rodata 0x12978 = 0xF9F0A4D98ECD4777  (LDR 0x15EAD8; the block's only image read)
Y = X − F(R),  F(R) = K·(y ^ (y>>32>>(y>>60))), y = K·R,  K = 0x9B83C5576CF55287 (immediate limbs)
Y feeds three 64-bit hash equalities from 0x15F084 (x11 there is Y)
```

Machine-replay checks of this block ([JSON](libeac-checksum-dispatch.json)):

| Check | Result |
|---|---|
| Natural run: `A = 0x7E6E7015A68EF660`, `B = 0xDE2FA0F106A75A12`, `X = 0xA041D0E4A029AC72` | `X = F(R)`, `Y = 0`, target `0xD5364` |
| Same `X` with different `A`, `B` (8 random) | target unchanged |
| `Y` at `0x15F084` equals `X − F(R)` for random `X` and random or real `R` | 24/24 |
| natural ⇔ `X = F(R)` | 24/24 |
| `R` patched to a random value and `X` set to `F(R)` | natural target |

**So the reference is a constant in `.rodata`** (`0x12978`, just after the mangled `…anticheat6client4cEAC` string), passed through `F` with an immediate multiplier. It is not computed from another region and not taken from the second pass.

`ctx+0x168` (`0x867D9C35BF59AA71`) also influences the target without changing `Y`. One of three tested values still gave the natural target. Its role is open. It is the same in the natural and forced runs.

## 5. Second pass `0x295090` and its consumer

**Loop [static]+[machine].** The second pass is the same 4-lane `mix` over `[0x35550, 0xB7FF0)`, 16 725 entries, with the last 16 bytes unread.

* `K2 = ctx[0x80] = 0x0B670DE75B11D669`. This equals the constant of the native twin `0x36C9C` **[static]**.
* Seeds `ctx+0x110/0x118/0x238/0x240`: `0xD9B58CAED613B5B2`, `0x26DD358A8A9B465A` (`.rodata 0x127D0`), `0xED4F9AA2563F3EDF`, `0x2D031AC51F452C73`.
* Counter: `remaining = inv(0x1E103BC385F2D651)·ctx[0]`, stored as `0x1E103BC385F2D651·(v−32)` in the loop and `0xD040C369D19452E9·(v−32)` at exit (Hex-Rays `0x2961A8/0x2961E4/0x296DA0`).
* Pointer: `0xE6F54697702A8B8D·ctx[0x1C0]` (`0x295468`).
* Loop encodings: `0x2D0` `0x11C4F8D99CE17523`, `0x2C0` `0x683492A338A875C3`, `0x148` `0x8BBAF2C60832D009`, `0xE0` `0xACDA6B69AE0DF3FF`.
* Exit encodings: `0xCB57F1D4A76CCCCF` (= `−0x34A80E2B58933331`, Hex-Rays), `0x53FFB47634604DF9` (Hex-Rays `0x296948`), `0xD36FEA674631ED61`, `0x58D8F54C34B0EC07`.
* The pure-Python model matches the Unicorn free run at 1/100/1 000 entries and at the exit **[machine]**.

**What follows [machine]/[synthetic]:**

* `0x1F9094` → `0x27771C` → native `0x36C9C(ctx+0x380, 0xC8000, 0x23C000)`. This hashes the protected segment again, with K2.
* Then `0x1F9094` at state `0x5A201EE0B4DEB02B` is a dispatch of the same kind:
  * It reads `A2 = 0x4843B543C9D8E449·ctx[0x2C0]` and `B2 = 0x7583DDDEA448BA2F·ctx[0x2D0]` **[static]**.
  * Its only image read is `.rodata 0x129D8` (`0x01E3FE5AA4C1681F`).
  * Natural: `X0 = 0xD866C` (state `0xFF12AC31D448A247`), next handler `0x2F9554`.
  * Changing `ctx[0x2C0]`, `ctx[0x2D0]`, `ctx[0x168]` or the `.rodata` reference + 1 gives `X0 = 0xCB2CC` with next state `0xB4A60`, the PLT `memset` that begins the `exit_group(0xEAC)` route of the first check.
  * Unlike the first check, the outcome is **not** a function of `A2 ^ B2`, `A2 + B2` or `A2 − B2`. The fold and the reference transform are open.

## 6. One-byte image probes through both checks **[machine]**

These are standalone replays from the dumped synthetic states at the first `0x1DEA88` entry and the first `0x295090` entry, with one image byte XOR `0x01`. "pass 1" is `X0` at `0x16059C` (`0xD5364` = natural, `0xC8C74` = memset/exit route). "pass 2" is the first of `0x2F9554` (natural) or `0xB4A60` (mismatch) reached after `0x295090`.

| Byte (vaddr) | Location | pass 1 | pass 2 |
|---|---|---|---|
| none | — | `0xD5364` natural | `0x2F9554` natural |
| `0x35550` | first byte of the first RX segment | mismatch | mismatch |
| `0x80000` | `.text` | mismatch | mismatch |
| `0xB7FCF` | last stripe | mismatch | mismatch |
| `0xB6000` | zero padding, never executed | mismatch | mismatch |
| `0xB7FF0`, `0xB7FF8` | the unread 16-byte tail | natural | natural |
| `0xC8000` | first byte of the protected segment | mismatch | mismatch |
| `0x100000` | protected segment | mismatch | mismatch |
| `0x303FFF` | last byte of the protected segment | mismatch | mismatch |
| `0x12978` | pass-1 reference (`.rodata`) | mismatch | natural |
| `0x129D8` | pass-2 reference (`.rodata`) | natural | mismatch |
| `0x32000` | `.rodata`, not covered | natural | natural |

Coverage of both checks, in this model, is therefore `[0x35550, 0xB7FF0)` ∪ `[0xC8000, 0x304000)`: both executable `PT_LOAD` segments except the final 16 bytes of the first one. Each check has its own `.rodata` reference.

Note on the earlier `scripts/trace_jni_text_checksum_probe.py`: it takes the original byte from the *file offset* equal to the vaddr. The first RX segment has `p_offset = 0x31550 ≠ p_vaddr = 0x35550`, so the value it writes is `file[vaddr]^1`, not `orig^1`. Its conclusions, which only need *a* changed byte, are unaffected, but its "XOR 0x01" description is inaccurate. `checksum_dispatch.py` reads the original byte through the `PT_LOAD` mapping.

## Reproduction

* `scripts/checksum_frames.py`: caches `synthetic_frames(0,200)`.
* `scripts/checksum_model.py` → [`libeac-checksum-1dea88-model.json`](libeac-checksum-1dea88-model.json): pure-Python model of pass 1 and validation against Unicorn.
* `scripts/checksum_lane_oracle.py` → [`libeac-checksum-1dea88-lane-oracle.json`](libeac-checksum-1dea88-lane-oracle.json): z3 store reductions and the random one-iteration oracle.
* `scripts/checksum_model2.py` → [`libeac-checksum-295090-model.json`](libeac-checksum-295090-model.json): pass 2.
* `scripts/checksum_capture.py`: synthetic natural run recording native helper calls and snapshots (about 3 min) → `scripts/checksum_capture_natural.json`.
* `scripts/checksum_dump_state.py`: dumps full synthetic machine states → `scripts/checksum_state_{1dea88,295090}.pkl.zlib`. `scripts/checksum_replay.py` replays from them.
* `scripts/checksum_dispatch.py` → [`libeac-checksum-dispatch.json`](libeac-checksum-dispatch.json): the reference comparison, the `0x1F9094` dispatch and the probes.
* Helpers: `scripts/checksum_lib.py`, `scripts/checksum_taint.py` (taint slice), `scripts/checksum_probe.py` (copy of `devirt_probe.py` with an `extra_hooks` parameter).

## Open

1. The closed form of the lane transform `T` in `0x266344` (loop lanes → native state), and the fold of the four native lanes into `A`/`B`.
2. The role of `ctx+0x168` in both dispatches.
3. The fold and reference transform in the `0x1F9094` dispatch.
4. Whether Android's in-memory bytes equal the file for `[0x35550, 0xB7FF0)` and `[0xC8000, 0x304000)`. The reference is a file constant, so any loader-applied change would show up as a mismatch.
5. Where the seeds and `K` are loaded into the context: the `.rodata` pool at `0x12670/0x127C0/0x127D0` has no direct `ADRP` reference.
