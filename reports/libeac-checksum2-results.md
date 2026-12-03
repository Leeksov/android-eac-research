# `JNI_OnLoad` code checksums, part 2: lane transform, fold, references, `ctx+0x168`, seed/K provenance

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This continues [the checksum algorithm note](libeac-checksum-algorithm.md) and closes its open items 1, 2, 3 and 5. It documents how the checks behave. It is not a method for getting around them.

Evidence levels used below:

* **[static]**: ELF bytes, disassembly, Hex-Rays text.
* **[machine-fit]**: a black-box fit of an obfuscated handler. The handler runs unmodified in Unicorn from a dumped synthetic machine state, with chosen inputs, and the fitted formula is checked on random inputs it was not fitted on.
* **[machine-e2e]**: whole-chain replay in Unicorn from `scripts/checksum_state_{1dea88,295090}.pkl.zlib`, compared with the pure-Python model.
* **[synthetic]**: the full `JNI_OnLoad` replay under the artificial JNI/libc model.
* **[python]**: the pure-Python model alone, with no emulator.

No z3 proofs were needed in this round. None of this is Android runtime evidence.

## 1. Closed form of both checks

```
g(y)        = y ^ ((y >> 32) >> (y >> 60))                       (mod 2^64)
mix(a,w,K)  = K * g(K * (a ^ w))                                  (the stripe update of 0x1DEA88 / 0x36BD8)
T(a,K)      = mix(a, 0, K) ^ a                                    (feed-forward of the input, like Davies-Meyer)

per pass:
  acc  = 4 seeds
  for each 32-byte stripe s of [0x35550, 0xB7FF0):  acc_i = mix(acc_i, s[8i..8i+8), Kh)     (protected loop)
  n_i  = T(acc_i, Kt_i)                                                                     (lane transform)
  for each 32-byte stripe s of [0xC8000, 0x304000): n_i = mix(n_i, s[8i..], Kh)             (native helper)
  U = T(n_0, Kt_0) ^ T(n_1, Kt_1)        V = T(n_2, Kt_2) ^ T(n_3, Kt_3)                    (fold)
  natural  <=>  U ^ V == mix(R, 0, Kr)  AND  (ctx[0x168] & 1) == 1                          (dispatch)
```

| | pass 1 (`0x1DEA88` → `0x15E750`) | pass 2 (`0x295090` → `0x1F9094`) |
|---|---|---|
| seeds (lanes 0..3) | `.rodata 0x12670, 0x12678, 0x127C0, 0x127C8` | `.rodata 0x127D0, 0x127D8, 0x12650, 0x12658` |
| `Kh` (hash) | `0xC7A70E11B1D5A9F7` (`ctx+0x2B0`) | `0x0B670DE75B11D669` (`ctx+0x80`) |
| `Kt_0..3` | `0x6BE067FFEDE22C5F`, `0xE92FCB9F091DAA65`, `0xA04A269122424079`, `0xBCB3117B2C415DA1` (`ctx+0x80, 0x250, 0x248, 0x1F0`) | `0x0F3B5AD1A158B369`, `0x42E525C58FEF6C69`, `0x9BFA743A22BC35CF`, `0x05EF864524F2C4A9` (`ctx+0x1F0, 0x2B0, 0x250, 0x248`) |
| `R` | qword `.rodata 0x12978` = `0xF9F0A4D98ECD4777` | qword `.rodata 0x129D8` = `0x01E3FE5AA4C1681F` |
| `Kr` | `0x9B83C5576CF55287` (12-bit limb immediates) | `0x79298C6F09973729` (13-bit limb immediates) |
| `U`/`V` in context at the dispatch | `U = 0xEB8339E556F5883D·ctx[0x2C0]`, `V = 0xDB3B4DE2FAB16E6F·ctx[0x2D0]` | `ctx[0x2C0] = 0xAB56E64E7751821F·U`, `ctx[0x2D0] = 0xCE13E3D426A26B7D·V` |
| natural `U`, `V` | `0x7E6E7015A68EF660`, `0xDE2FA0F106A75A12` | `0x6D056AD1A8980E85`, `0x2882ADB6BC0078C2` |
| `U^V = mix(R,0,Kr)` | `0xA041D0E4A029AC72` | `0x4587C76714987647` |

Lane `i` is the qword at stripe offset `8i`. That gives slots `0x2D0`, `0x2C0`, `0x148` and `0xE0` in the loop, and words 0..3 of the native state buffer at `ctx+0x360` (pass 1) or `ctx+0x380` (pass 2). The same `Kt_i` is used for lane `i` both before and after the native segment hash.

The pure-Python implementation is [`scripts/checksum2_model.py`](../scripts/checksum2_model.py). It takes 0.3 s and uses no emulator. For the natural image it reproduces every intermediate value listed in [the JSON](libeac-checksum2-results.json): the loop accumulators, the native `state_in`/`state_out` recorded in `checksum_capture_natural.json`, `U`, `V`, the reference value, and the natural outcome of both passes **[python]**, matching **[machine-e2e]**.

## 2. How each piece was established

### 2.1 Lane transform `T` (item 1)

The first visit to `0x266344` is the handler state `0xA18A6D67A5718ABD` with `ctx[0x120] = 0`. It decodes each exit-encoded lane (`MUL` `0x266374/0x266398/0x2663C4/0x268A10`) and writes `T(acc_i, Kt_i)` to `ctx+0x360+8i`.

* **Shape [machine-fit].** Value tracing showed that the 64-bit product `y = Kt_2·a` appears assembled at `0x266BF4`, and that `y>>33` and `y>>59` follow it. In the `y` domain, for `y < 2^32`, the output fits `Kt·y ^ Kt⁻¹·y` exactly, found by bit-lifting. That identifies the feed-forward term `^ a`.
* **Per-lane `K` [machine-fit].** For each lane, a bit-lifting solve on `T(2^j) ^ 2^j`, `j = 0..63`, returns a unique `K`. Each `K` equals a context slot. The fit holds on 10/10 random inputs during the fit, and on 12/12 in `checksum2_validate.py`.
* **Pass 2 [machine-fit].** Visit 1 of `0x1F9094` (state `0xD41083EFDA4E26FB`, `ctx[0x120] = 0`) applies the same `T` with the pass-2 `Kt`, writing to `ctx+0x380`. 12/12.
* **[static].** Hex-Rays for `0x266344` loads `v0[16]` (`ctx+0x80` = `Kt_0`) and splits it into 13-bit limbs against the decoded lane `0x2D0` (`0x7B466F93760D4A83·ctx[0x2D0]`).

This also explains the earlier failed search. `T` is a `mix` with feed-forward, and it uses a different `K` per lane, none of which is `K1`, `K2` or `0x9B83…`.

### 2.2 Fold into `A`/`B` (item 1)

* **Pass 1 [machine-fit].** The fit runs from the `0x124120` entry, with the four native output words placed in `ctx+0x360..0x378`, through `0x266344` visit 3 to `0x15E750`. It gives `A = 0xEB83…·ctx[0x2C0] = T(n0,Kt0) ^ T(n1,Kt1)` and `B = 0xDB3B…·ctx[0x2D0] = T(n2,Kt2) ^ T(n3,Kt3)`. It holds on 12/12 random native outputs. `A` depends only on words 0 and 1 and is XOR-separable, and `B` depends only on words 2 and 3. The `ctx+0x2C0/0x148/0xE0/0x40` copies that `0x124120` sees are not inputs.
* **Pass 2 [machine-fit].** The four native output words are overwritten at the native return `0xD0CC8` (`scripts/checksum2_pass2_probe.py: native_out_to_AB2`). The visit-2 fold of `0x1F9094` (state `0xD410…`, `ctx[0x120]` encoded) gives raw `ctx[0x2C0] = 0xAB56E64E7751821F·(T(n0,Kt0) ^ T(n1,Kt1))` and raw `ctx[0x2D0] = 0xCE13E3D426A26B7D·(T(n2,Kt2) ^ T(n3,Kt3))`. It holds on 6/6 random native outputs.
* **Trace.** In the value trace, `T(w0)` and `T(w1)` appear as 64-bit values at `0x1FFA7C`/`0x1FFB4C`, `U = T(w0)^T(w1)` at `0x200210`, and the multiplication by the immediate `0xAB56E64E7751821F` (`MOVZ/MOVK` `0x200238..0x200258`) at `0x200264`.
* **Why the earlier separability test failed.** The earlier note decoded these slots with `0x4843…/0x7583…`, so its "`A2`" is `0xD03B33B1BF49B6D7·U`. That is why the outcome did not look like a function of `A2 ^ B2`.

### 2.3 Reference transforms (item 3)

* **Pass 1 [machine].** This is the earlier result: `Y = X − F(R)` with `F = mix(·, 0, 0x9B83C5576CF55287)`.
  * **[static]** The 12-bit limbs `0x287`, `0xF55`, `0x76C` and `0xC55` are `MOV` immediates at `0x15EA44`, `0x15EB64`, `0x15EAC0` and `0x15EB10`.
* **Pass 2 [machine-fit].** In the dispatch visit (state `0x5A201EE0B4DEB02B`), the trace value at `0x1FD5C0` is `Y = (U ^ V) − h(R)`, constant across `X`. `h(0) = 0`. Bit-lifting on `h(2^j)` gives `h = mix(·, 0, 0x79298C6F09973729)`, which holds on 8/8 random `R`.
  * **[static]** The 13-bit limbs of `0x79298C6F09973729` (`0x1BC2`, `0x792`, `0x1318`, `0xCB9`, `0x1729`) are `MOV` immediates at `0x1FC600..0x1FC678`. Hex-Rays `0x1F9094` (around line 4180) multiplies them by the limbs of `R`.
* **Decision [machine-fit].** In both passes the outcome depends on `X = U ^ V` only: four random `(U^d, V^d)` pairs all keep the natural target. The test `natural ⇔ U^V == mix(R,0,Kr) ∧ ctx[0x168] odd` holds on 12/12 random `(R, U, V, ctx[0x168])` per pass, with `R` patched in `.rodata`.
  * Pass 1 natural: `X0 = 0xD5364`, mismatch `0xC8C74`.
  * Pass 2 natural: `X0 = 0xD866C` / next state `0xFF12AC31D448A247`, mismatch `0xCB2CC` / `0xB4A60`.

### 2.4 Role of `ctx+0x168` (item 2)

* **What the dispatches test [machine-fit].** Both dispatches test only bit 0 of the raw `ctx[0x168]`. Plain values `0`, `2` and `0x1000000` give a mismatch; `1`, `3`, `0x101`, `0xFFFFFF`, `0x1000001`, `2^63|1` and `2^64−1` give the natural target, for raw and `E`-encoded values alike. The encoding constant `E = 0x867D9C35BF59AA71` is odd, so the encoding keeps parity.
* **How it is produced [machine-fit], pass 1.** Visit 3 of `0x266344` writes `ctx[0x168] = E·((old | 0xB02F7DF50031A29D·ctx[0x120]) & 0xFFFFFF)` (store at `0x270014`). The table of `old ∈ {0,1,2,0x1234}` × `ctx[0x120] ∈ {0,1,2,3,enc(1)}` fits exactly. The only inputs are `ctx[0x120]` and the old `ctx[0x168]`.
  * **[static]** Hex-Rays line ~8851: `v2506 = (0x43934D5E796478D1·old − 0x71F1448BFCAEE031·v2503)·sel …`, an arithmetic select.
* **What sets `ctx[0x120]`.** It is written 1 by the native-call visit (`0x266344` visit 2, store at `0x26FF6C`) and encoded to `0x03C6319A45B1F3B5` by `0x124120` (`0x124BD4`).
  * **[machine-fit]** Its value is `1` exactly when `0xC8000 ≤ ctx[0x2B8] < 0x304000`. That was measured for 24 values, including the boundaries `0xC7FFF`→0, `0xC8000`→1, `0x303FFF`→1 and `0x304000`→0. Every other context slot except the state, the image delta `ctx+0x8` and `ctx+0x1E0` leaves it unchanged.
  * **[static]** Hex-Rays `0x266344` loads `v2965[87]` (`ctx+0x2B8`) and compares it in 24-bit limbs (lines ~5436-5741).
  * **[static]** In the natural run `ctx[0x2B8]` is `0xCEE9C` (pass 1) and `0xCD514` (pass 2). Each is the return address right after the `BLR X16` of a gateway stub in the protected segment (`0xCEE98`, `0xCD510`: `LDUR X17,[SP,#0x78]; ADD SP,SP,#0x340; BLR X16`).
  * **[machine-e2e]** Setting `ctx[0x2B8] = 0` or `0x304000` at the native-call visit makes the dispatch take the mismatch route in both passes, even with an unmodified image. `0x100000` keeps it natural.
* **Interpretation.** `ctx+0x168` is an encoded 24-bit flag word. Its bit 0 records that the native segment-hash call was made through the bridge with a return address inside `[0xC8000, 0x304000)`, which is the very range that call hashes. A run that bypasses or relocates the native-call step fails the dispatch even when `U^V` matches.

## 3. Seeds and `K`: who loads them (item 4)

These were established with three measurements:

* the full **[synthetic]** replay with a read hook on `.rodata [0x12600, 0x12A00)` and a write hook for the known values (`scripts/checksum2_provenance.py`);
* single handler visits from captured frames, **[machine-fit]** (`scripts/checksum2_kprov.py`);
* disassembly, **[static]**.

**Pass 1 (`0x27DB90`, state `0x6F54B19B71FB1ACD`):**

* **Seed loads.** `LDR Q1,[X10,X18]` at `0x27DE1C` reads `0x12670`/`0x12678`, and `LDR Q0,[X13,X12]` at `0x27DE98` reads `0x127C0`/`0x127C8`.
  * The address is formed as register plus a 64-bit `MOVZ/MOVK` constant. For example `X10 = 0xEDC53CBF4C2D392D` and `X18 = 0x123AC340B3D3ED43`, whose sum mod 2^64 is `0x12670`. There is no `ADRP`, so IDA has no xref.
  * The base register depends on `ctx+0x8`: randomising it makes the visit fault.
* **Where the seeds go.** They are stored to the native buffer `ctx+0x360..0x378` (`0x27DEC8`, `0x27DED4`) and to `ctx+0x110/0x118/0x238/0x240` (`0x27F6C0..0x27F728`).
* **Rodata patch test.** Patching each seed qword changes exactly its two copies. Patching `0x12980` (also read at `0x27DEEC`) changes none of the seed or `K` slots.
* **`K` stores.** `Kt_0` → `ctx+0x80` (`0x27F6A4`), `Kt_3` → `+0x1F0` (`0x27F778`), `Kt_2` → `+0x248` (`0x27F7D8`), `Kt_1` → `+0x250` (`0x27F864`), `Kh` → `+0x2B0` (`0x27F8D0`).
  * None of these `K` values occurs as a qword or `MOVK` chunk in the image. They are materialised arithmetically inside `0x27DB90`.
  * Randomising every frame qword in turn leaves them unchanged, apart from slots that make the visit fault (`0x8, 0xE8, 0x248, 0x2C0, 0x2C8, 0x2D0, 0x310`). So they are code constants that do not depend on the context.

**Pass 2 (`0x27771C`, state `0x92AE169001522577`):**

* **Seed loads.** `0x278800` reads `0x127D0`/`0x127D8` and `0x278810` reads `0x12650`/`0x12658` **[synthetic]**.
* **Where the seeds go.** The seeds are stored to the native buffer `ctx+0x380..` (`0x27883C`, `0x27884C`). Each patched qword changes exactly `ctx+0x110/0x380`, `0x118/0x388`, `0x238/0x390` and `0x240/0x398` respectively **[machine-fit]**.
* **`K` values [synthetic].** In the synthetic run, the first context stores of the pass-2 `K` values are at `0x2778D8..0x2779A0` (into a frame at `0x7102598..`) and at `0x27C734..0x27C928`.
* **`K` values [machine-fit].** `Kh` (`ctx+0x80`) and the four `Kt` (`0x1F0, 0x2B0, 0x250, 0x248`) are written in the same visit and do not depend on the frame.
* **Other `.rodata` reads.** `0x129E0` (read at `0x278858`) and `0x129E8`/`0x129F0` (read at `0x2779CC`) do not affect any seed or `K` slot.

The slot roles rotate between the passes: `ctx+0x80` holds `Kt_0` in pass 1 and `Kh` in pass 2.

**The reference multipliers `Kr`** also appear in the context. In the **[synthetic]** run:

* `0x9B83C5576CF55287` is written to `ctx+0x200` at `0x27013C` (in `0x266344`) and by the bridge at `0xC8244`.
* `0x79298C6F09973729` is written to `pass-2 ctx+0x200` at `0x27C7AC` and `0xC8244`.

Neither dispatch reads that slot for its decision. Setting `ctx[0x200]` to 0 or to a random value leaves both natural targets unchanged **[machine-fit]**. Each dispatch rebuilds `Kr` from immediate limbs, as described in §2.3.

## 4. End-to-end validation (Python vs machine)

`scripts/checksum2_validate.py` → `scripts/checksum2_validate_result.json`, collected in [`libeac-checksum2-results.json`](libeac-checksum2-results.json):

| Check | Result |
|---|---|
| `T` pass 1 / pass 2, random lanes **[machine-fit]** | 12/12, 12/12 |
| fold pass 1 / pass 2 **[machine-fit]** | 12/12, 6/6 |
| pass-2 `h(R) = mix(R,0,Kr)` **[machine-fit]** | 8/8 |
| decision rule with `ctx[0x168]`, pass 1 / pass 2 **[machine-fit]** | 12/12, 12/12 |
| natural native `state_in`/`state_out`, `U`, `V`, `X = ref`, `Kt` = context slots, both passes **[python] vs [machine-e2e]** | all equal |
| one-byte image probes: Python verdict vs whole-chain Unicorn replay **[machine-e2e]** | **24/24 agree** |

The probe set covers:

* the 13 earlier probes, including the unread tail `0xB7FF0`/`0xB7FF8`, both references, `.rodata 0x32000`, and the start and end of each range;
* 11 new ones: 3 random addresses in `[0x35550, 0xB7FF0)`, 3 random in `[0xC8000, 0x304000)`, `0xB7FDF` (mismatch), `0xB7FFF` (natural), `0xC7FFF` (natural), and random addresses in `.rodata`/`.data` (natural).

## Files

* `scripts/checksum2_model.py`: the pure-Python model of both checks.
* `scripts/checksum2_validate.py` → `scripts/checksum2_validate_result.json`: fits, natural comparison and probes.
* `scripts/checksum2_states.py` → `scripts/checksum2_states_{pass1,pass2}.pkl.zlib`: full machine states at every visit of `0x266344/0x36BD8/0x124120/0x15E750` and `0x1F9094/0x27771C/0x36C9C`.
* `scripts/checksum2_lib.py`, `checksum2_T_probe.py`, `checksum2_fold_probe.py`, `checksum2_pass2_probe.py`: probe harnesses.
* `scripts/checksum2_solve_mix.py`: bit-lifting solver for `K2·g(K1·a)`.
* `scripts/checksum2_valtrace.py`, `checksum2_lift.py`, `checksum2_multrace.py`: value and multiply tracing.
* `scripts/checksum2_provenance.py` → `scripts/checksum2_provenance.json` **[synthetic]**; `scripts/checksum2_kprov.py` → `scripts/checksum2_kprov_result.json` **[machine-fit]**.
* `scripts/checksum2_report.py` → `reports/libeac-checksum2-results.json`.

## Open

1. **No static derivation of `T`, the fold or the `ctx[0x120]` range check.** These are black-box fits verified on random inputs. The handlers are MBA and limb obfuscated, so there is no z3 equivalence proof over the Hex-Rays or microcode expressions. The bounds `0xC8000`/`0x304000` were measured, not read as constants. They may be computed from the image delta `ctx+0x8`.
2. **How `0x27DB90`/`0x27771C` materialise the `K` values** was not reduced to an expression. They are shown to be context-independent constants only.
3. **The role of the other flag bits in `ctx+0x168`.** It is a 24-bit OR accumulator, and only bit 0 was observed set or tested here.
4. **Runtime equivalence on Android** is unchanged from the earlier note. The image must match the file over both ranges, and the gateway return address must lie in the protected segment. This was not checked on a device.
