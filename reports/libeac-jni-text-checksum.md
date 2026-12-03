# `JNI_OnLoad`: the `0x1DEA88` loop is a counted pass over the first RX segment

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This report revises [the computed-state cycle note](libeac-jni-control-cycle.md). The "cycle" at `0x1DEA88` is a **counted loop that terminates naturally**, and its result selects the next protected handler.

> **Integration notes (2026-12-03).**
> * The loop belongs to the protected function `sub_36134`, and `0x295090` to `sub_36548`; `JNI_OnLoad` calls both ([function map](libeac-vm-architecture.md)).
> * The algorithm, the reference constants and coverage of the protected segment are in [the checksum algorithm report](libeac-checksum-algorithm.md).
> * Section 6 is superseded by [the fixed model](libeac-model-jni-onload.md).

Evidence levels below:
**[static]** IDA/ELF bytes; **[z3]** local bit-vector proof over the Hex-Rays chain; **[machine]** unmodified handler bytes executed in Unicorn from a captured frame; **[synthetic]** full `JNI_OnLoad` replay under the artificial JNI/libc/clock model. None of this is Android runtime evidence.

## 1. Selector `v682` as a function of `ctx[0]`

With the input state `ctx+0x310 = 0x803648207FD9ECED` fixed, every operand of `v682 = v680 & v677` (`0x1E0728`) derives from `v3 = ctx[0]` **[static]**:

* `v750 = 0x89BFE1D53611BDA1 · ctx[0]` (`0x1DEC84`). `M` is odd, so `v750` is a bijective encoding of `ctx[0]`.
* `v779 = (u32)state ^ 1` contributes only bit 0, which is `0` for this odd state.
* `v673 = v754 | v667<<24 | v671<<48` (`0x1E0658`) rebuilds `v750 − 32` from 24/24/16-bit limbs. `v677` is the sign/borrow ladder of that subtraction.
* `v674` (`0x1E0664`) is a conjunction of three 64-bit hash equalities on `v750`.

Proven with `v674` treated as a free Boolean (all `unsat` for the negation) **[z3]**:

| Claim | Result |
| --- | --- |
| `v680 == !v674` | proven |
| `v677 == !(0x20 ≤ v750 ≤ 0x3F)` when `!v674` | proven |
| `v682 == !v674 ∧ !(0x20 ≤ v750 ≤ 0x3F)` | proven |
| `v673 == v750 − 32` | proven |
| `M · (−K · v673) == v750 − 32`, `K = 0x3ABF5A932E6999F` | proven (`K·M ≡ −1 mod 2⁶⁴`) |

**Correction:** `v674` is *not* an always-false opaque predicate. All three equalities hold at `v750 = 0x3F` (concrete check). That value is inside the exit window, so it does not change `v682` there. A bit-blasted search for another solution (`v674 ∧ v750 ≠ 0x3F`) returned `unknown` after 600 s; see [`libeac-jni-1dea88-v674-uniqueness.json`](libeac-jni-1dea88-v674-uniqueness.json).

Machine cross-check **[machine]**: the handler bytes `0x1DEA88..0x1E072C` were run from synthetic frame 0, varying only `ctx[0]`, over 2,771 values of `v750` (boundaries ±70 around 0, `0x20`, `0x40`, `2⁶³`, `0x82AB0`, `2²⁴`, `2⁴⁸`, `2⁶⁴−1`, plus 2,000 random). There were zero mismatches against the full Hex-Rays model and the closed form. `v682 = 0` occurred exactly on `0x20..0x3F`. Perturbing every other frame slot (four random values each) never changed `v680`, `v677` or `v682`.

## 2. Natural recurrence and termination

With `v692 = 0` and `v682 = 1`, the store at `0x1E0B78` gives `ctx[0]' = −K·v673`. So `v750' = v750 − 32` **[z3]**, which explains the earlier observed stride `ctx[0] += 32K = 0x757EB5265CD333E0`. In other words, `v750` counts down the bytes left to process.

The synthetic run enters the loop with `v750 = 0x82AB0`. This equals the size of the first RX `PT_LOAD` segment, `[0x35550, 0xB8000)` **[static]**. The loop continues exactly `⌊(0x82AB0 − 0x20)/32⌋ = 16724` times and exits on the 16,725th entry, at `v750 = 0x30`.

A free run of the unmodified code from frame 0 confirms this **[machine]**: 16,725 entries, then a jump to `0xD4D50` with state `0xA18A6D67A5718ABD`, which is the second proven pair. No unmapped memory was touched. The full synthetic replay agrees **[synthetic]**: loop entries at transitions 109..16833, natural exit at index 16833.

The earlier "891 repetitions" was therefore just the transition limit cutting the loop short, not a non-terminating cycle. For any starting `v750 ≥ 0x20` the loop ends; for `v750 < 0x20` it would wrap modulo 2⁶⁴.

## 3. What the loop reads

Per iteration, four 8-byte loads (`0x1DED78`, `0x1DF400`, `0x1DF9C0`, `0x1DFF68`) walk a pointer decoded from `ctx+0x1C0` (`0x8ED089C818728915 · ctx[56]`, first value `0x35550`) in steps of 32 **[machine]**. Over the whole loop they cover `[0x35550, 0xB7FF0)`: `.text`, `.plt` and the padding after it. The other changing slots `0xE0`, `0x148`, `0x2C0` and `0x2D0` are accumulators. The protected handler segment `[0xC8000, 0x304000)` is not read by this loop. However, the following `0x266344` calls the native twin `0x36BD8` over `[0xC8000, 0x304000)` with the same constant, so the protected segment is also checksummed ([algorithm](libeac-checksum-algorithm.md)).

Handler `0x295090`, reached later on the natural path, is a second pass of the same shape. It has the same six changing slots and reads `[0x35550, 0xB7FF0)` in 16,725 iterations, but uses a different counter encoding. It leaves to `0xD18B4` with state `0xD41083EFDA4E26FB` **[machine]**.

## 4. The result drives the `0x15E750` dispatch

After the loop, both the forced run ([earlier counterfactual](libeac-jni-forced-v682-zero-synthetic-traces.json)) and the natural run take the same protected exits: `0x266344` ×2, `0x124120`, `0x266344` → `0xCCA24`. `0xCCA24` is `B 0x15E750`, the continuation after handler `0x15DF00`'s first terminal. Block `0x15E750..0x16059C` ends in `BR X0`, and its bridge store `0x160578 str x8,[x29,#0x310]` is already catalogued in the bridge index.

Isolated replay of that block from each run's recorded entry frame reproduces both recorded exit frames byte-for-byte **[machine]**:

| Run | `X0` target | Written state | Next |
| --- | --- | --- | --- |
| natural | `0xD5364` | `0xBAF855C505C8E947` | handler `0x27DB90` |
| forced | `0xC8C74` | `0xB4A60` (local memset hook), saved `X0=0x7102EE0` | memset call → `0x3D760` → gateway `0xD16A0` → `SVC` 94 (`exit_group`), arg `0xEAC` |

Eleven entry slots differ. Putting the forced value of **either** `ctx+0x2C0` **or** `ctx+0x2D0` into the natural frame switches the dispatch to `0xC8C74`. Putting the natural **pair** (`0x2C0`, `0x2D0`) into the forced frame switches it back to `0xD5364`. Both slots are written on every loop iteration (`v709[88]`, `v709[90]` at `0x1E0BC4`, `0x1E0BFC`).

## 5. One-byte image probes

These are unpatched handler code with one byte of the mapped image replaced by its original value XOR `0x01`. The first version of the script took the original from file offset = vaddr, which is wrong for this segment. All the bytes still changed, and a rerun with the corrected script gives the same results (`scripts/trace_jni_text_checksum_probe.py`) **[synthetic]**:

| Changed byte | Location | Dispatch / end |
| --- | --- | --- |
| none | — | `0xBAF855C505C8E947` → `0x27DB90` |
| `0xB6000` | zero padding inside the RX segment, never executed | `0xB4A60` → … → `SVC` 94, arg `0xEAC` |
| `0x80000` | inside `.text` | `0xB4A60` → … → `SVC` 94, arg `0xEAC` |
| `0xB7FF8` | last 16 bytes of the segment, not read by the loop | unchanged |
| `0x32000` | outside every `PT_LOAD` | unchanged |

In this model, the `0x1DEA88` loop therefore behaves as a checksum of the first RX segment. A mismatch, from a changed byte or from a truncated pass as in the forced experiment, leads to the `exit_group(0xEAC)` route. The `exit_group` seen in the forced experiment is explained by the truncated checksum, not by `0x266344` itself.

Not established here:
* the expected value and the algorithm (later resolved in [the algorithm report](libeac-checksum-algorithm.md): a 4-lane multiplicative mix with `K = 0xC7A70E11B1D5A9F7`, reference `.rodata 0x12978`);
* whether the Android loader's in-memory bytes for this range equal the file bytes (no relocation targets `.text`/`.plt`, but this was not checked on a device);
* the consequence of the second pass `0x295090` (later: dispatch `0x1F9094` against `.rodata 0x129D8`; on mismatch the same start of the memset route);
* what Android or the server does.

## 6. Natural path after the checksums

The unpatched replay with a 40,000-transition limit ([trace](libeac-jni-natural-1dea88-exit-synthetic-traces.json)) runs the following, then stops with an unhandled CPU exception at PC `0`, a gap in the synthetic model rather than a program result:

1. the loop `0x1DEA88`, 16,725 entries;
2. `0x266344`, `0x124120`, `0x15E750`, `0x27DB90`, `0x2F9554`, `0x1CD708`, `0x27771C`;
3. the second pass `0x295090`, 16,726 entries, exiting at transition 33,567;
4. about 63 further handlers, including an 11-iteration `0x20D8A8` self-loop and several exits whose next state is a PLT address (`0xB4A60`, `0xB4A70`);
5. the stop at PC `0` after 33,631 transitions.

No `exit_group` occurred.

**Correction:** my original explanation of the PC-`0` stop was wrong. I read the disassembly at file offset instead of vaddr (in segment 2 the offset is vaddr − `0x4000`), so `0x52828` is not a landing pad. The actual cause is that the model did not apply the 2,130 `R_AARCH64_RELATIVE` relocations. A virtual call on `cHardwareIdReporter` (vtable `0xB93E0`) went through a zero slot.

With relocations and generic import stubs ([the fixed model](libeac-model-jni-onload.md)), synthetic `JNI_OnLoad` returns `0x10006` after 33,757 transitions.

## Reproduction

* `scripts/analyze_1dea88_selector.py` → [`libeac-jni-1dea88-selector-formalization.json`](libeac-jni-1dea88-selector-formalization.json): six-slot reproduction, Z3 identities, machine oracle, free run.
* `scripts/check_1dea88_v674_unique.py` → [`libeac-jni-1dea88-v674-uniqueness.json`](libeac-jni-1dea88-v674-uniqueness.json).
* `scripts/trace_jni_natural_1dea88_exit.py 40000` → [`libeac-jni-natural-1dea88-exit-synthetic-traces.json`](libeac-jni-natural-1dea88-exit-synthetic-traces.json).
* `scripts/trace_jni_text_checksum_probe.py <label> <addr|none>`, then `scripts/analyze_jni_text_checksum.py` → [`libeac-jni-text-checksum.json`](libeac-jni-text-checksum.json).
* `scripts/diverge_after_1dea88.py`: basic-block diff of the forced and natural runs after `0xCCA24`. It uses the new optional `block_log_window` argument of `devirt_probe.run`.
