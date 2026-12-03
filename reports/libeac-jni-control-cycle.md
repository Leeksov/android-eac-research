# `JNI_OnLoad`: computed-state control cycle at handler `0x1DEA88`

> **Update (2026-12-03).** The selector and the "cycle" are resolved in [the RX-segment checksum report](libeac-jni-text-checksum.md). `v682 = !v674 ∧ !(0x20 ≤ v750 ≤ 0x3F)` with `v750 = 0x89BFE1D53611BDA1·ctx[0]` (Z3), and `v750` drops by 32 per iteration. Unmodified code leaves the loop naturally after 16,725 entries, i.e. the `v682=0` pair below **is reached**. The forced `exit_group` route is reproduced by a one-byte change inside `[0x35550,0xB7FF0)`, so it reflects a checksum mismatch. `v674` is not always false: it holds at `v750=0x3F`. Statements below that call the loop a cycle with an unresolved `v682=0` condition are superseded.

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This analysis starts from the **synthetic** `JNI_OnLoad` continuation described in [the earlier trace](libeac-jni-onload-extended.md). The state below is a computed entry in that trace, not one of the 1,137 exact literal thunk inputs counted by the coverage ledger.

## Local paired exit proof

At `0x1DEA88`, the observed entry word `ctx+0x310` is `0x803648207FD9ECED`. For this value, IDA's comparisons at `0x1DEC24` and `0x1DEC50` force `v761=0` and hence `v692=0`. The state is above `0x305132B8EF290739` and odd, so the OR expression at `0x1E0A84` fixes `v726=1`. The context frame supplies `ctx+0x8=-0xB62`. The remaining selector `v682=v680&v677` is Boolean; `v680` includes `!v674`, while `v677` depends on a carry/sign selection involving `v750`, which is derived from `*ctx`. Thus this selector is context dependent and cannot be fixed by the input state alone.

Under those preconditions, the Hex-Rays tail for the computed exit simplifies exactly to:

```text
target     = 0xD4D50 - 16872 * v682
next_state = 0xA18A6D67A5718ABD - 0x2154254725979DD0 * v682  (mod 2^64)
```

The local Z3 bitvector check of both reductions returned `unsat` for any difference. Enumerating `v682 ∈ {0,1}` gives:

| `v682` | Next state | Target | Static target route |
| ---: | --- | --- | --- |
| 0 | `0xA18A6D67A5718ABD` | `0xD4D50` | direct `B 0x266344` |
| 1 | `0x803648207FD9ECED` | `0xD0B68` | direct `B 0x1DEA88` |

The first route is a *possible* transition back to the preceding protected handler; it was not observed on the modeled `JNI_OnLoad` path. The second keeps the same control word and handler address. This local proof does not establish that either branch runs on Android or that the full saved context is identical on repetition. [Machine-readable proof](libeac-jni-loop-1dea88-computed-pairs.json).

## Bounded frame observations

A longer offline replay under the same artificial JNI, libc, clock, entropy, and pthread responses recorded 1,000 protected transitions for seed 0. The final 891 were `0x1DEA88` with the same `(input state, next state, target)` triple; the run stopped at its transition limit, without returning from `JNI_OnLoad`. Seeds 1 and 2, each stopped at 150 transitions, had 41 such repeats. Across the first eight saved-frame snapshots in every run, `ctx+0` changed on every iteration; each of the seven observed increments was `0x757EB5265CD333E0` modulo 2⁶⁴. The frame hashes differed as well. This is a control-state cycle in the synthetic model, **not** a fixed full-context state or proof of an infinite loop. [Bounded trace](libeac-jni-control-cycle-synthetic-traces.json).

The full recurrence of `ctx+0`, the condition that would select `v682=0`, and real Android initialization remain open. The local code depends on saved-context data; a fixed clock response alone has not been shown to cause the repeated branch.

## Counterfactual `v682=0` exploration

To inspect code beyond the unobserved branch, a separate offline experiment replaced **one instruction only in Unicorn's mapped copy**: `AND X16,X28,X8` at `0x1E0728` (the `v682` assignment) became `MOV X16,XZR`. The original ELF and IDA database were not patched. This forces `v682=0` for the modeled context; it does not prove that the original instruction can produce zero on the `JNI_OnLoad` path.

All three synthetic seeds then took the locally proven `0x1DEA88 -> 0xD4D50` alternative and entered handler `0x266344`. After further protected transitions and native work, the bounded path reached the restore-for-syscall gateway `0xD16A0`. A frame snapshot there held saved `X8=0x5E` at `ctx+0x2D0` and saved `X0=0xEAC` at `ctx+0x1D8`. IDA shows `0xD16B0: SVC 0` after the restore. The installed Android NDK AArch64 header names syscall number 94 (`0x5E`) `__NR_exit_group`. The offline syscall hook stopped *before* executing that SVC, with argument `0xEAC` (`3756`). No process termination or server decision was observed.

The recorded handler exits after the forced branch include `0x266344` twice, `0x124120`, another `0x266344`, and `0x3D760`; bridge writes can change the next handler's input between these exits. See [the three-seed counterfactual trace](libeac-jni-forced-v682-zero-synthetic-traces.json) and `scripts/trace_jni_forced_v682_zero.py`. Reaching `exit_group` in a patched, artificial run is **not** evidence that unmodified Fortnite reaches it at startup or that a detection fires.
