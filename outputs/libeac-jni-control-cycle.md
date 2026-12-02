# `JNI_OnLoad`: computed-state control cycle at handler `0x1DEA88`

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
