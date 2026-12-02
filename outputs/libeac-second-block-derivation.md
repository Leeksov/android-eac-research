# `libeac.so`: second protected block successors

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The examined path reaches `0x169E34` through `0x253D90 -> 0xCCF30`. At `0x253DAC` the preceding block writes `0xF54A78FB34929C45` to context slot `+0x310`. `0xCCF30` branches directly to `0x169E34`. The straight-line block ends with `BR X0` at `0x16A5AC`; IDA decompiles it as one function.

## Exit reduction

The entry literal is odd and exceeds `0xF05967AEB7FB1D29` and `0x797BF130EC9DB0C3`. The comparisons in the block therefore force `v33=v44=1`. Let `v50=-17256*v44`, `v53=v50-3172`, and `v54=v50-v46*v53`, using IDA's local variable names. Substituting these into the exit expression cancels `v46`, `v58`, and `v44`, leaving:

```
target = v64 + 827122 + 15264*v37
```

The context base value loaded into `v64` is `-0xB62`. `v37` is formed by ANDing Boolean predicates, so it is 0 or 1. The two possible targets are consequently:

| `v37` | Target | Observed structure |
| --- | --- | --- |
| 0 | `0xC9390` | Restores context and reaches an indirect call on the sampled path. |
| 1 | `0xCCF30` | Direct branch back to `0x169E34`. |

Z3 returned `unsat` for a counterexample to the 64-bit entry-constrained rewrite and for a target outside this two-address set. The bounded synthetic JNI path observed `v37=0` and target `0xC9390`.

## All identified literal predecessors

The exact state-thunk inventory finds four literal states that reach this same block. Their fixed threshold comparisons determine `v33`, `v44`, and `v55`; `v46` and `v37` are retained as Boolean unknowns where applicable. Z3 proved that each row's target lies in the stated set, without assuming that both alternatives are reachable.

| State thunk | Context `+0x310` | Possible exits | Unresolved selector |
| --- | --- | --- | --- |
| `0x4D85C` | `0x4EF7B0DE35763AA5` | `0xCAE74` | none for exit target |
| `0x1C48E0` | `0xE7E027F354A7C017` | `0xD5074` | none for exit target |
| `0x253D90` | `0xF54A78FB34929C45` | `0xC9390`, `0xCCF30` | `v37` |
| `0x25AC74` | `0x7E055A19DC1DF1F5` | `0xCA210`, `0xCF1DC` | `v46` |

IDA confirms code at all listed target addresses. These are control-flow results only; the memory and register updates in the block still need semantic reduction.

## Open condition

Whether `v37=1` or either `v46` outcome is reachable from a valid runtime state remains unresolved. The `v37` expression includes three nonlinear 64-bit equality checks. Two bounded Z3 attempts, including one eliminating their common XOR operand, timed out and returned `unknown`; this is neither evidence that the loop is reachable nor proof it is dead. The block's memory and register effects also remain to be simplified.
