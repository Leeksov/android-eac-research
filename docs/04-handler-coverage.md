# 04 · Handler coverage

[← index](../README.md)

Structural inventory: 2,208 `ADR X17; B` gateways, 1,137 exact literal state writes, and 451 large protected-handler candidates. Each handler ends in `BR Xn` to a thunk that sets the next state and branches on. For every literal input state, the goal is the exact set of `(next_state, target)` pairs (or target-only set) it can exit to.

## Status

| Layer | Proven | Note |
| --- | --- | --- |
| Handlers (exit sets) | **448 / 451** | Hex-Rays symbolic execution (proofs A/B) + IDA re-decompile of 32 handlers |
| Literal inputs | **1,131 / 1,137** | 1,029 with `(state, target)` pairs, 102 target-only |
| Bridge writes | **18 / 18** | `0x224B98` closed |
| Unproven | `0x197D9C`, one input each of `0x24F33C` / `0x2F568C` | data-dependent target / sample-membership only |

## Method

A symbolic interpreter runs the whole Hex-Rays body of a handler with `ctx+0x310` = the literal state, `ctx+0x8` = −0xB62, everything else free. Any comparison the state does not decide becomes a free boolean; z3 then enumerates every `(state, target)` exit until none remain (capped at 32). The set is therefore a conservative superset — it may list an extra exit but never misses a real one, and it covers only the listed inputs.

Each set is checked three ways: the recorded synthetic samples fall inside it, extra Unicorn seeds on the real bytes fall inside it, and exact replay matches where the result does not depend on loaded memory. The 32 hardest handlers were only reachable after fixing function bounds and `JUMPOUT`s in IDA and re-decompiling.

**Assumptions:** Hex-Rays decompiled correctly; stores through non-context pointers do not alias context slots; calls inside a handler do not change context slots. Only `ctx+0x310` is claimed — not other side effects, and not reachability.

## Bridge `0x224B98`

Four paired exits from entry state `0x2EF4BCCB21A6C373` to `0xCB14C` / `0xD8710` / `0xD1038`. It was stuck because the target had been misread (an `SMADDL` overwrites it before the branch) and because the hash predicate `v664` looked opaque — it is just an obfuscated `v166 == 0`, taken as a free boolean in the proof. The hash-predicate family (including `v674` in the checksum) is an obfuscated equality `x == C`; `C` is the only solution in `[−2^40, 2^40)` by exhaustive scan, but global uniqueness over 2^64 is not proven and is infeasible with these tools.

## Artifacts

- [`reports/handlers.md`](../reports/handlers.md) — one concise table: every handler, its input count, verdict and write-up link.
- [`reports/libeac-handler-exit-sets.json`](../reports/libeac-handler-exit-sets.json) — machine-readable `(next state, target)` sets per literal input (consolidated; replaces the former per-handler proof files).

## Reports

- [Coverage ledger](../reports/libeac-coverage-ledger.json) · [proof pipeline](../reports/libeac-proof-pipeline.md)
- [proofs A](../reports/libeac-proofsA-batch.md) · [proofs B](../reports/libeac-proofsB-summary.md) · [idaproofs](../reports/libeac-idaproofs-summary.md)
- [bridge 0x224B98](../reports/libeac-bridge-224b98-pairs.md) · [hash-predicate family](../reports/libeac-hashpred-family.md)
