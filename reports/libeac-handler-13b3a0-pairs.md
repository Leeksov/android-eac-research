# Handler `0x13b3a0`: target-only exit sets for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x13b3a0_0x13b3a0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x19f456d608120aa5` | 19 | target `0xca620`, target `0xcb888`, target `0xd7dac` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x13bfc0`, `!= @ 0x13c420`, `!= @ 0x13c434`, `!= @ 0x13c4a4`, `!= @ 0x13c524`, `< @ 0x13c004`, `<= @ 0x13c184`, `== @ 0x13b928`, `== @ 0x13b948`, `== @ 0x13bfe0`, `== @ 0x13c010`, `== @ 0x13c4c4`, `== @ 0x13c4e4`, `== @ 0x13c4f8`, `== @ 0x13c52c`, `> @ 0x13c17c`, `> @ 0x13c18c`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 8 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_13b3a0_targets.json` (config `scripts/proof_config_13b3a0_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
