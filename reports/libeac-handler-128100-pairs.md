# Handler `0x128100`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x128100_0x128100.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xfd17ec203f424c4b` | 3 | `(0xcdc40, 0xd4ac8)`, `(0xf3a1aef2a19f4503, 0xd4edc)` |
| `0x7448009c3bc84f1f` | 3 | `(0x2a3613fe044b12df, 0xcfc94)`, `(0x85d58132a9e2c32f, 0xcfc94)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x128294`, `== @ 0x1282d4`, `== @ 0x128530`, `== @ 0x12855c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_128100_pairs.json` (config `scripts/proof_config_128100_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
