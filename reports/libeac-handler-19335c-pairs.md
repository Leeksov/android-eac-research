# Handler `0x19335c`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x19335c_0x19335c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x20e093ade7d69b93` | 3 | `(0xd3ab8, 0xd5bac)`, `(0xa7c659e44c723331, 0xc89b0)` |
| `0xf2a12d0f9c20c3b3` | 3 | `(0x93a60f71b2525e9b, 0xc8ffc)`, `(0xdaeac83c16dc8e8d, 0xcbcc8)` |
| `0xcf1ec9a9d331120f` | 6 | `(0x549a8, 0xcc9c8)`, `(0xdaeac83c16dc8e8d, 0xcbcc8)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x1934b4`, `== @ 0x193484`, `== @ 0x1934c4`, `== @ 0x193888`, `== @ 0x1938c4`, `== @ 0x193914`, `== @ 0x1939b0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_19335c_pairs.json` (config `scripts/proof_config_19335c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
