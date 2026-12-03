# Handler `0x1489d4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1489d4_0x1489d4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xbb7ca92a2189e355` | 3 | `(0x2cda154cbe5b17b3, 0xcc61c)`, `(0x40f239743c5cdf81, 0xc9c24)` |
| `0x80effb5126a9a3dd` | 3 | `(0x40f239743c5cdf81, 0xc9c24)`, `(0x8a49ee35db056c1b, 0xcf188)` |
| `0x9cf1d3a3b3719829` | 6 | `(0xd3790, 0xd2f54)`, `(0xec64f7eeafc6e939, 0xc9fec)` |
| `0xf0bb7194bff10f0d` | 3 | `(0xdc3d900f8ecd5d9, 0xc9fec)`, `(0x40f239743c5cdf81, 0xc9c24)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x148b2c`, `!= @ 0x148b38`, `== @ 0x148b24`, `== @ 0x148d78`, `== @ 0x148dc4`, `== @ 0x148dd8`, `== @ 0x148e44`, `== @ 0x148e88`, `== @ 0x148fa0`, `== @ 0x149034`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1489d4_pairs.json` (config `scripts/proof_config_1489d4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
