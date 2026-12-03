# Handler `0x1199b4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x1199b4_0x1199b4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x73f0d539aaf8284f` | 3 | `(0x4d2ac, 0xd1010)`, `(0x4f2dc, 0xc99fc)` |
| `0xbe9bf503763ad45` | 0 | `(0x49d2c, 0xcbea4)`, `(0x4ccd8, 0xcc094)` |
| `0x47bf9d3c3180dba1` | 3 | `(0x2f583486483636f9, 0xcf188)`, `(0x33cde26c02e55afc, 0xd3460)`, `(0x3451de2c0621e808, 0xd3460)` |
| `0x80b4428287c7e099` | 3 | `(0xd2ee8, 0xcfee4)`, `(0x40f239743c5cdf81, 0xc9c24)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x119b14`, `== @ 0x119b3c`, `== @ 0x119d2c`, `== @ 0x119d50`, `== @ 0x119f90`, `== @ 0x11a07c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_1199b4_pairs.json` (config `scripts/proof_config_1199b4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
