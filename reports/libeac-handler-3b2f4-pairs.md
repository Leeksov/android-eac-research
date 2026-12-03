# Handler `0x3b2f4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x3b2f4_0x3b2f4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x46f3816c48ea13d` | 0 | `(0xffffffffffffff60, 0xc833c)` |
| `0xc7647a06669ac601` | 3 | `(0x6e4e0, 0xd4524)`, `(0xf3a1aef2a19f4503, 0xd4edc)` |
| `0xf1895dd9b451dc5b` | 3 | `(0x5f588, 0xcc2b8)`, `(0x49b05297c753328b, 0xcaf64)` |
| `0x7fd52ce357f4c4f1` | 3 | `(0x4e59c, 0xc9de8)`, `(0x4e59c, 0xd1264)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x3b798`, `== @ 0x3b45c`, `== @ 0x3b6e0`, `== @ 0x3b824`, `== @ 0x3b854`, `== @ 0x3b8f0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_3b2f4_pairs.json` (config `scripts/proof_config_3b2f4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
