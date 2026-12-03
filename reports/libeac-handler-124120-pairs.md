# Handler `0x124120`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x124120_0x124120.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe54f68f982200715` | 6 | `(0x52028, 0xca060)`, `(0x7f7c6bcd905ecd6b, 0xd16a0)`, `(0x7f7c6bcd905ecd6b, 0xd5364)`, `(0xa6d631c38b202b13, 0xcca24)` |
| `0x2967ab6171b1f3ed` | 3 | `(0x803648207fd9eced, 0xd0b68)`, `(0xa18a6d67a5718abd, 0xd4d50)` |
| `0x7c87de374e9520a9` | 3 | `(0x7f7c6bcd905ecd6b, 0xd16a0)`, `(0x7f7c6bcd905ecd6b, 0xd5364)` |
| `0x63d5fada890680b5` | 6 | `(0x51f68, 0xd016c)`, `(0x67d05945e06b76d9, 0xd0b68)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x124704`, `== @ 0x1242fc`, `== @ 0x1244bc`, `== @ 0x124554`, `== @ 0x124604`, `== @ 0x1246a8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_124120_pairs.json` (config `scripts/proof_config_124120_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
