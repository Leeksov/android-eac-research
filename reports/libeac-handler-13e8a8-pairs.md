# Handler `0x13e8a8`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x13e8a8_0x13e8a8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xca628284f6317ad5` | 6 | `(0x5a600b0040a243f3, 0xcf928)`, `(0x9a553be3cb2d8b8f, 0xcbc80)`, `(0xa06157686f9ee975, 0xcbc80)` |
| `0xd5c368b3fc817d79` | 3 | `(0xb4ac0, 0xcf650)`, `(0xfdd9d864f31b2e03, 0xd688c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x13ea24`, `!= @ 0x13ea50`, `== @ 0x13ee34`, `== @ 0x13ef6c`, `== @ 0x13f210`, `== @ 0x13f214`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_13e8a8_pairs.json` (config `scripts/proof_config_13e8a8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
