# Handler `0x10ed04`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x10ed04_0x10ed04.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x9605d8da0b809731` | 3 | `(0xb267792e4c92b491, 0xd7420)`, `(0xb267792e4c92b491, 0xd7574)` |
| `0xda532ddc9f014f87` | 6 | `(0xb4a80, 0xcf0bc)`, `(0xb4a80, 0xd2ef4)`, `(0xccea70676285e551, 0xcdfb0)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x10eee4`, `== @ 0x10eeb4`, `== @ 0x10f4e0`, `== @ 0x10f560`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_10ed04_pairs.json` (config `scripts/proof_config_10ed04_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
