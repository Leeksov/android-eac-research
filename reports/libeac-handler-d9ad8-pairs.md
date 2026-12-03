# Handler `0xd9ad8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xd9ad8_0xd9ad8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x4ab722a9d7fd13f5` | 6 | `(0x8ae60, 0xcbc24)`, `(0x8ae60, 0xd4c20)` |
| `0xd454e24880f1cff3` | 9 | `(0x7608c, 0xcae8c)`, `(0xb4ad0, 0xd26a8)`, `(0xa58469fc3cdb7a34, 0xcae8c)`, `(0xaef82a9eb3b195d7, 0xd444c)` |
| `0x6fd3484c472dd45b` | 3 | `(0x7608c, 0xcae8c)`, `(0xaef82a9eb3b195d7, 0xd444c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xda2b4`, `!= @ 0xda2c4`, `!= @ 0xda50c`, `== @ 0xd9f70`, `== @ 0xd9fac`, `== @ 0xd9ff8`, `== @ 0xda20c`, `== @ 0xda37c`, `== @ 0xda460`, `== @ 0xda470`, `== @ 0xda520`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_d9ad8_pairs.json` (config `scripts/proof_config_d9ad8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
