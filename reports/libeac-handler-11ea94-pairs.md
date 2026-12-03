# Handler `0x11ea94`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x11ea94_0x11ea94.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x5e26b663c8e518db` | 3 | `(0x4372d653af78654f, 0xd0638)`, `(0x4372d653af78654f, 0xd50cc)` |
| `0x6df4fa01d955bf91` | 6 | `(0x4372d653af78654f, 0xd1004)`, `(0x4372d653af78654f, 0xd5284)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x11f050`, `== @ 0x11f048`, `== @ 0x11f058`, `== @ 0x11f444`, `== @ 0x11f47c`, `== @ 0x11f494`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_11ea94_pairs.json` (config `scripts/proof_config_11ea94_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
