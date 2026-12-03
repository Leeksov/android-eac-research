# Handler `0x128968`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x128968_0x128968.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xa119e8b6a56b4eab` | 17 | `(0x90, 0xc833c)`, `(0xb4a50, 0xd7580)` |
| `0x1f390173a92586cd` | 11 | `(0xa28c52131083c3d1, 0xcab18)`, `(0xa28c52131083c3d1, 0xd4064)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x128e68`, `!= @ 0x128e70`, `< @ 0x128e68`, `== @ 0x128d78`, `== @ 0x128dc0`, `== @ 0x128e50`, `== @ 0x129090`, `== @ 0x1290ac`, `== @ 0x1290c4`, `== @ 0x129300`, `== @ 0x129334`, `== @ 0x129388`, `== @ 0x1293a8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_128968_pairs.json` (config `scripts/proof_config_128968_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
