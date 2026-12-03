# Handler `0x1451a4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1451a4_0x1451a4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x3aff0e04b9133af7` | 0 | `(0x4e3b4, 0xd156c)` |
| `0xfaa77c0b4a259969` | 0 | `(0xd4518, 0xcd8e4)` |
| `0xa54c4a34e181060f` | 0 | `(0xffffffffffffffc0, 0xc833c)` |
| `0x6bdfff42f4944a31` | 3 | `(0xd08a8, 0xd2d0c)`, `(0xe2e91066f56fb170, 0xd6f88)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x1456c4`, `== @ 0x145764`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1451a4_pairs.json` (config `scripts/proof_config_1451a4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
