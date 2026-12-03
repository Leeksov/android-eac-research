# Handler `0x1756f8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1756f8_0x1756f8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x9a553be3cb2d8b8f` | 3 | `(0xb4a70, 0xd2914)`, `(0xcb908619eab28dbd, 0xd5b48)` |
| `0x741fc4e85a775d4d` | 6 | `(0x5666034f0169e0d5, 0xd3914)`, `(0xc14fa17da9add5db, 0xd269c)` |
| `0x495915ba8e754fed` | 3 | `(0xb31d8967b5fd4553, 0xce334)`, `(0xb31d8967b5fd4553, 0xd1ef8)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x1759ac`, `== @ 0x175a0c`, `== @ 0x176178`, `== @ 0x1761b0`, `== @ 0x176254`, `== @ 0x176270`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1756f8_pairs.json` (config `scripts/proof_config_1756f8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
