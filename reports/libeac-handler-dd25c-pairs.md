# Handler `0xdd25c`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xdd25c_0xdd25c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xf25d95f6da0514e7` | 3 | `(0x78b9de798f7046e5, 0xd8710)`, `(0xf849f7601db31649, 0xc851c)` |
| `0x359346c6570503e5` | 0 | `(0xffffffffffffdf00, 0xc833c)` |
| `0x97ffbda54b85e7ad` | 3 | `(0x3be24, 0xcbb6c)`, `(0x3be24, 0xd14b8)` |
| `0x5cebd35133761717` | 3 | `(0x5ba362077d94598b, 0xcee7c)`, `(0xeeb210a43a966a69, 0xd8710)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xdd44c`, `!= @ 0xdd4ec`, `!= @ 0xdda5c`, `== @ 0xdd45c`, `== @ 0xdd4e0`, `== @ 0xdd9b0`, `== @ 0xdda0c`, `== @ 0xdda7c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_dd25c_pairs.json` (config `scripts/proof_config_dd25c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
