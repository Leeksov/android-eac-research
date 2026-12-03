# Handler `0x36554`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x36554_0x36554.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x6ee01ee87d2c0019` | 0 | `(0x4b3b8, 0xc9634)` |
| `0xe0606ccad12476c3` | 3 | `(0x227e073c798975bd, 0xcc674)`, `(0xe665de793e3dc403, 0xd2000)`, `(0xfc8aabcae25b9117, 0xd5128)` |
| `0xc470783dba202ccb` | 3 | `(0x72e57b2be8db3fb3, 0xcff78)`, `(0x9395b483f3e1a873, 0xcc184)`, `(0xc7f1e5ed70170051, 0xd2000)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x3679c`, `== @ 0x367ec`, `== @ 0x36864`, `== @ 0x36918`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_36554_pairs.json` (config `scripts/proof_config_36554_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
