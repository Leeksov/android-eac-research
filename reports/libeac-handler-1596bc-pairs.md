# Handler `0x1596bc`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1596bc_0x1596bc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x2c51970ab988105b` | 3 | `(0x2c51970ab988105b, 0xcc7e0)`, `(0xbfd9544a4b561b17, 0xcc7e0)` |
| `0xa417fcc463abc84d` | 3 | `(0x5e74631f73c40bc7, 0xd2a38)`, `(0xc9961bccd3f955c1, 0xd42d0)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x159cb4`, `== @ 0x159d44`, `== @ 0x159d68`, `== @ 0x159d84`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_1596bc_pairs.json` (config `scripts/proof_config_1596bc_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
