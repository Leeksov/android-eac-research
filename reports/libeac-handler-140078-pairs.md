# Handler `0x140078`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x140078_0x140078.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x48193b66da5ed273` | 3 | `(0x7608c, 0xcae8c)`, `(0xb4ad0, 0xc95e0)` |
| `0xef69dd3e8f937395` | 3 | `(0x767ec, 0xcae8c)`, `(0x767ec, 0xd0dcc)` |
| `0xc8d5284c2268cf19` | 3 | `(0xb4bd0, 0xca9c8)`, `(0xa9e17b97366c131a, 0xd5b3c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x14026c`, `== @ 0x14028c`, `== @ 0x140384`, `== @ 0x140514`, `== @ 0x1406b4`, `== @ 0x1406d0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_140078_pairs.json` (config `scripts/proof_config_140078_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
