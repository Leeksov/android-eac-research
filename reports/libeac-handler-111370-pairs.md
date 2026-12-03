# Handler `0x111370`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x111370_0x111370.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xb59e5034eed98497` | 6 | `(0x4e59c, 0xd41c0)`, `(0x7608c, 0xcf5a4)`, `(0x23ca95e9e0079447, 0xcbaec)` |
| `0xf4f33d025a725bc5` | 3 | `(0x7c9ac, 0xd3ac4)`, `(0x7c9ac, 0xd5ae0)` |
| `0x7357767cdd78a66d` | 6 | `(0x7608c, 0xcf5a4)`, `(0x7f6c8, 0xcd450)`, `(0xc8930, 0xd2bac)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x11150c`, `== @ 0x1116d4`, `== @ 0x111754`, `== @ 0x111798`, `== @ 0x1117d4`, `== @ 0x1117dc`, `== @ 0x111a44`, `== @ 0x111a80`, `== @ 0x111ae8`, `== @ 0x111bd0`, `== @ 0x111c28`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_111370_pairs.json` (config `scripts/proof_config_111370_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
