# Handler `0x184eb4`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x184eb4_0x184eb4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x9c39eeafa00125e3` | 3 | `(0xce428, 0xd6a74)`, `(0xa588f4bf5ce36093, 0xd444c)` |
| `0xdc35542940be7e4f` | 3 | `(0xd06c0, 0xc86a0)`, `(0x6fd3484c472dd45b, 0xc8ad4)` |
| `0x463c20e2f90344c5` | 3 | `(0xb4ad0, 0xcc370)`, `(0xb4ad0, 0xd3740)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x18506c`, `== @ 0x1850c4`, `== @ 0x1853dc`, `== @ 0x18555c`, `== @ 0x185560`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_184eb4_pairs.json` (config `scripts/proof_config_184eb4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
