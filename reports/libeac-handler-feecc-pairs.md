# Handler `0xfeecc`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0xfeecc_0xfeecc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x51e90bdb17db0903` | 9 | `(0x90, 0xc833c)`, `(0xb4a50, 0xcdea0)`, `(0xefb2d6e7acf10e5d, 0xcaf38)` |
| `0x22b8da91264e801d` | 3 | `(0x4c810, 0xc833c)`, `(0x4c810, 0xcaff8)` |
| `0xfe356aa853d8cc17` | 3 | `(0x4c460, 0xd53d0)`, `(0x4c808, 0xcc94c)`, `(0x5258e5e47d400f69, 0xd4898)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xfeff4`, `== @ 0xff2ec`, `== @ 0xff380`, `== @ 0xff440`, `== @ 0xff52c`, `== @ 0xff538`, `== @ 0xff770`, `== @ 0xff784`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_feecc_pairs.json` (config `scripts/proof_config_feecc_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
