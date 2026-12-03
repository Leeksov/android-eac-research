# Handler `0x11ac34`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x11ac34_0x11ac34.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x6fb78c188e7febd3` | 3 | `(0x4c808, 0xce268)`, `(0x4c808, 0xd20e8)` |
| `0xe60484ba0bfc01f1` | 8 | `(0xb49cc685f18e8a2d, 0xd7140)`, `(0xbb7d1779f8c7c0b3, 0xca9a8)` |
| `0x12960d843a92a0fd` | 3 | `(0x6014c, 0xc833c)`, `(0x6014c, 0xd3af8)` |
| `0x1f5fd05b0a252d91` | 0 | `(0xffffffffffffff50, 0xc833c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x11af38`, `!= @ 0x11af44`, `!= @ 0x11b728`, `< @ 0x11b728`, `== @ 0x11b70c`, `== @ 0x11b73c`, `== @ 0x11b7b8`, `== @ 0x11ba44`, `== @ 0x11ba68`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_11ac34_pairs.json` (config `scripts/proof_config_11ac34_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
