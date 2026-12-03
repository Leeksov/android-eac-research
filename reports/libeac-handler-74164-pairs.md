# Handler `0x74164`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x74164_0x74164.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x65f2d8f75a4b1d1d` | 3 | `(0xb4aa0, 0xc89fc)`, `(0xb4aa0, 0xd1ef8)` |
| `0xed670898b78e929b` | 0 | `(0x3ad78, 0xce2a8)` |
| `0xcd866fb2b459f85f` | 11 | `(0xb4aa0, 0xd033c)`, `(0x316807bb2a4e9b03, 0xd7f70)`, `(0x5dfc8b149f3ea1c9, 0xd3404)`, `(0xf074b16af40493bd, 0xca968)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x74314`, `== @ 0x74334`, `== @ 0x7440c`, `== @ 0x74fc0`, `== @ 0x74fe0`, `== @ 0x74ff0`, `== @ 0x75018`, `== @ 0x752cc`, `== @ 0x7531c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_74164_pairs.json` (config `scripts/proof_config_74164_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
