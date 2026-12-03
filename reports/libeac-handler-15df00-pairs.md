# Handler `0x15df00`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x15df00_0x15df00.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xf1a055143f6be63f` | 3 | `(0x2e6487ca86235db9, 0xcd7ec)`, `(0xf1314017ef931dff, 0xd0f48)` |
| `0xc6bb3294912a2725` | 3 | `(0xd8080, 0xc8d1c)`, `(0x3e2504bfd9fcba87, 0xcd304)` |
| `0x285da1826ca13c3d` | 0 | `(0xc9192aa776c6afb3, 0xd3818)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x15e204`, `== @ 0x15e1a4`, `== @ 0x15e2f4`, `== @ 0x15e324`, `== @ 0x15e360`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_15df00_pairs.json` (config `scripts/proof_config_15df00_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
