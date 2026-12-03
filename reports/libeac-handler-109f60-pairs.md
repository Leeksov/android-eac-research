# Handler `0x109f60`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x109f60_0x109f60.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xb350820012684dd1` | 6 | `(0x4ccd8, 0xc833c)`, `(0x4ccd8, 0xcc094)` |
| `0xec64f7eeafc6e939` | 9 | `(0xd2ee8, 0xcfee4)`, `(0xbddcd6cb233bafd, 0xcc61c)`, `(0x2d0bb2257b726830, 0xce6a8)` |
| `0xdc3d900f8ecd5d9` | 6 | `(0xf0, 0xc833c)`, `(0xb4a50, 0xd0120)`, `(0x8a49ee35db056c1b, 0xcf188)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x10a410`, `== @ 0x10a400`, `== @ 0x10a54c`, `== @ 0x10a57c`, `== @ 0x10a6a0`, `== @ 0x10a6e4`, `== @ 0x10a718`, `== @ 0x10a7d0`, `== @ 0x10a7e8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_109f60_pairs.json` (config `scripts/proof_config_109f60_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
