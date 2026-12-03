# Handler `0x129650`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x129650_0x129650.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xecb0b43f6c4215ef` | 6 | `(0x4d2ac, 0xc9840)`, `(0x4d2ac, 0xd6cd4)` |
| `0x321775847031d955` | 3 | `(0x40f239743c5cdf81, 0xc9c24)` |
| `0x4eb0a788db46e21` | 3 | `(0x4c7f8, 0xcb930)`, `(0x4c7f8, 0xd2870)` |
| `0x3d5aa6228aa397ff` | 3 | `(0x40f239743c5cdf81, 0xc9c24)`, `(0x8c9d23987d79892b, 0xd1ce4)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x129c50`, `!= @ 0x129cb8`, `== @ 0x12984c`, `== @ 0x129890`, `== @ 0x1298e8`, `== @ 0x129c90`, `== @ 0x129d74`, `== @ 0x12a000`, `== @ 0x12a024`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_129650_pairs.json` (config `scripts/proof_config_129650_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
