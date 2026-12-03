# Handler `0x10ac18`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x10ac18_0x10ac18.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x5571c8e652f2857b` | 3 | `(0xaf070, 0xc9150)`, `(0xaf070, 0xca620)`, `(0x6f3ecaee54aae335, 0xd6008)` |
| `0xceed00267bfc1091` | 9 | `(0x35ea0, 0xd06e4)`, `(0x35ea0, 0xd253c)`, `(0x26f972a5f1ed1739, 0xd5bfc)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x10af70`, `== @ 0x10b01c`, `== @ 0x10b100`, `== @ 0x10b178`, `== @ 0x10b1a8`, `== @ 0x10b1c4`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_10ac18_pairs.json` (config `scripts/proof_config_10ac18_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
