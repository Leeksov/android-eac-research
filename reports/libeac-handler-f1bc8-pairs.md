# Handler `0xf1bc8`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xf1bc8_0xf1bc8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xf308cbb9e8b6ff45` | 3 | `(0x60760, 0xc84e0)`, `(0x60760, 0xd6178)` |
| `0xaf02fbfdc595c6a7` | 0 | `(0xc8930, 0xd2bac)` |
| `0x764edcf0c8c80f89` | 6 | `(0x760a8, 0xd68e8)`, `(0xeb2f2014192be9ad, 0xd6a94)` |
| `0x1d61d6808f21eaf3` | 3 | `(0x18ec21cda87ce9e1, 0xce128)`, `(0x18ec21cda87ce9e1, 0xd6110)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xf1d1c`, `== @ 0xf1fcc`, `== @ 0xf2144`, `== @ 0xf2158`, `== @ 0xf2168`, `== @ 0xf216c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_f1bc8_pairs.json` (config `scripts/proof_config_f1bc8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
