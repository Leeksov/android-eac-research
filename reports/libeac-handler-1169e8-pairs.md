# Handler `0x1169e8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1169e8_0x1169e8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x696672fe2c0d5223` | 6 | `(0x9fc05aab1e355255, 0xca6b0)`, `(0xefb1b7451a34795d, 0xcb1f0)` |
| `0xba685266ec98bf45` | 6 | `(0x9fc05aab1e355255, 0xce644)`, `(0xefb1b7451a34795d, 0xce644)`, `(0xfe289e750ae0c54b, 0xca670)` |
| `0xfe289e750ae0c54b` | 3 | `(0x44a276c884418e6d, 0xca670)`, `(0xb430b4b121013807, 0xd5bd8)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x116cd4`, `== @ 0x116d80`, `== @ 0x116e2c`, `== @ 0x116eb0`, `== @ 0x116f5c`, `== @ 0x116f60`, `== @ 0x1170fc`, `== @ 0x117144`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_1169e8_pairs.json` (config `scripts/proof_config_1169e8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
