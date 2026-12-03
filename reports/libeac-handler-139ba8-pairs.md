# Handler `0x139ba8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x139ba8_0x139ba8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x46aef9ccb20efd1d` | 3 | `(0x1ee4bc230642820b, 0xd4f48)`, `(0xe0edc2442cf19e55, 0xd701c)` |
| `0xcde2136128bca301` | 6 | `(0x7d25ebc499618877, 0xcfdac)`, `(0xe0edc2442cf19e55, 0xd701c)` |
| `0x53337c798d97c00d` | 6 | `(0xa83949928e460bab, 0xcd604)`, `(0xa83949928e460bab, 0xcfb24)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x13a014`, `== @ 0x13a074`, `== @ 0x13a0c8`, `== @ 0x13a2e4`, `== @ 0x13a314`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_139ba8_pairs.json` (config `scripts/proof_config_139ba8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
