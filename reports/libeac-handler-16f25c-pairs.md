# Handler `0x16f25c`: paired exits for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x16f25c_0x16f25c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x55982d2e71293e0f` | 21 | `(0x7e9384f58d25e19, 0xca528)`, `(0x3cabbb9b20ed0469, 0xca528)`, `(0x5a87f9a9592c30bd, 0xca528)`, `(0x5e4ad06aaab228b7, 0xca528)`, `(0x81afe6420ce8a48f, 0xca528)`, `(0x81afe6420ce8a48f, 0xcebc8)`, `(0xe0edc2442cf19e55, 0xca528)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x16f490`, `!= @ 0x16f60c`, `!= @ 0x16f890`, `== @ 0x16f4ec`, `== @ 0x16f500`, `== @ 0x16f534`, `== @ 0x16f5b8`, `== @ 0x16f654`, `== @ 0x16f678`, `== @ 0x16f7cc`, `== @ 0x16f7f4`, `== @ 0x16f854`, `== @ 0x16fdf0`, `== @ 0x16fef8`, `>= @ 0x16f808`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 8 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_16f25c_pairs.json` (config `scripts/proof_config_16f25c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
