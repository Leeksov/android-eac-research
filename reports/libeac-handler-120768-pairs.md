# Handler `0x120768`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x120768_0x120768.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xabfbe60a2c8786e3` | 10 | `(0xaf068, 0xcd030)`, `(0xaf068, 0xd7898)`, `(0x2a72d8ee27afa36f, 0xc8978)` |
| `0x6756d9245e14b7bf` | 4 | `(0x37e2c, 0xd46a0)` |

Selector comparison sites (Hex-Rays statement addresses): `<= @ 0x120cf4`, `== @ 0x120d18`, `== @ 0x120da0`, `== @ 0x120edc`, `== @ 0x121000`, `== @ 0x121008`, `== @ 0x121188`, `> @ 0x120d88`, `> @ 0x1210d8`, `> @ 0x1210e0`, `>= @ 0x120e2c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_120768_pairs.json` (config `scripts/proof_config_120768_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
