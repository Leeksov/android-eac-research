# Handler `0x10b400`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x10b400_0x10b400.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x59dbc1b9e5521223` | 3 | `(0x50b7f992fdb8cd4d, 0xd48fc)`, `(0xffc24fabd6d0da09, 0xcf638)` |
| `0x79f85928977ddf7b` | 6 | `(0x5925faf2c186b859, 0xc94d4)`, `(0xa50f065997b03c27, 0xd0af4)` |
| `0xd7b8852bdf678139` | 3 | `(0x40e2c, 0xcabf8)`, `(0x40e2c, 0xcbd08)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x10be14`, `== @ 0x10b5a0`, `== @ 0x10b5f0`, `== @ 0x10bcb4`, `== @ 0x10bd70`, `== @ 0x10bda0`, `== @ 0x10be40`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_10b400_pairs.json` (config `scripts/proof_config_10b400_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
