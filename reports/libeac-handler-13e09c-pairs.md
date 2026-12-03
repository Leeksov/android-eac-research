# Handler `0x13e09c`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x13e09c_0x13e09c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe47ac0e96740a425` | 3 | `(0x4c460, 0xd001c)`, `(0x4c808, 0xce034)`, `(0x2b92799d48559f65, 0xcca98)` |
| `0xb6d1fe6f1151924b` | 6 | `(0x4c7f8, 0xd67f0)`, `(0x4c7f8, 0xd7c30)`, `(0x51460, 0xd05ec)` |
| `0x9117e6572e364563` | 0 | `(0x4c460, 0xd6990)`, `(0x4dec8, 0xd3e04)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x13e2bc`, `== @ 0x13e2c4`, `== @ 0x13e320`, `== @ 0x13e4c0`, `== @ 0x13e514`, `== @ 0x13e618`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_13e09c_pairs.json` (config `scripts/proof_config_13e09c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
