# Handler `0x144694`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x144694_0x144694.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x4920f359cd6c7ce9` | 3 | `(0x6b120, 0xc9d2c)`, `(0x6b120, 0xd7d84)` |
| `0x59b013a37c7080eb` | 3 | `(0x106f9f459122651e, 0xcdb74)` |
| `0xf585435e15fba829` | 16 | `(0x648efe81b5689449, 0xd0c00)`, `(0x648efe81b5689449, 0xd2598)`, `(0x668570950e175e43, 0xcfa2c)`, `(0x668570950e175e43, 0xd0c00)` |
| `0x7166d7848eae0f61` | 3 | `(0x648efe81b5689449, 0xd2598)`, `(0x668570950e175e43, 0xcfa2c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x144994`, `!= @ 0x144a2c`, `== @ 0x144818`, `== @ 0x14487c`, `== @ 0x1449ac`, `== @ 0x1449ec`, `== @ 0x144ca4`, `== @ 0x144de8`, `== @ 0x144e7c`, `== @ 0x144f58`, `== @ 0x144fc4`, `== @ 0x144ffc`, `> @ 0x144a80`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_144694_pairs.json` (config `scripts/proof_config_144694_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
