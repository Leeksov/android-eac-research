# Handler `0x10c3a8`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x10c3a8_0x10c3a8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x36d8a2cc6ac5f983` | 3 | `(0x36134, 0xc833c)`, `(0x36134, 0xcee88)` |
| `0xe766cbf777300d6f` | 15 | `(0x2aa69dd463af08aa, 0xd88e8)`, `(0x359a9e2433a8825e, 0xd88e8)`, `(0x5f8bc5edde6f041b, 0xd88e8)`, `(0x66673ae1b41d6439, 0xd4360)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x10c878`, `!= @ 0x10c898`, `!= @ 0x10c8b8`, `!= @ 0x10cb78`, `!= @ 0x10cbac`, `== @ 0x10c778`, `== @ 0x10c7d8`, `== @ 0x10c848`, `== @ 0x10c8a8`, `== @ 0x10c978`, `== @ 0x10c97c`, `== @ 0x10cc4c`, `== @ 0x10d0dc`, `== @ 0x10d158`, `== @ 0x10d178`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_10c3a8_pairs.json` (config `scripts/proof_config_10c3a8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
