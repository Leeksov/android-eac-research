# Handler `0x1182e0`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1182e0_0x1182e0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x4234d8eb47dfb839` | 3 | `(0x5fb5c, 0xce750)`, `(0x5fb5c, 0xd7034)` |
| `0x98cc692819466153` | 3 | `(0x5fb5c, 0xcfa38)`, `(0x30b619b433671dc1, 0xca480)` |
| `0xdfc2b81cbbb22beb` | 3 | `(0x4c810, 0xd2138)`, `(0x7390800c1326049f, 0xd3bf0)` |
| `0x2014f0954b029703` | 0 | `(0xcf210, 0xcae60)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x11847c`, `== @ 0x1184c8`, `== @ 0x118664`, `== @ 0x1186c4`, `== @ 0x11870c`, `== @ 0x11882c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1182e0_pairs.json` (config `scripts/proof_config_1182e0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
