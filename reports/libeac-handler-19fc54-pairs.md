# Handler `0x19fc54`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x19fc54_0x19fc54.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x86c538148fc271cd` | 6 | `(0xaf070, 0xd2f68)`, `(0x965745282100761b, 0xcfd50)` |
| `0xb7410776329d7873` | 3 | `(0x10ecaac3263ad92b, 0xc9da8)`, `(0x368587dbfd9c5445, 0xd4574)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x19fdec`, `== @ 0x1a0434`, `== @ 0x1a0640`, `== @ 0x1a077c`, `== @ 0x1a0860`, `== @ 0x1a08b4`, `== @ 0x1a09b0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_19fc54_pairs.json` (config `scripts/proof_config_19fc54_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
