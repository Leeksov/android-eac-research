# Handler `0x12a184`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x12a184_0x12a184.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x6729cb08371ae9df` | 6 | `(0xcad80, 0xd6b08)`, `(0xbf2cae778e852b69, 0xcf8e0)` |
| `0x228cc9552e84e7cf` | 3 | `(0x4c460, 0xcfff4)`, `(0xc341831ffe020b51, 0xd5614)` |
| `0x88c7880c540cc9bd` | 3 | `(0x4e7e4, 0xc8908)`, `(0x4e7e4, 0xd4678)` |
| `0xd6830f62999c9469` | 0 | `(0xffffffffffffff90, 0xc833c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x12a3e8`, `!= @ 0x12a410`, `!= @ 0x12a424`, `== @ 0x12a554`, `== @ 0x12a6c8`, `== @ 0x12a6f4`, `== @ 0x12a728`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_12a184_pairs.json` (config `scripts/proof_config_12a184_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
