# Handler `0xf48a4`: target-only exit sets for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xf48a4_0xf48a4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x2d7dec666862bb79` | 6 | target `0xcf150`, target `0xd2084` |
| `0xb603f35c2552ba67` | 3 | target `0xcc540`, target `0xd4ce8` |
| `0xbeb195893b0492f7` | 6 | target `0xca670`, target `0xcb75c` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xf5704`, `!= @ 0xf5720`, `== @ 0xf4a1c`, `== @ 0xf4a20`, `== @ 0xf4a8c`, `== @ 0xf5248`, `== @ 0xf5274`, `== @ 0xf52cc`, `== @ 0xf5930`, `== @ 0xf5960`, `== @ 0xf5990`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_f48a4_targets.json` (config `scripts/proof_config_f48a4_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
