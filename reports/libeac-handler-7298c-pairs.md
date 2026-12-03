# Handler `0x7298c`: mixed paired / target-only exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x7298c_0x7298c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x202086f2d589560b` | 3 | `(0xb4bd0, 0xd5420)`, `(0xbdd3c558b33fad73, 0xccfac)` |
| `0xf0aacb13b0f20cfb` | 3 | `(0x7bffc, 0xc9868)`, `(0x7bffc, 0xccdf0)` |
| `0x437c9c1ce70a1b47` | 3 | `(0x7d764, 0xcda64)`, `(0xc80075736b76585, 0xd7b70)` |
| `0x3b1e147f2272b86f` | 3 | target `0xcaa70` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x72cb4`, `== @ 0x72d28`, `== @ 0x72d34`, `== @ 0x72da8`, `== @ 0x72dc4`, `== @ 0x72e38`, `== @ 0x72e98`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_7298c_pairs.json` (config `scripts/proof_config_7298c_pairs.json`), `scripts/proof_7298c_targets.json` (config `scripts/proof_config_7298c_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
