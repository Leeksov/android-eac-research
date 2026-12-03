# Handler `0x1974c0`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1974c0_0x1974c0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xb188299070f8ad5b` | 3 | `(0xb4b40, 0xc97e4)`, `(0xc470783dba202ccb, 0xc8a24)` |
| `0x211d3f5e0fd2cc7b` | 0 | `(0xb6bd17f102097b62, 0xcbe90)` |
| `0xe09d265c34fe42ab` | 3 | `(0x6ee01ee87d2c0019, 0xc8a24)`, `(0xa3dcf20660f92b93, 0xd871c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x197618`, `== @ 0x197660`, `== @ 0x197b7c`, `== @ 0x197bc8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_1974c0_pairs.json` (config `scripts/proof_config_1974c0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
