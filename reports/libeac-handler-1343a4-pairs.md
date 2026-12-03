# Handler `0x1343a4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1343a4_0x1343a4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x4a8e846b51fbfc75` | 6 | `(0x61e8c, 0xcc128)`, `(0x61e8c, 0xcc518)` |
| `0xb0262229fbed078f` | 6 | `(0x53950, 0xd3d8c)`, `(0x53950, 0xd7e08)` |
| `0xf8aeb47d56b1e667` | 6 | `(0x5fb54, 0xc96a0)`, `(0xc4dce14a32a978ed, 0xd62a4)` |
| `0x212988e95b5ad987` | 3 | `(0x5fb5c, 0xc86c0)`, `(0x5fb5c, 0xcd41c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x134548`, `== @ 0x13450c`, `== @ 0x134600`, `== @ 0x134610`, `== @ 0x1348f8`, `== @ 0x134958`, `== @ 0x134a18`, `== @ 0x134ae0`, `== @ 0x134b38`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1343a4_pairs.json` (config `scripts/proof_config_1343a4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
