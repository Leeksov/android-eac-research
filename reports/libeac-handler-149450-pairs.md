# Handler `0x149450`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x149450_0x149450.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe3d4553f688dca59` | 3 | `(0x5fb5c, 0xd8678)`, `(0x50ff275d0c25069b, 0xd070c)` |
| `0xe9c54508f3d1145` | 3 | `(0x4c100, 0xcad24)`, `(0x30b565ff68cecddd, 0xd8984)` |
| `0xcab8735ca7900db3` | 6 | `(0x4c460, 0xd3d8c)`, `(0x7390800c1326049f, 0xd3bf0)` |
| `0xf5d2a808e3945c2f` | 3 | `(0x53950, 0xd54c4)`, `(0x153d0ca97f76dccf, 0xd588c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x149590`, `== @ 0x1497d4`, `== @ 0x1498c4`, `== @ 0x149928`, `== @ 0x1499e8`, `== @ 0x149a18`, `== @ 0x149a40`, `== @ 0x149adc`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_149450_pairs.json` (config `scripts/proof_config_149450_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
