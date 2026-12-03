# Handler `0x118a90`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x118a90_0x118a90.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xa7558c8198e95435` | 6 | `(0x4c460, 0xd5c3c)`, `(0xc893c, 0xd0ad4)` |
| `0x345f1b5a3d726ceb` | 3 | `(0x4c100, 0xc87e8)`, `(0x4c100, 0xd2c28)` |
| `0xd722cca5c5697dd1` | 3 | `(0xcfecc, 0xca9b4)`, `(0xfac9eeef9b8daa9b, 0xd7518)` |
| `0xb409b80352ada8af` | 3 | `(0x6129c, 0xd4778)`, `(0x56f1d47dec4c944f, 0xc9ad0)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x118fd0`, `== @ 0x119044`, `== @ 0x119088`, `== @ 0x119134`, `== @ 0x1191f4`, `== @ 0x11923c`, `== @ 0x119608`, `== @ 0x119644`, `== @ 0x1196b4`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_118a90_pairs.json` (config `scripts/proof_config_118a90_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
