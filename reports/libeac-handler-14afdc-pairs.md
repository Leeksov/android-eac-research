# Handler `0x14afdc`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x14afdc_0x14afdc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x6470c0d6f157bfdd` | 3 | `(0x9c2c7bc69552f345, 0xc9f6c)`, `(0x9c2c7bc69552f345, 0xcc308)` |
| `0x196fbdd988666959` | 0 | `(0x9c2c7bc69552f345, 0xd2f40)` |
| `0xe2ee48259b8e1877` | 3 | `(0x35e04, 0xd04d8)`, `(0xb857f7206805e661, 0xcdfc8)` |
| `0xcc9e4b912ee8523f` | 3 | `(0x5a08db0939886c41, 0xd3d80)`, `(0x9c2c7bc69552f345, 0xd118c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x14b10c`, `== @ 0x14b3c0`, `== @ 0x14b3f8`, `== @ 0x14b498`, `== @ 0x14b4a8`, `== @ 0x14b520`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_14afdc_pairs.json` (config `scripts/proof_config_14afdc_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
