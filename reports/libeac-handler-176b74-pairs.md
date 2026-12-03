# Handler `0x176b74`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x176b74_0x176b74.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xa0f64be1a4b5d8b7` | 3 | `(0x5e8c0, 0xd2c90)`, `(0x5e8c0, 0xd60c8)` |
| `0xe395ba284d9fa817` | 3 | `(0x6b120, 0xccb28)`, `(0xc77670f04b4a87ab, 0xd79b0)` |
| `0xf858f95c46b7faab` | 3 | `(0x86338, 0xccb28)`, `(0x86338, 0xd2c90)` |
| `0x5bb579daed5edea5` | 0 | `(0x781e0, 0xd5a44)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x176d88`, `== @ 0x176e74`, `== @ 0x176ea4`, `== @ 0x176edc`, `== @ 0x176f34`, `== @ 0x176f50`, `== @ 0x176fec`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_176b74_pairs.json` (config `scripts/proof_config_176b74_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
