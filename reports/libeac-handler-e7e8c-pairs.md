# Handler `0xe7e8c`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xe7e8c_0xe7e8c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x43b4790b1198eacd` | 3 | `(0x2e6487ca86235db9, 0xcd7ec)`, `(0x494bcfd4f9a5c08b, 0xd3818)` |
| `0xbe247d72abd38339` | 3 | `(0x43b4790b1198eacd, 0xc9198)`, `(0x679ca8c0ba325467, 0xceaf0)` |
| `0xacf33f8fd9027c63` | 3 | `(0x52488, 0xcdb88)`, `(0x52488, 0xd32f0)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xe7fe0`, `!= @ 0xe7ff4`, `!= @ 0xe8004`, `== @ 0xe8568`, `== @ 0xe86bc`, `== @ 0xe86f0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_e7e8c_pairs.json` (config `scripts/proof_config_e7e8c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
