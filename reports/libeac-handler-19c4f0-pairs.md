# Handler `0x19c4f0`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x19c4f0_0x19c4f0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xa023ecfcb64d5759` | 3 | `(0x31a28ab51d8ac565, 0xd4e00)`, `(0x59fc77eeff42b66d, 0xd14a0)` |
| `0x26da115849195c57` | 9 | `(0x6723834018e84b5, 0xd57f8)`, `(0x516ea81f575015d9, 0xd389c)`, `(0x5afe6e2723281dbd, 0xd0af4)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x19cadc`, `== @ 0x19c7ac`, `== @ 0x19c804`, `== @ 0x19c8c8`, `== @ 0x19c8e4`, `== @ 0x19c940`, `== @ 0x19cac4`, `== @ 0x19cae0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_19c4f0_pairs.json` (config `scripts/proof_config_19c4f0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
