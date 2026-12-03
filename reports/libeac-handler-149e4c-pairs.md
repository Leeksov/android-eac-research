# Handler `0x149e4c`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x149e4c_0x149e4c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x685a63905abaefb7` | 6 | `(0x7fc89f72c08d387b, 0xd08e8)`, `(0xc1e4d461f9bb6737, 0xd13f8)` |
| `0x165c2a9b00b0fbdf` | 3 | `(0x65d0f2ed5cb1d4fb, 0xc8ce8)`, `(0x65d0f2ed5cb1d4fb, 0xcd094)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x14a4a8`, `== @ 0x14a7b8`, `== @ 0x14a7ec`, `== @ 0x14a914`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_149e4c_pairs.json` (config `scripts/proof_config_149e4c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
