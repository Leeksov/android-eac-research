# Handler `0xf00ac`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xf00ac_0xf00ac.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xabb8b8d6ea254663` | 0 | `(0xb2dc69db8b5f3579, 0xca210)` |
| `0xe848eade7eb2425b` | 6 | `(0xaeff4, 0xce500)`, `(0xb2dc69db8b5f3579, 0xca210)` |
| `0x6a9d3e93246194c3` | 3 | `(0xa863cf1942a53bdf, 0xd7488)`, `(0xd616613fb83f8a6d, 0xd6c04)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xf02b4`, `== @ 0xf02f8`, `== @ 0xf038c`, `== @ 0xf0408`, `== @ 0xf0bf4`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_f00ac_pairs.json` (config `scripts/proof_config_f00ac_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
