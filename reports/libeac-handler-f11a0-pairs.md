# Handler `0xf11a0`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xf11a0_0xf11a0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xc993da5de1bf8c55` | 3 | `(0x6161c21b001de0fe, 0xcf5e0)`, `(0x7c58b6d465734f77, 0xcb714)` |
| `0x6b3027b0e1a4a343` | 3 | `(0x4c810, 0xcabd0)`, `(0x4c810, 0xcff2c)` |
| `0xd1236a974532e7b1` | 3 | `(0x6b100, 0xcbe44)`, `(0x6b100, 0xd0498)` |
| `0x10967a5541ab67dd` | 0 | `(0x88662222a0098c76, 0xd6500)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xf17ac`, `== @ 0xf1820`, `== @ 0xf188c`, `== @ 0xf18d4`, `== @ 0xf1908`, `== @ 0xf194c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_f11a0_pairs.json` (config `scripts/proof_config_f11a0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
