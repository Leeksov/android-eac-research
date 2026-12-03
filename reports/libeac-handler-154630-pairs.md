# Handler `0x154630`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x154630_0x154630.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x70d1375907a2f5e5` | 3 | `(0x4c810, 0xcefd8)`, `(0x4c810, 0xd3920)` |
| `0xf58a7499ffa094d1` | 3 | `(0x5fb5c, 0xc9448)`, `(0x5fb5c, 0xd7354)` |
| `0xc0888d2025ed6055` | 3 | `(0x51c88, 0xcfa38)`, `(0x51c88, 0xd6014)` |
| `0xa8376b52cf611eb3` | 3 | `(0xfffffffffffffc90, 0xc833c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x1547ec`, `== @ 0x154860`, `== @ 0x1548c4`, `== @ 0x154a2c`, `== @ 0x154b28`, `== @ 0x154d64`, `== @ 0x154d94`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_154630_pairs.json` (config `scripts/proof_config_154630_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
