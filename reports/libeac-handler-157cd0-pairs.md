# Handler `0x157cd0`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x157cd0_0x157cd0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x6b098c610f39ea6f` | 3 | `(0x2cda154cbe5b17b3, 0xcc61c)`, `(0x40f239743c5cdf81, 0xc9c24)` |
| `0x2cda154cbe5b17b3` | 6 | `(0xd2ee8, 0xcfee4)`, `(0x8a49ee35db056c1b, 0xcf188)` |
| `0xb32d2337ac6e9441` | 3 | `(0x517d0, 0xcb52c)`, `(0x517d0, 0xcb930)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x157e40`, `== @ 0x157f04`, `== @ 0x157f60`, `== @ 0x158138`, `== @ 0x1581a8`, `== @ 0x1581e0`, `== @ 0x1581e4`, `== @ 0x158290`, `== @ 0x1582b0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_157cd0_pairs.json` (config `scripts/proof_config_157cd0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
