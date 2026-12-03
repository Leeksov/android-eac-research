# Handler `0x155744`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x155744_0x155744.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x7b7fa93820dbc22f` | 6 | `(0xb0, 0xc833c)`, `(0xb4a50, 0xcd888)` |
| `0xb80083df94437bb1` | 3 | `(0x41d1ff8eb0ac3e91, 0xd7810)`, `(0xa6bd748f2723b5c1, 0xcc4b8)` |
| `0xa6bd748f2723b5c1` | 6 | `(0xfb1ffd539d4cd72b, 0xd5ea0)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x155884`, `!= @ 0x155bd8`, `== @ 0x155bb0`, `== @ 0x155c78`, `== @ 0x155e0c`, `== @ 0x155e78`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_155744_pairs.json` (config `scripts/proof_config_155744_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
