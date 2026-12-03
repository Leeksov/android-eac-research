# Handler `0x4e7f0`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x4e7f0_0x4e7f0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xc27e81365f643df7` | 3 | `(0x4d2ac, 0xd00d0)`, `(0x4e1a0, 0xd2b50)`, `(0x40f239743c5cdf81, 0xc9c24)` |
| `0x9393e813c644dbb5` | 3 | `(0x6b120, 0xc9414)`, `(0x6b120, 0xd317c)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x4ecb4`, `!= @ 0x4ece8`, `== @ 0x4ea90`, `== @ 0x4eb38`, `== @ 0x4ec98`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_4e7f0_pairs.json` (config `scripts/proof_config_4e7f0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
