# Handler `0xf5e80`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xf5e80_0xf5e80.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x125a59781306942b` | 6 | `(0xb0, 0xc833c)`, `(0xb4a50, 0xcc4d8)`, `(0x34428ec640af8cbd, 0xd216c)` |
| `0x5d38d1c1a474123d` | 3 | `(0x34428ec640af8cbd, 0xd4f00)`, `(0x42e1886996ee82ba, 0xd4f00)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xf6284`, `== @ 0xf62a0`, `== @ 0xf6314`, `== @ 0xf63a0`, `== @ 0xf64fc`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_f5e80_pairs.json` (config `scripts/proof_config_f5e80_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
