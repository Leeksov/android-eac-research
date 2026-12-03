# Handler `0x13aab4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x13aab4_0x13aab4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xaea97fb07fee7a8f` | 3 | `(0x53950, 0xcd764)`, `(0x53950, 0xd7034)` |
| `0xc642b25bb9c29e9` | 3 | `(0x61eb0, 0xc9008)`, `(0x61eb0, 0xc9e50)` |
| `0x6d879ed2ee93849b` | 6 | `(0x61eb0, 0xca648)`, `(0x61eb0, 0xcd5dc)` |
| `0xfbafa81e71ee0201` | 3 | `(0x61eb0, 0xd5308)`, `(0x61eb0, 0xd8678)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x13ac10`, `== @ 0x13ac08`, `== @ 0x13ac14`, `== @ 0x13ae78`, `== @ 0x13aeec`, `== @ 0x13af38`, `== @ 0x13afc0`, `== @ 0x13b0ac`, `== @ 0x13b0e8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_13aab4_pairs.json` (config `scripts/proof_config_13aab4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
