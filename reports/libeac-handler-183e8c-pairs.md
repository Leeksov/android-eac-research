# Handler `0x183e8c`: mixed paired / target-only exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x183e8c_0x183e8c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xcd55caf463634b5b` | 14 | `(0xb4ad0, 0xd1ef8)`, `(0xb4ad0, 0xd30a4)`, `(0x6b222587216393bf, 0xd1ef8)`, `(0x6b222587216393bf, 0xd3914)` |
| `0x6df6c883569098c3` | 9 | target `0xcd410`, target `0xcfe5c`, target `0xd2a50` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x184b10`, `!= @ 0x184b70`, `< @ 0x184cbc`, `<= @ 0x184ca0`, `== @ 0x183ffc`, `== @ 0x1841d8`, `== @ 0x1841ec`, `== @ 0x184208`, `== @ 0x184238`, `== @ 0x184380`, `== @ 0x1843e8`, `== @ 0x184550`, `== @ 0x18459c`, `== @ 0x1845a8`, `== @ 0x1847dc`, `== @ 0x1847e0`, `== @ 0x184844`, `> @ 0x184c64`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_183e8c_pairs.json` (config `scripts/proof_config_183e8c_pairs.json`), `scripts/proof_183e8c_targets.json` (config `scripts/proof_config_183e8c_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
