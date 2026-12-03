# Handler `0x15605c`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x15605c_0x15605c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x4513ef5fa1ed4711` | 3 | `(0x53950, 0xd5308)`, `(0x53950, 0xd7034)` |
| `0x60a4743c86094059` | 6 | `(0x5fb54, 0xc9448)`, `(0x126c9f4580b4fa3f, 0xd6a68)` |
| `0xeafe29f9578fee83` | 3 | `(0x5fb54, 0xd1bcc)`, `(0x5096cc89c4cbe0d1, 0xd6a68)` |
| `0xbf8204aec8fb715b` | 3 | `(0x61eb8, 0xca648)`, `(0x61eb8, 0xd8870)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x1564b0`, `== @ 0x1564b8`, `== @ 0x156608`, `== @ 0x156630`, `== @ 0x156660`, `== @ 0x156664`, `== @ 0x1567a4`, `== @ 0x1567e8`, `== @ 0x15681c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_15605c_pairs.json` (config `scripts/proof_config_15605c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
