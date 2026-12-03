# Handler `0x12e164`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x12e164_0x12e164.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xfe69c496a5354f5f` | 3 | `(0x8af57acc31bea2b7, 0xcf090)`, `(0xb7756671d12795cb, 0xd2a38)` |
| `0x20d0bfea4a3859b5` | 3 | `(0x300c4112490361ad, 0xc851c)`, `(0x46bfaa002ddf278d, 0xd2668)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x12e3ac`, `== @ 0x12e3b0`, `== @ 0x12e3dc`, `== @ 0x12e6e4`, `== @ 0x12e6fc`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_12e164_pairs.json` (config `scripts/proof_config_12e164_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
