# Handler `0xe7448`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xe7448_0xe7448.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x1d7784cc8c1ad4a3` | 3 | `(0x61eb0, 0xc86c0)`, `(0x61eb0, 0xd440c)` |
| `0xe2c52dfed70439fb` | 3 | `(0x5fb54, 0xd4bb0)`, `(0x2014f0954b029703, 0xca718)` |
| `0xe63e40608ec85067` | 3 | `(0x5fb5c, 0xcd478)`, `(0xcec238061573b6a9, 0xd2494)` |
| `0x63a3d7c3c3e08e5b` | 6 | `(0x51c88, 0xc86c0)`, `(0x51c88, 0xd4304)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0xe75f0`, `== @ 0xe7628`, `== @ 0xe76d4`, `== @ 0xe7740`, `== @ 0xe78c8`, `== @ 0xe7978`, `== @ 0xe7b2c`, `== @ 0xe7b70`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_e7448_pairs.json` (config `scripts/proof_config_e7448_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
