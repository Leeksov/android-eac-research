# Handler `0x12775c`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x12775c_0x12775c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xefb2d6e7acf10e5d` | 0 | `(0x5fee4, 0xcb334)` |
| `0xc8092253f515870b` | 0 | `(0xffffffffffffff70, 0xc833c)` |
| `0x233d2daf66329ad5` | 3 | `(0xd7720, 0xc8508)`, `(0x9090953380ba69e9, 0xd4898)` |
| `0xb065122481788741` | 3 | `(0x2a54aab11f811289, 0xc90c8)`, `(0x3bb9323caa001141, 0xd4898)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x127d10`, `== @ 0x127d50`, `== @ 0x127f30`, `== @ 0x127f50`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_12775c_pairs.json` (config `scripts/proof_config_12775c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
