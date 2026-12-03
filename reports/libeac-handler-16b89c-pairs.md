# Handler `0x16b89c`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x16b89c_0x16b89c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xbdd3c558b33fad73` | 3 | `(0xb4bd0, 0xcd008)`, `(0xb4bd0, 0xd1c00)` |
| `0x3bcac01fe3976b37` | 0 | `(0xb4bd0, 0xcc820)` |
| `0x40547168d99639d1` | 3 | `(0xb4bd0, 0xccdf0)`, `(0x202086f2d589560b, 0xc95d4)` |
| `0x15b2573ebfd0dfc9` | 0 | `(0xffffffffffffffe0, 0xc833c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x16bbe8`, `== @ 0x16bc70`, `== @ 0x16bce0`, `== @ 0x16bd84`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_16b89c_pairs.json` (config `scripts/proof_config_16b89c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
