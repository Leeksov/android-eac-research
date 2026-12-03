# Handler `0x10f7c0`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x10f7c0_0x10f7c0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe7b7026e6b276b7d` | 6 | `(0x515d38e151bfafa9, 0xcf294)`, `(0x515d38e151bfafa9, 0xd1aa8)`, `(0xca27baee42910fff, 0xd1e04)` |
| `0xdb5db5162244cca9` | 9 | `(0x706ad9e83b8f19e3, 0xcc7c8)`, `(0xd733b333e77f7d49, 0xd6618)`, `(0xdb56a25795673a87, 0xd4258)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x10fa14`, `== @ 0x10fa54`, `== @ 0x10fa9c`, `== @ 0x10fac0`, `== @ 0x10fc18`, `== @ 0x10fc58`, `== @ 0x10fca4`, `== @ 0x10fee4`, `== @ 0x10ff20`, `== @ 0x10ff68`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_10f7c0_pairs.json` (config `scripts/proof_config_10f7c0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
