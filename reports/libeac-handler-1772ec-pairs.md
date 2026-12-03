# Handler `0x1772ec`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1772ec_0x1772ec.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xb260ff2d4ab1be5d` | 3 | `(0xaade7aaec26011a7, 0xcc1e0)`, `(0xcd3fe2ae36bbe3b4, 0xd7d50)` |
| `0xff4bf980554d0d4d` | 6 | `(0x8058e90b26e054a4, 0xca0d0)`, `(0x8058e90b26e054a4, 0xd4e0c)`, `(0xaade7aaec26011a7, 0xca0d0)`, `(0xaade7aaec26011a7, 0xd4e0c)` |
| `0x7abd02df509c957` | 3 | `(0x6dfd4b523ca73aeb, 0xcf168)`, `(0xb498708b30931b55, 0xcfdac)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x17755c`, `== @ 0x17758c`, `== @ 0x177598`, `== @ 0x1776c4`, `== @ 0x177754`, `== @ 0x177c5c`, `== @ 0x177c80`, `== @ 0x177cbc`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_1772ec_pairs.json` (config `scripts/proof_config_1772ec_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
