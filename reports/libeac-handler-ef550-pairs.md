# Handler `0xef550`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xef550_0xef550.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xc5377075779f15d9` | 6 | `(0x494bcfd4f9a5c08b, 0xc9504)`, `(0x4a0eb73df0313605, 0xc9504)`, `(0xec23eb9ae5003b4b, 0xd39c4)` |
| `0x3db806018cc1a3cf` | 3 | `(0x803002c2a75bd8df, 0xd8484)`, `(0xec23eb9ae5003b4b, 0xd39c4)` |
| `0xb7b5ade29d32e77b` | 3 | `(0x494bcfd4f9a5c08b, 0xd3818)`, `(0x4a0eb73df0313605, 0xc8148)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xef818`, `== @ 0xef6d4`, `== @ 0xef904`, `== @ 0xefaf4`, `== @ 0xefb34`, `== @ 0xefb3c`, `== @ 0xefb78`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_ef550_pairs.json` (config `scripts/proof_config_ef550_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
