# Handler `0xdc4d8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xdc4d8_0xdc4d8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x419f903816a5c1f3` | 3 | `(0x96890ee2227f3edb, 0xcce70)`, `(0x96890ee2227f3edb, 0xcf120)` |
| `0x65d0f2ed5cb1d4fb` | 9 | `(0x160, 0xc833c)`, `(0xb4a50, 0xd253c)`, `(0xdb63644deb14382f, 0xd08e8)` |
| `0xba842b1d98ece205` | 6 | `(0xaf078, 0xd597c)`, `(0x891ad16d6f682725, 0xd4180)`, `(0xa32e88af3249baf1, 0xd5ccc)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xdcb84`, `== @ 0xdc7c8`, `== @ 0xdcb74`, `== @ 0xdcbc0`, `== @ 0xdcbf0`, `== @ 0xdcc2c`, `== @ 0xdcd24`, `== @ 0xdced0`, `== @ 0xdcef8`, `== @ 0xdcf14`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_dc4d8_pairs.json` (config `scripts/proof_config_dc4d8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
