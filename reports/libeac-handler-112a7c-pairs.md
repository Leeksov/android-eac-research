# Handler `0x112a7c`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x112a7c_0x112a7c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x22eb26bc9a69c1a7` | 3 | `(0x3490dd8706fa6133, 0xd48fc)`, `(0x6af3e56d8ec745e7, 0xcc1ec)` |
| `0x9a07291e0975d8eb` | 3 | `(0xb7321c0719f4cc5, 0xd607c)`, `(0x216ae1e042f2b129, 0xd231c)` |
| `0xbb244c3403c70c03` | 3 | `(0x5afe6e2723281dbd, 0xd0af4)`, `(0x9a07291e0975d8eb, 0xca4e0)` |
| `0x5a0e63a464cf95bf` | 9 | `(0x4180ab2c35914cc3, 0xcbe6c)`, `(0xf96e55e3571d06d7, 0xd4e00)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x11301c`, `!= @ 0x113090`, `!= @ 0x1130a4`, `!= @ 0x1130cc`, `== @ 0x112c30`, `== @ 0x112c44`, `== @ 0x112cf8`, `== @ 0x112d28`, `== @ 0x112d34`, `== @ 0x113010`, `== @ 0x113020`, `== @ 0x113268`, `== @ 0x1132bc`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_112a7c_pairs.json` (config `scripts/proof_config_112a7c_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
