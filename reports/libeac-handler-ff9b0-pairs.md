# Handler `0xff9b0`: paired exits for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0xff9b0_0xff9b0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x5da4fceaeb99b3f5` | 10 | `(0x494bcfd4f9a5c08b, 0xd3818)`, `(0x4a0eb73df0313605, 0xc8148)`, `(0x4a0eb73df0313605, 0xd1934)`, `(0xb8fcf1aac6e921af, 0xd1934)`, `(0xdf4d825a02828e89, 0xc8148)`, `(0xdf4d825a02828e89, 0xd1934)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xfff38`, `!= @ 0xfffcc`, `!= @ 0xfffe0`, `!= @ 0xfffec`, `== @ 0x1003dc`, `== @ 0x100508`, `== @ 0xffb64`, `== @ 0xffb70`, `== @ 0xfffb0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 8 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_ff9b0_pairs.json` (config `scripts/proof_config_ff9b0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
