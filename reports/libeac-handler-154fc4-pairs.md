# Handler `0x154fc4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x154fc4_0x154fc4.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x8793fbce4f29a54d` | 3 | `(0xffffffffffffffb0, 0xc833c)` |
| `0x8587fd035321573` | 3 | `(0x78744, 0xd1b98)`, `(0xd29c4, 0xcd0e4)` |
| `0xf175c1692fa5c4eb` | 3 | `(0x7be60, 0xd31cc)`, `(0x7be60, 0xd6d58)` |
| `0xed8b88ace94ab359` | 3 | `(0x7c75c, 0xccb28)`, `(0x7c75c, 0xce8a4)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x155148`, `== @ 0x155194`, `== @ 0x155230`, `== @ 0x155298`, `== @ 0x155358`, `== @ 0x155364`, `== @ 0x1553bc`, `== @ 0x1553e8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_154fc4_pairs.json` (config `scripts/proof_config_154fc4_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
