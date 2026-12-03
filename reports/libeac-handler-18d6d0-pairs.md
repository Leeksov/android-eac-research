# Handler `0x18d6d0`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x18d6d0_0x18d6d0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xca5e9345d6264591` | 6 | `(0xb4b40, 0xcd854)`, `(0x4994e9cd8a9c7a2b, 0xcdffc)` |
| `0x4994e9cd8a9c7a2b` | 3 | `(0x40748, 0xcbbf0)`, `(0x40748, 0xd6f4c)` |
| `0xff3e138c0a2e4895` | 3 | `(0x40748, 0xd2d8c)`, `(0xed46cba8650969b9, 0xd339c)` |
| `0xf24f78ba2eba18ef` | 3 | `(0x40748, 0xc9968)`, `(0xed46cba8650969b9, 0xd339c)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x18d828`, `== @ 0x18dac8`, `== @ 0x18db28`, `== @ 0x18db80`, `== @ 0x18dbe0`, `== @ 0x18dc94`, `== @ 0x18ddf0`, `== @ 0x18de24`, `== @ 0x18de44`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_18d6d0_pairs.json` (config `scripts/proof_config_18d6d0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
