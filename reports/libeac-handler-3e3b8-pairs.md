# Handler `0x3e3b8`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x3e3b8_0x3e3b8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x5ffe436a2afff98d` | 0 | `(0x3fa90, 0xd737c)` |
| `0xc6781feb8cb793f3` | 7 | `(0x45a00, 0xd8130)`, `(0xb4af0, 0xcc470)`, `(0x6af3e56d8ec745e7, 0xcc1ec)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x3ea48`, `< @ 0x3ed58`, `== @ 0x3e5b4`, `== @ 0x3e5e0`, `== @ 0x3e604`, `== @ 0x3ea3c`, `== @ 0x3ea68`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_3e3b8_pairs.json` (config `scripts/proof_config_3e3b8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
