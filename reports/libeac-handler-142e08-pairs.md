# Handler `0x142e08`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x142e08_0x142e08.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xa5d22e688c8800a7` | 6 | `(0xb4b00, 0xcc7a0)`, `(0x4dc412ce458a57af, 0xc9ed8)` |
| `0x6626e2e82f54c17f` | 3 | `(0x2ef4bccb21a6c373, 0xd26dc)`, `(0x2ef4bccb21a6c373, 0xd4f20)`, `(0x5b0467056f6b78fb, 0xcde94)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x142f9c`, `== @ 0x142fbc`, `== @ 0x14300c`, `== @ 0x143534`, `== @ 0x143574`, `== @ 0x143578`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_142e08_pairs.json` (config `scripts/proof_config_142e08_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
