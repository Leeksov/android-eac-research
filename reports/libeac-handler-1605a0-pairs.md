# Handler `0x1605a0`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1605a0_0x1605a0.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xd0dc7861eb5ab97d` | 6 | `(0x4c100, 0xd0fac)`, `(0x339bf99bf45fbcc9, 0xd7cb4)` |
| `0x9b2d8355901490e9` | 6 | `(0x4c460, 0xcc4d8)`, `(0x4c460, 0xd001c)` |
| `0x2b92799d48559f65` | 3 | `(0x4dfe4, 0xcc4d8)`, `(0x4dfe4, 0xd24ac)` |
| `0x6e2ca30548bdee0f` | 6 | `(0x4c7f8, 0xd67f0)`, `(0xb50fbec9c9759f71, 0xc8ae0)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x16075c`, `== @ 0x160794`, `== @ 0x160810`, `== @ 0x160b20`, `== @ 0x160ba4`, `== @ 0x160c70`, `== @ 0x160cb4`, `== @ 0x160cec`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1605a0_pairs.json` (config `scripts/proof_config_1605a0_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
