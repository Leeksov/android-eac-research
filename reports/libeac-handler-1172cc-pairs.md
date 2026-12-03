# Handler `0x1172cc`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1172cc_0x1172cc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x9fc05aab1e355255` | 3 | `(0x75d54, 0xd2084)`, `(0x3902b4972a459853, 0xca6b0)` |
| `0x6132f150a75f8635` | 6 | `(0x47d043b87af97122, 0xcb670)`, `(0xdb7ccbe2fe7378ed, 0xcb670)`, `(0xdb7ccbe2fe7378ed, 0xcf150)` |
| `0x3902b4972a459853` | 3 | `(0x35f3c, 0xd00f8)`, `(0xdb7ccbe2fe7378ed, 0xcf150)` |
| `0x8e19260cb22f26ff` | 6 | `(0xf0618221ebc36bd7, 0xd5bd8)`, `(0xf0618221ebc36bd7, 0xd6910)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x117a78`, `!= @ 0x117a80`, `== @ 0x117494`, `== @ 0x1174fc`, `== @ 0x11753c`, `== @ 0x117550`, `== @ 0x117580`, `== @ 0x117a3c`, `== @ 0x117a88`, `== @ 0x117e30`, `== @ 0x118008`, `== @ 0x118048`, `== @ 0x118074`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1172cc_pairs.json` (config `scripts/proof_config_1172cc_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
