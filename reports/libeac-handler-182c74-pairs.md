# Handler `0x182c74`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x182c74_0x182c74.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x84138020a3bfcfe7` | 14 | `(0xb4ad0, 0xcb810)`, `(0x5a600b0040a243f3, 0xcf928)`, `(0x91c197385f540a83, 0xcb964)` |
| `0xd142448bd9a14077` | 16 | `(0xb4ad0, 0xc9dc0)`, `(0xb4ad0, 0xd2e40)`, `(0xd8783508ea72c8e7, 0xd1234)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x18304c`, `!= @ 0x183234`, `!= @ 0x183564`, `!= @ 0x183580`, `!= @ 0x1837bc`, `<= @ 0x182ec8`, `<= @ 0x183610`, `== @ 0x182e14`, `== @ 0x182e98`, `== @ 0x183028`, `== @ 0x183040`, `== @ 0x18321c`, `== @ 0x18348c`, `== @ 0x1834e0`, `== @ 0x183520`, `== @ 0x183558`, `== @ 0x1835c4`, `== @ 0x1835e4`, `== @ 0x183788`, `== @ 0x1837c4`, `== @ 0x1837e8`, `== @ 0x18393c`, `== @ 0x1839a8`, `> @ 0x183740`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_182c74_pairs.json` (config `scripts/proof_config_182c74_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
