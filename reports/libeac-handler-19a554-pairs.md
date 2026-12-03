# Handler `0x19a554`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x19a554_0x19a554.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xf5dfd049e1fdb4b1` | 0 | `(0xffffffffffffff10, 0xc833c)` |
| `0xbcd297a5c7ddd449` | 3 | `(0x73328, 0xc9ff8)`, `(0x73328, 0xca6bc)` |
| `0x89c548e32729d85b` | 6 | `(0x6132f150a75f8635, 0xce0f4)`, `(0x6132f150a75f8635, 0xd8350)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x19a7cc`, `== @ 0x19a7d0`, `== @ 0x19a814`, `== @ 0x19add0`, `== @ 0x19af84`, `== @ 0x19b0bc`, `== @ 0x19b11c`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_19a554_pairs.json` (config `scripts/proof_config_19a554_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
