# Handler `0x138eac`: mixed paired / target-only exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x138eac_0x138eac.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x30d60d51ac11767d` | 3 | `(0x4e59c, 0xcb994)`, `(0xfec7c72d5d396755, 0xd53b8)` |
| `0xf8294baef0d2b873` | 10 | target `0xcb714`, target `0xd7ad8`, target `0xd8194` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x139064`, `== @ 0x1390c0`, `== @ 0x1394ec`, `== @ 0x139538`, `== @ 0x139668`, `== @ 0x139758`, `> @ 0x139a44`, `> @ 0x139a48`, `> @ 0x139a80`, `> @ 0x139a90`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_138eac_pairs.json` (config `scripts/proof_config_138eac_pairs.json`), `scripts/proof_138eac_targets.json` (config `scripts/proof_config_138eac_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
