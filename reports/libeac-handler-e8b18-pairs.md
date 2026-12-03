# Handler `0xe8b18`: target-only exit sets for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0xe8b18_0xe8b18.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xdbc072c9e6171bd7` | 13 | target `0xccf54`, target `0xcd410`, target `0xd34bc` |
| `0x3dfdfa4fa045427b` | 13 | target `0xcb964`, target `0xcf050` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xe9320`, `< @ 0xe8c90`, `< @ 0xe9b78`, `<= @ 0xe8b80`, `<= @ 0xe8bd0`, `<= @ 0xe8c20`, `<= @ 0xe9ba4`, `<= @ 0xe9d0c`, `== @ 0xe8ba0`, `== @ 0xe8cd0`, `== @ 0xe8d54`, `== @ 0xe91a4`, `== @ 0xe91f0`, `== @ 0xe9220`, `== @ 0xe927c`, `== @ 0xe92d4`, `== @ 0xe9314`, `== @ 0xe936c`, `> @ 0xe9b60`, `> @ 0xe9b8c`, `> @ 0xe9cbc`, `> @ 0xe9ce8`, `> @ 0xe9cfc`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_e8b18_targets.json` (config `scripts/proof_config_e8b18_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
