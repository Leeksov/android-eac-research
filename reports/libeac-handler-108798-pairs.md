# Handler `0x108798`: target-only exit sets for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x108798_0x108798.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x27b860daa6283ac5` | 6 | target `0xcbf3c`, target `0xd3e6c`, target `0xd80bc` |
| `0xe9ca54318b9998dd` | 10 | target `0xd13f8`, target `0xd3bfc`, target `0xd3e6c` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x10891c`, `!= @ 0x109790`, `== @ 0x108924`, `== @ 0x108938`, `== @ 0x1095c0`, `== @ 0x10961c`, `== @ 0x109824`, `== @ 0x109a0c`, `== @ 0x109abc`, `== @ 0x109ac0`, `> @ 0x109d44`, `> @ 0x109d64`, `> @ 0x109df8`, `> @ 0x109dfc`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_108798_targets.json` (config `scripts/proof_config_108798_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
