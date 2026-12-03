# Handler `0x185770`: target-only exit sets for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x185770_0x185770.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xcb1df949aa9d8b45` | 67 | target `0xcc470`, target `0xcd62c`, target `0xd8130` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x185ff4`, `!= @ 0x1862e4`, `!= @ 0x1864cc`, `!= @ 0x186fa4`, `!= @ 0x186ffc`, `< @ 0x186c0c`, `< @ 0x186dd4`, `<= @ 0x1857d4`, `<= @ 0x185914`, `<= @ 0x18593c`, `<= @ 0x185a10`, `<= @ 0x185a58`, `<= @ 0x185ac4`, `<= @ 0x185af8`, `<= @ 0x18608c`, `<= @ 0x186d78`, `<= @ 0x186f88`, `== @ 0x185818`, `== @ 0x1858b8`, `== @ 0x1858f0`, `== @ 0x18595c`, `== @ 0x1859d4`, `== @ 0x185a20`, `== @ 0x185a98` ....

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 8 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_185770_targets.json` (config `scripts/proof_config_185770_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
