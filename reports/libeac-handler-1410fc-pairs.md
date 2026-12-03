# Handler `0x1410fc`: target-only exit sets for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1410fc_0x1410fc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe688cae1393c11ab` | 3 | target `0xc9340`, target `0xca900` |
| `0xaa9a49d7e16c0865` | 40 | target `0xc9f48`, target `0xcadb8`, target `0xcbb04`, target `0xcc764`, target `0xcc7a0`, target `0xcfe68` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x141164`, `!= @ 0x1413e8`, `!= @ 0x1413ec`, `!= @ 0x1415a8`, `!= @ 0x1416bc`, `!= @ 0x141710`, `!= @ 0x14177c`, `!= @ 0x141ac0`, `!= @ 0x141b5c`, `!= @ 0x141e2c`, `!= @ 0x141f84`, `< @ 0x141b5c`, `<= @ 0x14174c`, `<= @ 0x1417a8`, `== @ 0x141408`, `== @ 0x14142c`, `== @ 0x14144c`, `== @ 0x14172c`, `== @ 0x141758`, `== @ 0x141794`, `== @ 0x1417b4`, `== @ 0x14195c`, `== @ 0x141ab0`, `== @ 0x141af8` ....

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1410fc_targets.json` (config `scripts/proof_config_1410fc_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
