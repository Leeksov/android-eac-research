# Handler `0x18117c`: mixed paired / target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x18117c_0x18117c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xad441681aadcefc9` | 6 | `(0x5140c, 0xcff84)`, `(0x5140c, 0xd7524)`, `(0xfbebcd2e28152241, 0xd6a1c)` |
| `0xee8abfe3976f3871` | 0 | `(0x51928, 0xcd6e0)` |
| `0xce59c65d63c73d99` | 13 | target `0xce1a4`, target `0xd7524` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x181584`, `!= @ 0x1816cc`, `!= @ 0x181dd0`, `<= @ 0x1816e4`, `<= @ 0x181f48`, `== @ 0x18146c`, `== @ 0x181528`, `== @ 0x181550`, `== @ 0x181894`, `== @ 0x1818d8`, `> @ 0x181f18`, `> @ 0x181f54`, `>= @ 0x181f3c`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_18117c_pairs.json` (config `scripts/proof_config_18117c_pairs.json`), `scripts/proof_18117c_targets.json` (config `scripts/proof_config_18117c_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
