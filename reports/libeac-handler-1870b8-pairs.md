# Handler `0x1870b8`: target-only exit sets for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1870b8_0x1870b8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xd5ed287b4893fc2d` | 6 | target `0xc9654`, target `0xd190c` |
| `0x3680040cc96f36cf` | 6 | target `0xcdda8`, target `0xd83d4` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x187b20`, `== @ 0x187b5c`, `== @ 0x187ba8`, `== @ 0x187bb4`, `== @ 0x187c68`, `== @ 0x18813c`, `== @ 0x188788`, `== @ 0x1887d4`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1870b8_targets.json` (config `scripts/proof_config_1870b8_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
