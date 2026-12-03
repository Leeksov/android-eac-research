# Handler `0x112068`: mixed paired / target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x112068_0x112068.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xca83152dc9c174d7` | 3 | `(0x5fb54, 0xd0d18)`, `(0x4af20e36964594b3, 0xd7cc0)` |
| `0xbdd38a0020586f11` | 3 | `(0x5fb54, 0xd7454)`, `(0x5fb54, 0xd8728)` |
| `0x30b619b433671dc1` | 6 | target `0xcaa70`, target `0xd2494`, target `0xd8870` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x1124c4`, `== @ 0x1121c8`, `== @ 0x1123dc`, `== @ 0x112468`, `== @ 0x11248c`, `== @ 0x11253c`, `== @ 0x112570`, `== @ 0x1125cc`, `== @ 0x1127f4`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_112068_pairs.json` (config `scripts/proof_config_112068_pairs.json`), `scripts/proof_112068_targets.json` (config `scripts/proof_config_112068_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
