# Handler `0x1360dc`: mixed paired / target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0x1360dc_0x1360dc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xedc5404283464099` | 6 | `(0xd0260, 0xd5794)`, `(0x4c06a245a4b05f9f, 0xd3728)` |
| `0xcbf894b0841ebf4b` | 3 | `(0x4dec8, 0xce5b4)`, `(0xb4bc0, 0xd173c)`, `(0x4c06a245a4b05f9f, 0xd3728)` |
| `0xfe6420bef5d08d93` | 10 | target `0xd0b98`, target `0xd3c08`, target `0xd4aa0` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x136244`, `!= @ 0x136254`, `<= @ 0x136b00`, `== @ 0x136264`, `== @ 0x136508`, `== @ 0x1365a0`, `== @ 0x1365f0`, `== @ 0x13664c`, `== @ 0x1366b4`, `== @ 0x136744`, `> @ 0x136b20`, `> @ 0x136b58`, `> @ 0x136b5c`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1360dc_pairs.json` (config `scripts/proof_config_1360dc_pairs.json`), `scripts/proof_1360dc_targets.json` (config `scripts/proof_config_1360dc_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
