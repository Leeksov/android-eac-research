# Handler `0x14c958`: mixed paired / target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x14c958_0x14c958.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xdad99f609eacda21` | 3 | `(0x5cec8, 0xd22dc)`, `(0x5cec8, 0xd754c)` |
| `0xff0c058dc1d4e3c5` | 6 | `(0x70, 0xc833c)`, `(0xb4a50, 0xce15c)`, `(0xdfed8068fdf665e5, 0xd808c)` |
| `0x4c0d286ca2a07aad` | 18 | target `0xcbefc`, target `0xcc110`, target `0xcc190` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x14cb38`, `!= @ 0x14ce7c`, `!= @ 0x14d04c`, `< @ 0x14cac8`, `< @ 0x14d4dc`, `< @ 0x14d538`, `<= @ 0x14c9b4`, `== @ 0x14c9d8`, `== @ 0x14ca2c`, `== @ 0x14ca80`, `== @ 0x14caec`, `== @ 0x14cb94`, `== @ 0x14ce98`, `== @ 0x14ceb4`, `== @ 0x14d0ec`, `== @ 0x14d11c`, `== @ 0x14d2f0`, `== @ 0x14d41c`, `== @ 0x14d438`, `== @ 0x14d484`, `> @ 0x14ca5c`, `> @ 0x14d4e0`, `> @ 0x14d53c`, `>= @ 0x14ca18`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_14c958_pairs.json` (config `scripts/proof_config_14c958_pairs.json`), `scripts/proof_14c958_targets.json` (config `scripts/proof_config_14c958_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
