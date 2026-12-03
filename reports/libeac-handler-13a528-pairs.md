# Handler `0x13a528`: mixed paired / target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x13a528_0x13a528.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xbdd3083d15b6ecfd` | 3 | `(0x4ccf8, 0xd772c)`, `(0x5fa5c942191789f1, 0xd57c0)` |
| `0x572544e30848281b` | 0 | `(0xffffffffffffffd0, 0xc833c)` |
| `0xfcb7f01a62403e71` | 10 | target `0xd09a8`, target `0xd57c0`, target `0xd772c` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x13a6e0`, `== @ 0x13a74c`, `== @ 0x13a7b4`, `== @ 0x13a864`, `== @ 0x13a8cc`, `== @ 0x13a970`, `> @ 0x13a9c8`, `> @ 0x13a9dc`, `> @ 0x13aa10`, `> @ 0x13aa20`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_13a528_pairs.json` (config `scripts/proof_config_13a528_pairs.json`), `scripts/proof_13a528_targets.json` (config `scripts/proof_config_13a528_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
