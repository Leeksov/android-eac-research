# Handler `0x18a168`: target-only exit sets for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x18a168_0x18a168.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe13f2a1ffe8f5e83` | 23 | target `0xcdec8`, target `0xceb88`, target `0xd242c`, target `0xd4e00`, target `0xd5514`, target `0xd64dc` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x18a7ec`, `<= @ 0x18a300`, `== @ 0x18a530`, `== @ 0x18a540`, `== @ 0x18a804`, `== @ 0x18a848`, `== @ 0x18a8c4`, `== @ 0x18a8e4`, `== @ 0x18a960`, `== @ 0x18a994`, `== @ 0x18a9f0`, `== @ 0x18a9fc`, `== @ 0x18aa68`, `== @ 0x18aa78`, `== @ 0x18aae0`, `== @ 0x18ab3c`, `== @ 0x18ab78`, `> @ 0x18a32c`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 8 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_18a168_targets.json` (config `scripts/proof_config_18a168_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
