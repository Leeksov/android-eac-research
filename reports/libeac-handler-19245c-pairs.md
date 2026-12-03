# Handler `0x19245c`: mixed paired / target-only exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x19245c_0x19245c.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xe40eecf2b7f6fe3f` | 16 | `(0xb4ad0, 0xd75b4)`, `(0xb7ea9b17d174d061, 0xd0df4)`, `(0xdfcb20324e2b7479, 0xcfe5c)` |
| `0x54c07bce858d982d` | 10 | target `0xd3914`, target `0xd6128`, target `0xd6e74` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0x192c34`, `<= @ 0x192514`, `== @ 0x1926c0`, `== @ 0x1926d4`, `== @ 0x192748`, `== @ 0x1928d4`, `== @ 0x19298c`, `== @ 0x1929f8`, `== @ 0x192a50`, `== @ 0x192aa0`, `== @ 0x192bfc`, `== @ 0x19304c`, `== @ 0x193080`, `> @ 0x192b5c`, `> @ 0x1930b4`, `> @ 0x1930b8`, `> @ 0x1930e0`, `>= @ 0x1928d8`, `>= @ 0x1930d8`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_19245c_pairs.json` (config `scripts/proof_config_19245c_pairs.json`), `scripts/proof_19245c_targets.json` (config `scripts/proof_config_19245c_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
