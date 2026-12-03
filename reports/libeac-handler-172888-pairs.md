# Handler `0x172888`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x172888_0x172888.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x33ed5bdc40e7f74f` | 3 | `(0x2df977ce9f9308c9, 0xcc9fc)`, `(0x2df977ce9f9308c9, 0xd1934)` |
| `0xdbdac92e8dea332d` | 3 | `(0xdbdac92e8dea332d, 0xcd304)`, `(0xec23eb9ae5003b4b, 0xd39c4)` |
| `0x3e2504bfd9fcba87` | 6 | `(0x7f8fb95a17990bcf, 0xcd7ec)`, `(0xdde3d44b110faf07, 0xc8ea8)` |
| `0xc819eb31f2650d05` | 3 | `(0x94e24, 0xc833c)`, `(0x94e24, 0xd6eb4)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x172a40`, `== @ 0x172ac8`, `== @ 0x172c80`, `== @ 0x172cf8`, `== @ 0x172d4c`, `== @ 0x172dbc`, `== @ 0x172df4`, `== @ 0x172df8`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 32 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Evidence: `scripts/proof_172888_pairs.json` (config `scripts/proof_config_172888_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
