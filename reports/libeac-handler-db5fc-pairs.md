# Handler `0xdb5fc`: paired exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_divergent/0xdb5fc_0xdb5fc.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xbca719b777b36b01` | 6 | `(0xb4b50, 0xc9a30)`, `(0xb4b50, 0xcd378)`, `(0x2772ac5c8c29bba1, 0xcf614)` |
| `0xb3a5083d69aa548f` | 17 | `(0x40ea0, 0xca5f8)`, `(0x734ddcd26061d56b, 0xd607c)`, `(0x8059569d5961bf6f, 0xd7174)`, `(0x8a91213da7625475, 0xd5f94)`, `(0x939b055220a7f527, 0xd57f8)` |

Selector comparison sites (Hex-Rays statement addresses): `!= @ 0xdb92c`, `!= @ 0xdb938`, `!= @ 0xdb968`, `!= @ 0xdba58`, `!= @ 0xdbb48`, `!= @ 0xdbf88`, `<= @ 0xdb9b0`, `== @ 0xdb7b8`, `== @ 0xdb7cc`, `== @ 0xdb93c`, `== @ 0xdbe58`, `== @ 0xdbe88`, `== @ 0xdbed0`, `== @ 0xdc02c`, `== @ 0xdc06c`, `== @ 0xdc090`, `> @ 0xdba60`, `> @ 0xdbb50`, `> @ 0xdbb60`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_db5fc_pairs.json` (config `scripts/proof_config_db5fc_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
