# Handler `0x103f88`: mixed paired / target-only exits for 2 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x103f88_0x103f88.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0x3dc9c623ff70205b` | 3 | `(0x7da24a7a2bba2ad7, 0xc851c)`, `(0xe3b3ccb3c0e5ba99, 0xcbb04)` |
| `0xcc0a75d21f7c4f71` | 17 | target `0xca5c8`, target `0xce240`, target `0xd2a38` |

Selector comparison sites (Hex-Rays statement addresses): `< @ 0x104f00`, `<= @ 0x104900`, `<= @ 0x104ee8`, `== @ 0x104884`, `== @ 0x1048b0`, `== @ 0x104904`, `== @ 0x104958`, `== @ 0x1049cc`, `== @ 0x104b0c`, `== @ 0x104b44`, `== @ 0x104db0`, `== @ 0x104de8`, `== @ 0x104e2c`, `> @ 0x104968`, `> @ 0x104f14`, `> @ 0x104f34`, `> @ 0x10501c`, `>= @ 0x104928`.

Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 16 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory.

Evidence: `scripts/proof_103f88_pairs.json` (config `scripts/proof_config_103f88_pairs.json`), `scripts/proof_103f88_targets.json` (config `scripts/proof_config_103f88_targets.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
