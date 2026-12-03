# Handler `0x1990b8`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays body (`scripts/ida_decompile_stable/0x1990b8_0x1990b8.c`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap 32).

| Literal state | Selectors | Conservative exit set `(next state, target)` |
| --- | ---: | --- |
| `0xbce74f48a77ff107` | 3 | `(0x91c197385f540a83, 0xcb964)`, `(0x91c197385f540a83, 0xd72f8)` |
| `0xd3018a8d840c0319` | 3 | `(0x236655b3971b938b, 0xd229c)`, `(0x91c197385f540a83, 0xd7db8)` |
| `0x44d0a8fa94a7d2e5` | 3 | `(0xdcb751464d975e21, 0xc8b90)`, `(0xdcb751464d975e21, 0xce8f0)` |

Selector comparison sites (Hex-Rays statement addresses): `== @ 0x1992d0`, `== @ 0x199340`, `== @ 0x199fb4`, `== @ 0x19a00c`, `== @ 0x19a074`, `== @ 0x19a0d0`.

Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; an additional 24 Unicorn runs on the real bytes (seeds 100-107) also lie inside it. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.

Modelling assumptions: stack access outside the addressed local treated as opaque scratch memory; stores through non-context pointers assumed not to alias context slots.

Evidence: `scripts/proof_1990b8_pairs.json` (config `scripts/proof_config_1990b8_pairs.json`), engine `scripts/proofsA_symexec.py`, runner `scripts/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).
