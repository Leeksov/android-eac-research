# Handler `0x17A4C4`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), not a proof of runtime reachability or of complete handler effects.

Previous status: JUMPOUT in Hex-Rays output. IDA repair: data items at the JUMPOUT target 0x17ac44 and at 0x17ae54 converted to code; function created.

Method: the whole Hex-Rays function (`scripts/ida_decompile_redo/0x17a4c4_0x17a4c4.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xa86fc5d06e9c9945` | paired | `(0xd50c0, 0xd2cc4)`, `(0x7c2ae0406fde4b57, 0xd3c54)`, `(0xb9f1ccc6a730e0d9, 0xd2cc4)` | 6 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xa41894da66f898a9` | paired | `(0xd50c0, 0xd19e0)`, `(0xb9f1ccc6a730e0d9, 0xd53b8)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xe48a524acdf2e8f5` | paired | `(0x4c810, 0xc859c)`, `(0x4c810, 0xd7ad8)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xb91977642da57c5b` | paired | `(0x603fc, 0xceafc)`, `(0xd50c0, 0xd19e0)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |

Total: 9 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x98`, `ctx+0xa0`, `ctx+0xf0`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x1f8`, `ctx+0x258`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 16 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_17a4c4_pairs.json`, `scripts/proof_config_17a4c4_pairs.json`, runner `scripts/idaproofs_prove.py` (proofs-B checks via `scripts/proofsB_prove_batch.py`, engine `scripts/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).
