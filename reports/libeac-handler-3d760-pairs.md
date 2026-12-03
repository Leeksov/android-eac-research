# Handler `0x3D760`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), not a proof of runtime reachability or of complete handler effects.

Previous status: no Hex-Rays dump. IDA repair: function entry moved from 0x3d758 to 0x3d760 (dead bytes after thunk `B` at 0x3d754).

Method: the whole Hex-Rays function (`scripts/ida_decompile_redo/0x3d760_0x3d760.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x6139daf5f987d977` | paired | `(0xd25a4, 0xc9a64)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xd8a9a8820e47e34d` | paired | `(0xd25a4, 0xcced8)`, `(0xd25a4, 0xd16a0)`, `(0x63d5fada890680b5, 0xcced8)`, `(0x63d5fada890680b5, 0xd16a0)` | 9 | 6 seeds inside; extra seeds 6-9 inside; exact replay 0/10 equal |
| `0x40bc495a9c425ba3` | paired | `(0xa6d631c38b202b13, 0xcca24)`, `(0xa6d631c38b202b13, 0xd16a0)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0x715cdd26983e46eb` | paired | `(0xd25a4, 0xd6c38)`, `(0x63d5fada890680b5, 0xcadd0)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |

Total: 9 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0xe8`, `ctx+0x1d8`, `ctx+0x2c0`, `ctx+0x2c8`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 24 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_3d760_pairs.json`, `scripts/proof_config_3d760_pairs.json`, runner `scripts/idaproofs_prove.py` (proofs-B checks via `scripts/proofsB_prove_batch.py`, engine `scripts/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).
