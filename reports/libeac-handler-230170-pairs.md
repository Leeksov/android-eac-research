# Handler `0x230170`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x230170_0x230170.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x27b046c56ea7971b` | paired | `(0x4c808, 0xd643c)`, `(0x4c808, 0xd7ad8)` | 3 | 6 seeds inside; exact replay 0/10 equal |
| `0xf718e91a5acd4da7` | paired | `(0x6046c, 0xc833c)`, `(0x6046c, 0xd2b28)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0xafede3660e48e9a7` | paired | `(0x7dd50, 0xd50f4)`, `(0xcd3c83bf6eb7dfcf, 0xd3c54)` | 3 | 6 seeds inside; exact replay 0/10 equal |
| `0x2f33c0198652dfbb` | paired | `(0x60444, 0xd4f54)`, `(0x7d89f38433fc1da7, 0xd53b8)` | 6 | 6 seeds inside; exact replay 0/10 equal |

Total: 8 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0xa0`, `ctx+0xf0`, `ctx+0x120`, `ctx+0x168`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x1e0`, `ctx+0x1e8`, `ctx+0x248`, `ctx+0x258`, `ctx+0x2d0`, `ctx+0x310`, `ctx+0x318`. Stores through pointers that are not provably context-relative: 0 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_230170_pairs.json`, `scripts/proof_config_230170_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
