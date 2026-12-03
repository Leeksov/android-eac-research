# Handler `0x283FA0`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x283fa0_0x283fa0.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xf280355c980046d9` | paired | `(0x316807bb2a4e9b03, 0xd7f70)`, `(0xad4506449f9d0cce, 0xca6f0)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x613ff49cb9f4aa75` | paired | `(0xaf070, 0xc93e0)`, `(0xc14fa17da9add5db, 0xd269c)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0xfab3bf8785d225f7` | paired | `(0x77d548f5486fb94b, 0xcb8a8)`, `(0x8b12325bbfd03d25, 0xd229c)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x81450f1839e5248b` | paired | `(0xffffffffffffeea0, 0xc833c)` | 3 | 6 seeds inside; exact replay 10/10 equal |

Total: 7 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x80`, `ctx+0x148`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x250`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`, `ctx+0x318`. Stores through pointers that are not provably context-relative: 0 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_283fa0_pairs.json`, `scripts/proof_config_283fa0_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
