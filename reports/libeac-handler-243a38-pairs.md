# Handler `0x243A38`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x243a38_0x243a38.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x361a1edc3eabacd5` | paired | `(0xb4b40, 0xcbbf0)`, `(0xb4b40, 0xcf308)` | 3 | 6 seeds inside; exact replay 0/10 equal |
| `0xaa9fbe78b6565537` | paired | `(0x49510, 0xd6bb4)`, `(0xe09d265c34fe42ab, 0xce9b0)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0xf8136ce29b5449f9` | paired | `(0x36128, 0xcb060)`, `(0x72e57b2be8db3fb3, 0xcff78)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x51a0cf084971b8df` | paired | `(0xce930, 0xcc434)`, `(0xc8a700f1fc8b77ff, 0xcc674)` | 5 | 6 seeds inside; exact replay 0/10 equal |

Total: 8 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0xe8`, `ctx+0x110`, `ctx+0x118`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x1e8`, `ctx+0x2b8`, `ctx+0x2c8`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 52 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_243a38_pairs.json`, `scripts/proof_config_243a38_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
