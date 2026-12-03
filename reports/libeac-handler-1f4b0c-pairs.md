# Handler `0x1F4B0C`: mixed paired/target-only exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x1f4b0c_0x1f4b0c.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xa17d73c4c1bfeb7d` | target only | `0xcaa70`, `0xd3740`, `0xd444c` | 6 | 6 seeds inside; exact replay 0/10 equal |
| `0x3251f77fdf1b7b95` | paired | `(0x6b120, 0xc9bb0)`, `(0x6b120, 0xd65b0)`, `(0x3d760a8ecd2159df, 0xc9bb0)`, `(0x3d760a8ecd2159df, 0xd65b0)` | 8 | 6 seeds inside; exact replay 0/10 equal; char-signedness union |
| `0x484e87640c2238af` | paired | `(0x6b120, 0xc9bb0)` | 8 | 6 seeds inside; exact replay 10/10 equal |

Total: 8 exit elements over 3 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x80`, `ctx+0x148`, `ctx+0x1d8`, `ctx+0x1f0`, `ctx+0x248`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`, `ctx+0x318`, `ctx+0x320`, `ctx+0x328`. Stores through pointers that are not provably context-relative: 3 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_1f4b0c_mixed.json`, `scripts/proof_config_1f4b0c_mixed.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
