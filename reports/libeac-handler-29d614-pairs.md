# Handler `0x29D614`: mixed paired/target-only exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x29d614_0x29d614.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xd57d2b33a1020699` | paired | `(0x557fe08f6225e8d5, 0xd1a80)`, `(0x557fe08f6225e8d5, 0xd7320)`, `(0x557fe08f6225e8d5, 0xdcbc0)`, `(0x93a7aed6d457cb03, 0xd09d0)`, `(0x93a7aed6d457cb03, 0xd6270)`, `(0x93a7aed6d457cb03, 0xdbb10)` | 7 | 6 seeds inside; exact replay 0/10 equal |
| `0x93a7aed6d457cb03` | paired | `(0xd2c78, 0xc57f4)`, `(0xd2c78, 0xcb094)`, `(0xd2c78, 0xd0934)`, `(0x6cae50b670fec1fb, 0xca54c)`, `(0x6cae50b670fec1fb, 0xcfdec)`, `(0x6cae50b670fec1fb, 0xd568c)` | 7 | 6 seeds inside; exact replay 0/10 equal |
| `0x1d2ea382a12a7183` | paired | `(0x4c810, 0xd0d58)`, `(0x4c810, 0xd65f8)` | 3 | 6 seeds inside; exact replay 0/10 equal |
| `0xb53808768b9255cf` | target only | `0xca54c`, `0xcf5a0`, `0xcfdec`, `0xd4e40`, `0xd568c`, `0xda6e0` | 7 | 6 seeds inside; exact replay 0/10 equal |

Total: 20 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x2b8`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 4 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_29d614_mixed.json`, `scripts/proof_config_29d614_mixed.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
