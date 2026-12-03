# Handler `0x28BE84`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x28be84_0x28be84.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xcdb9a88d02449a4f` | paired | `(0x2cda154cbe5b17b3, 0xcc61c)`, `(0x40f239743c5cdf81, 0xc9c24)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x5fd7eff89e4d3a13` | paired | `(0xd2ee8, 0xcfee4)`, `(0x465be6db8efc09a9, 0xc8758)` | 5 | 6 seeds inside; exact replay 10/10 equal |
| `0xe8860fc4881e8bc9` | paired | `(0xbddcd6cb233bafd, 0xcc61c)`, `(0x40f239743c5cdf81, 0xc9c24)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x97be6132db3299f` | paired | `(0x6b100, 0xd4da4)`, `(0x85950d0d7941b6f7, 0xd07dc)` | 2 | 6 seeds inside; exact replay 10/10 equal |

Total: 8 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x80`, `ctx+0xe0`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 16 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_28be84_pairs.json`, `scripts/proof_config_28be84_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
