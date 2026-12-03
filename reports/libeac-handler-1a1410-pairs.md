# Handler `0x1A1410`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_divergent/0x1a1410_0x1a1410.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x2bd8a1d3b9c24ba3` | paired | `(0x95044, 0xc8a50)`, `(0x95044, 0xd56f4)`, `(0x49691f0a5aaa6f2d, 0xcadb8)`, `(0x49691f0a5aaa6f2d, 0xd56f4)` | 4 | 6 seeds inside; exact replay 10/10 equal |
| `0xddbe92f0abeb3647` | paired | `(0x93b4e260d436ed09, 0xc9ed8)`, `(0xd312d4219ab5f4db, 0xd2668)` | 2 | 6 seeds inside; exact replay 10/10 equal |
| `0x5ba362077d94598b` | paired | `(0x866014508dafd9d9, 0xca5c8)`, `(0xb2d94555677c861f, 0xc851c)`, `(0xfa83bb3e59fb2e59, 0xd42d0)` | 5 | 6 seeds inside; exact replay 0/10 equal |

Total: 9 exit elements over 3 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x110`, `ctx+0x118`, `ctx+0x120`, `ctx+0x148`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 27 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_1a1410_pairs.json`, `scripts/proof_config_1a1410_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
