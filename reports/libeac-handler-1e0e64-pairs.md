# Handler `0x1E0E64`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x1e0e64_0x1e0e64.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x11da35058663f87f` | paired | `(0x4c100, 0xcccfc)`, `(0x4c100, 0xd3804)` | 3 | 6 seeds inside; exact replay 10/10 equal |
| `0x2a6719e6a89a4463` | paired | `(0x4c888, 0xd6e20)`, `(0xbf2cae778e852b69, 0xc8dd8)`, `(0xbf2cae778e852b69, 0xcf8e0)`, `(0xbf2cae778e852b69, 0xd63e8)` | 7 | 6 seeds inside; exact replay 10/10 equal |
| `0xa403e03bd2dfacef` | paired | `(0x4c810, 0xc1834)`, `(0x4c810, 0xc833c)`, `(0x4c810, 0xcc248)`, `(0x4c810, 0xcee44)`, `(0x4c810, 0xd2d50)`, `(0x4c810, 0xd9858)` | 7 | 6 seeds inside; exact replay 10/10 equal |
| `0xda799c33019a15eb` | paired | `(0x6b100, 0xcd440)`, `(0x6b100, 0xd3f48)`, `(0x6b100, 0xdaa50)`, `(0x34ca6f1755579def, 0xc8dd8)`, `(0x34ca6f1755579def, 0xcf8e0)`, `(0x34ca6f1755579def, 0xd63e8)` | 7 | 6 seeds inside; exact replay 10/10 equal |

Total: 18 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`, `ctx+0x318`. Stores through pointers that are not provably context-relative: 12 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_1e0e64_pairs.json`, `scripts/proof_config_1e0e64_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
