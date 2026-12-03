# Handler `0x18CBC0`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), not a proof of runtime reachability or of complete handler effects.

Previous status: proofs-A: solver timeout. IDA repair: none; existing Hex-Rays dump reused.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x18cbc0_0x18cbc0.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xfb50c03fbed3c57d` | paired | `(0x75dc4, 0xcc540)`, `(0x9243a907b24ab1bf, 0xcf150)`, `(0xbcd297a5c7ddd449, 0xcea70)` | 4 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0x441db8462dd99b29` | paired | `(0xd4964, 0xcde5c)`, `(0xbf1c77ee936d3ced, 0xd5bd8)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xb857f7206805e661` | paired | `(0xaf070, 0xc9ff8)`, `(0x9243a907b24ab1bf, 0xcf150)`, `(0xdb7ccbe2fe7378ed, 0xcf150)` | 6 | 6 seeds inside; extra seeds 6-9 inside; exact replay 0/10 equal |

Total: 8 exit elements over 3 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0xe8`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2c8`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 15 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_18cbc0_pairs.json`, `scripts/proof_config_18cbc0_pairs.json`, runner `scripts/idaproofs_prove.py` (proofs-B checks via `scripts/proofsB_prove_batch.py`, engine `scripts/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).
