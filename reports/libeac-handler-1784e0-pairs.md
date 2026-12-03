# Handler `0x1784E0`: paired exits for 1 literal input

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), not a proof of runtime reachability or of complete handler effects.

Previous status: JUMPOUT in Hex-Rays output. IDA repair: tail chunk 0x178e14-0x17a4c4 (the JUMPOUT target) detached from thunk owner sub_CDCE4; function end set to 0x17a4c4.

Method: the whole Hex-Rays function (`scripts/ida_decompile_redo/0x1784e0_0x1784e0.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xbd1597dcfb43a5dd` | paired | `(0x5571c8e652f2857b, 0xca1d0)`, `(0x89689e8bdb662075, 0xcbf3c)`, `(0x95868dd19c6d7d11, 0xd0bd8)`, `(0x98b752e4c4ad3025, 0xd0bd8)`, `(0xdc6c2544b5d6cc1b, 0xd0bd8)`, `(0xecabed26a4e2f4a9, 0xd0bd8)` | 16 | 6 seeds inside; extra seeds 6-9 inside; exact replay 0/10 equal |

Total: 6 exit elements over 1 input. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x78`, `ctx+0xa8`, `ctx+0xe0`, `ctx+0x110`, `ctx+0x118`, `ctx+0x148`, `ctx+0x160`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x200`, `ctx+0x2a8`, `ctx+0x2b8`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 6 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_1784e0_pairs.json`, `scripts/proof_config_1784e0_pairs.json`, runner `scripts/idaproofs_prove.py` (proofs-B checks via `scripts/proofsB_prove_batch.py`, engine `scripts/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).
