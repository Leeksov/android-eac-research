# Handler `0x168C78`: mixed paired/target-only exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), not a proof of runtime reachability or of complete handler effects.

Previous status: JUMPOUT in Hex-Rays output. IDA repair: data item at the JUMPOUT target 0x168fec converted to code; function created.

Method: the whole Hex-Rays function (`scripts/ida_decompile_redo/0x168c78_0x168c78.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0xfb4fbc05e3763961` | paired | `(0x60444, 0xcf534)`, `(0x60444, 0xd5d84)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0x16809dc0ef7b0f51` | paired | `(0x4c808, 0xca0a8)`, `(0x4c808, 0xd6c94)` | 3 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0x6b1049b7c96b84d5` | target only | `0xca0a8`, `0xcfdec`, `0xd6c94` | 9 | 6 seeds inside; extra seeds 6-9 inside; exact replay 10/10 equal |
| `0xdced89dd3ae46043` | paired | `(0x190, 0xc833c)`, `(0xb4a50, 0xd5d84)` | 4 | 6 seeds inside; extra seeds 6-9 inside; exact replay 0/10 equal |

Total: 9 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x80`, `ctx+0xe8`, `ctx+0x120`, `ctx+0x168`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x1e0`, `ctx+0x1e8`, `ctx+0x1f0`, `ctx+0x248`, `ctx+0x258`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x2e8`, `ctx+0x310`, `ctx+0x318`. Stores through pointers that are not provably context-relative: 0 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_168c78_mixed.json`, `scripts/proof_config_168c78_mixed.json`, runner `scripts/idaproofs_prove.py` (proofs-B checks via `scripts/proofsB_prove_batch.py`, engine `scripts/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).
