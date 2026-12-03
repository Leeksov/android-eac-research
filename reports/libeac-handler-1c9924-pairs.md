# Handler `0x1C9924`: paired exits for 3 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x1c9924_0x1c9924.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x7c45aec02d857107` | paired | `(0xb4a70, 0xc8e08)`, `(0xb4a70, 0xd2dd8)`, `(0xb4a70, 0xdcda8)`, `(0x50bf6723803ee891, 0xc18b8)`, `(0x50bf6723803ee891, 0xcb888)`, `(0x50bf6723803ee891, 0xd5858)` | 7 | 6 seeds inside; exact replay 10/10 equal |
| `0xee9ddf1f63cdc203` | paired | `(0x50bf6723803ee891, 0xca9a0)`, `(0x50bf6723803ee891, 0xd4970)`, `(0x50bf6723803ee891, 0xde940)`, `(0x6ed84eb0b643b96c, 0xca9a0)`, `(0x6ed84eb0b643b96c, 0xd4970)`, `(0x6ed84eb0b643b96c, 0xde940)`, `(0x95868dd19c6d7d11, 0xc5a1c)`, `(0x95868dd19c6d7d11, 0xcf9ec)`, `(0x95868dd19c6d7d11, 0xd99bc)` | 10 | 6 seeds inside; exact replay 0/10 equal |
| `0x4a8cf1a518cf5809` | paired | `(0x17e51f0a69a9fb07, 0xcdddc)`, `(0x17e51f0a69a9fb07, 0xd7dac)` | 3 | 6 seeds inside; exact replay 10/10 equal |

Total: 17 exit elements over 3 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x0`, `ctx+0x78`, `ctx+0x80`, `ctx+0xa8`, `ctx+0x1c0`, `ctx+0x1d8`, `ctx+0x200`, `ctx+0x248`, `ctx+0x258`, `ctx+0x2b8`, `ctx+0x2c0`, `ctx+0x2d0`, `ctx+0x310`. Stores through pointers that are not provably context-relative: 6 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_1c9924_pairs.json`, `scripts/proof_config_1c9924_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
