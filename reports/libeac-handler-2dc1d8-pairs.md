# Handler `0x2DC1D8`: paired exits for 4 literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.

Method: the whole Hex-Rays function (`scripts/ida_decompile_stable/0x2dc1d8_0x2dc1d8.c`) was executed symbolically with C integer semantics (declared widths and signedness, Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. Boolean combinations are not shown to be reachable.

| Literal state | Depth | Conservative exit set | Free selectors | Checks |
| --- | --- | --- | ---: | --- |
| `0x339bf99bf45fbcc9` | paired | `(0x4c810, 0xc833c)`, `(0x4c810, 0xc989c)` | 2 | 6 seeds inside; exact replay 10/10 equal |
| `0x6e27a3b126ca6915` | paired | `(0xc85ec, 0xd162c)`, `(0x91fd91b5a26a4375, 0xc7580)`, `(0x91fd91b5a26a4375, 0xc8ae0)`, `(0x91fd91b5a26a4375, 0xca040)` | 7 | 6 seeds inside; exact replay 10/10 equal; char-signedness union |
| `0xa4c3d596c1a8bff7` | paired | `(0x4c808, 0xd66d0)`, `(0x4c808, 0xd7c30)`, `(0x4c808, 0xd9190)`, `(0xcd250, 0xce3b4)`, `(0xcd250, 0xcf914)`, `(0xcd250, 0xd0e74)` | 7 | 6 seeds inside; exact replay 10/10 equal |
| `0xe9831f652db89125` | paired | `(0x4c808, 0xcbd48)`, `(0x4c808, 0xcd2a8)`, `(0x4c808, 0xce808)`, `(0xcfe23875a1d67e39, 0xd2bec)`, `(0xcfe23875a1d67e39, 0xd414c)`, `(0xcfe23875a1d67e39, 0xd56ac)` | 6 | 6 seeds inside; exact replay 10/10 equal |

Total: 18 exit elements over 4 inputs. Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground ("exact replay").

Context slots written by the pseudocode (any input): `ctx+0x80`, `ctx+0xe8`, `ctx+0x120`, `ctx+0x1d8`, `ctx+0x248`, `ctx+0x2b8`, `ctx+0x2c8`, `ctx+0x2d0`, `ctx+0x310`, `ctx+0x318`. Stores through pointers that are not provably context-relative: 20 (assumed not to alias context slots). Values of memory writes other than `ctx+0x310` are not part of this result.

Assumptions: Hex-Rays pseudocode (scripts/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR; ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained; stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores); relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable).

Evidence: `scripts/proof_2dc1d8_pairs.json`, `scripts/proof_config_2dc1d8_pairs.json`, runner `scripts/proofsB_prove_batch.py` with `scripts/proofsB_symexec.py`, [proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).
