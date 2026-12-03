# proofs-A: automated exit-set proofs for handlers below `0x1A0000`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base zero.

## Method

`scripts/proofsA_symexec.py` replaces the per-handler manual binding step of `prove_parsed_handler.py`. It parses the complete Hex-Rays body of a handler (pycparser, Hex-Rays macros such as `LODWORD`, `HIDWORD`, `__PAIR64__`, `__CFADD__` modelled bit-exactly) and executes it with typed 64-bit Z3 bit-vectors. The x20 context pointer is a symbol; `ctx+0x310` holds the literal input state and `ctx+0x8` the image delta `-0xB62`, matching every earlier proof. All other context slots, memory, registers and body-call results are opaque symbols. Each comparison or truth test that is not constant once the literal state is substituted becomes a free Boolean selector (identical comparisons share one), which over-approximates correlated checks. `if`/`else` is merged with `If` terms; branches containing `return` fork paths. The final value of `ctx+0x310` and the computed tail-call target are enumerated exactly with AllSAT (cap 32 distinct values, 30 s per query).

A handler counts as proven only if **every** identified literal input gives an exact finite target set, every six-seed synthetic sample (seeds 0-5) lies inside it, the config-driven rerun (`scripts/proofsA_prove.py`) reproduces it, and eight extra Unicorn runs per input on the real bytes (seeds 100-107, `scripts/proofsA_unicorn_check.py`) also lie inside it. Pairs are claimed when the next state is also a finite set; otherwise the row is target-only (next state depends on non-literal context, or Hex-Rays did not link the state store to the x20 context).

Validation against the hand-configured proofs (`scripts/proofsA_regression.py`, results in `scripts/proofsA_regression_results.json`): 73 pairs_equal, 2 pairs_subset_of_ref, 19 targets_equal, 4 targets_subset_of_ref (subset = engine set strictly tighter than the manually configured one).

## Result

- Handlers attempted (below `0x1A0000`, not yet in the ledger): **157**.
- Newly proven handlers: **134** (mixed: 10, pairs: 105, targets: 19).
- Newly proven literal inputs: **338**, of which **296** with `(next state, target)` pairs.
- Ledger counts if these are added (computed with a patched scratch copy of `build_coverage_ledger.py`; shared outputs not rewritten): **182/451** handlers, **466/1137** literal inputs, of which 402 paired. These totals include only this stream's additions; additions from the `>= 0x1A0000` stream are separate.

## Newly proven handlers

| Handler | Kind | Inputs | Paired inputs | Max selectors | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| [`0x36554`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0x39a18`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x3b2f4`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x3e3b8`](handlers.md) | pairs | 2 | 2 | 7 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x4e7f0`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x7298c`](handlers.md) | mixed | 4 | 3 | 3 |  |
| [`0x73530`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0x74164`](handlers.md) | pairs | 3 | 3 | 11 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xd9ad8`](handlers.md) | pairs | 3 | 3 | 9 |  |
| [`0xdb5fc`](handlers.md) | pairs | 2 | 2 | 17 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xdc4d8`](handlers.md) | pairs | 3 | 3 | 9 |  |
| [`0xdd25c`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0xe7448`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0xe7e8c`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0xe8b18`](handlers.md) | targets | 2 | 0 | 13 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xef550`](handlers.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xf00ac`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0xf11a0`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0xf1bc8`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0xf2460`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0xf408c`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0xf48a4`](handlers.md) | targets | 3 | 0 | 6 |  |
| [`0xf5e80`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0xf683c`](handlers.md) | pairs | 1 | 1 | 6 |  |
| [`0xf766c`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0xf8ea4`](handlers.md) | targets | 2 | 0 | 3 |  |
| [`0xfde8c`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0xfeecc`](handlers.md) | pairs | 3 | 3 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xff9b0`](libeac-handler-ff9b0-pairs.md) | pairs | 1 | 1 | 10 |  |
| [`0x100a7c`](handlers.md) | pairs | 1 | 1 | 0 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x103f88`](handlers.md) | mixed | 2 | 1 | 17 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x105120`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x105f68`](handlers.md) | targets | 2 | 0 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x107554`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x108798`](handlers.md) | targets | 2 | 0 | 10 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x109f60`](handlers.md) | pairs | 3 | 3 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x10ac18`](handlers.md) | pairs | 2 | 2 | 9 |  |
| [`0x10b400`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x10c3a8`](handlers.md) | pairs | 2 | 2 | 15 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x10ed04`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x10f7c0`](handlers.md) | pairs | 2 | 2 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x111370`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x112068`](handlers.md) | mixed | 3 | 2 | 6 |  |
| [`0x112a7c`](handlers.md) | pairs | 4 | 4 | 9 |  |
| [`0x113770`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x1169e8`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x1172cc`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x1182e0`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x118a90`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x1199b4`](handlers.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x11ac34`](handlers.md) | pairs | 4 | 4 | 8 |  |
| [`0x11bbac`](handlers.md) | pairs | 1 | 1 | 12 |  |
| [`0x11cff4`](handlers.md) | pairs | 1 | 1 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x11df90`](handlers.md) | pairs | 1 | 1 | 0 |  |
| [`0x11ea94`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x11f7cc`](handlers.md) | pairs | 1 | 1 | 0 |  |
| [`0x120768`](handlers.md) | pairs | 2 | 2 | 10 |  |
| [`0x1227d8`](handlers.md) | targets | 1 | 0 | 15 |  |
| [`0x124120`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x124c1c`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x126414`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x12775c`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x128100`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x128968`](handlers.md) | pairs | 2 | 2 | 17 |  |
| [`0x129650`](handlers.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x12a184`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x12a9d8`](handlers.md) | pairs | 1 | 1 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x12e164`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x1343a4`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x1360dc`](handlers.md) | mixed | 3 | 2 | 10 |  |
| [`0x138eac`](handlers.md) | mixed | 2 | 1 | 10 |  |
| [`0x139ba8`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x13a528`](handlers.md) | mixed | 3 | 2 | 10 |  |
| [`0x13aab4`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x13b3a0`](handlers.md) | targets | 1 | 0 | 19 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x13cfe0`](handlers.md) | targets | 3 | 0 | 3 |  |
| [`0x13e09c`](handlers.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x13e8a8`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x140078`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0x1410fc`](handlers.md) | targets | 2 | 0 | 40 |  |
| [`0x142e08`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x144694`](handlers.md) | pairs | 4 | 4 | 16 |  |
| [`0x1451a4`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x1489d4`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x149450`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x149e4c`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x14afdc`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x14c958`](handlers.md) | mixed | 3 | 2 | 18 |  |
| [`0x14d818`](handlers.md) | targets | 1 | 0 | 3 |  |
| [`0x14f26c`](handlers.md) | targets | 1 | 0 | 0 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x154630`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x154fc4`](handlers.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x155744`](handlers.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x15605c`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x156a8c`](handlers.md) | pairs | 2 | 2 | 6 |  |
| [`0x157cd0`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x158494`](handlers.md) | pairs | 1 | 1 | 6 |  |
| [`0x158d94`](handlers.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1596bc`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x15a114`](handlers.md) | targets | 1 | 0 | 3 |  |
| [`0x15ba10`](handlers.md) | targets | 2 | 0 | 3 |  |
| [`0x15df00`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0x1605a0`](handlers.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16a5b0`](handlers.md) | targets | 1 | 0 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16b89c`](handlers.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16c0d8`](handlers.md) | pairs | 1 | 1 | 0 |  |
| [`0x16f25c`](handlers.md) | pairs | 1 | 1 | 21 |  |
| [`0x172888`](handlers.md) | pairs | 4 | 4 | 6 |  |
| [`0x173de0`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x1756f8`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x176b74`](handlers.md) | pairs | 4 | 4 | 3 |  |
| [`0x1772ec`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x18117c`](handlers.md) | mixed | 3 | 2 | 13 |  |
| [`0x182c74`](handlers.md) | pairs | 2 | 2 | 16 |  |
| [`0x183e8c`](handlers.md) | mixed | 2 | 1 | 14 |  |
| [`0x184eb4`](handlers.md) | pairs | 3 | 3 | 3 |  |
| [`0x185770`](handlers.md) | targets | 1 | 0 | 67 |  |
| [`0x1870b8`](handlers.md) | targets | 2 | 0 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x188a48`](handlers.md) | pairs | 1 | 1 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18a168`](handlers.md) | targets | 1 | 0 | 23 |  |
| [`0x18b200`](handlers.md) | targets | 1 | 0 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18d6d0`](handlers.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18e07c`](handlers.md) | pairs | 1 | 1 | 3 |  |
| [`0x18f8ec`](handlers.md) | pairs | 2 | 2 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1912e0`](handlers.md) | pairs | 2 | 2 | 3 |  |
| [`0x19245c`](handlers.md) | mixed | 2 | 1 | 16 |  |
| [`0x19335c`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x194d00`](handlers.md) | pairs | 2 | 2 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x195fd4`](handlers.md) | targets | 3 | 0 | 3 |  |
| [`0x1974c0`](handlers.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1990b8`](handlers.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x19a554`](handlers.md) | pairs | 3 | 3 | 6 |  |
| [`0x19c4f0`](handlers.md) | pairs | 2 | 2 | 9 |  |
| [`0x19fc54`](handlers.md) | pairs | 2 | 2 | 6 |  |

## Triage of unproven handlers

| Reason | Handlers |
| --- | ---: |
| Hex-Rays output contains `JUMPOUT` (decompiler did not follow control flow) | 11 |
| no Hex-Rays pseudocode was exported for the handler | 6 |
| target depends on non-literal context/memory values after Boolean abstraction (AllSAT cap exceeded) | 4 |
| pseudocode construct outside the modelled subset | 1 |
| Z3 returned unknown / timed out | 1 |

| Handler | Primary reason | Inputs with exact sets |
| --- | --- | --- |
| `0x38a7c` | no_hexrays_dump | 0/? |
| `0x3d760` | no_hexrays_dump | 0/? |
| `0x499fc` | no_hexrays_dump | 0/? |
| `0xe6740` | context_dependent_target | 0/1 |
| `0xe9dc8` | no_hexrays_dump | 0/? |
| `0xfafdc` | hexrays_jumpout | 0/1 |
| `0x102010` | no_hexrays_dump | 0/? |
| `0x10dbe8` | unsupported_construct | 0/1 |
| `0x1218a8` | context_dependent_target | 0/2 |
| `0x134d9c` | hexrays_jumpout | 0/2 |
| `0x143b98` | hexrays_jumpout | 0/1 |
| `0x1459b4` | hexrays_jumpout | 0/1 |
| `0x163054` | context_dependent_target | 0/1 |
| `0x164308` | hexrays_jumpout | 0/1 |
| `0x168c78` | hexrays_jumpout | 0/4 |
| `0x1784e0` | hexrays_jumpout | 0/1 |
| `0x17a4c4` | hexrays_jumpout | 0/4 |
| `0x17b03c` | hexrays_jumpout | 0/1 |
| `0x182018` | hexrays_jumpout | 0/1 |
| `0x18cbc0` | solver_unknown_timeout | 2/3 |
| `0x193c00` | hexrays_jumpout | 0/1 |
| `0x197d9c` | context_dependent_target | 0/2 |
| `0x19b2c4` | no_hexrays_dump | 0/? |

## Limits

Trust base: Hex-Rays output fidelity (the sample cross-checks detected 0 disagreements among proven handlers but cannot rule out errors on unobserved paths), C integer semantics as printed, stores through non-context pointers assumed not to alias context slots, and body calls assumed not to modify context slots. Every listed alternative beyond the observed pairs is a conservative Boolean outcome, not a demonstrated path. No memory/register side effects beyond `ctx+0x310`, runtime reachability, or server policy are claimed.

Files: `scripts/proofsA_symexec.py` (engine), `scripts/proofsA_batch.py` (batch), `scripts/proofsA_prove.py` (config runner), `scripts/proofsA_unicorn_check.py`, `scripts/proofsA_regression.py`, `scripts/proofsA_emit.py`; raw results `scripts/proofsA_batch_results.json`; [summary](libeac-proofsA-summary.json); [triage](libeac-proofsA-triage.json).
