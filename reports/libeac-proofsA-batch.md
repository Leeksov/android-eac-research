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
| [`0x36554`](libeac-handler-36554-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0x39a18`](libeac-handler-39a18-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x3b2f4`](libeac-handler-3b2f4-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x3e3b8`](libeac-handler-3e3b8-pairs.md) | pairs | 2 | 2 | 7 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x4e7f0`](libeac-handler-4e7f0-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x7298c`](libeac-handler-7298c-pairs.md) | mixed | 4 | 3 | 3 |  |
| [`0x73530`](libeac-handler-73530-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0x74164`](libeac-handler-74164-pairs.md) | pairs | 3 | 3 | 11 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xd9ad8`](libeac-handler-d9ad8-pairs.md) | pairs | 3 | 3 | 9 |  |
| [`0xdb5fc`](libeac-handler-db5fc-pairs.md) | pairs | 2 | 2 | 17 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xdc4d8`](libeac-handler-dc4d8-pairs.md) | pairs | 3 | 3 | 9 |  |
| [`0xdd25c`](libeac-handler-dd25c-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0xe7448`](libeac-handler-e7448-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0xe7e8c`](libeac-handler-e7e8c-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0xe8b18`](libeac-handler-e8b18-pairs.md) | targets | 2 | 0 | 13 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xef550`](libeac-handler-ef550-pairs.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xf00ac`](libeac-handler-f00ac-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0xf11a0`](libeac-handler-f11a0-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0xf1bc8`](libeac-handler-f1bc8-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0xf2460`](libeac-handler-f2460-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0xf408c`](libeac-handler-f408c-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0xf48a4`](libeac-handler-f48a4-pairs.md) | targets | 3 | 0 | 6 |  |
| [`0xf5e80`](libeac-handler-f5e80-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0xf683c`](libeac-handler-f683c-pairs.md) | pairs | 1 | 1 | 6 |  |
| [`0xf766c`](libeac-handler-f766c-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0xf8ea4`](libeac-handler-f8ea4-pairs.md) | targets | 2 | 0 | 3 |  |
| [`0xfde8c`](libeac-handler-fde8c-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0xfeecc`](libeac-handler-feecc-pairs.md) | pairs | 3 | 3 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0xff9b0`](libeac-handler-ff9b0-pairs.md) | pairs | 1 | 1 | 10 |  |
| [`0x100a7c`](libeac-handler-100a7c-pairs.md) | pairs | 1 | 1 | 0 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x103f88`](libeac-handler-103f88-pairs.md) | mixed | 2 | 1 | 17 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x105120`](libeac-handler-105120-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x105f68`](libeac-handler-105f68-pairs.md) | targets | 2 | 0 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x107554`](libeac-handler-107554-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x108798`](libeac-handler-108798-pairs.md) | targets | 2 | 0 | 10 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x109f60`](libeac-handler-109f60-pairs.md) | pairs | 3 | 3 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x10ac18`](libeac-handler-10ac18-pairs.md) | pairs | 2 | 2 | 9 |  |
| [`0x10b400`](libeac-handler-10b400-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x10c3a8`](libeac-handler-10c3a8-pairs.md) | pairs | 2 | 2 | 15 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x10ed04`](libeac-handler-10ed04-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x10f7c0`](libeac-handler-10f7c0-pairs.md) | pairs | 2 | 2 | 9 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x111370`](libeac-handler-111370-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x112068`](libeac-handler-112068-pairs.md) | mixed | 3 | 2 | 6 |  |
| [`0x112a7c`](libeac-handler-112a7c-pairs.md) | pairs | 4 | 4 | 9 |  |
| [`0x113770`](libeac-handler-113770-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x1169e8`](libeac-handler-1169e8-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x1172cc`](libeac-handler-1172cc-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x1182e0`](libeac-handler-1182e0-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x118a90`](libeac-handler-118a90-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x1199b4`](libeac-handler-1199b4-pairs.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x11ac34`](libeac-handler-11ac34-pairs.md) | pairs | 4 | 4 | 8 |  |
| [`0x11bbac`](libeac-handler-11bbac-pairs.md) | pairs | 1 | 1 | 12 |  |
| [`0x11cff4`](libeac-handler-11cff4-pairs.md) | pairs | 1 | 1 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x11df90`](libeac-handler-11df90-pairs.md) | pairs | 1 | 1 | 0 |  |
| [`0x11ea94`](libeac-handler-11ea94-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x11f7cc`](libeac-handler-11f7cc-pairs.md) | pairs | 1 | 1 | 0 |  |
| [`0x120768`](libeac-handler-120768-pairs.md) | pairs | 2 | 2 | 10 |  |
| [`0x1227d8`](libeac-handler-1227d8-pairs.md) | targets | 1 | 0 | 15 |  |
| [`0x124120`](libeac-handler-124120-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x124c1c`](libeac-handler-124c1c-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x126414`](libeac-handler-126414-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x12775c`](libeac-handler-12775c-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x128100`](libeac-handler-128100-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x128968`](libeac-handler-128968-pairs.md) | pairs | 2 | 2 | 17 |  |
| [`0x129650`](libeac-handler-129650-pairs.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x12a184`](libeac-handler-12a184-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x12a9d8`](libeac-handler-12a9d8-pairs.md) | pairs | 1 | 1 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x12e164`](libeac-handler-12e164-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x1343a4`](libeac-handler-1343a4-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x1360dc`](libeac-handler-1360dc-pairs.md) | mixed | 3 | 2 | 10 |  |
| [`0x138eac`](libeac-handler-138eac-pairs.md) | mixed | 2 | 1 | 10 |  |
| [`0x139ba8`](libeac-handler-139ba8-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x13a528`](libeac-handler-13a528-pairs.md) | mixed | 3 | 2 | 10 |  |
| [`0x13aab4`](libeac-handler-13aab4-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x13b3a0`](libeac-handler-13b3a0-pairs.md) | targets | 1 | 0 | 19 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x13cfe0`](libeac-handler-13cfe0-pairs.md) | targets | 3 | 0 | 3 |  |
| [`0x13e09c`](libeac-handler-13e09c-pairs.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x13e8a8`](libeac-handler-13e8a8-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x140078`](libeac-handler-140078-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0x1410fc`](libeac-handler-1410fc-pairs.md) | targets | 2 | 0 | 40 |  |
| [`0x142e08`](libeac-handler-142e08-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x144694`](libeac-handler-144694-pairs.md) | pairs | 4 | 4 | 16 |  |
| [`0x1451a4`](libeac-handler-1451a4-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x1489d4`](libeac-handler-1489d4-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x149450`](libeac-handler-149450-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x149e4c`](libeac-handler-149e4c-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x14afdc`](libeac-handler-14afdc-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x14c958`](libeac-handler-14c958-pairs.md) | mixed | 3 | 2 | 18 |  |
| [`0x14d818`](libeac-handler-14d818-pairs.md) | targets | 1 | 0 | 3 |  |
| [`0x14f26c`](libeac-handler-14f26c-pairs.md) | targets | 1 | 0 | 0 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x154630`](libeac-handler-154630-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x154fc4`](libeac-handler-154fc4-pairs.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x155744`](libeac-handler-155744-pairs.md) | pairs | 3 | 3 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x15605c`](libeac-handler-15605c-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x156a8c`](libeac-handler-156a8c-pairs.md) | pairs | 2 | 2 | 6 |  |
| [`0x157cd0`](libeac-handler-157cd0-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x158494`](libeac-handler-158494-pairs.md) | pairs | 1 | 1 | 6 |  |
| [`0x158d94`](libeac-handler-158d94-pairs.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1596bc`](libeac-handler-1596bc-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x15a114`](libeac-handler-15a114-pairs.md) | targets | 1 | 0 | 3 |  |
| [`0x15ba10`](libeac-handler-15ba10-pairs.md) | targets | 2 | 0 | 3 |  |
| [`0x15df00`](libeac-handler-15df00-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0x1605a0`](libeac-handler-1605a0-pairs.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16a5b0`](libeac-handler-16a5b0-pairs.md) | targets | 1 | 0 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16b89c`](libeac-handler-16b89c-pairs.md) | pairs | 4 | 4 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x16c0d8`](libeac-handler-16c0d8-pairs.md) | pairs | 1 | 1 | 0 |  |
| [`0x16f25c`](libeac-handler-16f25c-pairs.md) | pairs | 1 | 1 | 21 |  |
| [`0x172888`](libeac-handler-172888-pairs.md) | pairs | 4 | 4 | 6 |  |
| [`0x173de0`](libeac-handler-173de0-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x1756f8`](libeac-handler-1756f8-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x176b74`](libeac-handler-176b74-pairs.md) | pairs | 4 | 4 | 3 |  |
| [`0x1772ec`](libeac-handler-1772ec-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x18117c`](libeac-handler-18117c-pairs.md) | mixed | 3 | 2 | 13 |  |
| [`0x182c74`](libeac-handler-182c74-pairs.md) | pairs | 2 | 2 | 16 |  |
| [`0x183e8c`](libeac-handler-183e8c-pairs.md) | mixed | 2 | 1 | 14 |  |
| [`0x184eb4`](libeac-handler-184eb4-pairs.md) | pairs | 3 | 3 | 3 |  |
| [`0x185770`](libeac-handler-185770-pairs.md) | targets | 1 | 0 | 67 |  |
| [`0x1870b8`](libeac-handler-1870b8-pairs.md) | targets | 2 | 0 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x188a48`](libeac-handler-188a48-pairs.md) | pairs | 1 | 1 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18a168`](libeac-handler-18a168-pairs.md) | targets | 1 | 0 | 23 |  |
| [`0x18b200`](libeac-handler-18b200-pairs.md) | targets | 1 | 0 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18d6d0`](libeac-handler-18d6d0-pairs.md) | pairs | 4 | 4 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x18e07c`](libeac-handler-18e07c-pairs.md) | pairs | 1 | 1 | 3 |  |
| [`0x18f8ec`](libeac-handler-18f8ec-pairs.md) | pairs | 2 | 2 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1912e0`](libeac-handler-1912e0-pairs.md) | pairs | 2 | 2 | 3 |  |
| [`0x19245c`](libeac-handler-19245c-pairs.md) | mixed | 2 | 1 | 16 |  |
| [`0x19335c`](libeac-handler-19335c-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x194d00`](libeac-handler-194d00-pairs.md) | pairs | 2 | 2 | 6 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x195fd4`](libeac-handler-195fd4-pairs.md) | targets | 3 | 0 | 3 |  |
| [`0x1974c0`](libeac-handler-1974c0-pairs.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x1990b8`](libeac-handler-1990b8-pairs.md) | pairs | 3 | 3 | 3 | stack access outside the addressed local treated as opaque scratch memory |
| [`0x19a554`](libeac-handler-19a554-pairs.md) | pairs | 3 | 3 | 6 |  |
| [`0x19c4f0`](libeac-handler-19c4f0-pairs.md) | pairs | 2 | 2 | 9 |  |
| [`0x19fc54`](libeac-handler-19fc54-pairs.md) | pairs | 2 | 2 | 6 |  |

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
