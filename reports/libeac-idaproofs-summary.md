# idaproofs: exit-set proofs for the 35 handlers left over by proofs-A and proofs-B

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base zero.

## Scope

proofs-A (handlers below `0x1A0000`) left 23 handlers without an exit proof, and proofs-B (handlers at or above `0x1A0000`) left 12. Their failure reasons were:

- Hex-Rays `JUMPOUT` before the terminal (15 handlers).
- No Hex-Rays dump: the handler had no IDA function or sat inside a mis-bounded one (12).
- Context-dependent target or solver timeout in proofs-A (5).
- Unsupported `__CFSUB__` construct (1).
- Hex-Rays "local variable allocation has failed" (2).

## Method

1. **IDA repair.** For each handler, the function start..terminal range was made into one decompilable IDA function, using only bounds and code-creation edits. No renames, comments, types or patches were made, and the database was not saved. Per-handler actions are in `IDA_REPAIR` in `scripts/idaproofs_emit.py` and in each proof config (`ida_repair`). The repairs fall into these patterns:
   - **Wrong entry (5 handlers).** Three functions started 8 bytes early, on dead bytes after a thunk `B`: `0x38A7C`, `0x3D760`, `0x499FC`. Two handler prefixes were code outside any function: `0x102010`, `0x2317D0`. Fixed with `set_start`.
   - **Data island inside the handler (17 handlers).** Every Hex-Rays `JUMPOUT` target was a 4- to 16-byte data item (`DCD`/`DCQ`) in the middle of the linear handler body. The same applied to three thunk-entry targets inside `0xE9DC8` and `0x19B2C4`. These items were converted back to code. Each JUMPOUT handler had exactly one island (two for `0x17A4C4`).
   - **Foreign tail chunks (3 handlers).** Part of the handler body belonged to a thunk function as a tail chunk: `sub_D5490` held part of `0x1B6C60`, `sub_CB1C0` held part of `0xE9DC8`, and `sub_CDCE4` held part of `0x1784E0`. The tail was detached and the handler function was extended to terminal + 4.
   - **No function at all.** Functions were created; every new end is terminal + 4.
2. **Decompilation.** Dumps were saved to `scripts/ida_decompile_redo/<h>_<h>.c`, with the same `// 0x.. @ 0x..` header as the stable dumps. The five largest functions (`0xE9DC8`, `0x1A2AA8`, `0x1F9094`, `0x239894`, `0x266344`) were too slow for the interactive script budget. They were dumped with `ida_hexrays.decompile_many`, and `scripts/idaproofs_extract_dm.py` extracted the function. Hex-Rays warnings printed after the function are kept as `// hexrays-warning:` lines.
   - None of the 30 redo dumps contains `JUMPOUT`.
   - Two (`0x24F33C`, `0x2F568C`) still carry the lvar-allocation warning after `reset_decompiler_information`.
   - The IDA session runs an "unslop" plugin that simplifies a few opaque expressions per function. This is one reason why exact replay is part of acceptance.
   - The five proofs-A failures that already had JUMPOUT-free stable dumps (context-dependent target, timeout, `__CFSUB__`) were re-run on those stable dumps with the proofs-B engine: `0xE6740`, `0x1218A8`, `0x163054`, `0x18CBC0`, `0x10DBE8`.
3. **Proof.** `scripts/idaproofs_prove.py` imports `scripts/proofsB_prove_batch.py` unchanged. Only the dump lookup differs: the redo dump is preferred. It applies the proofs-B analysis and acceptance rule:
   - whole-function symbolic execution (`scripts/proofsB_symexec.py`);
   - Z3 all-SAT of `(ctx+0x310, BR target)`, falling back to target-only;
   - all six recorded seeds lie in the set;
   - four extra Unicorn seeds (6-9) lie in the set;
   - non-abstracted exact replay equals Unicorn whenever it is ground;
   - union over `char` signedness.

   A handler is emitted only when every literal input passes. The emitted configs reproduce through `python3 scripts/idaproofs_prove.py --config <config>`; this was checked on `0x499FC` and `0xE6740`.
4. **Alloc-warning override.** This applies only to `0x24F33C` and `0x2F568C`. The warning line is ignored, and `&STACK[k]` (SP-relative address arithmetic that Hex-Rays could not place in the frame) is modelled as `entry SP + k` with SP unconstrained. SP is zero in concrete replay, so any non-cancelling SP dependence becomes a replay mismatch. An input is accepted only if it passes all checks **and** its exact replay is ground and Unicorn-equal.

## Result

- **Newly proven handlers: 32 of 35** (28 paired, 3 mixed, 1 target-only). 22 come from the proofs-A list and 10 from the proofs-B list.
- **Newly proven literal inputs: 59 of 65**, of which 55 are paired.
- Partial (not counted): 2 handlers, with 1 proven input each. Failed: 1 handler.

| Previous failure | Handlers now proven |
| --- | --- |
| JUMPOUT | all 15: `0xFAFDC 0x134D9C 0x143B98 0x1459B4 0x164308 0x168C78 0x1784E0 0x17A4C4 0x17B03C 0x182018 0x193C00 0x1ACBBC 0x1C4A44 0x1C86FC 0x1CCC8C` |
| no dump | all 12: `0x38A7C 0x3D760 0x499FC 0xE9DC8 0x102010 0x19B2C4 0x1A2AA8 0x1B6C60 0x1F9094 0x2317D0 0x239894 0x266344` |
| proofs-A context-dependent target / timeout / `__CFSUB__` | 5 of 6: `0xE6740 0x1218A8 0x163054 0x18CBC0 0x10DBE8` |
| lvar allocation failed | 0 of 2 (both partial) |

The machine-readable list is `reports/libeac-idaproofs-summary.json` (`emitted` uses the proofs-B triage shape plus `origin`, `previous_reason`, `source` and `replay_ground_inputs`; `triage` covers the failures). The files for each handler are:

- `scripts/proof_<h>_<kind>.json`
- `scripts/proof_config_<h>_<kind>.json`
- `reports/libeac-handler-<h>-pairs.md`

`0x19B2C4` is a branching block. Its proof runs to the sampling terminal `0x19C4EC`, as the samples do, not to the first `cbz`.

## Strength of evidence (59 proven inputs)

- On 39 inputs, exact replay was ground and Unicorn-equal for at least one seed. The other 20 depend on loaded memory, so only sample membership was checked. There were no replay mismatches.
- No extra Unicorn seed errored, and no extra seed fell outside its set.
- 41 inputs rely on the no-alias assumption for stores through non-context pointers.
- 18 use the machine-code `str x20,[sp,#k]` spill binding.
- None needed the `char` signedness union.
- 6 inputs have a single exit; the largest set has 6 elements.

## Remaining failures

| Handler | Status | Reason |
| --- | --- | --- |
| `0x197D9C` | failed (2 inputs) | The target is genuinely data-dependent. The return expression contains `v105 * (int)v35` and `((v30 * C128 + *(OWORD*)(ctx+0x238)) >> 64)`, a 128-bit high word over the free `ctx+0x238/0x240` pair, which this handler also rewrites at the end. Pair and target enumeration are both unbounded (33+) on the stable and the redo dump alike. Proving it needs an invariant on `ctx+0x238/0x240` from preceding handlers. |
| `0x24F33C` | partial (1/2) | `0xdd1e888222fb9e75` is proven (target-only `{0xc9f6c, 0xcea70, 0xd2084}`, replay 10/10 ground-equal). `0x5a08db0939886c41` yields the paired set `{(0xf0,0xc833c), (0xf0,0xca174), (0xb4a50,0xc833c), (0xb4a50,0xca174)}`, which contains all 10 seeds, but replay is non-ground on every seed. Under the stricter alloc-override rule it is not accepted. |
| `0x2F568C` | partial (1/2) | `0xcdff92c438c3e261` is proven (single pair `(0x2bd5cf36387b6229, 0xd65b0)`, replay 10/10). `0x324df777b5c81eed` yields 3 pairs containing all 10 seeds, with non-ground replay; it is not accepted for the same reason. |

## Limits

- IDA edits were made live in the shared `libeac.so` session and were not saved. The redo dumps depend on them, so reproducing a dump requires applying the same repairs (listed in each config) to a fresh database. The proofs themselves need only the dump files.
- The same proofs-B limits apply. The result trusts Hex-Rays up to the terminal `BR`. Sets are conservative, and Boolean combinations are not shown to be reachable. Stores through non-context pointers are assumed not to alias. Runtime reachability, memory and register effects other than `ctx+0x310`, and server policy are not proven.
- These proofs are prospective. The coverage ledger and all proofs-A/proofs-B outputs were left unchanged.
