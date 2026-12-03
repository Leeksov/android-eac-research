# proofs-B: automatic exit-set proofs for handlers at or above `0x1A0000`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base zero.

## Method

`scripts/proofsB_symexec.py` generalises the config-driven tail pipeline (`scripts/prove_parsed_handler.py`). It needs no per-handler bindings. It executes the whole Hex-Rays function symbolically with C integer semantics. Declared widths and signedness, promotions, Hex-Rays part macros, `__PAIR*__`, carries, rotates and if/else merges are modelled. `x20` points to a symbolic context. `ctx+0x8=-0xB62` and `ctx+0x310` is the literal input. Every other context slot, entry register and memory word is free. A relational sub-expression that the literal state does not decide is replaced by a free Boolean, and identical conditions share one Boolean. Z3 all-SAT then enumerates `(ctx+0x310 at the BR, BR target)` until UNSAT. If the pairs are not finite, it enumerates the target alone (target-only depth). One machine-code fact is used. Stack slots that receive `str x20,[sp,#k]` before `x20` is modified are bound to the context pointer, because Hex-Rays elides some of these spills.

Each input is accepted only after these checks:

1. All six recorded synthetic seeds lie in the set.
2. Four new Unicorn seeds (6-9) lie in the set.
3. The non-abstracted pseudocode, evaluated on each seed's concrete random context, reproduces the Unicorn `(state, target)` exactly whenever the result is ground.
4. Handlers that declare `char` locals are run with both signednesses. The union is taken and flagged.

A handler is emitted only when every identified literal input passes.

Regression on inputs already proven in the ledger (`reports/libeac-proofsB-regression.json`): 90 equal, 6 strictly tighter (samples still inside), 1 looser, 6 unsupported, and none incompatible.

## Result

- Handlers in scope: 246. These are the published-ledger candidates with start `>= 0x1A0000` that were not yet proven.
- **Newly proven handlers: 234** (202 paired, 24 mixed, 8 target-only).
- **Newly proven literal inputs: 606**, of which 572 are paired.
- Partial handlers (some inputs proven; not counted): 0, with 0 proven inputs. Failed handlers: 12.

Failure reasons per input:

| Reason | Inputs |
| --- | ---: |
| unsupported: JUMPOUT in pseudocode (decompilation stops before terminal) | 9 |
| no Hex-Rays dump available | 6 |
| unsupported: Hex-Rays local variable allocation failed | 4 |

Per-handler reports are `reports/libeac-handler-<addr>-pairs.md`. Machine-readable results are `scripts/proof_<addr>_{pairs,targets,mixed}.json`, with configs in `scripts/proof_config_*`. Triage is in `reports/libeac-proofsB-triage.json`. Prospective ledger counts are in `reports/libeac-proofsB-prospective-ledger-summary.json`; the published ledger was not modified.

## Strength of evidence across the proven inputs

- Exact replay was ground and equal for at least one seed on 449 inputs. On the other 157 inputs the result depends on loaded memory, so only sample membership is checked.
- 445 inputs contain stores through non-context pointers and rely on the no-alias assumption.
- 93 inputs use the machine-code `str x20,[sp,#k]` spill binding.
- 4 inputs needed the union over `char` signedness.
- 71 inputs have a single exit. The largest set has 9 elements.

## Limits

- The result relies on Hex-Rays fidelity up to the terminal `BR`. Exact replay covers only the concrete path that random contexts take. When the result depends on memory loads, replay is not ground; the set still contains every sample.
- Stores through pointers that are not provably context-relative are assumed not to alias context slots.
- Each set is conservative. Boolean combinations are not shown to be reachable. Runtime reachability, memory and register effects other than `ctx+0x310`, and server policy are not proven.
- `0x1DEA88` and `0x295090` (RX checksum loops) are covered only for their literal inputs. The computed-state selector is in `libeac-jni-text-checksum.md`.
