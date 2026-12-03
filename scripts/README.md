# scripts/

Python used to produce the reports. These are research drivers, not a product. Most analysis goes through a few reusable engines; the rest are per-stream drivers that call them. Paths resolve from the repo root. Many need the (not-included) Hex-Rays dumps or a local IDA database.

## Core engines & libraries (reused everywhere)

| Module | Role |
| --- | --- |
| `devirt_probe.py` | the Unicorn harness (`run(...)`); imported by ~40 drivers |
| `proofsA_symexec.py`, `proofsB_symexec.py` | whole-function symbolic execution of Hex-Rays → handler exit sets |
| `prove_parsed_handler.py`, `idaproofs_prove.py` | run one proof from a config |
| `build_coverage_ledger.py` | rebuild `reports/libeac-coverage-ledger.json` |
| `extract_hexrays_exit.py` | parse/translate Hex-Rays tails for the provers |
| `model_probe.py`, `model2_probe.py` | the fixed JNI_OnLoad / thread-scheduler models |
| `checksum2_lib.py`, `checksum2_model.py` | the integrity-checksum model |
| `reporters2_common.py`, `reporters2_inbound.py`, `reporters2_session.py` | reporter pipeline / transport |
| `serversim_probe.py` | synthetic server-exchange harness |
| `vm_index.py`, `vm_dis.py`, `vm_lift.py` | flattening/VM analysis and the lifter |
| `hashpred_solve.py` | hash-predicate family solver |
| `eos2_static.py`, `eos2_sdk_invoker.py` | EOS SDK boundary checks |

## Drivers by stream (prefix)

`checksum_*`, `checksum2_*` — integrity checks · `crypto_*` — AES-GCM + record ciphers · `reporters_*`, `reporters2_*` — reporter pipeline · `serversim_*` — transport/session · `vm_*` — flattening/lift · `build_eos_*`, `eos_*`, `trace_eos_*` — EOS maps · `trace_*_reporter*` — per-reporter JNI traces · `bridge*`, `audit_bridge_*`, `build_bridge_*` — bridge writes · `model_*`, `model2_*` — execution model.

## Notes

- The per-handler proof configs/results were consolidated into `reports/libeac-handler-exit-sets.json`; regenerate full detail with the `proofs*_symexec.py` engines.
- Superseded one-off provers (pre-batch `prove_handler_*`, `check_*_tail`) and byproduct sample dumps were removed; the engines above cover the same ground parameterically.
