# 09 · Evidence & reproduction

[← index](../README.md)

## Evidence levels

Every claim in the reports is tagged with one of these. Keep them apart — a synthetic path is not a device observation.

```mermaid
flowchart LR
    S["① Static<br/>ELF bytes, IDA, RTTI, formulas"] --> L["② Local proof<br/>z3 equivalence of a block"]
    L --> Y["③ Synthetic<br/>Unicorn, artificial inputs"] --> A["④ Android / server<br/>NOT observed"]
```

1. **Static** — ELF bytes, IDA cross-references, imports, RTTI, calls, local formulas.
2. **Local proof** — bit-vector equivalence / enumeration for a given block under stated preconditions. A target set may be conservative; it is not a proof that each target is reachable.
3. **Synthetic run** — Unicorn with artificial JNI, libc, files, properties and context. Shows a possible path under that model, not device behaviour.
4. **Android runtime and server** — not observed in this work. What actually runs in-game and what the server decides cannot be inferred from the client.

## Layout

| Folder | Contents |
| --- | --- |
| `docs/` | these topic pages |
| `reports/` | write-ups (`.md`) and machine-readable artifacts (`.json`), including [`handlers.md`](../reports/handlers.md) and the consolidated [`libeac-handler-exit-sets.json`](../reports/libeac-handler-exit-sets.json) |
| `scripts/` | Python: proof engines, emulator probes, builders. Per-handler proof configs/results were consolidated into `reports/libeac-handler-exit-sets.json`; regenerate full detail with the symbolic-execution engines. |

## Reproduction

Dependencies are in [`requirements.txt`](../requirements.txt) (z3, unicorn, capstone, pyelftools). Scripts compute paths from the repo root. Some checks need Hex-Rays dumps (`scripts/ida_decompile_*`, not included) or a local IDA database; place a verified `libeac.so` at `reports/libeac.so` and `libEOSSDK.so` at `scripts/native/libEOSSDK.so` for byte-level scripts.

- Local SMT proofs: `scripts/prove_parsed_handler.py` with a `scripts/proof_config_*.json`; batched via `scripts/proofsA_symexec.py` / `scripts/proofsB_symexec.py`.
- Offline emulation: `scripts/devirt_probe.py` (and `scripts/model_probe.py`, `scripts/model2_probe.py`).
- Checksum model: `scripts/checksum2_model.py`. Transport/session: `scripts/serversim_*.py`. Crypto: `scripts/crypto_*.py`.

Always cross-check the config, the source pseudocode and the ledger status before trusting a result. This is a research set, not a turnkey devirtualizer.
