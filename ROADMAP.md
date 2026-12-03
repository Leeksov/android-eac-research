# Roadmap — open questions

1. **Block bodies (lift to pseudo-C).** A control-flow skeleton exists (`scripts/vm_lift.py`). Next: map context slots back to registers, resolve the per-state comparison chain, drop the dummy-slot predication, and emit pseudo-C per function — starting with `JNI_OnLoad`, `sub_36134`, `sub_36548`.
2. **Remaining handlers.** `0x197D9C` (target depends on slots `+0x238`/`+0x240`; needs constraints from earlier handlers). One input each of `0x24F33C` / `0x2F568C` passes every check except exact replay. Plus 7 handlers and 5 functions still unlinked in the function map.
3. **Proof tightening.** Apply/verify the 7 target-only → pairs upgrade candidates; prune the 5 implausible z3 alternatives using selector constraints; re-check the no-alias assumption.
4. **Checksum.** Derive `T`, the fold and the `ctx+0x168` range bounds statically (currently machine-fits); reduce the stage-1 `MIX` finalizer to a closed form (needs a full-loop symbolic trace); reduce the per-pass `K` computation to an expression; explain the other bits of the `ctx+0x168` flag word.
5. **Reporters.** The protected code that drains the parked list `cEAC+0x1D68`; the header bytes 0–37 and the root/hardware/integrity record bodies (separate payload builders); session-key install via the DH exchange (needs a real server; the key-exchange message body layout is unknown); v5/v6 → transport packing (needs session state).
6. **IDA.** Function-bound fixes from the idaproofs pass live only in the open session; the database must be saved manually to keep them (the re-decompiled dumps are already captured).
7. **Android runtime and server.** Not observed. Server-side policy enforcement cannot be inferred from the client.
