"""Driver: lift + validate every virtual block of JNI_OnLoad, sub_36134, sub_36548.

Emits outputs/libeac-lift-effects.json (one record per (handler,input_state) block):
machine-fit register effects, z3 proof status per written slot, proven exit edges,
and the symbolic-vs-Unicorn match rate.  See work/lift_handlers.py for the method.
"""
from __future__ import annotations

_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
import sys
import time
from pathlib import Path

FIN = Path(_REPO + "")
sys.path.insert(0, str(FIN / "work"))
import lift_handlers as L  # noqa: E402

SKEL = json.load((FIN.parent / "android-eac-research" / "outputs" / "libeac-vm-jni-onload-lifted.json").open())
FUNCS = {f["function"]: f for f in SKEL["functions"]}
TARGETS = ["JNI_OnLoad", "sub_36134", "sub_36548"]
OUT = FIN / "outputs" / "libeac-lift-effects.json"


def lift_block(handler_hex: str, state_hex: str, skel_exits):
    h = int(handler_hex, 16)
    st = int(state_hex, 16)
    t0 = time.time()
    rec = {"handler": handler_hex, "state": state_hex}
    ch = L.characterize(h, st, fit_trials=8, check_trials=6)
    rec["characterization"] = ch
    ex, eerr = L.symbolic(h, st)
    rec["symbolic_ok"] = eerr is None
    rec["symbolic_error"] = eerr
    # per-slot z3 proof status
    proofs = {}
    if ex is not None and "slots" in ch:
        for off, entry in ch["slots"].items():
            proofs[hex(off)] = L.prove_slot(ex, off, entry).get("z3")
    rec["z3_slot_status"] = proofs
    rec["proven_exits"] = L.proven_exits(h, st)
    rec["skeleton_exits"] = skel_exits
    rec["validation"] = L.validate_pure_ctx(h, st, trials=5)
    rec["seconds"] = round(time.time() - t0, 1)
    return rec


def main():
    out = {"sample_sha256": SKEL["sample_sha256"],
           "method": "scripts/lift_handlers.py; machine=Unicorn real-byte replay, "
                     "z3=proofsB_symexec symbolic store proof, exits=proof_<h>_pairs.json",
           "functions": {}}
    for fname in TARGETS:
        f = FUNCS[fname]
        seen = {}
        blocks = []
        for b in f["blocks"]:
            key = (b["handler"], b["state"])
            if key in seen:
                seen[key]["skeleton_visits"] += b.get("visits", 1)
                continue
            print(f"[{fname}] {b['handler']}/{b['state']} ...", flush=True)
            rec = lift_block(b["handler"], b["state"], b.get("exits"))
            rec["skeleton_visits"] = b.get("visits", 1)
            rec["trace_index"] = b.get("first_trace_index")
            seen[key] = rec
            blocks.append(rec)
            sl = rec["characterization"].get("slots", {})
            z = rec["z3_slot_status"]
            nprov = sum(1 for v in z.values() if v == "proven_all_inputs")
            v = rec["validation"]
            print(f"    {len(sl)} slots, z3-proven {nprov}, "
                  f"val {v.get('match')}/{v.get('total')} ({rec['seconds']}s)", flush=True)
        out["functions"][fname] = {"stub": f["stub"], "blocks": blocks}
    OUT.write_text(json.dumps(out, indent=1))
    print("WROTE", OUT, flush=True)


if __name__ == "__main__":
    main()
