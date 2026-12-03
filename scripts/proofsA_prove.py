"""proofs-A config runner: re-derive one proof file from a proof_config_*.json.

Usage: python3 work/proofsA_prove.py work/proof_config_<addr>_<kind>.json

Config keys: sample_sha256, handler, source, output, kind ('pairs'|'targets'),
allsat_cap, solver_timeout_ms, cases[{state}].  No manual bindings: the whole
Hex-Rays body is executed symbolically by work/proofsA_symexec.py with
ctx+0x310 = literal state and ctx+0x8 = -0xB62; every non-constant comparison
becomes a free Boolean atom (sound over-approximation).  The run fails (exit
code 1, no output written) if any case is not an exact finite set, or if any
six-seed synthetic sample (seeds 0..5) lies outside the derived set.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

BASE = Path(str(Path(__file__).resolve().parents[1]) + "")
sys.path.insert(0, str(BASE / "work"))
from proofsA_symexec import analyze_state  # noqa: E402


def samples(handler: str, state: str) -> set[tuple[int, int]]:
    out = set()
    for name in ("libeac-sampled-handler-exits.json", "libeac-expanded-samples-2-5.json"):
        data = json.loads((BASE / "outputs" / name).read_text())
        for row in data["entries"]:
            if row["handler"] == handler and row["state"] == state:
                out |= {(int(r["next_state"], 16), int(r["target"], 16)) for r in row["runs"]}
    return out


def main(config_path: str) -> int:
    config = json.loads(Path(config_path).read_text())
    source = (BASE / config["source"]).read_text()
    paired = config["kind"] == "pairs"
    cases = {}
    for case in config["cases"]:
        state = case["state"]
        row = analyze_state(source, int(state, 16), cap=config["allsat_cap"], timeout_ms=config["solver_timeout_ms"])
        if row["target_status"] != "exact" or (paired and row["pair_status"] != "exact"):
            print("FAILED", state, row["target_status"], row["pair_status"])
            return 1
        observed = samples(config["handler"], state)
        if paired:
            transitions = sorted(row["pairs"])
            if not observed <= set(transitions):
                print("FAILED sample outside pair set", state)
                return 1
            sampled = sorted(observed)
        else:
            transitions = [(None, t) for t in row["targets"]]
            if not {t for _, t in observed} <= set(row["targets"]):
                print("FAILED sample outside target set", state)
                return 1
            sampled = sorted({(None, t) for _, t in observed})
        fmt = lambda pairs: [{"next_state": hex(n) if n is not None else None, "target": hex(t)} for n, t in pairs]
        cases[state] = {
            "remaining_boolean_selectors": row["selectors"],
            "selector_sites": row["selector_definitions"],
            "transitions": fmt(transitions),
            "sampled_transitions": fmt(sampled),
            "sample_seeds": "0-5 (libeac-sampled-handler-exits.json + libeac-expanded-samples-2-5.json)",
            "symbolic_paths": row["paths"],
            "unknown_pointer_stores": row["unknown_pointer_stores"],
            "body_calls": row["body_calls"],
            "modelling_caveats": row["caveats"],
            **({} if paired else {"next_state_not_proven_reason": (f"next state unresolved: {'; '.join(row['next_state_issue'])}" if row.get("next_state_issue") else f"pair enumeration status: {row['pair_status']} (cap {config['allsat_cap']}); next state depends on non-literal symbols {row['next_state_free_symbols'][:6]}")}),
        }
        print(state, "selectors", len(row["selectors"]), "exits", len(transitions))
    out = {
        "sample_sha256": config["sample_sha256"],
        "handler": config["handler"],
        "scope": "proofs-A whole-body symbolic execution of Hex-Rays pseudocode; every non-constant comparison abstracted to a free Boolean (conservative superset); exact AllSAT enumeration for the listed literal states under ctx+0x310=state, ctx+0x8=-0xB62; side effects and runtime reachability not proven",
        "cases": cases,
    }
    (BASE / config["output"]).write_text(json.dumps(out, indent=2) + "\n")
    print("wrote", config["output"])
    return 0


if __name__ == "__main__":
    sys.setrecursionlimit(20000)
    threading.stack_size(512 * 1024 * 1024)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("rc", main(sys.argv[1])))
    t.start()
    t.join()
    sys.exit(box.get("rc", 2))
