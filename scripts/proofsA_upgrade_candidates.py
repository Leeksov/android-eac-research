"""proofs-A side finding: existing target-only ledger handlers (< 0x1A0000)
for which the engine also derives exact (next state, target) pair sets.

Usage: python3 work/proofsA_upgrade_candidates.py <regression batch json>
Writes outputs/libeac-proofsA-upgrade-candidates.json.  Does not touch the
existing proof/config files or the ledger; integration is left to review.
"""
import json
import sys
from pathlib import Path

ROOT = Path(str(Path(__file__).resolve().parents[1]) + "")
batch = json.loads(Path(sys.argv[1]).read_text())["handlers"]
TARGET_ONLY = ["0x1804b4", "0x169e34", "0x12d450", "0x133158", "0x16ced4", "0x1c13ac", "0xeeba8"]
rows = []
for h in TARGET_ONLY:
    res = batch.get(h)
    if not res:
        continue
    states = {}
    for s, v in res["states"].items():
        ok = v.get("target_status") == "exact" and v.get("pair_status") == "exact" and v.get("samples_in_pair_set")
        states[s] = {"pair_status": v.get("pair_status"), "samples_in_pair_set": v.get("samples_in_pair_set"),
                     "pairs": v["pairs"] if ok else None, "selectors": len(v.get("selectors", []))}
    rows.append({"handler": h, "all_inputs_paired": all(x["pairs"] for x in states.values()),
                 "paired_inputs": sum(bool(x["pairs"]) for x in states.values()), "inputs": len(states), "states": states})
out = {"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
       "scope": "engine-derived pair sets for handlers the ledger records as target-only; not integrated, needs review before replacing existing proofs",
       "handlers": rows}
(ROOT / "reports/libeac-proofsA-upgrade-candidates.json").write_text(json.dumps(out, indent=2) + "\n")
for r in rows:
    print(r["handler"], r["paired_inputs"], "/", r["inputs"])
