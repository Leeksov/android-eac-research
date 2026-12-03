"""Compare proofs-A engine output with the existing hand-configured proofs.

Usage: python3 work/proofsA_regression.py <batch_results.json> [out.json]
For every existing work/proof_<handler>*.json (non-bridge) case, report
whether the engine's set equals / is a subset / superset of the recorded set.
"""

import json
import re
import sys
from pathlib import Path

WORK = Path(str(Path(__file__).resolve().parents[1]) + "/scripts")
results = json.loads(Path(sys.argv[1]).read_text())["handlers"]
existing: dict[tuple[str, str], dict] = {}
for path in sorted(WORK.glob("proof_*.json")):
    if path.name.startswith(("proof_config_", "proof_bridge_")):
        continue
    data = json.loads(path.read_text())
    if "cases" not in data or not isinstance(data["cases"], dict):
        continue
    for state, case in data["cases"].items():
        if "transitions" not in case:
            continue
        pairs = {(t["next_state"], t["target"]) for t in case["transitions"]}
        key = (data["handler"], state)
        existing.setdefault(key, {"files": [], "pairs": set()})
        existing[key]["files"].append(path.name)
        existing[key]["pairs"] |= pairs

rows = []
counts = {}
for (handler, state), ref in sorted(existing.items()):
    row = results.get(handler, {}).get("states", {}).get(state)
    if row is None:
        verdict = "not_run"
    elif "error" in row:
        verdict = "engine_error: " + row["error"][:80]
    else:
        ref_targets = {t for _, t in ref["pairs"]}
        mine_targets = set(row["targets"]) if row["target_status"] == "exact" else None
        ref_paired = all(n is not None for n, _ in ref["pairs"])
        if mine_targets is None:
            verdict = f"engine_target_{row['target_status']}"
        elif ref_paired and row["pair_status"] == "exact":
            mine = {tuple(p) for p in row["pairs"]}
            verdict = "pairs_equal" if mine == ref["pairs"] else "pairs_subset_of_ref" if mine < ref["pairs"] else "pairs_superset_of_ref" if mine > ref["pairs"] else "pairs_DIFFER"
        else:
            verdict = ("targets_equal" if mine_targets == ref_targets else "targets_subset_of_ref" if mine_targets < ref_targets
                       else "targets_superset_of_ref" if mine_targets > ref_targets else "targets_DIFFER") + ("" if not ref_paired else f" (engine pair_status {row['pair_status']})")
    counts[verdict.split(":")[0]] = counts.get(verdict.split(":")[0], 0) + 1
    rows.append({"handler": handler, "state": state, "reference_files": ref["files"], "verdict": verdict,
                 "reference": sorted([list(p) for p in ref["pairs"]], key=str),
                 "engine": row and (row.get("pairs") or row.get("targets"))})
print(json.dumps(counts, indent=1))
for r in rows:
    if not r["verdict"].startswith(("pairs_equal", "targets_equal")):
        print(r["handler"], r["state"], r["verdict"])
if len(sys.argv) > 2:
    Path(sys.argv[2]).write_text(json.dumps({"counts": counts, "rows": rows}, indent=1))
