"""Expand bounded synthetic samples without promoting them to proofs."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import devirt_probe


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
BASELINE = json.loads((OUTPUTS / "libeac-sampled-handler-exits.json").read_text())
GRAPH = json.loads((OUTPUTS / "libeac-state-transition-graph.json").read_text())
assert BASELINE["sample_sha256"] == GRAPH["sample_sha256"]
graph_nodes = {(row["handler"], row["input_state"]): row for row in GRAPH["nodes"]}
SEEDS = (2, 3, 4, 5)
rows = []

for index, entry in enumerate(BASELINE["entries"], 1):
    handler = entry["handler"]
    state = entry["state"]
    graph = graph_nodes[(handler, state)]
    baseline_pairs = {(run["next_state"], run["target"]) for run in entry["runs"]}
    if graph["evidence"] == "derived_conservative_pair_set":
        allowed_pairs = {(item["next_state"], item["target"]) for item in graph["derived_exits"]}
        allowed_targets = None
    elif graph["evidence"] == "derived_conservative_target_set_only":
        allowed_pairs = None
        allowed_targets = {item["target"] for item in graph["derived_exits"]}
    else:
        allowed_pairs = allowed_targets = None
    runs = []
    for seed in SEEDS:
        registers = {}
        _, _, pc, mapped, error = devirt_probe.run(
            seed,
            block_start=int(handler, 16),
            context_state=int(state, 16),
            stop=int(entry["terminal"], 16),
            registers=registers,
        )
        if error is None and pc == int(entry["terminal"], 16):
            pair = (hex(int(registers["ctx_state"])), hex(int(registers[entry["branch_register"]])))
            runs.append({
                "seed": seed,
                "next_state": pair[0],
                "target": pair[1],
                "mapped_pages": len(mapped),
                "novel_vs_two_seed_baseline": pair not in baseline_pairs,
                "outside_derived_set": (pair not in allowed_pairs if allowed_pairs is not None else pair[1] not in allowed_targets if allowed_targets is not None else None),
            })
        else:
            runs.append({"seed": seed, "stop_pc": hex(pc), "error": error, "mapped_pages": len(mapped)})
    rows.append({"handler": handler, "state": state, "thunk": entry["thunk"], "runs": runs})
    if index % 100 == 0:
        print("processed", index, "of", len(BASELINE["entries"]), flush=True)
        (ROOT / "scripts/expanded_samples_checkpoint.json").write_text(json.dumps({"processed": index, "rows": rows}))

summary = {
    "literal_inputs": len(rows),
    "additional_seeds_per_input": len(SEEDS),
    "completed_runs": sum("target" in run for row in rows for run in row["runs"]),
    "incomplete_runs": sum("target" not in run for row in rows for run in row["runs"]),
    "novel_pairs_vs_two_seed_baseline": sum(run.get("novel_vs_two_seed_baseline") is True for row in rows for run in row["runs"]),
    "inputs_with_novel_pairs": sum(any(run.get("novel_vs_two_seed_baseline") is True for run in row["runs"]) for row in rows),
    "runs_outside_derived_sets": sum(run.get("outside_derived_set") is True for row in rows for run in row["runs"]),
    "results_by_evidence": dict(Counter(graph_nodes[(row["handler"], row["state"])]["evidence"] for row in rows)),
}
result = {
    "sample_sha256": BASELINE["sample_sha256"],
    "scope": "four additional bounded synthetic-context samples per exact thunk input; not proof of runtime reachability or complete branch coverage",
    "seeds": SEEDS,
    "summary": summary,
    "entries": rows,
}
(OUTPUTS / "libeac-expanded-samples-2-5.json").write_text(json.dumps(result, indent=2))
print(summary)
