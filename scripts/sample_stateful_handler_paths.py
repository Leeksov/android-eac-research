"""Bounded synthetic paths with context preserved across handler transitions.

Each run begins at a recognized handler with its exact thunk literal, then
continues until a known context gateway, a transition limit, or an error.
It does not emulate Android/JNI or prove app/runtime reachability.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
BASELINE = json.loads((OUTPUTS / "libeac-sampled-handler-exits.json").read_text())
EXPANDED = json.loads((OUTPUTS / "libeac-expanded-samples-2-5.json").read_text())
assert BASELINE["sample_sha256"] == EXPANDED["sample_sha256"]
EXPANDED_BY_KEY = {(row["handler"], row["state"]): row for row in EXPANDED["entries"]}
KNOWN_INPUTS = {(row["handler"], row["state"]) for row in BASELINE["entries"]}

parser = argparse.ArgumentParser()
parser.add_argument("--limit", type=int, default=0, help="limit initial literal inputs for a pilot")
parser.add_argument("--seeds", type=str, default="0,1,2,3,4,5")
args = parser.parse_args()
seeds = tuple(int(value) for value in args.seeds.split(","))
inputs = BASELINE["entries"][: args.limit or None]
rows = []

for index, entry in enumerate(inputs, 1):
    handler = entry["handler"]
    state = entry["state"]
    original_by_seed = {run["seed"]: run for run in entry["runs"]}
    original_by_seed.update({run["seed"]: run for run in EXPANDED_BY_KEY[(handler, state)]["runs"]})
    runs = []
    for seed in seeds:
        transitions = []
        bridge_writes = []
        stop_info = {}
        registers = {}
        _, _, pc, mapped, error = run(
            seed,
            block_start=int(handler, 16),
            context_state=int(state, 16),
            stop=int(entry["terminal"], 16),
            stateful_transitions=transitions,
            bridge_state_writes=bridge_writes,
            stop_on_gateway=True,
            max_transitions=16,
            stop_info=stop_info,
            registers=registers,
        )
        first = transitions[0] if transitions else None
        baseline = original_by_seed[seed]
        matches_first = first is not None and first["handler"] == handler and first["input_state"] == state and first["next_state"] == baseline["next_state"] and first["target"] == baseline["target"]
        for transition in transitions:
            transition["known_literal_input"] = (transition["handler"], transition["input_state"]) in KNOWN_INPUTS
        runs.append({
            "seed": seed,
            "first_exit_matches_isolated_sample": matches_first,
            "stop": stop_info or {"reason": "zero_pc_exit" if error is None and pc == 0 else "error_or_instruction_limit", "address": hex(pc)},
            "error": error,
            "mapped_pages": len(mapped),
            "transitions": transitions,
            "bridge_state_writes": bridge_writes,
        })
    rows.append({"thunk": entry["thunk"], "handler": handler, "literal_state": state, "runs": runs})
    if index % 100 == 0:
        print("processed", index, "of", len(inputs), flush=True)
        (ROOT / "scripts/stateful_paths_checkpoint.json").write_text(json.dumps({"processed": index, "rows": rows}))

all_runs = [run for row in rows for run in row["runs"]]
all_transitions = [transition for run in all_runs for transition in run["transitions"]]
all_bridge_writes = [write for run in all_runs for write in run["bridge_state_writes"]]
computed_nodes = {(transition["handler"], transition["input_state"]) for transition in all_transitions if transition["input_state"] is not None and not transition["known_literal_input"]}
links = [(run, index, left, right) for run in all_runs for index, (left, right) in enumerate(zip(run["transitions"], run["transitions"][1:]))]
mismatches = [(run, index, left, right) for run, index, left, right in links if left["next_state"] != right["input_state"]]
bridge_explained = sum(any(write["after_transition_index"] == index and write["size"] == 8 and write["value"] == right["input_state"] for write in run["bridge_state_writes"]) for run, index, left, right in mismatches)
pointer_changes = sum(left["context_pointer"] != right["input_context_pointer"] for run, index, left, right in mismatches)
summary = {
    "literal_inputs": len(rows),
    "seeds_per_input": len(seeds),
    "runs": len(all_runs),
    "first_exits_matching_isolated_samples": sum(run["first_exit_matches_isolated_sample"] for run in all_runs),
    "stop_reasons": dict(Counter(run["stop"]["reason"] for run in all_runs)),
    "total_handler_transitions": len(all_transitions),
    "transitions_after_first": len(all_transitions) - len(all_runs),
    "distinct_computed_handler_state_nodes": len(computed_nodes),
    "computed_handler_state_examples": [{"handler": handler, "state": state} for handler, state in sorted(computed_nodes)[:20]],
    "sequential_handler_links": len(links),
    "links_with_state_change_between_handlers": len(mismatches),
    "state_changes_explained_by_full_bridge_write": bridge_explained,
    "state_changes_with_context_pointer_change": pointer_changes,
    "bridge_context_state_writes": len(all_bridge_writes),
    "distinct_bridge_state_write_sites": len({write["pc"] for write in all_bridge_writes}),
    "top_bridge_state_write_sites": [{"pc": pc, "writes": count} for pc, count in Counter(write["pc"] for write in all_bridge_writes).most_common(20)],
}
result = {
    "sample_sha256": BASELINE["sample_sha256"],
    "scope": "bounded offline continuous-context synthetic paths beginning at exact thunk handler states; not runtime reachability, universal branch coverage, or full semantics",
    "seeds": seeds,
    "max_transitions_per_run": 16,
    "summary": summary,
    "entries": rows,
}
destination = ROOT / ("scripts/stateful_paths_pilot.json" if args.limit else "reports/libeac-stateful-synthetic-paths.json")
destination.write_text(json.dumps(result, indent=2))
print(summary)
print("wrote", destination)
