"""Deduplicate continuous-context synthetic paths into an observed state graph."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
TRACES = json.loads((OUTPUTS / "libeac-stateful-synthetic-paths.json").read_text())
LITERAL_GRAPH = json.loads((OUTPUTS / "libeac-state-transition-graph.json").read_text())
BRIDGES = json.loads((OUTPUTS / "libeac-bridge-state-index.json").read_text())
assert TRACES["sample_sha256"] == LITERAL_GRAPH["sample_sha256"] == BRIDGES["sample_sha256"]
literal_by_key = {(row["handler"], row["input_state"]): row for row in LITERAL_GRAPH["nodes"]}
assert len(literal_by_key) == 1137
bridge_proofs = {row["pc"]: row["exit_proof_report"] for row in BRIDGES["sites"] if row["exit_proof_report"] is not None}

visits = Counter()
edge_counts = Counter()
edge_initial_thunks = defaultdict(set)
terminal_counts = Counter()
for path in TRACES["entries"]:
    for run in path["runs"]:
        transitions = run["transitions"]
        writes_by_index = defaultdict(list)
        for write in run["bridge_state_writes"]:
            writes_by_index[write["after_transition_index"]].append(write)
        for transition in transitions:
            visits[(transition["handler"], transition["input_state"])] += 1
        for index, (left, right) in enumerate(zip(transitions, transitions[1:])):
            writes = writes_by_index[index]
            sites = tuple(write["pc"] for write in writes)
            key = (left["handler"], left["input_state"], left["next_state"], left["target"], right["handler"], right["input_state"], sites)
            edge_counts[key] += 1
            edge_initial_thunks[key].add(path["thunk"])
        if transitions:
            last = transitions[-1]
            terminal_counts[(last["handler"], last["input_state"], last["next_state"], last["target"], run["stop"]["reason"], run["stop"]["address"])] += 1

nodes = []
for (handler, state), count in sorted(visits.items(), key=lambda item: (int(item[0][0], 16), int(item[0][1], 16))):
    literal = literal_by_key.get((handler, state))
    nodes.append({
        "handler": handler,
        "input_state": state,
        "origin": "exact_literal_thunk_input" if literal is not None else "computed_during_synthetic_path",
        "visits": count,
        "literal_exit_proof_evidence": literal["evidence"] if literal is not None else None,
    })

edges = []
for key, count in sorted(edge_counts.items(), key=lambda item: (-item[1], item[0])):
    src_handler, src_input, src_next, target, dst_handler, dst_input, sites = key
    changed = src_next != dst_input
    if changed:
        assert sites, key
    edges.append({
        "from": {"handler": src_handler, "input_state": src_input, "next_state": src_next, "target": target},
        "to": {"handler": dst_handler, "input_state": dst_input},
        "state_rewritten_between_handlers": changed,
        "bridge_write_sites": list(sites),
        "bridge_proof_reports": sorted({bridge_proofs[pc] for pc in sites if pc in bridge_proofs}),
        "observed_runs": count,
        "distinct_initial_thunks": len(edge_initial_thunks[key]),
    })

terminal_edges = [
    {"handler": handler, "input_state": input_state, "next_state": next_state, "target": target, "stop_reason": reason, "stop_address": address, "observed_runs": count}
    for (handler, input_state, next_state, target, reason, address), count in sorted(terminal_counts.items(), key=lambda item: (-item[1], item[0]))
]
computed_nodes = [node for node in nodes if node["origin"] == "computed_during_synthetic_path"]
summary = {
    "observed_handler_state_nodes": len(nodes),
    "exact_literal_input_nodes": len(nodes) - len(computed_nodes),
    "computed_state_nodes": len(computed_nodes),
    "handlers_with_computed_states": len({node["handler"] for node in computed_nodes}),
    "distinct_sequential_edges": len(edges),
    "sequential_edge_observations": sum(edge["observed_runs"] for edge in edges),
    "distinct_edges_with_bridge_state_rewrite": sum(edge["state_rewritten_between_handlers"] for edge in edges),
    "bridge_state_rewrite_observations": sum(edge["observed_runs"] for edge in edges if edge["state_rewritten_between_handlers"]),
    "distinct_terminal_edges": len(terminal_edges),
}
assert summary["exact_literal_input_nodes"] == 1137
assert summary["computed_state_nodes"] == TRACES["summary"]["distinct_computed_handler_state_nodes"]
assert summary["sequential_edge_observations"] == TRACES["summary"]["sequential_handler_links"]
assert summary["bridge_state_rewrite_observations"] == TRACES["summary"]["links_with_state_change_between_handlers"]
result = {
    "sample_sha256": TRACES["sample_sha256"],
    "scope": "deduplicated six-seed continuous-context synthetic paths; observed edges do not prove Android runtime reachability or exhaustive transitions",
    "summary": summary,
    "nodes": nodes,
    "sequential_edges": edges,
    "terminal_edges": terminal_edges,
}
(OUTPUTS / "libeac-stateful-transition-graph.json").write_text(json.dumps(result, indent=2))
print(summary)
