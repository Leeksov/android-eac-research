"""Check actual bridge-entry states against prior-handler exit states and proofs."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
TRACES = json.loads((OUTPUTS / "libeac-stateful-synthetic-paths.json").read_text())
REGISTRY = json.loads((ROOT / "scripts/bridge_proof_registry.json").read_text())
assert TRACES["sample_sha256"] == REGISTRY["sample_sha256"]
SITE_TO_START = {site: int(record["bridge_start"], 16) for site, record in REGISTRY["sites"].items()}
PROOF_CASES = {}
for site, record in REGISTRY["sites"].items():
    cases = defaultdict(list)
    for filename in record["results"]:
        proof = json.loads((OUTPUTS / filename).read_text())
        assert proof["sample_sha256"] == TRACES["sample_sha256"]
        for state, case in proof["cases"].items():
            cases[state].append(case)
    PROOF_CASES[site] = cases

site_records = defaultdict(list)
unpaired_writes = Counter()
unpaired_entries = Counter()
paths_checked = 0
for index, path in enumerate(TRACES["entries"], 1):
    for expected in path["runs"]:
        seed = expected["seed"]
        transitions = []
        writes = []
        bridge_entries = {start: [] for start in SITE_TO_START.values()}
        stop_info = {}
        _, _, pc, mapped, error = run(
            seed,
            block_start=int(path["handler"], 16),
            context_state=int(path["literal_state"], 16),
            stop=int(expected["transitions"][0]["terminal"], 16),
            stateful_transitions=transitions,
            bridge_state_writes=writes,
            bridge_entry_states=bridge_entries,
            stop_on_gateway=True,
            max_transitions=16,
            stop_info=stop_info,
        )
        actual_sequence = [(item["handler"], item["input_state"], item["next_state"], item["target"]) for item in transitions]
        expected_sequence = [(item["handler"], item["input_state"], item["next_state"], item["target"]) for item in expected["transitions"]]
        assert actual_sequence == expected_sequence, (path["thunk"], seed)
        paths_checked += 1
        for site, start in SITE_TO_START.items():
            unused_entries = list(bridge_entries[start])
            write_events = [write for write in writes if write["pc"] == site]
            for write in write_events:
                candidates = [entry for entry in unused_entries if entry["event_order"] < write["event_order"] and entry["after_transition_index"] == write["after_transition_index"]]
                if not candidates:
                    unpaired_writes[site] += 1
                    continue
                entry_event = max(candidates, key=lambda entry: entry["event_order"])
                unused_entries.remove(entry_event)
                prior = transitions[write["after_transition_index"]]
                site_records[site].append({
                    "initial_thunk": path["thunk"],
                    "seed": seed,
                    "bridge_entry_state": entry_event["state"],
                    "prior_handler_exit_state": prior["next_state"],
                    "written_state": write["value"],
                    "next_handler": transitions[write["after_transition_index"] + 1]["handler"] if write["after_transition_index"] + 1 < len(transitions) else None,
                })
            unpaired_entries[site] += len(unused_entries)
    if index % 100 == 0:
        print("processed", index, "of", len(TRACES["entries"]), flush=True)

sites = []
for site in SITE_TO_START:
    records = site_records[site]
    cases = PROOF_CASES[site]
    actual_states = {record["bridge_entry_state"] for record in records}
    prior_states = {record["prior_handler_exit_state"] for record in records}
    entry_outside_proof = [record for record in records if cases and record["bridge_entry_state"] not in cases]
    paired_state_mismatches = []
    for record in records:
        variants = cases.get(record["bridge_entry_state"], [])
        paired = [case for case in variants if all(pair["next_state"] is not None for pair in case["transitions"])]
        if paired and record["written_state"] not in {pair["next_state"] for case in paired for pair in case["transitions"]}:
            paired_state_mismatches.append(record)
    sites.append({
        "site": site,
        "bridge_function_start": hex(SITE_TO_START[site]),
        "paired_entry_write_events": len(records),
        "unpaired_bridge_writes": unpaired_writes[site],
        "bridge_entries_without_site_write": unpaired_entries[site],
        "unpaired_entry_or_write_events": unpaired_writes[site] + unpaired_entries[site],
        "actual_bridge_entry_states": sorted(actual_states, key=lambda value: int(value, 16)),
        "prior_handler_exit_states": sorted(prior_states, key=lambda value: int(value, 16)),
        "events_where_prior_exit_differs_from_bridge_entry": sum(record["prior_handler_exit_state"] != record["bridge_entry_state"] for record in records),
        "proof_case_states": sorted(cases, key=lambda value: int(value, 16)),
        "events_with_bridge_entry_state_outside_proof_cases": len(entry_outside_proof),
        "events_with_written_state_outside_paired_proof": len(paired_state_mismatches),
        "observed_entry_write_pairs": [
            {"bridge_entry_state": entry, "written_state": written, "events": count}
            for (entry, written), count in sorted(Counter((record["bridge_entry_state"], record["written_state"]) for record in records).items())
        ],
    })

summary = {
    "paths_replayed": paths_checked,
    "sites_audited": len(sites),
    "paired_bridge_entry_write_events": sum(site["paired_entry_write_events"] for site in sites),
    "unpaired_bridge_writes": sum(site["unpaired_bridge_writes"] for site in sites),
    "bridge_entries_without_site_write": sum(site["bridge_entries_without_site_write"] for site in sites),
    "unpaired_entry_or_write_events": sum(site["unpaired_entry_or_write_events"] for site in sites),
    "events_where_prior_exit_differs_from_bridge_entry": sum(site["events_where_prior_exit_differs_from_bridge_entry"] for site in sites),
    "events_with_bridge_entry_state_outside_proof_cases": sum(site["events_with_bridge_entry_state_outside_proof_cases"] for site in sites),
    "events_with_written_state_outside_paired_proof": sum(site["events_with_written_state_outside_paired_proof"] for site in sites),
}
result = {
    "sample_sha256": TRACES["sample_sha256"],
    "scope": "six-seed offline audit of bridge function entry states vs preceding handler state; no runtime reachability proof",
    "summary": summary,
    "sites": sites,
}
(OUTPUTS / "libeac-bridge-entry-state-audit.json").write_text(json.dumps(result, indent=2))
print(summary)
for site in sites:
    print(site["site"], "entry states", site["actual_bridge_entry_states"], "outside proof", site["events_with_bridge_entry_state_outside_proof_cases"])
