"""Index observed context-state writes between protected handler exits."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
TRACES = json.loads((OUTPUTS / "libeac-stateful-synthetic-paths.json").read_text())
THUNKS = json.loads((OUTPUTS / "libeac-state-thunks.json").read_text())
OWNERS = json.loads((ROOT / "scripts/bridge_site_ida_owners.json").read_text())
REGISTRY = json.loads((ROOT / "scripts/bridge_proof_registry.json").read_text())
AUDIT = json.loads((OUTPUTS / "libeac-bridge-entry-state-audit.json").read_text())
assert TRACES["sample_sha256"] == THUNKS["sample_sha256"] == OWNERS["sample_sha256"] == REGISTRY["sample_sha256"] == AUDIT["sample_sha256"]
owner_by_pc = {row["pc"]: row for row in OWNERS["sites"]}
audit_by_pc = {row["site"]: row for row in AUDIT["sites"]}
exact_thunk_stores = {row["store"] for row in THUNKS["recognized"]}
variant_thunk_stores = {row["store"] for row in (*THUNKS["resolved_variants"], *THUNKS["state_specific_variants"])}
assert set(audit_by_pc) == set(REGISTRY["sites"])
for record in REGISTRY["sites"].values():
    if record["report"] is not None:
        assert (OUTPUTS / record["report"]).exists(), record["report"]
    if record.get("triage_report") is not None:
        assert (OUTPUTS / record["triage_report"]).exists(), record["triage_report"]

with (OUTPUTS / "libeac.so").open("rb") as stream:
    elf = ELFFile(stream)
    executable = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD" and int(seg.header.p_flags) & 1]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def decode_instruction(pc: str) -> str:
    address = int(pc, 16)
    for base, data in executable:
        offset = address - base
        if 0 <= offset <= len(data) - 4:
            instruction = next(iter(md.disasm(data[offset:offset + 4], address)), None)
            if instruction is not None:
                return f"{instruction.mnemonic} {instruction.op_str}"
    return "<undecoded>"


site_events = defaultdict(list)
site_changed_links = Counter()
links = 0
mismatches = 0
explained = 0
pointer_changes = 0
for row in TRACES["entries"]:
    for run in row["runs"]:
        transitions = run["transitions"]
        writes_by_index = defaultdict(list)
        for write in run["bridge_state_writes"]:
            previous = transitions[write["after_transition_index"]]
            following = transitions[write["after_transition_index"] + 1] if write["after_transition_index"] + 1 < len(transitions) else None
            site_events[write["pc"]].append({
                "initial_handler": row["handler"],
                "initial_literal": row["literal_state"],
                "seed": run["seed"],
                "after_handler": write["after_handler"],
                "after_transition_index": write["after_transition_index"],
                "previous_handler_exit_state": previous["next_state"],
                "state_immediately_before_write": write.get("state_before_write"),
                "written_state": write["value"],
                "size": write["size"],
                "next_handler": following["handler"] if following is not None else None,
                "next_handler_input_state": following["input_state"] if following is not None else None,
            })
            writes_by_index[write["after_transition_index"]].append(write)
        for index, (left, right) in enumerate(zip(transitions, transitions[1:])):
            links += 1
            if left["next_state"] == right["input_state"]:
                continue
            mismatches += 1
            pointer_changes += left["context_pointer"] != right["input_context_pointer"]
            matching_writes = [write for write in writes_by_index[index] if write["size"] == 8 and write["value"] == right["input_state"]]
            if matching_writes:
                explained += 1
                site_changed_links[matching_writes[-1]["pc"]] += 1

assert links == TRACES["summary"]["sequential_handler_links"]
assert mismatches == explained == TRACES["summary"]["links_with_state_change_between_handlers"]
assert pointer_changes == 0
assert set(site_events) == set(owner_by_pc)
for pc, record in REGISTRY["sites"].items():
    if record["report"] is not None:
        assert audit_by_pc[pc]["unpaired_bridge_writes"] == 0, pc
for pc, record in REGISTRY["sites"].items():
    if not record["results"]:
        continue
    cases = defaultdict(list)
    for filename in record["results"]:
        proof = json.loads((OUTPUTS / filename).read_text())
        assert proof["sample_sha256"] == TRACES["sample_sha256"]
        for state, case in proof["cases"].items():
            cases[state].append(case)
    actual_entry_states = set(audit_by_pc[pc]["actual_bridge_entry_states"])
    assert actual_entry_states <= set(cases), (pc, actual_entry_states, set(cases))
    prewrite_states = {event["state_immediately_before_write"] for event in site_events[pc]}
    assert prewrite_states <= set(cases), (pc, prewrite_states, set(cases))
    for event in site_events[pc]:
        variants = cases[event["state_immediately_before_write"]]
        paired = [case for case in variants if all(pair["next_state"] is not None for pair in case["transitions"])]
        if paired:
            assert event["written_state"] in {pair["next_state"] for case in paired for pair in case["transitions"]}, (pc, event)
    for observed in audit_by_pc[pc]["observed_entry_write_pairs"]:
        variants = cases[observed["bridge_entry_state"]]
        paired = [case for case in variants if all(pair["next_state"] is not None for pair in case["transitions"])]
        target_only = [case for case in variants if all(pair["next_state"] is None for pair in case["transitions"])]
        assert len(paired) + len(target_only) == len(variants), (pc, observed)
        if paired:
            assert observed["written_state"] in {pair["next_state"] for case in paired for pair in case["transitions"]}, (pc, observed)
        if paired and target_only:
            assert {pair["target"] for case in paired for pair in case["transitions"]} <= {pair["target"] for case in target_only for pair in case["transitions"]}, pc

sites = []
for pc in sorted(site_events, key=lambda value: int(value, 16)):
    events = site_events[pc]
    owner = owner_by_pc[pc]
    proof_record = REGISTRY["sites"].get(pc)
    audit_record = audit_by_pc.get(pc)
    depth = proof_record["depth"] if proof_record is not None else "none"
    report = proof_record["report"] if proof_record is not None else None
    result_files = proof_record["results"] if proof_record is not None else []
    sites.append({
        "pc": pc,
        "instruction_from_exact_elf": decode_instruction(pc),
        "ida_owner_function": owner["owner_function"],
        "ida_owner_name": owner["owner_name"],
        "ida_owner_lookup_error": owner["error"],
        "paired_proof_report": report if depth == "paired" else None,
        "paired_proof_result_files": result_files if depth == "paired" else [],
        "mixed_depth_proof_report": report if depth == "mixed" else None,
        "target_only_proof_report": report if depth == "target_only" else None,
        "exit_proof_report": report,
        "exit_proof_result_files": result_files,
        "triage_report": proof_record.get("triage_report") if proof_record is not None else None,
        "exact_nine_instruction_thunk_store": pc in exact_thunk_stores,
        "other_catalogued_thunk_store": pc in variant_thunk_stores,
        "observed_writes": len(events),
        "links_with_changed_next_handler_input_attributed_here": site_changed_links[pc],
        "distinct_written_states": len({event["written_state"] for event in events}),
        "observed_written_states": sorted({event["written_state"] for event in events}, key=lambda value: int(value, 16)),
        "observed_states_immediately_before_write": sorted({event["state_immediately_before_write"] for event in events if event["state_immediately_before_write"] is not None}, key=lambda value: int(value, 16)),
        "previous_handler_exit_states": sorted({event["previous_handler_exit_state"] for event in events}, key=lambda value: int(value, 16)),
        "actual_bridge_entry_states": audit_record["actual_bridge_entry_states"] if audit_record is not None else None,
        "events_where_prior_exit_differs_from_bridge_entry": audit_record["events_where_prior_exit_differs_from_bridge_entry"] if audit_record is not None else None,
        "unpaired_bridge_entry_or_write_events": audit_record["unpaired_entry_or_write_events"] if audit_record is not None else None,
        "unpaired_bridge_writes": audit_record["unpaired_bridge_writes"] if audit_record is not None else None,
        "bridge_entries_without_site_write": audit_record["bridge_entries_without_site_write"] if audit_record is not None else None,
        "distinct_predecessor_handlers": len({event["after_handler"] for event in events}),
        "predecessor_handlers": sorted({event["after_handler"] for event in events}, key=lambda value: int(value, 16)),
        "successor_handlers": sorted({event["next_handler"] for event in events if event["next_handler"] is not None}, key=lambda value: int(value, 16)),
        "examples": events[:3],
    })

summary = {
    "synthetic_runs": TRACES["summary"]["runs"],
    "sequential_handler_links": links,
    "links_with_changed_next_handler_input": mismatches,
    "changed_links_explained_by_full_bridge_write": explained,
    "context_pointer_changes_on_changed_links": pointer_changes,
    "observed_bridge_state_writes": sum(len(events) for events in site_events.values()),
    "audited_bridge_sites": len(audit_by_pc),
    "audited_events_where_prior_exit_differs_from_bridge_entry": AUDIT["summary"]["events_where_prior_exit_differs_from_bridge_entry"],
    "audited_unpaired_entry_or_write_events": AUDIT["summary"]["unpaired_entry_or_write_events"],
    "audited_unpaired_bridge_writes": AUDIT["summary"]["unpaired_bridge_writes"],
    "audited_bridge_entries_without_site_write": AUDIT["summary"]["bridge_entries_without_site_write"],
    "distinct_bridge_write_sites": len(sites),
    "sites_causing_changed_next_handler_input": sum(site["links_with_changed_next_handler_input_attributed_here"] > 0 for site in sites),
    "sites_in_exact_thunk_store_catalogue": sum(site["exact_nine_instruction_thunk_store"] for site in sites),
    "sites_in_other_thunk_store_catalogue": sum(site["other_catalogued_thunk_store"] for site in sites),
    "sites_with_ida_owner_function": sum(site["ida_owner_function"] is not None for site in sites),
    "sites_with_paired_proofs_for_observed_inputs": sum(site["paired_proof_report"] is not None for site in sites),
    "changed_links_at_sites_with_paired_proofs_for_observed_inputs": sum(site["links_with_changed_next_handler_input_attributed_here"] for site in sites if site["paired_proof_report"] is not None),
    "sites_with_mixed_depth_proofs_for_observed_inputs": sum(site["mixed_depth_proof_report"] is not None for site in sites),
    "sites_with_target_only_proofs_for_observed_inputs": sum(site["target_only_proof_report"] is not None for site in sites),
    "sites_with_exit_proofs_for_all_observed_inputs": sum(site["exit_proof_report"] is not None for site in sites),
    "changed_links_at_sites_with_exit_proofs_for_all_observed_inputs": sum(site["links_with_changed_next_handler_input_attributed_here"] for site in sites if site["exit_proof_report"] is not None),
}
result = {
    "sample_sha256": TRACES["sample_sha256"],
    "scope": "writes to synthetic context state between observed handler exits, under six offline seeds per literal input; no runtime reachability or universal bridge semantics proven",
    "summary": summary,
    "sites": sites,
}
(OUTPUTS / "libeac-bridge-state-index.json").write_text(json.dumps(result, indent=2))
print(summary)
