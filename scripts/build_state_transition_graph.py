"""Build an evidence-labelled state/target graph for known libeac thunk inputs.

Derived Boolean sets, synthetic samples, and ELF branch decoding stay distinct.
This is a graph inventory, not a proof of runtime reachability or full devirt.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
SAMPLED = json.loads((OUTPUTS / "libeac-sampled-handler-exits.json").read_text())
EXPANDED = json.loads((OUTPUTS / "libeac-expanded-samples-2-5.json").read_text())
THUNKS = json.loads((OUTPUTS / "libeac-state-thunks.json").read_text())
INVENTORY = json.loads((OUTPUTS / "libeac-handler-inventory.json").read_text())
COVERAGE = json.loads((OUTPUTS / "libeac-coverage-ledger.json").read_text())
LEDGER = {row["start"]: row for row in COVERAGE["handlers"]}
SAMPLE_HASH = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
assert SAMPLED["sample_sha256"] == EXPANDED["sample_sha256"] == THUNKS["sample_sha256"] == INVENTORY["sample_sha256"] == SAMPLE_HASH
assert EXPANDED["summary"]["literal_inputs"] == SAMPLED["input_count"] and EXPANDED["summary"]["incomplete_runs"] == 0
expanded_by_key = {(row["handler"], row["state"]): row for row in EXPANDED["entries"]}
assert len(expanded_by_key) == SAMPLED["input_count"]

with (OUTPUTS / "libeac.so").open("rb") as stream:
    elf = ELFFile(stream)
    segments = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD" and int(seg.header.p_flags) & 1]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
handler_starts = {int(row["start"], 16) for row in INVENTORY["candidates"]}
known_states = defaultdict(set)
for row in SAMPLED["entries"]:
    known_states[int(row["handler"], 16)].add(int(row["state"], 16))


def insn_at(addr: int):
    for base, data in segments:
        offset = addr - base
        if 0 <= offset <= len(data) - 4:
            return next(iter(md.disasm(data[offset:offset + 4], addr)), None)
    return None


def branch_target(insn):
    if insn is not None and insn.mnemonic == "b" and insn.op_str.startswith("#"):
        return int(insn.op_str[1:], 0)
    return None


def resolve_target(address: int) -> dict:
    chain = []
    seen = set()
    current = address
    for _ in range(12):
        if current in seen:
            return {"kind": "branch_cycle", "chain": [hex(v) for v in chain]}
        seen.add(current)
        chain.append(current)
        if current in handler_starts:
            return {"kind": "handler", "handler": hex(current), "chain": [hex(v) for v in chain]}
        if current == 0xC833C:
            return {"kind": "restore_for_call_continuation", "chain": [hex(v) for v in chain]}
        if current in (0xC816C, 0xC800C, 0xC83B8):
            return {"kind": {0xC816C: "save_context_core", 0xC800C: "restore_context_core", 0xC83B8: "restore_for_call_core"}[current], "chain": [hex(v) for v in chain]}
        first = insn_at(current)
        second = insn_at(current + 4)
        if first is None:
            return {"kind": "outside_executable_image", "chain": [hex(v) for v in chain]}
        if first.mnemonic == "adr" and first.op_str.startswith("x17,") and second is not None:
            core = branch_target(second)
            if core in (0xC816C, 0xC800C, 0xC83B8):
                return {"kind": {0xC816C: "save_context_gateway", 0xC800C: "restore_context_gateway", 0xC83B8: "restore_for_call_gateway"}[core], "core": hex(core), "chain": [hex(v) for v in chain]}
        direct = branch_target(first)
        if direct is None:
            return {"kind": "other_code", "first_instruction": f"{first.mnemonic} {first.op_str}", "chain": [hex(v) for v in chain]}
        current = direct
    return {"kind": "branch_chain_limit", "chain": [hex(v) for v in chain]}


proofs = defaultdict(list)
for path in sorted((ROOT / "work").glob("proof_*.json")):
    if path.name.startswith("proof_config_"):
        continue
    record = json.loads(path.read_text())
    if "cases" not in record or "handler" not in record:
        continue
    if record["handler"] not in LEDGER:
        continue  # bridge proofs are tracked in the separate bridge layer
    assert record["sample_sha256"] == SAMPLE_HASH, path
    for state, case in record["cases"].items():
        pairs = case.get("transitions", [])
        if not pairs:
            continue
        depth = "paired" if all(item["next_state"] is not None for item in pairs) else "target_only"
        assert all((item["next_state"] is not None) == (depth == "paired") for item in pairs), path
        proofs[(record["handler"], state)].append({"file": str(path.relative_to(ROOT)), "depth": depth, "transitions": pairs})

manual = json.loads((ROOT / "scripts/manual_transition_catalog.json").read_text())
assert manual["sample_sha256"] == SAMPLE_HASH
for entry in manual["entries"]:
    assert (ROOT / entry["report"]).exists(), entry
    assert entry["depth"] in ("paired", "target_only")
    assert all((item["next_state"] is not None) == (entry["depth"] == "paired") for item in entry["transitions"])
    key = (entry["handler"], entry["state"])
    proofs[key].append({"file": entry["report"], "depth": entry["depth"], "transitions": entry["transitions"]})

for variant in THUNKS["state_specific_variants"]:
    handler = variant["handler"]
    report = "reports/" + LEDGER[handler]["proof_file"]
    assert (ROOT / report).exists(), report
    for entry in variant["input_states"]:
        if "transitions" in entry:
            pairs = entry["transitions"]
        else:
            pairs = [{"next_state": entry["next_state"], "target": target} for target in entry["targets"]]
        assert all(item["next_state"] is not None for item in pairs)
        proofs[(handler, entry["state"])].append({"file": report, "depth": "paired", "transitions": pairs})

proven_input_keys = {(row["handler"], row["state"]) for row in SAMPLED["entries"] if LEDGER[row["handler"]]["control_flow_status"] != "synthetic_samples_only"}
assert len(proven_input_keys) == COVERAGE["summary"]["literal_inputs_with_proven_exit_sets"]
assert proven_input_keys == set(proofs), (sorted(proven_input_keys - set(proofs)), sorted(set(proofs) - proven_input_keys))

thunk_by_start = {row["start"]: row for row in THUNKS["recognized"]}
assert len(thunk_by_start) == THUNKS["recognized_count"] == SAMPLED["input_count"]
nodes = []
for row in SAMPLED["entries"]:
    handler = row["handler"]
    state = row["state"]
    thunk = thunk_by_start[row["thunk"]]
    assert thunk["state"] == state and int(thunk["target_first"].split("#", 1)[1], 0) == int(handler, 16)
    sample_seeds = defaultdict(list)
    for run in row["runs"]:
        sample_seeds[(run["next_state"], run["target"])].append(run["seed"])
    for run in expanded_by_key[(handler, state)]["runs"]:
        sample_seeds[(run["next_state"], run["target"])].append(run["seed"])
    observed = set(sample_seeds)
    variants = proofs.get((handler, state), [])
    pair_variants = [item for item in variants if item["depth"] == "paired"]
    target_variants = [item for item in variants if item["depth"] == "target_only"]
    if pair_variants:
        derived_pairs = {(item["next_state"], item["target"]) for variant in pair_variants for item in variant["transitions"]}
        assert observed <= derived_pairs, (handler, state, observed - derived_pairs)
        if target_variants:
            derived_targets = {item["target"] for variant in target_variants for item in variant["transitions"]}
            assert {target for _, target in derived_pairs} <= derived_targets, (handler, state)
        derived = [{"next_state": next_state, "target": target, "synthetic_observed": (next_state, target) in observed, "target_resolution": resolve_target(int(target, 16))} for next_state, target in sorted(derived_pairs)]
        evidence = "derived_conservative_pair_set"
    elif target_variants:
        derived_targets = {item["target"] for variant in target_variants for item in variant["transitions"]}
        assert {target for _, target in observed} <= derived_targets, (handler, state)
        derived = [{"next_state": None, "target": target, "synthetic_target_observed": any(t == target for _, t in observed), "target_resolution": resolve_target(int(target, 16))} for target in sorted(derived_targets)]
        evidence = "derived_conservative_target_set_only"
    else:
        derived = []
        evidence = "synthetic_samples_only_or_documented_proof_not_machine_readable"
    samples = [{"next_state": next_state, "target": target, "seeds": sorted(sample_seeds[(next_state, target)]), "target_resolution": resolve_target(int(target, 16))} for next_state, target in sorted(observed)]
    for item in (*derived, *samples):
        resolution = item["target_resolution"]
        if resolution["kind"] == "handler" and item["next_state"] is not None:
            resolution["known_literal_input_at_successor"] = int(item["next_state"], 16) in known_states[int(resolution["handler"], 16)]
    nodes.append({
        "thunk": row["thunk"],
        "handler": handler,
        "input_state": state,
        "thunk_target": thunk["target"],
        "ledger_control_flow_status": LEDGER[handler]["control_flow_status"],
        "evidence": evidence,
        "proof_files": [item["file"] for item in variants],
        "derived_exits": derived,
        "synthetic_samples": samples,
    })

summary = {
    "known_literal_input_nodes": len(nodes),
    "nodes_with_machine_readable_paired_sets": sum(node["evidence"] == "derived_conservative_pair_set" for node in nodes),
    "nodes_with_machine_readable_target_sets_only": sum(node["evidence"] == "derived_conservative_target_set_only" for node in nodes),
    "nodes_without_machine_readable_proof": sum(node["evidence"].startswith("synthetic") for node in nodes),
    "derived_exit_count": sum(len(node["derived_exits"]) for node in nodes),
    "distinct_sampled_exit_count": sum(len(node["synthetic_samples"]) for node in nodes),
    "synthetic_seeds_per_literal_input": 6,
    "synthetic_inputs_with_multiple_observed_pairs": sum(len(node["synthetic_samples"]) > 1 for node in nodes),
    "sampled_target_resolution_kinds": dict(Counter(item["target_resolution"]["kind"] for node in nodes for item in node["synthetic_samples"])),
}
assert summary["nodes_with_machine_readable_paired_sets"] == COVERAGE["summary"]["literal_inputs_with_proven_paired_state_target_sets"]
assert summary["nodes_with_machine_readable_target_sets_only"] == COVERAGE["summary"]["literal_inputs_with_proven_target_sets_only"]
result = {
    "sample_sha256": SAMPLE_HASH,
    "scope": "evidence-labelled graph of 1137 exact thunk inputs; derived sets are conservative Boolean abstractions; six synthetic samples per input and ELF-decoded target chains do not prove runtime reachability or full devirtualization",
    "precondition": "ctx+0x8 image delta = -0xB62 for target calculations",
    "summary": summary,
    "nodes": nodes,
}
(OUTPUTS / "libeac-state-transition-graph.json").write_text(json.dumps(result, indent=2))
print(summary)
