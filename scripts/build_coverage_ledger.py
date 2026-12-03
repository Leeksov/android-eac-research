"""Build an evidence ledger for the full libeac reverse objective.

This distinguishes proven control-flow sets from two-seed samples, and keeps
side effects and runtime outcomes explicitly open.
"""

from __future__ import annotations

_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
from collections import Counter, defaultdict
from pathlib import Path


WORK = Path(_REPO + "/scripts")
OUTPUTS = Path(_REPO + "/reports")
INVENTORY = json.loads((OUTPUTS / "libeac-handler-inventory.json").read_text())
SAMPLED = json.loads((OUTPUTS / "libeac-sampled-handler-exits.json").read_text())
EXPANDED = json.loads((OUTPUTS / "libeac-expanded-samples-2-5.json").read_text())
STATE = json.loads((OUTPUTS / "libeac-state-thunks.json").read_text())
BRIDGE = json.loads((OUTPUTS / "libeac-bridge-state-index.json").read_text())
SAMPLE_HASH = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
assert INVENTORY["sample_sha256"] == SAMPLED["sample_sha256"] == EXPANDED["sample_sha256"] == STATE["sample_sha256"] == BRIDGE["sample_sha256"] == SAMPLE_HASH
expanded_by_key = {(row["handler"], row["state"]): row for row in EXPANDED["entries"]}
assert len(expanded_by_key) == SAMPLED["input_count"] and EXPANDED["summary"]["incomplete_runs"] == 0

PROVEN = {
    "0x1804b4": "libeac-first-block-derivation.md",
    "0x169e34": "libeac-second-block-derivation.md",
    "0x37b14": "libeac-third-block-derivation.md",
    "0x6178c": "libeac-fourth-block-derivation.md",
    "0x1ebc90": "libeac-fifth-block-derivation.md",
    "0x23fa04": "libeac-sixth-block-derivation.md",
    "0x21600c": "libeac-seventh-block-derivation.md",
    "0x280388": "libeac-divergent-handler-280388.md",
    "0x1d9bc4": "libeac-divergent-handler-1d9bc4.md",
    "0x1ce788": "libeac-divergent-handler-1ce788.md",
    "0x2c397c": "libeac-handler-2c397c-targets.md",
    "0x24e338": "libeac-handler-24e338-targets.md",
    "0x12d450": "libeac-handler-12d450-targets.md",
    "0x133158": "libeac-handler-133158-targets.md",
    "0x2afdac": "libeac-divergent-handler-2afdac.md",
    "0x16ced4": "libeac-handler-16ced4-targets.md",
    "0x1730c8": "libeac-divergent-handler-1730c8.md",
    "0x1cb868": "libeac-divergent-handler-1cb868.md",
    "0x3c330": "libeac-divergent-handler-3c330.md",
    "0x2f87ec": "libeac-handler-2f87ec-targets.md",
    "0x2448dc": "libeac-divergent-handler-2448dc.md",
    "0x1ccc70": "libeac-short-handlers-1ccc70-4f1fc.md",
    "0x4f1fc": "libeac-short-handlers-1ccc70-4f1fc.md",
    "0x607b8": "libeac-handler-607b8-pairs.md",
    "0x2bd6d0": "libeac-handler-2bd6d0-pairs.md",
    "0x4dc38": "libeac-handler-4dc38-exact.md",
    "0x201320": "libeac-handler-201320-mixed.md",
    "0x255d80": "libeac-handler-255d80-pairs.md",
    "0x27ff04": "libeac-handler-27ff04-pairs.md",
    "0x20309c": "libeac-handler-20309c-pairs.md",
    "0x2c463c": "libeac-handler-2c463c-pairs.md",
    "0x1c13ac": "libeac-handler-1c13ac-mixed.md",
    "0x2361d4": "libeac-handler-2361d4-pairs.md",
    "0xfd288": "libeac-handler-fd288-pairs.md",
    "0x160f44": "libeac-handler-160f44-pairs.md",
    "0x11a28c": "libeac-handler-11a28c-pairs.md",
    "0x22b20c": "libeac-handler-22b20c-pairs.md",
    "0xeeba8": "libeac-handler-eeba8-mixed.md",
    "0x7ecec": "libeac-handler-7ecec-pairs.md",
    "0x264200": "libeac-handler-264200-pairs.md",
    "0x162a00": "libeac-handler-162a00-pairs.md",
    "0x1324ac": "libeac-handler-1324ac-pairs.md",
    "0x1102ac": "libeac-handler-1102ac-computed-path.md",
    "0x210718": "libeac-handler-210718-pairs.md",
    "0x13f9a8": "libeac-handler-13f9a8-pairs.md",
    "0x3a57c": "libeac-handler-3a57c-pairs.md",
    "0x3f3c8": "libeac-handler-3f3c8-pairs.md",
    "0x1b33e0": "libeac-handler-1b33e0-pairs.md",
}
TARGET_ONLY = {"0x1804b4", "0x169e34", "0x2c397c", "0x24e338", "0x12d450", "0x133158", "0x16ced4", "0x2f87ec", "0x201320", "0x1c13ac", "0xeeba8"}
PARTIAL_PAIRED_INPUTS = {"0x24e338": 1, "0x201320": 1, "0x1c13ac": 1, "0xeeba8": 2}
# Batch proofs from the symbolic Hex-Rays executors (proofsA: < 0x1A0000, proofsB: >= 0x1A0000).
MANUAL_PROVEN = len(PROVEN)
_batch_a = json.loads((OUTPUTS / "libeac-proofsA-summary.json").read_text())["new_handlers"]
for _start, _row in _batch_a.items():
    assert _start not in PROVEN, _start
    PROVEN[_start] = next(Path(f).name for f in _row["files"] if f.endswith(".md"))
    if _row["verdict"] != "pairs":
        TARGET_ONLY.add(_start)
    if _row["verdict"] == "mixed":
        PARTIAL_PAIRED_INPUTS[_start] = _row["paired_inputs"]
for _row in json.loads((OUTPUTS / "libeac-proofsB-triage.json").read_text())["emitted"]:
    _start = _row["handler"]
    assert _start not in PROVEN, _start
    PROVEN[_start] = Path(_row["report"]).name
    if _row["kind"] != "pairs":
        TARGET_ONLY.add(_start)
    if _row["kind"] == "mixed":
        PARTIAL_PAIRED_INPUTS[_start] = _row["paired_inputs"]
for _row in json.loads((OUTPUTS / "libeac-idaproofs-summary.json").read_text())["emitted"]:
    _start = _row["handler"]
    assert _start not in PROVEN, _start
    PROVEN[_start] = Path(_row["report"]).name
    if _row["kind"] != "pairs":
        TARGET_ONLY.add(_start)
    if _row["kind"] == "mixed":
        PARTIAL_PAIRED_INPUTS[_start] = _row["paired_inputs"]
PAIRED = set(PROVEN) - TARGET_ONLY
FULL_LOCAL_EFFECTS = {"0x1ccc70", "0x4f1fc", "0x4dc38"}
FULL_TARGET_ONLY = TARGET_ONLY - set(PARTIAL_PAIRED_INPUTS)
for path in PROVEN.values():
    assert (OUTPUTS / path).exists(), path

samples_by_handler: dict[str, list[dict]] = defaultdict(list)
six_seed_status_by_handler: dict[str, list[str]] = defaultdict(list)
for row in SAMPLED["entries"]:
    samples_by_handler[row["handler"]].append(row)
    expanded = expanded_by_key[(row["handler"], row["state"])]
    pairs = {(run["next_state"], run["target"]) for run in (*row["runs"], *expanded["runs"])}
    six_seed_status_by_handler[row["handler"]].append("stable_six_seed_pair" if len(pairs) == 1 else "divergent_six_seed_pairs")

handlers = []
for row in INVENTORY["candidates"]:
    start = row["start"]
    samples = samples_by_handler[start]
    assert len(samples) == row["incoming_thunks"], start
    handlers.append({
        "start": start,
        "linear_instructions_to_first_terminal": row["linear_instructions"],
        "first_terminal": row["terminal_instruction"],
        "identified_literal_inputs": row["incoming_thunks"],
        "sample_status_counts": dict(Counter(item["status"] for item in samples)),
        "six_seed_sample_status_counts": dict(Counter(six_seed_status_by_handler[start])),
        "control_flow_status": (
            "proven_paired_state_target_sets_for_identified_literals" if start in PAIRED
            else "mixed_paired_and_target_only_sets_for_identified_literals" if start in PARTIAL_PAIRED_INPUTS
            else "proven_target_sets_only_for_identified_literals" if start in FULL_TARGET_ONLY
            else "synthetic_samples_only"
        ),
        "literal_inputs_with_proven_pairs": row["incoming_thunks"] if start in PAIRED else PARTIAL_PAIRED_INPUTS.get(start, 0),
        "proof_file": PROVEN.get(start),
        "memory_and_register_effects": "local context writes fully derived; downstream effects open" if start in FULL_LOCAL_EFFECTS else "not fully proven",
        "runtime_reachability_and_policy": "not proven",
    })

proven_inputs = sum(row["identified_literal_inputs"] for row in handlers if row["start"] in PROVEN)
paired_inputs = sum(row["literal_inputs_with_proven_pairs"] for row in handlers)
result = {
    "sample_sha256": SAMPLE_HASH,
    "scope": "candidate handlers behind exact state thunks; full library reverse and runtime policy remain incomplete",
    "summary": {
        "candidate_handlers": len(handlers),
        "handlers_with_proven_exit_sets_for_identified_literals": len(PROVEN),
        "handlers_with_proven_paired_state_target_sets": len(PAIRED),
        "handlers_with_mixed_paired_and_target_only_sets": len(PARTIAL_PAIRED_INPUTS),
        "handlers_with_proven_target_sets_only": len(FULL_TARGET_ONLY),
        "handlers_with_fully_derived_local_context_effects": len(FULL_LOCAL_EFFECTS),
        "handlers_with_only_synthetic_samples": len(handlers) - len(PROVEN),
        "identified_literal_inputs": SAMPLED["input_count"],
        "literal_inputs_with_proven_exit_sets": proven_inputs,
        "literal_inputs_with_proven_paired_state_target_sets": paired_inputs,
        "literal_inputs_with_proven_target_sets_only": proven_inputs - paired_inputs,
        "literal_inputs_with_only_synthetic_samples": SAMPLED["input_count"] - proven_inputs,
        "sample_status_counts": SAMPLED["status_counts"],
        "six_seed_sample_status_counts": dict(Counter(status for statuses in six_seed_status_by_handler.values() for status in statuses)),
        "literal_inputs_with_new_pair_in_seeds_2_to_5": EXPANDED["summary"]["inputs_with_novel_pairs"],
    },
    "handlers": handlers,
    "bridge_layer": {
        "scope": "separate synthetic inter-handler state-write inventory; not part of the 451 candidate-handler count",
        "observed_state_write_sites": BRIDGE["summary"]["distinct_bridge_write_sites"],
        "bridge_sites_with_entry_state_audits": BRIDGE["summary"]["audited_bridge_sites"],
        "audited_events_where_prior_handler_exit_differs_from_bridge_entry": BRIDGE["summary"]["audited_events_where_prior_exit_differs_from_bridge_entry"],
        "sites_causing_changed_next_handler_input": BRIDGE["summary"]["sites_causing_changed_next_handler_input"],
        "changed_handler_links_explained_by_full_bridge_write": BRIDGE["summary"]["changed_links_explained_by_full_bridge_write"],
        "sites_with_paired_proofs_for_observed_inputs": BRIDGE["summary"]["sites_with_paired_proofs_for_observed_inputs"],
        "observed_changed_links_at_those_sites": BRIDGE["summary"]["changed_links_at_sites_with_paired_proofs_for_observed_inputs"],
        "sites_with_exit_proofs_for_all_observed_inputs": BRIDGE["summary"]["sites_with_exit_proofs_for_all_observed_inputs"],
        "observed_changed_links_at_sites_with_exit_proofs": BRIDGE["summary"]["changed_links_at_sites_with_exit_proofs_for_all_observed_inputs"],
        "evidence_file": "libeac-bridge-state-index.json",
        "entry_state_audit_file": "libeac-bridge-entry-state-audit.json",
    },
}
assert len(handlers) == 451 and MANUAL_PROVEN == 48
(WORK / "coverage_ledger.json").write_text(json.dumps(result, indent=2))
print(result["summary"])
