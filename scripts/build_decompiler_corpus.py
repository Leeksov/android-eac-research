"""Merge IDA MCP pseudocode exports into a candidate-handler corpus inventory."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
INVENTORY = json.loads((OUTPUTS / "libeac-handler-inventory.json").read_text())
STABLE = json.loads((OUTPUTS / "libeac-stable-batch-manifest.json").read_text())
DIVERGENT = json.loads((OUTPUTS / "libeac-divergent-exit-manifest.json").read_text())
LEDGER = {row["start"]: row for row in json.loads((OUTPUTS / "libeac-coverage-ledger.json").read_text())["handlers"]}
assert INVENTORY["sample_sha256"] == STABLE["sample_sha256"] == DIVERGENT["sample_sha256"]

stable = {row["handler"]: row for row in STABLE["handlers"]}
divergent = {row["handler"]: row for row in DIVERGENT["handlers"]}
assert not set(stable) & set(divergent)
rows = []
for candidate in INVENTORY["candidates"]:
    start = candidate["start"]
    if start in stable:
        record = stable[start]
        path = ROOT / f"scripts/ida_decompile_stable/{start}_{start}.c"
        parsed = record["exit_parse_status"] == "parsed"
        source = "stable_sample_batch"
        error = record["exit_parse_error"]
    elif start in divergent:
        record = divergent[start]
        path = ROOT / f"scripts/ida_decompile_divergent/{start}_{start}.c"
        parsed = True
        source = "divergent_sample_batch"
        error = None
    else:
        path = None
        parsed = False
        source = None
        error = "not exported through IDA MCP"
    if path is not None:
        assert path.exists(), path
    rows.append({
        "handler": start,
        "incoming_literal_states": candidate["incoming_thunks"],
        "linear_instructions_to_first_terminal": candidate["linear_instructions"],
        "first_terminal": candidate["first_terminal"],
        "pseudocode_file": str(path.relative_to(ROOT)) if path is not None else None,
        "source_batch": source,
        "terminal_expression_parsed": parsed,
        "parse_or_export_issue": error,
        "exit_proof_status": LEDGER[start]["control_flow_status"],
    })

result = {
    "sample_sha256": INVENTORY["sample_sha256"],
    "scope": "IDA MCP pseudocode export and terminal-expression parsing status; decompilation is not proof of control flow, side effects, reachability, or VM architecture",
    "candidate_handlers": len(rows),
    "decompiled_handlers": sum(row["pseudocode_file"] is not None for row in rows),
    "parsed_terminal_expressions": sum(row["terminal_expression_parsed"] for row in rows),
    "missing_handlers": [row["handler"] for row in rows if row["pseudocode_file"] is None],
    "handlers": rows,
}
assert result["candidate_handlers"] == 451
(OUTPUTS / "libeac-decompiler-corpus-manifest.json").write_text(json.dumps(result, indent=2))
print(result["candidate_handlers"], result["decompiled_handlers"], result["parsed_terminal_expressions"], len(result["missing_handlers"]))
