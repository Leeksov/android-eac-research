"""Index parsed Hex-Rays exit expressions for divergent handler worklist."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from extract_hexrays_exit import extract_return_expression, translate_file


BASE = Path(__file__).resolve().parents[1]
FILES = BASE / "scripts/ida_decompile_divergent"
OUTPUT = BASE / "scripts/divergent_exit_manifest.json"
SAMPLED = json.loads((BASE / "reports/libeac-sampled-handler-exits.json").read_text())
HANDLERS = {row["start"]: row for row in json.loads((BASE / "reports/libeac-handler-inventory.json").read_text())["candidates"]}
EXCLUDED_PRIOR_PROOFS = {"0x280388", "0x1d9bc4"}
NEWLY_PROVEN = {
    "0x1ce788": "paired_transition_sets_proven_for_identified_literals; side effects open",
    "0x2c397c": "target_sets_proven_for_identified_literals; next state and side effects open",
    "0x24e338": "paired_transition_set_proven_for_one_literal; target_set_only_for_other_literal; side effects open",
    "0x12d450": "target_sets_proven_for_identified_literals; next state and side effects open",
    "0x133158": "target_sets_proven_for_identified_literals; next state and side effects open",
    "0x2afdac": "paired_transition_sets_proven_for_identified_literals; side effects open",
    "0x16ced4": "target_sets_proven_for_identified_literals; next state and side effects open",
    "0x1730c8": "paired_transition_sets_proven_for_identified_literals; side effects open",
    "0x1cb868": "paired_transition_sets_proven_for_identified_literals; side effects open",
    "0x3c330": "paired_transition_sets_proven_for_identified_literals; side effects open",
    "0x2f87ec": "target_sets_proven_for_identified_literals; next state and side effects open",
    "0x2448dc": "paired_transition_sets_proven_for_identified_literals; side effects open",
}
divergent = {row["handler"] for row in SAMPLED["entries"] if row["status"] == "divergent_synthetic_pair"}
target = divergent - EXCLUDED_PRIOR_PROOFS
rows = []
for path in sorted(FILES.glob("*.c")):
    start = path.name.split("_", 1)[0]
    if start not in target:
        continue
    source = path.read_text()
    expression = extract_return_expression(source)
    _, variables = translate_file(path)
    info = HANDLERS[start]
    rows.append({
        "handler": start,
        "first_terminal": info["first_terminal"],
        "literal_inputs": info["incoming_thunks"],
        "decompiled_lines": len(source.splitlines()),
        "exit_expression_sha256": hashlib.sha256(expression.encode()).hexdigest(),
        "free_variables": sorted(variables),
        "status": NEWLY_PROVEN.get(start, "parsed_only; no universal control-flow or side-effect proof"),
    })
assert len(rows) == len(target) == 52
result = {
    "sample_sha256": SAMPLED["sample_sha256"],
    "scope": "Hex-Rays exit-expression parsing for 52 handlers with divergent two-seed samples; eleven newly proven handlers at different levels, remaining expressions require variable definitions and path constraints",
    "parsed_handlers": len(rows),
    "handlers": rows,
}
OUTPUT.write_text(json.dumps(result, indent=2))
print("parsed divergent handlers", len(rows), "free-variable range", min(len(x["free_variables"]) for x in rows), max(len(x["free_variables"]) for x in rows))
