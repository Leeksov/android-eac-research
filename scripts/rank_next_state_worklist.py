"""Rank parsed divergent handlers by next-state expression surface size.

This is scheduling metadata, not a proof or a semantic complexity metric.
It records one uniquely named context+0x310 assignment per handler when found.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pycparser import c_ast

from extract_hexrays_exit import extract_assignment_expression, parse_expression


BASE = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((BASE / "reports/libeac-divergent-exit-manifest.json").read_text())
LEDGER = {row["start"]: row for row in json.loads((BASE / "reports/libeac-coverage-ledger.json").read_text())["handlers"]}


class IdentifierCollector(c_ast.NodeVisitor):
    def __init__(self) -> None:
        self.names: set[str] = set()

    def visit_ID(self, node: c_ast.ID) -> None:
        self.names.add(node.name)


rows = []
for item in MANIFEST["handlers"]:
    start = item["handler"]
    path = BASE / f"scripts/ida_decompile_divergent/{start}_{start}.c"
    source = path.read_text()
    writes = sorted(set(re.findall(r"\b(v\d+\[98\])\s*=(?!=)", source)))
    row = {
        "handler": start,
        "proof_status": LEDGER[start]["control_flow_status"],
        "literal_inputs": item["literal_inputs"],
        "exit_free_variable_count": len(item["free_variables"]),
        "next_state_assignment": writes[0] if len(writes) == 1 else None,
    }
    if len(writes) == 1:
        try:
            expression = extract_assignment_expression(source, writes[0])
            collector = IdentifierCollector()
            collector.visit(parse_expression(expression))
            row["next_state_rhs_identifiers"] = sorted(collector.names)
            row["next_state_rhs_identifier_count"] = len(collector.names)
            row["next_state_rhs_chars"] = len(expression)
            row["status"] = "parsed expression surface only"
        except Exception as error:
            row["status"] = "assignment parse/ambiguity error"
            row["error"] = str(error).splitlines()[0][:160]
    else:
        row["status"] = "ambiguous or missing context+0x310 assignment"
        row["assignment_names"] = writes
    rows.append(row)

rows.sort(key=lambda item: (item.get("next_state_rhs_identifier_count", 9999), item.get("next_state_rhs_chars", 9999), item["handler"]))
result = {
    "sample_sha256": MANIFEST["sample_sha256"],
    "scope": "ranking by syntactic next-state expression size for divergent handler research; not semantic proof",
    "handler_count": len(rows),
    "parsed_assignment_count": sum(item["status"] == "parsed expression surface only" for item in rows),
    "handlers": rows,
}
(BASE / "scripts/next_state_worklist.json").write_text(json.dumps(result, indent=2))
print("handlers", len(rows), "parsed assignments", result["parsed_assignment_count"])
print("top", [(item["handler"], item.get("next_state_rhs_identifier_count"), item["proof_status"]) for item in rows[:10]])
