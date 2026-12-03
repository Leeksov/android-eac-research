"""Conservatively expose tail dataflow in divergent Hex-Rays exits.

Only locals with one textual assignment after the last `if` and before the
terminal call are candidates. This is a preparatory expression reduction,
never a proof: source order and machine instructions still need IDA review.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import z3

from extract_hexrays_exit import BitVecTranslator, RETURN_PREFIX, extract_assignment_expression, parse_expression, translate_file


BASE = Path(__file__).resolve().parents[1]
FILES = BASE / "scripts/ida_decompile_divergent"
OUTPUT = BASE / "scripts/tail_inline_manifest.json"


def ast_nodes(expression: z3.AstRef) -> int:
    seen = set()
    stack = [expression]
    while stack:
        node = stack.pop()
        identity = node.get_id()
        if identity in seen:
            continue
        seen.add(identity)
        stack.extend(node.children())
    return len(seen)


rows = []
for path in sorted(FILES.glob("*.c")):
    source = path.read_text()
    returns = list(RETURN_PREFIX.finditer(source))
    if not returns:
        rows.append({"handler": path.name.split("_", 1)[0], "status": "no terminal indirect call"})
        continue
    return_pos = returns[-1].start()
    conditionals = list(re.finditer(r"\bif\s*\(", source[:return_pos]))
    tail_start = conditionals[-1].start() if conditionals else 0
    expression, free = translate_file(path)
    original_free = sorted(free)
    inlined = []
    skipped = []
    for _ in range(20):
        variables = {str(variable): variable for variable in z3.z3util.get_vars(expression)}
        candidates = []
        for name in variables:
            writes = list(re.finditer(r"\b" + re.escape(name) + r"\s*=(?!=)", source[:return_pos]))
            if len(writes) == 1 and writes[0].start() > tail_start:
                candidates.append((writes[0].start(), name, variables[name]))
        if not candidates:
            break
        _, name, variable = max(candidates)
        try:
            rhs = extract_assignment_expression(source, name)
            if len(rhs) > 400:
                skipped.append((name, "RHS exceeds 400 characters"))
                break
            replacement = BitVecTranslator().translate(parse_expression(rhs))
            updated = z3.substitute(expression, (variable, replacement))
            if ast_nodes(updated) > 5000:
                skipped.append((name, "AST exceeds 5000 nodes"))
                break
            expression = updated
            inlined.append(name)
        except Exception as error:
            skipped.append((name, str(error).splitlines()[0][:120]))
            break
    rows.append({
        "handler": path.name.split("_", 1)[0],
        "status": "tail candidates processed",
        "free_variables_before": original_free,
        "free_variables_after": sorted(str(variable) for variable in z3.z3util.get_vars(expression)),
        "inlined": inlined,
        "skipped": skipped,
        "ast_nodes_after": ast_nodes(expression),
    })
    if len(rows) % 5 == 0:
        print("processed", len(rows), flush=True)

result = {"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191", "scope": "conservative tail-expression preparation; no branch or effect proof", "results": rows}
OUTPUT.write_text(json.dumps(result, indent=2))
print("handlers", len(rows), "with at least one inline", sum(bool(row.get("inlined")) for row in rows), "total inlines", sum(len(row.get("inlined", [])) for row in rows))
print("sample", [(row["handler"], len(row.get("inlined", [])), len(row.get("free_variables_after", []))) for row in rows[:10]])
