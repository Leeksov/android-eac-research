"""Conservatively expose terminal dataflow in the stable-sample IDA corpus.

This indexes candidate substitutions only. No result is a transition proof.
Only uniquely assigned locals written after the last `if` are substituted.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import z3

from extract_hexrays_exit import BitVecTranslator, RETURN_PREFIX, extract_assignment_expression, parse_expression, translate_file


ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "scripts/ida_decompile_stable"
OUTPUT = ROOT / "reports/libeac-stable-tail-inline-manifest.json"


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


def free_vars(expression: z3.AstRef) -> dict[str, z3.AstRef]:
    """Walk once; z3util.get_vars repeatedly renders whole subtrees."""
    seen = set()
    variables = {}
    stack = [expression]
    while stack:
        node = stack.pop()
        identity = node.get_id()
        if identity in seen:
            continue
        seen.add(identity)
        if z3.is_const(node) and node.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            variables[str(node)] = node
        else:
            stack.extend(node.children())
    return variables


rows = []
for path in sorted(FILES.glob("*.c")):
    start = path.name.split("_", 1)[0]
    source = path.read_text()
    line_count = len(source.splitlines())
    if line_count > 1000:
        rows.append({"handler": start, "status": "skipped: exceeds 1000 decompiled lines", "decompiled_lines": line_count})
        continue
    returns = list(RETURN_PREFIX.finditer(source))
    if not returns:
        rows.append({"handler": start, "status": "no terminal indirect-call return", "decompiled_lines": line_count})
        continue
    try:
        expression, free = translate_file(path)
    except Exception as exc:
        rows.append({"handler": start, "status": f"parse failed: {type(exc).__name__}: {exc}", "decompiled_lines": line_count})
        continue
    return_pos = returns[-1].start()
    conditionals = list(re.finditer(r"\bif\s*\(", source[:return_pos]))
    tail_start = conditionals[-1].start() if conditionals else 0
    original_free = sorted(free)
    inlined = []
    skipped = []
    for _ in range(20):
        variables = free_vars(expression)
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
                skipped.append({"name": name, "reason": "RHS exceeds 400 characters"})
                break
            replacement = BitVecTranslator().translate(parse_expression(rhs))
            updated = z3.substitute(expression, (variable, replacement))
            if ast_nodes(updated) > 5000:
                skipped.append({"name": name, "reason": "AST exceeds 5000 nodes"})
                break
            expression = updated
            inlined.append(name)
        except Exception as exc:
            skipped.append({"name": name, "reason": str(exc).splitlines()[0][:120]})
            break
    rows.append({
        "handler": start,
        "status": "tail candidates processed",
        "decompiled_lines": line_count,
        "free_variables_before": original_free,
        "free_variables_after": sorted(free_vars(expression)),
        "inlined": inlined,
        "skipped": skipped,
        "ast_nodes_after": ast_nodes(expression),
    })
    if len(rows) % 25 == 0:
        print("processed", len(rows), flush=True)

result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "safe tail-inlining candidate index for stable-sample handlers; no transition or side-effect proof",
    "total_files": len(rows),
    "processed": sum(row["status"] == "tail candidates processed" for row in rows),
    "with_inlines": sum(bool(row.get("inlined")) for row in rows),
    "rows": rows,
}
OUTPUT.write_text(json.dumps(result, indent=2))
print(result["total_files"], result["processed"], result["with_inlines"])
