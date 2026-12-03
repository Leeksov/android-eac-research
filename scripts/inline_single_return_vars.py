"""One safe expansion step for divergent exits hidden behind one local.

Only a variable with exactly one textual assignment is inlined. This exposes
the outer selector ladder but does not infer reachability or prove semantics.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import z3

from extract_hexrays_exit import translate_file_with_inlines


BASE = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((BASE / "reports/libeac-divergent-exit-manifest.json").read_text())
rows = []
for record in MANIFEST["handlers"]:
    variables = record["free_variables"]
    if len(variables) != 1:
        continue
    handler = record["handler"]
    variable = variables[0]
    path = BASE / f"scripts/ida_decompile_divergent/{handler}_{handler}.c"
    source = path.read_text()
    assignments = re.findall(r"\b" + re.escape(variable) + r"\s*=(?!=)", source)
    if len(assignments) != 1:
        rows.append({"handler": handler, "outer_variable": variable, "status": "not single assignment", "assignments": len(assignments)})
        continue
    try:
        expression, _ = translate_file_with_inlines(path, [variable])
        simplified = z3.simplify(expression)
        free = sorted(str(item) for item in z3.z3util.get_vars(simplified))
        rows.append({"handler": handler, "outer_variable": variable, "status": "inlined", "free_variables_after": free, "free_variable_count_after": len(free)})
    except Exception as error:
        rows.append({"handler": handler, "outer_variable": variable, "status": "parse error", "error": str(error).splitlines()[0][:200]})
result = {"sample_sha256": MANIFEST["sample_sha256"], "scope": "one safe textual inlining step for single-return-variable Hex-Rays exits; not semantic proof", "results": rows}
(BASE / "scripts/single_var_inlining.json").write_text(json.dumps(result, indent=2))
for row in rows:
    print(row)
