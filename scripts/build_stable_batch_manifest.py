"""Index IDA-exported stable-sample handler pseudocode without promoting samples to proofs."""

from __future__ import annotations

import json
import re
from pathlib import Path

from extract_hexrays_exit import translate_file


ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "scripts/ida_decompile_stable"
LEDGER = {row["start"]: row for row in json.loads((ROOT / "reports/libeac-coverage-ledger.json").read_text())["handlers"]}
rows = []
for path in sorted(FILES.glob("*.c")):
    start = path.name.split("_", 1)[0]
    source = path.read_text()
    try:
        _, free = translate_file(path)
        status = "parsed"
        error = None
    except Exception as exc:
        free = set()
        status = "parse_failed"
        error = f"{type(exc).__name__}: {exc}"
    assignments = re.findall(r"\b(\w+\[98\])\s*=(?!=)", source)
    rows.append({
        "handler": start,
        "decompiled_lines": len(source.splitlines()),
        "exit_parse_status": status,
        "exit_parse_error": error,
        "exit_free_variables": sorted(free),
        "state_write_assignments": assignments,
        "proof_status": LEDGER[start]["control_flow_status"],
    })

out = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "IDA MCP decompiled candidate handlers selected by short first-terminal distance; parseability is not a transition proof",
    "decompiled_handlers": len(rows),
    "parsed_exit_expressions": sum(row["exit_parse_status"] == "parsed" for row in rows),
    "handlers": rows,
    "ida_definition_issues": [
        "0x499FC lies inside IDA's existing function at 0x499F4",
        "0x3D760 lies inside IDA's existing function at 0x3D758",
        "0x2317D0 failed explicit function definition",
        "0x37B14 lies inside IDA's existing function at 0xC8FA8",
        "0x6178C lies inside IDA's existing function at 0x61784",
        "0x38A7C lies inside IDA's existing function at 0x38A74",
        "0x1B6C60 failed explicit function definition",
        "0x102010 failed explicit function definition",
        "0xE9DC8 failed explicit function definition",
    ],
    "ida_decomp_note": "Count only pseudocode files actually present. The 0x14F26C file appeared after its IDA MCP call exceeded the response timeout; later separate calls exported 0x21A028 and 0x164308.",
}
(ROOT / "reports/libeac-stable-batch-manifest.json").write_text(json.dumps(out, indent=2))
print(out["decompiled_handlers"], out["parsed_exit_expressions"])
