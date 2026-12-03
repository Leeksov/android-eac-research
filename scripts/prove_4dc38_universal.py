"""Prove 0x4DC38 exits for both identified states with arbitrary opaque v8."""

from __future__ import annotations

import json
from pathlib import Path

import z3

from extract_hexrays_exit import translate_assignment_file, translate_file


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/ida_decompile_stable/0x4dc38_0x4dc38.c"
DELTA = (1 << 64) - 0xB62
OUT = []
for state, threshold_result, selector_values, next_state, target in (
    (0x87ABA44880F5B77B, 0, (0,), 0xFFFFFFFFFFFFFF60, 0xC833C),
    (0xEA4CE20DCB92F759, 1, (0, 1), 0xEA613DBCCAD8BF7E, 0xD3424),
):
    assert threshold_result == int(state > 0x9B3C60BC7FC661E3)
    for selector in selector_values:
        bindings = {"v11": DELTA, "v6": state, "v10": threshold_result, "v9": selector}
        target_expr, _ = translate_file(SOURCE, bindings)
        state_expr, _ = translate_assignment_file(SOURCE, "v0[98]", [], bindings)
        slot99_expr, _ = translate_assignment_file(SOURCE, "v0[99]", [], bindings)
        solver = z3.Solver()
        solver.add(z3.Or(
            target_expr != z3.BitVecVal(target, 64),
            state_expr != z3.BitVecVal(next_state, 64),
            slot99_expr != z3.BitVecVal(0xCB328, 64),
        ))
        status = str(solver.check())
        assert status == "unsat", (hex(state), selector, status)
        OUT.append({"input_state": hex(state), "v9": selector, "v8": "arbitrary 64-bit", "next_state": hex(next_state), "slot99": "0xcb328", "target": hex(target), "counterexample_query": status})

result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "64-bit bitvector proof of parsed IDA exit and two context writes for identified input literals; v8 remains arbitrary; v9 cases follow state threshold",
    "handler": "0x4dc38",
    "cases": OUT,
}
(ROOT / "reports/libeac-proof-4dc38-universal.json").write_text(json.dumps(result, indent=2))
print(len(OUT), "unsat queries")
