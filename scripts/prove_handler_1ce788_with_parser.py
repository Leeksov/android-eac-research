"""Conservative target sets for 0x1CE788 from parsed Hex-Rays expression.

Boolean bounds and threshold implications are manually checked in IDA.
Arithmetic is translated from Hex-Rays by extract_hexrays_exit.py, with four
explicitly single-assignment variables inlined before exhaustive enumeration.
"""

import itertools
import json
from pathlib import Path

import z3

from extract_hexrays_exit import translate_assignment_file, translate_file_with_inlines


BASE = Path(__file__).resolve().parents[1]
SOURCE = BASE / "scripts/ida_decompile_divergent/0x1ce788_0x1ce788.c"
SAMPLES = json.loads((BASE / "reports/libeac-sampled-handler-exits.json").read_text())
SAMPLE_INDEX = {(row["handler"], row["state"]): row for row in SAMPLES["entries"]}
STATES = [
    0x9848067847FF1FB3,
    0xF0953EAB86C3CF5F,
    0xF29F811CA2763763,
    0x50862954812B471F,
]
results = {}
for state in STATES:
    assert state & 1
    high = state > 0xF1A9FD295064BF29
    medium = state > 0xDC19B78521A198FF
    lower = state > 0x75729491FFC6C34F
    bindings = {
        "v9": state,
        "v21": (1 << 64) - 0xB62,
        "v26": int(high),
        "v28": int(high),  # v28=v27|v26; v27=0 when high is false, v26=1 when true
        "v27": z3.BitVec("v27", 64) if high else 0,
        "v37": z3.BitVec("v37", 64) if high else 0,
        "v40": z3.BitVec("v40", 64) if medium else 0,
        "v52": 1 if lower else z3.BitVec("v52", 64),
    }
    expression, _ = translate_file_with_inlines(SOURCE, ["v53", "v54", "v56", "v62"], bindings)
    state_expression, _ = translate_assignment_file(SOURCE, "v0[98]", ["v55", "v57", "v60", "v61", "v63"], bindings)
    simplified = z3.simplify(expression)
    simplified_state = z3.simplify(state_expression)
    selectors = list({str(variable): variable for variable in (*z3.z3util.get_vars(simplified), *z3.z3util.get_vars(simplified_state))}.values())
    pairs = set()
    for values in itertools.product((0, 1), repeat=len(selectors)):
        substitutions = tuple((variable, z3.BitVecVal(value, 64)) for variable, value in zip(selectors, values))
        evaluated_target = z3.simplify(z3.substitute(simplified, *substitutions))
        evaluated_state = z3.simplify(z3.substitute(simplified_state, *substitutions))
        if not z3.is_bv_value(evaluated_target) or not z3.is_bv_value(evaluated_state):
            raise SystemExit(f"non-ground transition for {state:#x}: {evaluated_state}, {evaluated_target}")
        pairs.add((evaluated_state.as_long(), evaluated_target.as_long()))
    sampled = {(int(run["next_state"], 16), int(run["target"], 16)) for run in SAMPLE_INDEX[("0x1ce788", hex(state))]["runs"]}
    if not sampled <= pairs:
        raise SystemExit(f"sample outside proven set for {state:#x}")
    results[hex(state)] = {"selectors": sorted(str(variable) for variable in selectors), "transitions": [{"next_state": hex(next_state), "target": hex(target)} for next_state, target in sorted(pairs)], "sampled_transitions": [{"next_state": hex(next_state), "target": hex(target)} for next_state, target in sorted(sampled)]}
    print(hex(state), results[hex(state)])

(BASE / "scripts/proven_transitions_1ce788.json").write_text(json.dumps({"sample_sha256": SAMPLES["sample_sha256"], "handler": "0x1ce788", "scope": "conservative paired state/target sets from parsed Hex-Rays expressions under manually checked Boolean/threshold constraints; other side effects and runtime reachability not proven", "states": results}, indent=2))
