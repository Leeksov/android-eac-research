"""Run a config-driven paired transition proof from parsed Hex-Rays expressions.

Each config supplies manually validated variable bindings and Boolean bounds.
The runner exhaustively enumerates those Booleans and rejects any unresolved
free variable, then cross-checks the resulting set against synthetic samples.
It does not prove that every listed Boolean combination is runtime reachable.
"""

from __future__ import annotations

import itertools
import json
import sys
from pathlib import Path

import z3

from extract_hexrays_exit import BitVecTranslator, parse_expression, translate_assignment_file, translate_file_with_inlines


BASE = Path(__file__).resolve().parents[1]
CONFIG = Path(sys.argv[1])
config = json.loads(CONFIG.read_text())
source = BASE / config["source"]
sampled = json.loads((BASE / config.get("sample_file", "reports/libeac-sampled-handler-exits.json")).read_text())
sample_index = {(row["handler"], row["state"]): row for row in sampled["entries"]}
assert config["sample_sha256"] == sampled["sample_sha256"]
assert source.exists()


def build_bindings(case: dict) -> tuple[dict[str, int | z3.BitVecRef], set[str]]:
    bindings: dict[str, int | z3.BitVecRef] = {}
    booleans: set[str] = set()
    for name, value in {**config.get("common_bindings", {}), **case["bindings"]}.items():
        if value == "$state":
            bindings[name] = int(case["state"], 16)
        elif value == "$delta":
            bindings[name] = (1 << 64) - 0xB62
        elif value == "bool":
            bindings[name] = z3.BitVec(name, 64)
            booleans.add(name)
        elif isinstance(value, str) and value.startswith("expr:"):
            bindings[name] = BitVecTranslator(bindings).translate(parse_expression(value[5:]))
        else:
            bindings[name] = int(value, 0) if isinstance(value, str) else value
    return bindings, booleans


results = {}
for case in config["cases"]:
    bindings, declared_booleans = build_bindings(case)
    target_expr, _ = translate_file_with_inlines(source, config["target_inlines"], bindings)
    target_expr = z3.simplify(target_expr)
    if config.get("next_state_assignment"):
        next_expr, _ = translate_assignment_file(source, config["next_state_assignment"], config["next_state_inlines"], bindings)
        next_expr = z3.simplify(next_expr)
    else:
        next_expr = None
    free = {str(variable): variable for variable in (*z3.z3util.get_vars(target_expr), *(z3.z3util.get_vars(next_expr) if next_expr is not None else []))}
    if not set(free) <= declared_booleans:
        raise SystemExit(f"unbound variables for {case['state']}: {sorted(set(free) - declared_booleans)}")
    variables = [free[name] for name in sorted(free)]
    transitions = set()
    for values in itertools.product((0, 1), repeat=len(variables)):
        substitutions = tuple((variable, z3.BitVecVal(value, 64)) for variable, value in zip(variables, values))
        target = z3.simplify(z3.substitute(target_expr, *substitutions))
        next_state = z3.simplify(z3.substitute(next_expr, *substitutions)) if next_expr is not None else None
        if not z3.is_bv_value(target) or (next_state is not None and not z3.is_bv_value(next_state)):
            raise SystemExit(f"non-ground transition for {case['state']} / {values}")
        transitions.add((next_state.as_long() if next_state is not None else None, target.as_long()))
    observed = sample_index[(config["handler"], case["state"])]["runs"]
    sampled_pairs = {(int(run["next_state"], 16) if next_expr is not None else None, int(run["target"], 16)) for run in observed}
    if not sampled_pairs <= transitions:
        raise SystemExit(f"sample outside proven set for {case['state']}")
    results[case["state"]] = {
        "remaining_boolean_selectors": sorted(free),
        "transitions": [{"next_state": hex(next_state) if next_state is not None else None, "target": hex(target)} for next_state, target in sorted(transitions)],
        "sampled_transitions": [{"next_state": hex(next_state) if next_state is not None else None, "target": hex(target)} for next_state, target in sorted(sampled_pairs)],
    }
    print(case["state"], "selectors", sorted(free), "pairs", len(transitions))

out = {
    "sample_sha256": config["sample_sha256"],
    "handler": config["handler"],
    "scope": "exhaustive Boolean enumeration of parsed Hex-Rays expressions under manually validated config bindings; side effects and runtime reachability not proven",
    "cases": results,
}
destination = BASE / config["output"]
destination.write_text(json.dumps(out, indent=2))
print("wrote", destination)
