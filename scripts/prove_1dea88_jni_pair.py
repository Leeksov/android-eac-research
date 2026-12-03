"""Prove the two local 0x1DEA88 exits for the modeled JNI entry state.

This checks the Hex-Rays tail only. The reachability of the v682=0 branch
from JNI_OnLoad is not established.
"""

import json
from pathlib import Path

import z3

from extract_hexrays_exit import translate_assignment_file, translate_file_with_inlines


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/ida_decompile_stable/0x1dea88_0x1dea88.c"
STATE = 0x803648207FD9ECED
DELTA = (1 << 64) - 0xB62
assert STATE > 0x7600F39DB09468AD and STATE <= 0xA77E746EB4025B73
assert STATE > 0x305132B8EF290739 and STATE & 1
source = SOURCE.read_text()
for fragment in ("v761 = v17;", "v682 = v680 & v677;", "v692 = v761;", "v709[98] = v731 - 0x5E7592985A8E7543LL;"):
    assert fragment in source

selector = z3.BitVec("v682", 64)
bindings = {"v682": selector, "v761": 0, "v692": 0, "v764": DELTA, "v778": STATE, "v726": 1}
target, _ = translate_file_with_inlines(SOURCE, ["v730", "v732", "v733", "v734", "v736"], bindings)
next_state, _ = translate_assignment_file(SOURCE, "v709[98]", ["v731"], bindings)
target = z3.simplify(target)
next_state = z3.simplify(next_state)
assert {str(v) for v in z3.z3util.get_vars(target)} == {"v682"}
assert {str(v) for v in z3.z3util.get_vars(next_state)} == {"v682"}
expected_target = z3.BitVecVal(0xD4D50, 64) - 16872 * selector
expected_state = z3.BitVecVal(0xA18A6D67A5718ABD, 64) - 0x2154254725979DD0 * selector
solver = z3.Solver()
solver.add(z3.Or(target != expected_target, next_state != expected_state))
assert solver.check() == z3.unsat

pairs = []
for value in (0, 1):
    sub = (selector, z3.BitVecVal(value, 64))
    pairs.append({
        "v682": value,
        "next_state": hex(z3.simplify(z3.substitute(next_state, sub)).as_long()),
        "target": hex(z3.simplify(z3.substitute(target, sub)).as_long()),
    })
result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "local Hex-Rays tail under fixed computed JNI input state and frame delta; v682 is Boolean; context side effects and runtime reachability not proven",
    "handler": "0x1dea88",
    "input_state": hex(STATE),
    "preconditions": ["ctx+0x8=-0xB62", "v761=v692=0 by input-state thresholds", "v726=1 by input-state threshold and odd low bit", "v682 in {0,1}"],
    "formula_equivalence": "unsat for target or next-state difference",
    "pairs": pairs,
}
destination = ROOT / "reports/libeac-jni-loop-1dea88-computed-pairs.json"
destination.write_text(json.dumps(result, indent=2) + "\n")
print(result)
