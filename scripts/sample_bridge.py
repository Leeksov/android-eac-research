"""Bounded standalone synthetic samples for an IDA-defined bridge function."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--handler", required=True)
parser.add_argument("--terminal", required=True)
parser.add_argument("--states", nargs="+", required=True)
parser.add_argument("--branch-register", choices=("x0", "x1"), default="x0")
parser.add_argument("--output", required=True)
args = parser.parse_args()
handler = int(args.handler, 0)
terminal = int(args.terminal, 0)
states = tuple(int(value, 0) for value in args.states)
assert len(states) == len(set(states))
rows = []
for state in states:
    runs = []
    for seed in range(6):
        registers = {}
        target, _, pc, mapped, error = run(seed, block_start=handler, context_state=state, stop=terminal, registers=registers)
        assert error is None and pc == terminal and args.branch_register in registers, (hex(state), seed, hex(pc), error)
        runs.append({"seed": seed, "target": hex(int(registers[args.branch_register])), "next_state": hex(registers["ctx_state"]), "mapped_pages": len(mapped)})
    rows.append({"handler": hex(handler), "state": hex(state), "runs": runs})
result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "six standalone synthetic contexts per bridge input state; separate from continuous-context path samples",
    "entries": rows,
    "branch_register": args.branch_register,
}
destination = ROOT / args.output
assert destination.parent.exists()
destination.write_text(json.dumps(result, indent=2))
print([(row["state"], {(run["next_state"], run["target"]) for run in row["runs"]}) for row in rows])
