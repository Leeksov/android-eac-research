"""Bounded standalone synthetic samples for bridge 0xE4EC4."""

from __future__ import annotations

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
rows = []
for state in (0x23060D93A2F7E195, 0xE7E529AD94812DAD, 0xD3AFFEF6AC109C05):
    runs = []
    for seed in range(6):
        registers = {}
        target, _, pc, mapped, error = run(seed, block_start=0xE4EC4, context_state=state, stop=0xE673C, registers=registers)
        assert error is None and pc == 0xE673C and target is not None
        runs.append({"seed": seed, "target": hex(target), "next_state": hex(registers["ctx_state"]), "mapped_pages": len(mapped)})
    rows.append({"handler": "0xe4ec4", "state": hex(state), "runs": runs})
result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "six standalone synthetic contexts per bridge input state; separate from continuous-context path samples",
    "entries": rows,
}
(ROOT / "scripts/bridge_e4ec4_samples.json").write_text(json.dumps(result, indent=2))
print([(row["state"], {(run["next_state"], run["target"]) for run in row["runs"]}) for row in rows])
