"""Differentially sample all exact literal-state handler entries.

This is a worklist generator, not a proof of semantic equivalence or complete
branch coverage. Each handler starts with synthetic random context bytes plus
the exact state literal and known image delta. Results need IDA/Z3 validation.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import devirt_probe


BASE = Path(str(Path(__file__).resolve().parents[1]) + "/scripts")
STATE = json.loads((BASE / "state_thunks.json").read_text())
HANDLERS = json.loads((BASE / "handler_inventory.json").read_text())
OUT = BASE / "sampled_handler_exits.json"
assert STATE["sample_sha256"] == HANDLERS["sample_sha256"]
handler_map = {int(row["start"], 16): row for row in HANDLERS["candidates"]}


def executable_target(target: int) -> bool:
    return 0x35550 <= target < 0x304000


rows = []
for index, thunk in enumerate(STATE["recognized"], 1):
    first = thunk["target_first"]
    if not first.startswith("b #"):
        continue
    handler = int(first.split("#", 1)[1], 0)
    info = handler_map.get(handler)
    terminal_instruction = info["terminal_instruction"] if info else None
    special_terminal = info.get("sampling_terminal") if info else None
    if info is None or (not special_terminal and (not terminal_instruction or not terminal_instruction.startswith("br x"))):
        rows.append({"thunk": thunk["start"], "state": thunk["state"], "handler": hex(handler), "status": "non-BR terminal"})
        continue
    terminal = int(special_terminal or info["first_terminal"], 16)
    branch_register = info["sampling_branch_register"] if special_terminal else terminal_instruction.split(" ", 1)[1]
    runs = []
    for seed in (0, 1):
        regs: dict[str, int | str] = {}
        x0, _, pc, mapped, error = devirt_probe.run(
            seed,
            block_start=handler,
            context_state=int(thunk["state"], 16),
            stop=terminal,
            registers=regs,
        )
        if pc == terminal and error is None:
            target = int(regs[branch_register])
            runs.append({"seed": seed, "target": hex(target), "next_state": hex(int(regs["ctx_state"])), "target_in_executable_image": executable_target(target), "mapped_pages": len(mapped)})
        else:
            runs.append({"seed": seed, "stop_pc": hex(pc), "error": error, "mapped_pages": len(mapped)})
    if all("target" in run for run in runs):
        stable = runs[0]["target"] == runs[1]["target"] and runs[0]["next_state"] == runs[1]["next_state"]
        status = "stable_synthetic_pair" if stable else "divergent_synthetic_pair"
    else:
        status = "incomplete_synthetic_execution"
    rows.append({"thunk": thunk["start"], "state": thunk["state"], "handler": hex(handler), "terminal": hex(terminal), "branch_register": branch_register, "status": status, "runs": runs})
    if index % 100 == 0:
        print("processed", index, "of", len(STATE["recognized"]), flush=True)

counts = Counter(row["status"] for row in rows)
result = {"sample_sha256": STATE["sample_sha256"], "scope": "two synthetic-context samples per exact literal-state handler entry; not reachability or universal semantics", "input_count": len(STATE["recognized"]), "status_counts": dict(counts), "entries": rows}
OUT.write_text(json.dumps(result, indent=2))
print("finished", len(rows), dict(counts))
