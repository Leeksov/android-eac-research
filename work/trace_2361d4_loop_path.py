"""Reproduce a continuous synthetic context path through a proven loop edge."""

from __future__ import annotations

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
START = 0x2361D4
STATE = 0xAFA928C3477FB7EF
STEPS = (
    ("first_2361d4", 0x2372EC, 1, 0xD46F16FE3E672D0F, 0xD33A8),
    ("second_2361d4", 0x2372EC, 2, 0xE0EDC2442CF19E55, 0xD701C),
    ("2c18c8", 0x2C3930, 1, 0xAADE7AAEC26011A7, 0xCC1E0),
    ("14f26c", 0x1533E4, 1, 0xAEFF4, 0xCA980),
)
EXPECTED_EDGES = {
    (0x2372EC, 0xD33A8),
    (0xD33A8, 0x2361D4),
    (0x2372EC, 0xD701C),
    (0xD701C, 0x2C18C8),
    (0x2C3930, 0xCC1E0),
    (0xCC1E0, 0x14F26C),
}
traces = []
for seed in (2, 3, 4):
    steps = []
    final_edges = []
    for label, stop, hits, expected_state, expected_target in STEPS:
        registers = {}
        edges = []
        target, _, pc, mapped, error = run(
            seed,
            block_start=START,
            context_state=STATE,
            stop=stop,
            stop_hits=hits,
            registers=registers,
            edges=edges,
        )
        assert error is None and pc == stop, (seed, label, error, hex(pc))
        assert int(registers["ctx_state"]) == expected_state and target == expected_target, (seed, label)
        steps.append({"label": label, "terminal": hex(stop), "terminal_occurrence": hits, "next_state": hex(expected_state), "target": hex(expected_target), "mapped_pages": len(mapped)})
        if label == "14f26c":
            final_edges = edges
    assert EXPECTED_EDGES <= set(final_edges), (seed, EXPECTED_EDGES - set(final_edges))
    traces.append({"seed": seed, "steps": steps, "branch_edges": [{"from": hex(a), "to": hex(b)} for a, b in final_edges if (a, b) in EXPECTED_EDGES]})

result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "bounded offline continuous-context execution for three synthetic seeds; not proof of runtime reachability or universal behavior",
    "start_handler": hex(START),
    "input_state": hex(STATE),
    "traces": traces,
    "final_target_classification": "IDA MCP: 0xCA980 is ADR X17; B 0xC83B8 restore-for-call gateway",
}
(ROOT / "outputs/libeac-stateful-loop-trace.json").write_text(json.dumps(result, indent=2))
print("verified", len(traces), "continuous synthetic paths")
