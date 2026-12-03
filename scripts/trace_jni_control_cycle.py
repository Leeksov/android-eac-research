"""Bounded synthetic JNI_OnLoad trace of the 0x1DEA88 control-state cycle."""

import hashlib
import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
runs = []
for seed, limit in ((0, 1000), (1, 150), (2, 150)):
    transitions = []
    snapshots = {0x1DEA88: []}
    stop_info = {}
    _, _, pc, _, error = run(
        seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
        jni_responses=JNI, syscall_responses={113: 0}, stop=0x7400000,
        stateful_transitions=transitions, max_transitions=limit,
        stop_info=stop_info, max_instructions=10000000,
        snapshot_addresses=snapshots,
    )
    loop = [row for row in transitions if row["handler"] == "0x1dea88"]
    frames = [bytes.fromhex(row["frame_hex"]) for row in snapshots[0x1DEA88]]
    ctx0 = [int.from_bytes(frame[:8], "little") for frame in frames]
    strides = [(right - left) & ((1 << 64) - 1) for left, right in zip(ctx0, ctx0[1:])]
    runs.append({
        "seed": seed,
        "transition_limit": limit,
        "stop_pc": hex(pc),
        "error": error,
        "stop_info": stop_info,
        "loop_transitions": len(loop),
        "distinct_loop_state_target_pairs": sorted({(x["input_state"], x["next_state"], x["target"]) for x in loop}),
        "first_ctx0_values": [hex(value) for value in ctx0[:8]],
        "first_ctx0_strides": [hex(value) for value in strides[:7]],
        "first_frame_hashes": [hashlib.sha256(frame).hexdigest() for frame in frames[:8]],
    })
assert all(row["error"] is None and row["stop_info"].get("reason") == "transition_limit" for row in runs)
assert all(len(row["distinct_loop_state_target_pairs"]) == 1 for row in runs)
result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "bounded offline JNI_OnLoad model; synthetic Java/libc/clock/entropy; not Android runtime evidence",
    "runs": runs,
}
destination = ROOT / "reports/libeac-jni-control-cycle-synthetic-traces.json"
destination.write_text(json.dumps(result, indent=2) + "\n")
print([(r["seed"], r["loop_transitions"], r["first_ctx0_strides"][:2]) for r in runs])
