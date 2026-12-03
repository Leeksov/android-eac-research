"""Unpatched synthetic JNI_OnLoad replay past the 0x1DEA88 counted loop.

Same artificial JNI/libc/clock/entropy model as trace_jni_control_cycle.py,
but with a transition limit large enough for the loop counter
v750 = 0x89BFE1D53611BDA1*ctx[0] to run out. No instruction is patched.
Not Android runtime evidence.
"""

import json
import sys
import time
from pathlib import Path

from devirt_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
M = 0x89BFE1D53611BDA1
MASK = (1 << 64) - 1
LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 else 17200
seeds = [int(x) for x in sys.argv[2:]] or [0]
rows = []
for seed in seeds:
    t0 = time.time()
    transitions, syscalls, stop_info = [], [], {}
    snapshots = {0xD16A0: [], 0x266344: []}
    _, _, pc, _, error = run(
        seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
        jni_responses=JNI, syscall_responses={113: 0}, syscall_calls=syscalls,
        stop=0x7400000, stateful_transitions=transitions,
        max_transitions=LIMIT, stop_info=stop_info, max_instructions=2_000_000_000,
        snapshot_addresses=snapshots,
    )
    loop = [i for i, t in enumerate(transitions) if t["handler"] == "0x1dea88"]
    exits = [i for i in loop if transitions[i]["target"] == "0xd4d50"]
    first_exit = exits[0] if exits else None
    frame_266 = snapshots[0x266344]
    gateway = []
    for snap in snapshots[0xD16A0]:
        frame = bytes.fromhex(snap["frame_hex"])
        gateway.append({"state": snap["state"],
                        "saved_x8_at_0x2d0": hex(int.from_bytes(frame[0x2D0:0x2D8], "little")),
                        "saved_x0_at_0x1d8": hex(int.from_bytes(frame[0x1D8:0x1E0], "little"))})
    second = [i for i, t in enumerate(transitions) if t["handler"] == "0x295090"]
    second_exit = next((i for i in second if transitions[i]["target"] != "0xd5d78"), None)
    rows.append({
        "second_loop_0x295090_entries": len(second),
        "second_loop_exit_index": second_exit,
        "transitions_after_second_exit": transitions[second_exit:second_exit + 80] if second_exit is not None else [],
        "last_transitions": transitions[-10:],
        "seed": seed,
        "seconds": round(time.time() - t0, 1),
        "stop_pc": hex(pc),
        "error": error,
        "stop_info": stop_info,
        "transitions_recorded": len(transitions),
        "loop_entries_1dea88": len(loop),
        "loop_continue_count": sum(1 for i in loop if transitions[i]["target"] == "0xd0b68"),
        "first_loop_index": loop[0] if loop else None,
        "natural_exit_index": first_exit,
        "natural_exit_transition": transitions[first_exit] if first_exit is not None else None,
        "transitions_after_exit": transitions[first_exit:first_exit + 60] if first_exit is not None else [],
        "ctx0_v750_at_266344_entries": [hex(M * int(bytes.fromhex(s["frame_hex"])[:8][::-1].hex(), 16) & MASK) for s in frame_266[:8]],
        "syscalls_after_start": [{"number": s[0], "arg0": hex(s[1]), "arg1": hex(s[2]), "arg2": hex(s[3]), "note": s[4]} for s in syscalls[-12:]],
        "syscall_count": len(syscalls),
        "gateway_0xd16a0_frames": gateway[:8],
    })
    print(seed, rows[-1]["seconds"], rows[-1]["stop_pc"], rows[-1]["stop_info"], len(transitions), len(loop), first_exit, flush=True)

result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "unpatched offline JNI_OnLoad execution with synthetic external responses; not Android runtime evidence",
    "transition_limit": LIMIT,
    "runs": rows,
}
out = ROOT / "reports/libeac-jni-natural-1dea88-exit-synthetic-traces.json"
out.write_text(json.dumps(result, indent=2) + "\n")
print("wrote", out)
