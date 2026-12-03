"""Explore downstream JNI path after artificially forcing v682=0.

This changes one instruction only inside Unicorn's mapped copy of libeac.so.
It does not establish that the branch is reachable in the original binary.
"""

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
# 0x1E0728 originally is AND X16,X28,X8 (the v682 assignment).
# MOV X16,XZR forces v682=0 for this synthetic path only.
PATCH = bytes.fromhex("f0031faa")
rows = []
for seed in range(3):
    transitions = []
    syscalls = []
    stop_info = {}
    snapshots = {0xD16A0: []}
    _, _, pc, _, error = run(
        seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
        jni_responses=JNI, syscall_responses={113: 0}, syscall_calls=syscalls,
        stop=0x7400000, stateful_transitions=transitions,
        max_transitions=200, stop_info=stop_info, max_instructions=10000000,
        initial_bytes_overrides={0x1E0728: PATCH},
        snapshot_addresses=snapshots,
    )
    forced_index = next(i for i, t in enumerate(transitions)
                        if t["handler"] == "0x1dea88"
                        and t["input_state"] == "0x803648207fd9eced")
    last_syscall = syscalls[-1]
    assert pc == 0xD16B0 and error is None and not stop_info
    assert last_syscall[0] == 94
    assert transitions[forced_index]["next_state"] == "0xa18a6d67a5718abd"
    assert transitions[forced_index]["target"] == "0xd4d50"
    assert len(snapshots[0xD16A0]) == 1
    frame = bytes.fromhex(snapshots[0xD16A0][0]["frame_hex"])
    saved_x8 = int.from_bytes(frame[0x2D0:0x2D8], "little")
    saved_x0 = int.from_bytes(frame[0x1D8:0x1E0], "little")
    assert saved_x8 == 94 and saved_x0 == 0xEAC
    rows.append({
        "seed": seed,
        "stop_pc": hex(pc),
        "stop_cause": "unmodeled syscall 94; emulator hook stops before executing SVC",
        "transitions_recorded": len(transitions),
        "transitions_from_forced_branch": transitions[forced_index:],
        "last_syscall": {"number": last_syscall[0], "arg0": hex(last_syscall[1]),
                         "arg1": hex(last_syscall[2]), "arg2": hex(last_syscall[3])},
        "pre_restore_frame": {"state": snapshots[0xD16A0][0]["state"],
                              "saved_x8_at_0x2d0": hex(saved_x8),
                              "saved_x0_at_0x1d8": hex(saved_x0)},
    })

result = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "counterfactual offline JNI_OnLoad execution with one patched instruction and synthetic external responses; not original-binary or Android runtime reachability",
    "patch": {"address": "0x1e0728", "original": "AND X16,X28,X8", "replacement": "MOV X16,XZR", "replacement_bytes": PATCH.hex()},
    "syscall_94_local_ndk_name": "__NR_exit_group",
    "runs": rows,
}
destination = ROOT / "reports/libeac-jni-forced-v682-zero-synthetic-traces.json"
destination.write_text(json.dumps(result, indent=2) + "\n")
print([(r["seed"], r["transitions_recorded"], r["last_syscall"]) for r in rows])
