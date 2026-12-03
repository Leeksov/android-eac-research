"""Diff native basic-block paths of the forced and natural runs after 0xCCA24.

Forced: AND X16,X28,X8 at 0x1E0728 replaced by MOV X16,XZR in Unicorn memory.
Natural: unpatched. Both use the synthetic JNI model of trace_jni_control_cycle.py.
"""
import json, sys
from pathlib import Path
from devirt_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
PATCH = bytes.fromhex("f0031faa")

def go(forced, first_loop, exit_index):
    trans, blocks, sysc, info = [], [], [], {}
    snaps = {}
    lo = exit_index + 5  # after the 0x266344 -> 0xCCA24 transition is recorded
    run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
        syscall_responses={113: 0}, syscall_calls=sysc, stop=0x7400000,
        stateful_transitions=trans, max_transitions=lo + 1, stop_info=info,
        max_instructions=2_000_000_000, block_log_window=(lo, lo, blocks),
        initial_bytes_overrides={0x1E0728: PATCH} if forced else None)
    return trans, blocks

ft, fb = go(True, 109, 109)
nt, nb = go(False, 109, 16833)
assert ft[109 + 4]["target"] == nt[16833 + 4]["target"] == "0xcca24"
fa = [a for _, a in fb]; na = [a for _, a in nb]
k = 0
while k < min(len(fa), len(na)) and fa[k] == na[k]:
    k += 1
res = {"common_prefix_blocks": k, "forced_blocks": len(fa), "natural_blocks": len(na),
       "last_common": [hex(a) for a in fa[max(0, k - 6):k]],
       "forced_next": [hex(a) for a in fa[k:k + 8]], "natural_next": [hex(a) for a in na[k:k + 8]],
       "forced_next_handler": ft[-1] if len(ft) > 109 + 5 else None,
       "natural_next_handler": nt[-1] if len(nt) > 16833 + 5 else None}
print(json.dumps(res, indent=1))
json.dump(res, open(ROOT / "scripts/diverge_after_1dea88.json", "w"), indent=1)
