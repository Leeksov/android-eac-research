"""Synthetic natural JNI_OnLoad replay (unpatched) recording what happens around
both checksum loops: native helper calls 0x36BD8 / 0x36C9C (args, state before/after),
entry frames of 0x295090 (first/last), and snapshots at post-loop handlers.
Optionally one image byte XOR 0x01 (argv: <label> <hex addr|none> [max_transitions]).
Evidence level: synthetic (artificial JNI/libc/clock model). Not Android runtime.
"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from checksum_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
SNAP = (0xD4D50, 0x266344, 0x124120, 0x15E750, 0x16059C, 0x27DB90, 0x1F9094, 0x27771C, 0xD18B4, 0xD16A0, 0x2F9554)
label = sys.argv[1] if len(sys.argv) > 1 else "natural"
where = sys.argv[2] if len(sys.argv) > 2 else "none"
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 33700
LIB = (ROOT / "reports/libeac.so").read_bytes()
override = None
if where != "none":
    a = int(where, 16); override = {a: bytes([LIB[a] ^ 0x01])}

calls = []
def regs(u, *names): return {n: u.reg_read(getattr(arm, "UC_ARM64_REG_" + n.upper())) for n in names}
def rq(u, a): return int.from_bytes(u.mem_read(a, 8), "little")
open_calls = []
def on_native(u, address, size, _):
    r = regs(u, "x0", "x1", "x2", "x30", "x20")
    rec = {"fn": hex(address), "x0": hex(r["x0"]), "x1": hex(r["x1"]), "x2": hex(r["x2"]), "lr": hex(r["x30"]),
           "x20": hex(r["x20"]), "state_in": [hex(rq(u, r["x0"] + 8 * i)) for i in range(4)]}
    calls.append(rec); open_calls.append((rec, r["x0"]))
def on_ret(u, address, size, _):
    if open_calls:
        rec, base = open_calls.pop()
        rec["state_out"] = [hex(rq(u, base + 8 * i)) for i in range(4)]
loop2 = {"first": None, "last": None, "count": 0}
def on_295090(u, address, size, _):
    cp = u.reg_read(arm.UC_ARM64_REG_X20)
    f = bytes(u.mem_read(cp, 0x340)).hex()
    loop2["count"] += 1
    if loop2["first"] is None: loop2["first"] = {"cp": hex(cp), "frame_hex": f}
    loop2["last"] = {"cp": hex(cp), "frame_hex": f}
hooks = [(0x36BD8, 0x36BD8, on_native), (0x36C9C, 0x36C9C, on_native),
         (0x36C98, 0x36C98, on_ret), (0x36D5C, 0x36D5C, on_ret), (0x295090, 0x295090, on_295090)]
snaps = {a: [] for a in SNAP}
trans, sysc, info = [], [], {}
t0 = time.time()
_, _, pc, _, error = run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
    syscall_responses={113: 0}, syscall_calls=sysc, stop=0x7400000, stateful_transitions=trans,
    max_transitions=limit, stop_info=info, max_instructions=4_000_000_000, snapshot_addresses=snaps,
    initial_bytes_overrides=override, extra_hooks=hooks)
res = {"label": label, "changed_address": where, "seconds": round(time.time() - t0, 1), "stop_pc": hex(pc),
       "error": error, "stop_info": info, "transitions_count": len(trans),
       "transitions": [{k: t[k] for k in ("handler", "input_state", "next_state", "target", "context_pointer")} for t in trans
                       if t["handler"] not in ("0x1dea88", "0x295090") or t["next_state"] != t["input_state"]],
       "native_calls": calls, "loop2": loop2, "snapshots": {hex(a): v for a, v in snaps.items()},
       "syscalls": [{"nr": s[0], "arg0": hex(s[1])} for s in sysc]}
out = ROOT / f"scripts/checksum_capture_{label}.json"
out.write_text(json.dumps(res) + "\n")
print(label, res["seconds"], res["stop_pc"], info, len(trans), len(calls), loop2["count"])
for c in calls: print(c)
