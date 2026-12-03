"""Unpatched synthetic JNI_OnLoad replay with a one-byte change in Unicorn memory.

Tests whether the 0x1DEA88 loop over the first RX segment [0x35550,0xB8000)
behaves as a code checksum whose result drives the 0x15E750 dispatch.
The handler code is not patched; only one data byte in the mapped image is
changed. Synthetic JNI/libc/clock model; not Android runtime evidence.
Usage: trace_jni_text_checksum_probe.py <label> <hex address or none>
"""
import json, sys
from pathlib import Path
from devirt_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
label, where = sys.argv[1], sys.argv[2]
LIB = (ROOT / "reports/libeac.so").read_bytes()
override = None
if where != "none":
    addr = int(where, 16)
    from elftools.elf.elffile import ELFFile
    import io
    segments = [(int(g.header.p_vaddr), int(g.header.p_offset), int(g.header.p_filesz))
                for g in ELFFile(io.BytesIO(LIB)).iter_segments() if g.header.p_type == "PT_LOAD"]
    original = next((LIB[addr - v + o] for v, o, f in segments if v <= addr < v + f), 0)  # 0 outside file-backed segments
    override = {addr: bytes([original ^ 0x01])}
trans, sysc, info = [], [], {}
snaps = {0xD16A0: [], 0x16059C: []}
_, _, pc, _, error = run(0, from_entry=True, simulate_getenv=True, simulate_libc=True,
    jni_responses=JNI, syscall_responses={113: 0}, syscall_calls=sysc, stop=0x7400000,
    stateful_transitions=trans, max_transitions=16833 + 12, stop_info=info,
    max_instructions=2_000_000_000, snapshot_addresses=snaps, initial_bytes_overrides=override)
loop = [i for i, t in enumerate(trans) if t["handler"] == "0x1dea88"]
exit_i = next((i for i in loop if trans[i]["target"] == "0xd4d50"), None)
def frame_info(s):
    f = bytes.fromhex(s["frame_hex"])
    q = lambda o: hex(int.from_bytes(f[o:o + 8], "little"))
    return {"state": s["state"], "x0_0x1d8": q(0x1D8), "x8_0x2d0": q(0x2D0), "slot_0x2c0": q(0x2C0)}
res = {"label": label, "changed_address": where, "stop_pc": hex(pc), "error": error, "stop_info": info,
       "transitions": len(trans), "loop_entries": len(loop), "loop_exit_index": exit_i,
       "after_exit": [(t["handler"], t["input_state"], t["next_state"], t["target"]) for t in trans[exit_i:exit_i + 12]] if exit_i is not None else [],
       "dispatch_0x16059c": [frame_info(s) for s in snaps[0x16059C]],
       "gateway_0xd16a0": [frame_info(s) for s in snaps[0xD16A0]],
       "last_syscalls": [{"nr": s[0], "arg0": hex(s[1])} for s in sysc[-3:]]}
out = ROOT / f"scripts/text_checksum_probe_{label}.json"
out.write_text(json.dumps(res, indent=1) + "\n")
print(label, res["stop_pc"], info, len(trans), exit_i, res["dispatch_0x16059c"], res["last_syscalls"][-1:])
