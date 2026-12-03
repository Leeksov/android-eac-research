"""Closed-form model of the second pass 0x295090 and validation (machine replay).

Counter: ctx[0] = 0x1E103BC385F2D651 * remaining (in loop), exit encoding
0xD040C369D19452E9 (Hex-Rays 0x2961A8/0x2961E4/0x296DA0); pointer = 0xE6F54697702A8B8D*ctx[0x1C0]
(0x295468); K2 = ctx[0x80]; lane layout as in 0x1DEA88; slot encodings solved from frames.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE
from checksum_lib import MASK, SP, q, Machine, one_iteration
from checksum_model import mix, inv, read_q

ROOT = Path(__file__).resolve().parents[1]
H2, T2, EXIT2 = 0x295090, 0xD5D78, 0xD18B4
C_CNT, C_CNT_EXIT, M_PTR2, K_OFF2 = 0x1E103BC385F2D651, 0xD040C369D19452E9, 0xE6F54697702A8B8D, 0x80
LANE_OFF = {0x2D0: 0, 0x2C0: 8, 0x148: 16, 0x0E0: 24}
SEED_OFF = {0x2D0: 0x110, 0x2C0: 0x118, 0x148: 0x238, 0x0E0: 0x240}


def solve_c(slot_val, acc, slot_next, acc_next):
    """C with C*acc == slot_val (mod 2^64) and C*acc_next == slot_next."""
    tz = (acc & -acc).bit_length() - 1
    base = ((slot_val >> tz) * inv(acc >> tz)) & ((1 << (64 - tz)) - 1)
    cands = [(base + (k << (64 - tz))) & MASK for k in range(1 << tz)]
    good = [c for c in cands if (c * acc) & MASK == slot_val and (c * acc_next) & MASK == slot_next]
    assert good, hex(slot_val)
    return good


def free_run(frame, cp, record_at):
    m = Machine(); uc = m.uc
    uc.mem_write(cp, frame); uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, SP)
    cnt = [0]; got = {}

    def at_entry(u, a, s, _):
        if cnt[0] in record_at:
            got[cnt[0]] = bytes(u.mem_read(cp, 0x340))
        cnt[0] += 1

    def stop(u, a, s, _):
        got["exit"] = bytes(u.mem_read(cp, 0x340)); u.emu_stop()
    uc.hook_add(UC_HOOK_CODE, at_entry, begin=H2, end=H2)
    uc.hook_add(UC_HOOK_CODE, stop, begin=EXIT2, end=EXIT2)
    uc.emu_start(H2, 1 << 48, count=2_000_000_000)
    assert not m.faults
    got["entries"] = cnt[0]
    return got


def model2(frame, n, c_loop, c_exit=None, patch=None):
    k = q(frame, K_OFF2)
    acc = {s: (inv(c_loop[s]) * q(frame, s)) & MASK if c_loop[s] & 1 else None for s in LANE_OFF}
    for s in LANE_OFF:  # even C impossible (encoding must be bijective); seeds give plain start
        assert acc[s] is not None
    v = (inv(C_CNT) * q(frame, 0)) & MASK
    ptr = (M_PTR2 * q(frame, 0x1C0)) & MASK
    rd = (lambda a: patch.get(a, read_q(a))) if patch else read_q
    i = 0
    while i < n:
        for s, off in LANE_OFF.items():
            acc[s] = mix(acc[s], rd(ptr + off), k)
        last = 0x20 <= v <= 0x3F
        ptr += 32; v = (v - 32) & MASK; i += 1
        if last:
            return {"exited": True, "entries": i, "acc": acc, "v": v, "ptr": ptr,
                    "slots": {s: (c_exit[s] * a) & MASK for s, a in acc.items()} if c_exit else None}
    return {"exited": False, "entries": i, "acc": acc, "v": v, "ptr": ptr,
            "slots": {s: (c_loop[s] * a) & MASK for s, a in acc.items()}}


def main():
    cap = json.loads((ROOT / "scripts/checksum_capture_natural.json").read_text())
    f0 = bytes.fromhex(cap["loop2"]["first"]["frame_hex"]); cp = int(cap["loop2"]["first"]["cp"], 16)
    k = q(f0, K_OFF2)
    seeds = {s: q(f0, o) for s, o in SEED_OFF.items()}
    f1, _, _ = one_iteration(f0, cp, handler=H2, thunk=T2, loads=())
    words = {s: read_q(0x35550 + o) for s, o in LANE_OFF.items()}
    cands = {s: solve_c(q(f0, s), seeds[s], q(f1, s), mix(seeds[s], words[s], k)) for s in LANE_OFF}
    rec = free_run(f0, cp, {1, 100, 1000})
    # disambiguate (even seed -> C known mod 2^63) using the machine frame at entry 100
    c_loop = {}
    for s, cs in cands.items():
        ok = []
        for c in cs:
            trial = {t: (cands[t][0] if t != s else c) for t in LANE_OFF}
            if model2(f0, 100, trial)["slots"][s] == q(rec[100], s): ok.append(c)
        assert len(ok) == 1, (hex(s), len(ok)); c_loop[s] = ok[0]
    checks = {f"entry_{n}": model2(f0, n, c_loop)["slots"] == {s: q(rec[n], s) for s in LANE_OFF} for n in (1, 100, 1000)}
    full = model2(f0, 10**6, c_loop)
    ex = rec["exit"]
    c_exit = {s: (q(ex, s) * inv(a)) & MASK if a & 1 else None for s, a in full["acc"].items()}
    # Hex-Rays 0x296948/0x296E34: exit encoding of 0x2C0 is 0x53FFB47634604DF9 (v476=0, v554=1)
    hexrays_exit = {0x2C0: 0x53FFB47634604DF9, 0x2D0: (-0x34A80E2B58933331) & MASK}
    checks["exit_0x2C0_hexrays_constant"] = (hexrays_exit[0x2C0] * full["acc"][0x2C0]) & MASK == q(ex, 0x2C0)
    checks["exit_0x2D0_hexrays_constant"] = hexrays_exit[0x2D0] == c_exit[0x2D0]
    c_exit[0x2C0] = hexrays_exit[0x2C0]
    checks["entries"] = (full["entries"], rec["entries"])
    checks["counter_exit_encoding"] = (C_CNT_EXIT * full["v"]) & MASK == q(ex, 0)
    checks["counter_loop_encoding_after_1"] = (C_CNT * ((inv(C_CNT) * q(f0, 0) - 32) & MASK)) & MASK == q(f1, 0)
    print(checks, {hex(s): hex(c) for s, c in c_loop.items()}, {hex(s): (hex(c) if c else None) for s, c in c_exit.items()})
    out = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "evidence": "counter/pointer encodings: static (Hex-Rays 0x295090); lane update and slot encodings: machine replay (Unicorn free run from synthetic loop2 entry frame)",
        "k2_slot": hex(K_OFF2), "k2": hex(k), "native_twin": "0x36C9C uses the same K2 = 0x0B670DE75B11D669 (MOVZ/MOVK at 0x36CA4..0x36CB8)",
        "counter": {"decode": f"inv({hex(C_CNT)})*ctx[0]", "start": hex((inv(C_CNT) * q(f0, 0)) & MASK), "exit_encoding": hex(C_CNT_EXIT)},
        "pointer": {"decode": f"{hex(M_PTR2)}*ctx[0x1C0]", "start": hex((M_PTR2 * q(f0, 0x1C0)) & MASK)},
        "seeds": {hex(s): hex(v) for s, v in seeds.items()},
        "seed_slots": {hex(s): hex(o) for s, o in SEED_OFF.items()},
        "slot_loop_encodings": {hex(s): hex(c) for s, c in c_loop.items()},
        "final_plain_accumulators": {hex(s): hex(a) for s, a in full["acc"].items()},
        "slot_exit_encodings_solved": {hex(s): (hex(c) if c else "acc even; not solved") for s, c in c_exit.items()},
        "last_stripe_end": hex(full["ptr"]),
        "checks": checks,
    }
    (ROOT / "reports/libeac-checksum-295090-model.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
