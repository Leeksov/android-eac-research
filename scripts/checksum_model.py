"""Closed-form model of the 0x1DEA88 RX-segment checksum and validation.

Evidence:
  * static  : encodings read from Hex-Rays 0x1DEA88 (0x1E0BAC..0x1E0BFC) with
              v692 = v761 = 0 (state 0x803648207FD9ECED) and v689 = 1;
  * machine : unmodified handler bytes, Unicorn free run from synthetic frame 0
              (synthetic_frames(0,200)), slots read at every handler entry.
No Android runtime evidence.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE
from checksum_lib import MASK, SP, H1, q, frames, Machine
from analyze_jni_text_checksum import SEGMENTS

ROOT = Path(__file__).resolve().parents[1]
M_CNT = 0x89BFE1D53611BDA1          # v750 = M_CNT*ctx[0]
M_PTR = 0x8ED089C818728915          # ptr  = M_PTR*ctx[0x1C0]
K_OFF = 0x2B0                       # mixing multiplier slot (read-only in the loop)
# lane: (slot, byte offset of the qword inside the 32-byte stripe,
#        loop encoding C_loop (v682=1), exit encoding C_exit (v682=0), Hex-Rays decode site)
LANES = {
    0x2D0: (0,  0x7B2CDE1998B0BDD5, 0xDD528E0450B0D42B),
    0x2C0: (8,  0x47687F04E5D4F333, 0x134733C721EADDFB),
    0x148: (16, (-0x158C63CB13586D5) & MASK, 0x5B5B30F19F8EF019),
    0x0E0: (24, 0x2BC17536C038AC89, 0x0A283CB5EB41E9BD),
}
for _s, (_o, a, b) in LANES.items():
    assert a & 1 and b & 1


def inv(x): return pow(x, -1, 1 << 64)


def mix(acc: int, word: int, k: int) -> int:
    """acc' = k * (y ^ (y >> (32 + (y >> 60)))),  y = k * (acc ^ word)."""
    y = (k * (acc ^ word)) & MASK
    return (k * (y ^ ((y >> 32) >> (y >> 60)))) & MASK


def image():
    seg = next((v, d) for v, s, d, fl in SEGMENTS if fl == 5)
    return seg


def read_q(addr):
    for v, s, d, _ in SEGMENTS:
        if v <= addr < v + len(d):
            return int.from_bytes(d[addr - v:addr - v + 8], "little")
    return 0


def model(frame: bytes, n: int, patch: dict[int, int] | None = None):
    """Pure-Python: slot values at handler entry n (n=0 is the input frame);
    if n exceeds the exit entry, returns the post-exit encoded slots."""
    k = q(frame, K_OFF)
    acc = {s: (inv(c) * q(frame, s)) & MASK for s, (_, c, _) in LANES.items()}
    v750 = (M_CNT * q(frame, 0)) & MASK
    ptr = (M_PTR * q(frame, 0x1C0)) & MASK
    rd = (lambda a: read_q(a)) if not patch else (lambda a: patch.get(a, read_q(a)))
    i = 0
    while i < n:
        for s, (off, _, _) in LANES.items():
            acc[s] = mix(acc[s], rd(ptr + off), k)
        last = 0x20 <= v750 <= 0x3F
        ptr += 32; v750 = (v750 - 32) & MASK; i += 1
        if last:
            return {"exited": True, "entries": i, "acc": acc, "last_stripe_end": ptr,
                    "slots": {s: (LANES[s][2] * a) & MASK for s, a in acc.items()}}
    return {"exited": False, "entries": i, "acc": acc,
            "slots": {s: (LANES[s][1] * a) & MASK for s, a in acc.items()}}


def free_run(frame: bytes, cp: int, record_at: set[int]):
    m = Machine(); uc = m.uc
    uc.mem_write(cp, frame)
    uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, SP)
    cnt = [0]; got = {}

    def at_entry(u, a, s, _):
        if cnt[0] in record_at:
            f = bytes(u.mem_read(cp, 0x340)); got[cnt[0]] = {o: q(f, o) for o in LANES}
        cnt[0] += 1

    def stop(u, a, s, _):
        f = bytes(u.mem_read(cp, 0x340)); got["exit"] = {o: q(f, o) for o in LANES}
        got["exit_frame"] = f.hex(); u.emu_stop()
    uc.hook_add(UC_HOOK_CODE, at_entry, begin=H1, end=H1)
    uc.hook_add(UC_HOOK_CODE, stop, begin=0xD4D50, end=0xD4D50)
    uc.emu_start(H1, 1 << 48, count=2_000_000_000)
    assert not m.faults
    got["entries"] = cnt[0]
    return got


def main():
    fr, cp = frames()
    f0 = fr[0]
    checks = {}
    # synthetic frames 1..31 are consecutive entries
    syn_ok = all(model(f0, i)["slots"] == {o: q(fr[i], o) for o in LANES} for i in range(1, len(fr)))
    rec = free_run(f0, cp, {1, 100, 1000, 16724})
    for n in (1, 100, 1000, 16724):
        checks[f"entry_{n}"] = model(f0, n)["slots"] == rec[n]
    full = model(f0, 10**6)
    checks["exit_0xD4D50"] = full["slots"] == rec["exit"]
    checks["entries"] = (full["entries"], rec["entries"])
    print(checks, "synthetic frames 1..31:", syn_ok)
    out = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "evidence": {"closed_form": "static (Hex-Rays) + machine replay", "validation": "machine replay (Unicorn free run) and synthetic frames"},
        "k_slot": hex(K_OFF), "k_value": hex(q(f0, K_OFF)),
        "initial_plain_accumulators": {hex(s): hex(a) for s, a in model(f0, 0)["acc"].items()},
        "plain_seed_copies_in_frame": {hex(o): hex(q(f0, o)) for o in (0x110, 0x118, 0x238, 0x240)},
        "start_v750": hex((M_CNT * q(f0, 0)) & MASK), "start_ptr": hex((M_PTR * q(f0, 0x1C0)) & MASK),
        "final_plain_accumulators": {hex(s): hex(a) for s, a in full["acc"].items()},
        "final_encoded_slots": {hex(s): hex(a) for s, a in full["slots"].items()},
        "entries": full["entries"], "last_stripe_end": hex(full["last_stripe_end"]),
        "checks": {k: v for k, v in checks.items()}, "synthetic_frames_1_31_match": syn_ok,
    }
    p = ROOT / "reports/libeac-checksum-1dea88-model.json"
    p.write_text(json.dumps(out, indent=2) + "\n"); print("wrote", p)


if __name__ == "__main__":
    main()
