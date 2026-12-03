"""Reference comparison in the two checksum dispatches and image-byte probes.

  * 0x15E750..0x16059C (consumer of the 0x1DEA88 pass + native 0x36BD8 pass):
      A = 0xEB8339E556F5883D*ctx[0x2C0], B = 0xDB3B4DE2FAB16E6F*ctx[0x2D0]   (static: MUL at 0x15E788/0x15E7B8)
      X = A ^ B (limb XOR); R = qword at .rodata 0x12978 (only image read, 0x15EAD8)
      Y = X - F(R), F(R) = K*(y ^ (y>>32>>(y>>60))), y = K*R, K = 0x9B83C5576CF55287
      Y is tested by three 64-bit hash equalities from 0x15F084 on.          (machine replay)
  * 0x1F9094..0x200380 at state 0x5A201EE0B4DEB02B (consumer of 0x295090 + native 0x36C9C):
      depends on ctx[0x2C0], ctx[0x2D0], ctx[0x168] and the .rodata qword 0x129D8. (machine replay)
  * image byte probes: full standalone replay from dumped synthetic machine states
    (checksum_state_1dea88/295090) through both loops, the native helpers and the dispatch.
Evidence: machine replay from synthetic frames/states; not Android runtime.
"""
import json, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE
from checksum_lib import Machine, q, put, MASK
from checksum_replay import machine as replay_machine, run_until

ROOT = Path(__file__).resolve().parents[1]
LIB = (ROOT / "reports/libeac.so").read_bytes()  # file bytes; use vbyte() for virtual addresses
from checksum_model import read_q


def vbyte(a):
    """original byte at virtual address a (PT_LOAD mapping; 0 outside file-backed data)"""
    return read_q(a) & 0xFF
CAP = json.loads((ROOT / "scripts/checksum_capture_natural.json").read_text())
CA, CB, KREF, RADDR = 0xEB8339E556F5883D, 0xDB3B4DE2FAB16E6F, 0x9B83C5576CF55287, 0x12978
CA2, CB2, RADDR2 = 0x4843B543C9D8E449, 0x7583DDDEA448BA2F, 0x129D8


def F(r, k=KREF):
    y = (k * r) & MASK
    return (k * (y ^ ((y >> 32) >> (y >> 60)))) & MASK


def snap(key, state=None):
    rows = CAP["snapshots"][key]
    r = rows[0] if state is None else next(x for x in rows if x["state"] == state)
    return bytes.fromhex(r["frame_hex"]), int(r["context_pointer"], 16)


def dispatch1(frame, cp, rpatch=None, want_y=False):
    m = Machine({RADDR: rpatch.to_bytes(8, "little")} if rpatch is not None else None); uc = m.uc
    uc.mem_write(cp, frame); uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, cp - 0x400)
    got = {}
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: got.setdefault("y", u.reg_read(arm.UC_ARM64_REG_X11)), begin=0x15F084, end=0x15F084)
    uc.emu_start(0x15E750, 0x16059C, count=200_000)
    assert not m.faults
    return uc.reg_read(arm.UC_ARM64_REG_X0), got.get("y")


def dispatch2(frame, cp, rpatch=None):
    m = Machine({RADDR2: rpatch.to_bytes(8, "little")} if rpatch is not None else None); uc = m.uc
    uc.mem_write(cp, frame); uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, cp - 0x400)
    uc.emu_start(0x1F9094, 0x200380, count=500_000)
    return uc.reg_read(arm.UC_ARM64_REG_X0), int.from_bytes(uc.mem_read(cp + 0x310, 8), "little")


def part1():
    f, cp = snap("0x15e750")
    A = (CA * q(f, 0x2C0)) & MASK; B = (CB * q(f, 0x2D0)) & MASK; X = A ^ B
    R = read_q(RADDR)
    frame_ab = lambda a, b: put(put(f, 0x2C0, pow(CA, -1, 1 << 64) * a), 0x2D0, pow(CB, -1, 1 << 64) * b)
    nat, y0 = dispatch1(f, cp)
    rng = random.Random(11); res = {"natural_target": hex(nat), "A": hex(A), "B": hex(B), "X": hex(X), "R_rodata_0x12978": hex(R),
                                    "F_R": hex(F(R)), "X_equals_F_R": X == F(R), "Y_at_0x15F084_natural": hex(y0)}
    same_x = [dispatch1(frame_ab(A ^ d, B ^ d), cp)[0] == nat for d in (rng.getrandbits(64) for _ in range(8))]
    y_ok, tgt_ok = 0, 0
    trials = 24
    for _ in range(trials):
        x = rng.getrandbits(64); r2 = rng.getrandbits(64) if rng.random() < .5 else R
        t, y = dispatch1(frame_ab(x ^ B, B), cp, rpatch=r2)
        y_ok += y == (x - F(r2)) & MASK
        tgt_ok += (t == nat) == (x == F(r2))
    # constructed reference for random R': X := F(R') must give the natural target
    constructed = []
    for _ in range(8):
        r2 = rng.getrandbits(64)
        t, y = dispatch1(frame_ab(F(r2) ^ B, B), cp, rpatch=r2)
        constructed.append(t == nat and y == 0)
    res.update({"same_xor_keeps_target": all(same_x), "Y_formula_matches": f"{y_ok}/{trials}",
                "target_rule_matches(natural iff X==F(R))": f"{tgt_ok}/{trials}",
                "random_R_with_X_set_to_F(R)_gives_natural": all(constructed)})
    return res


def part2():
    f, cp = snap("0x1f9094", "0x5a201ee0b4deb02b")
    R = read_q(RADDR2)
    base = dispatch2(f, cp)
    rng = random.Random(4)
    sens = {}
    for o in range(0, 0x340, 8):
        try:
            t = dispatch2(put(f, o, rng.getrandbits(64)), cp)
        except Exception:
            t = ("error",)
        if t != base:
            sens[hex(o)] = [hex(x) if isinstance(x, int) else x for x in t]
    return {"natural": [hex(x) for x in base], "R_rodata_0x129D8": hex(R),
            "R_plus_1": [hex(x) for x in dispatch2(f, cp, rpatch=(R + 1) & MASK)],
            "decode_constants(static MUL 0x1FAD1C/0x1FAD60)": [hex(CA2), hex(CB2)],
            "slot_sensitivity_random_value": sens}


def chain_probe(state, addr, stops):
    patch = {addr: bytes([vbyte(addr) ^ 1])} if addr is not None else None
    uc, pc, cp = replay_machine(state, patch=patch)
    hit, err = run_until(uc, pc, set(stops))
    return hex(hit) if hit else ("error " + str(err))


def part3():
    out = []
    probes = [None, 0x35550, 0x80000, 0xB7FCF, 0xB7FF0, 0xB7FF8, 0xB6000, 0xC8000, 0x100000, 0x303FFF, 0x12978, 0x129D8, 0x32000]
    for a in probes:
        # pass 1: from 0x1DEA88 state to the 0x15E750 BR X0; natural X0 = 0xD5364 (block ends at 0x16059C)
        uc, pc, cp = replay_machine(0x1DEA88, patch={a: bytes([vbyte(a) ^ 1])} if a is not None else None)
        run_until(uc, pc, {0x16059C})
        t1 = hex(uc.reg_read(arm.UC_ARM64_REG_X0))
        # pass 2: from 0x295090 state; natural reaches handler 0x2F9554, mismatch reaches PLT memset 0xB4A60
        t2 = chain_probe(0x295090, a, {0x2F9554, 0xB4A60})
        out.append({"byte": hex(a) if a is not None else "none", "dispatch_15e750_x0": t1, "pass2_next": t2})
        print(out[-1], flush=True)
    return out


def main():
    res = {"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
           "evidence": "machine replay (unmodified code) from synthetic frames / dumped synthetic machine states",
           "dispatch_15e750": part1()}
    print(res["dispatch_15e750"], flush=True)
    res["dispatch_1f9094_state_5a201ee0b4deb02b"] = part2(); print(res["dispatch_1f9094_state_5a201ee0b4deb02b"], flush=True)
    out = ROOT / "reports/libeac-checksum-dispatch.json"
    out.write_text(json.dumps(res, indent=2) + "\n")
    res["image_byte_probes"] = part3()
    res["image_byte_probes_note"] = "byte at the virtual address XOR 0x01 in the mapped image (PT_LOAD offsets applied)"
    out.write_text(json.dumps(res, indent=2) + "\n")


if __name__ == "__main__":
    main()
