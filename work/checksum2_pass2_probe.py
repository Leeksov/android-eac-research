"""checksum2: pass-2 black-box probes (0x1F9094 visits). machine replay."""
import sys; sys.path.insert(0, 'work')
from checksum2_lib import *
CP2 = 0x71028a0
SL = (0x2D0, 0x2C0, 0x148, 0xE0)
CEXIT2 = {0x2D0: 0xCB57F1D4A76CCCCF, 0x2C0: 0x53FFB47634604DF9, 0x148: 0xD36FEA674631ED61, 0xE0: 0x58D8F54C34B0EC07}
STV1 = state('pass2', 0x1F9094, 1)
STV2 = state('pass2', 0x1F9094, 2)
STV3 = state('pass2', 0x1F9094, 3)


def ctxq(st, off, cp=CP2):
    for b, e, pp, data in st['regions']:
        if b <= cp + off <= e: return int.from_bytes(data[cp + off - b:cp + off - b + 8], 'little')


def T2(plain=None, extra=None):
    """visit 1 -> 0x27771c: plain lane values (slot-encoded with exit encodings) -> buffer words ctx+0x380.."""
    u = {}
    if plain is not None:
        for s in SL: u[CP2 + s] = (CEXIT2[s] * plain[s]) & MASK
    for k, v in (extra or {}).items(): u[CP2 + k] = v
    uc, hit, log, cp = run(STV1, {0x27771C}, u64=u, count=400000)
    assert hit == 0x27771C, hit
    return [rq(uc, CP2 + 0x380 + 8 * i) for i in range(4)]


def fold2(words=None, extra=None):
    """visit 2 -> visit 3: native output words (ctx+0x380.. and their slot copies) -> raw ctx[0x2C0], ctx[0x2D0]"""
    u = {}
    if words is not None:
        for i, w in enumerate(words): u[CP2 + 0x380 + 8 * i] = w
    for k, v in (extra or {}).items(): u[CP2 + k] = v
    uc, hit, log, cp = run(STV2, {0x1F9094}, u64=u, count=400000)
    assert hit == 0x1F9094, hit
    return rq(uc, CP2 + 0x2C0), rq(uc, CP2 + 0x2D0), rq(uc, CP2 + 0x168)

ST36 = state('pass2', 0x36C9C, 1)
CA2, CB2 = 0x4843B543C9D8E449, 0x7583DDDEA448BA2F


def native_out_to_AB2(words):
    """from the native call 0x36C9C: overwrite its 4 output words at the return address 0xD0CC8,
    continue through 0x27771C/0x1F9094 visit 2 until the dispatch entry (0x1F9094 visit 3)."""
    seen = {"n": 0}
    def at_ret(u, a, s, _):
        if seen["n"] == 0:
            for i, w in enumerate(words): wq(u, CP2 + 0x380 + 8 * i, w)
        seen["n"] += 1
    cnt = {"n": 0}
    def at_disp(u, a, s, _):
        cnt["n"] += 1
        if cnt["n"] == 2: u.emu_stop()
    uc, hit, log, cp = run(ST36, set(), count=2_000_000_000,
                           hooks=[(0xD0CC8, 0xD0CC8, at_ret), (0x1F9094, 0x1F9094, at_disp)])
    assert cnt["n"] == 2
    return (CA2 * rq(uc, CP2 + 0x2C0)) & MASK, (CB2 * rq(uc, CP2 + 0x2D0)) & MASK, rq(uc, CP2 + 0x168), uc

EA2, EB2 = 0xAB56E64E7751821F, 0xCE13E3D426A26B7D   # raw ctx[0x2C0] = EA2*U, raw ctx[0x2D0] = EB2*V (pass 2)


def dispatch2(U, V, R=None, f168=None):
    """0x1F9094 visit 3 (state 0x5A201EE0B4DEB02B) until BR at 0x200380; returns (X0, next state ctx[0x310])"""
    u = {CP2 + 0x2C0: (EA2 * U) & MASK, CP2 + 0x2D0: (EB2 * V) & MASK}
    if f168 is not None: u[CP2 + 0x168] = f168
    patch = {0x129D8: R.to_bytes(8, 'little')} if R is not None else None
    uc, hit, log, cp = run(STV3, {0x200380}, u64=u, patch=patch, count=400000)
    assert hit == 0x200380, hit
    from unicorn import arm64_const as arm
    return uc.reg_read(arm.UC_ARM64_REG_X0), rq(uc, CP2 + 0x310)


def ref2(R):
    """h(R): reference value subtracted from X=U^V at 0x1FD5C0 in dispatch 2 (Y = X - h(R)); X chosen 0."""
    V = 0
    got = {}
    def hk(u, a, s, _):
        if 'y' not in got:
            from unicorn import arm64_const as arm
            got['pc'] = a
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    from unicorn import arm64_const as arm
    def after(u, a, s, _):
        if 'y' not in got: got['y'] = u.reg_read(arm.UC_ARM64_REG_X2)
    uc, hit, log, cp = run(STV3, {0x200380}, u64={CP2 + 0x2C0: 0, CP2 + 0x2D0: 0},
                           patch={0x129D8: R.to_bytes(8, 'little')}, count=400000,
                           hooks=[(0x1FD5C4, 0x1FD5C4, after)])
    return (-got['y']) & MASK   # Y = 0 - h(R)
