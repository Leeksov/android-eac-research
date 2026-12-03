"""Stage-1 plaintext recovery (synthetic). Static: 141 'bfi wD, wS, #0x14, #0xc' sites in protected
code assemble a 32-bit value from a 20-bit and a 12-bit limb (the limb-multiplication state mixer seen
in the reporter byte loop). Dynamic: hook all of them, collect outputs in execution order, and align the
sequence to the record so that K_pos = byte(state_pos, pos mod 4) and p_pos = c_pos ^ K_pos."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, re, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from reporters2_payload_trace import *
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

def bfi_sites():
    from elfimg import Image
    I = Image(); out = {}
    for a in range(0xC8000, 0x2F4000, 4):
        b = bytes(I.mem[a:a + 4])
        # BFI Wd, Wn, #20, #12  ==  BFM Wd, Wn, #12, #11 : sf=0 opc=01 100110 N=0 immr=12 imms=11
        w = int.from_bytes(b, 'little')
        if (w & 0xFFFFFC00) == (0x33000000 | (12 << 16) | (11 << 10)):
            out[a] = w & 0x1F
    return out

SITES = bfi_sites()

def run(rep, var, snap=None):
    v = VARIANTS[var]
    m = Model.load(snap or ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', property_values=v['props'], files=v['files'])
    seq = []
    for a, rd_ in SITES.items():
        m.uc.hook_add(UC_HOOK_CODE, lambda uc, addr, s, u, rd_=rd_: seq.append((addr, uc.reg_read(getattr(arm, 'UC_ARM64_REG_X%d' % rd_)) & 0xffffffff)) if False else None, begin=a + 4, end=a + 4)
    # value is available after the bfi executes: read at a+4
    seq.clear()
    hooks = []
    def mk(rd_, a):
        def f(uc, addr, s, u):
            seq.append((a, uc.reg_read(getattr(arm, 'UC_ARM64_REG_X%d' % rd_)) & 0xffffffff, len(m.st['transitions'])))
        return f
    for a, rd_ in SITES.items():
        m.uc.hook_add(UC_HOOK_CODE, mk(rd_, a), begin=a + 4, end=a + 4)
    ct = []
    hook_pc(m, 0x50FD4, lambda m: ct.append((m.r(1), m.r(2), rd(m, m.r(3), m.r(4)), len(seq))))
    fn, this = REP[rep]
    r = m.call(fn, (this,), max_transitions=len(m.st['transitions']) + 400000)
    return seq, ct

def decrypt(states, ct):
    return bytes(c ^ ((s >> (8 * (i % 4))) & 0xFF) for i, (c, s) in enumerate(zip(ct, states)))
