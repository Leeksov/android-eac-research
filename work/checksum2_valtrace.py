"""checksum2: record (pc, dest-register value) for every executed instruction between two states.
Used to find intermediate values as functions of a chosen input. machine replay."""
import sys; sys.path.insert(0, 'work')
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import arm64_const as arm
from checksum2_lib import run

cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
_dc = {}


def dis(u, a):
    if a not in _dc:
        _dc[a] = next(cs.disasm(bytes(u.mem_read(a, 4)), a), None)
    return _dc[a]


def xreg(name):
    name = name.upper()
    if name[0] == 'W': name = 'X' + name[1:]
    return getattr(arm, 'UC_ARM64_REG_' + name, None)


def valtrace(st, stops, u64=None, count=200000):
    out = []; pend = {}
    def code(u, a, s, _):
        if 'p' in pend:
            ins, regs = pend.pop('p')
            for r in regs:
                out.append((ins.address, ins.mnemonic + ' ' + ins.op_str, u.reg_read(r)))
        ins = dis(u, a)
        if ins is None: return
        _, w = ins.regs_access()
        regs = [xreg(ins.reg_name(r)) for r in w]
        regs = [r for r in regs if r is not None and r not in (arm.UC_ARM64_REG_SP,)]
        if regs: pend['p'] = (ins, regs)
    uc, hit, log, cp = run(st, stops, u64=u64, count=count, hooks=[(1, 0, code)])
    return out, uc, hit
