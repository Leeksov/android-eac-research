"""checksum2: log every executed MUL/MADD/MSUB/UMULH (operands and result) between two machine states. machine replay."""
import sys; sys.path.insert(0, 'work')
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import arm64_const as arm
from checksum2_lib import run, MASK

cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
MN = ('mul', 'madd', 'msub', 'umulh', 'smulh', 'mneg')


def regval(u, name):
    name = name.upper()
    if name in ('XZR', 'WZR'): return 0
    if name[0] == 'W': return u.reg_read(getattr(arm, 'UC_ARM64_REG_X' + name[1:])) & 0xffffffff
    return u.reg_read(getattr(arm, 'UC_ARM64_REG_' + name))


def multrace(st, stops, u64=None, count=200000, lo=0, hi=1 << 48):
    out = []; pend = {}
    def code(u, a, s, _):
        if 'p' in pend:
            ins, ops = pend.pop('p')
            out.append((ins.address, ins.mnemonic, ins.op_str, ops, regval(u, ins.reg_name(ins.operands[0].reg))))
        ins = next(cs.disasm(bytes(u.mem_read(a, 4)), a), None)
        if ins and ins.mnemonic in MN:
            ops = [regval(u, ins.reg_name(o.reg)) for o in ins.operands[1:]]
            pend['p'] = (ins, ops)
    uc, hit, log, cp = run(st, stops, u64=u64, count=count, hooks=[(lo, hi, code)])
    return out, uc, hit
