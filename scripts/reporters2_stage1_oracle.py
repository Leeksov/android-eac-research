"""Stage-1 state oracle (synthetic): override the chained 32-bit state at the store 0x2234EC
(value = state<<32 | pos written to ctx slot) for one position and observe downstream ciphertext."""
from reporters2_stage1_state import *
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
INS = next(md.disasm(bytes(Model.load(SNAP_JNI).uc.mem_read(0x2234EC, 4)), 0x2234EC))
SRC = INS.op_str.split(',')[0].strip()   # register stored

def run_override(path, pos, new_state, rep='memory'):
    VARIANTS['or'] = dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'})
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=VARIANTS['or']['files'])
    reg = getattr(arm, 'UC_ARM64_REG_X' + SRC[1:])
    def at(m):
        v = m.uc.reg_read(reg)
        if (v & 0xffffffff) == pos and new_state is not None:
            m.uc.reg_write(reg, (new_state << 32) | pos)
    hook_pc(m, 0x2234EC, at)
    ct = []
    hook_pc(m, 0x50FD4, lambda m: ct.append(rd(m, m.r(3), m.r(4))))
    m.call(REP[rep][0], (REP[rep][1],), max_transitions=len(m.st['transitions']) + 400000)
    return ct[-1]
