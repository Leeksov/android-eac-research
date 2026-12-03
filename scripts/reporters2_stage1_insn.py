"""Single-step one iteration of the stage-1 byte loop (synthetic) and list arithmetic instructions
(mul/madd/umulh/ror/eor with large immediates) with concrete operand values."""
import sys, collections
from reporters2_stage1_state import *
from unicorn.unicorn_const import UC_HOOK_CODE
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
POS = int(sys.argv[1]) if len(sys.argv) > 1 else 62
path = b'/data/local/tmp/sample.so'
VARIANTS['st'] = dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'})
m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=VARIANTS['st']['files'])
st = {'it': 0, 'on': False, 'log': []}
def on_c(m):
    st['it'] += 1
    st['on'] = (st['it'] == POS - 38 + 1)   # window: after store of byte POS-1 .. store of byte POS
hook_pc(m, 0x222D08, on_c)
cache = {}
def code(uc, a, s, u):
    if not st['on']: return
    if a not in cache:
        b = bytes(uc.mem_read(a, 4)); i = next(md.disasm(b, a), None)
        cache[a] = (i.mnemonic, i.op_str) if i else ('?', '')
    mn, ops = cache[a]
    if mn in ('mul', 'madd', 'msub', 'umulh', 'smulh', 'ror', 'udiv', 'lsr', 'lsl', 'eor', 'crc32cb', 'crc32b', 'crc32cw', 'crc32w', 'crc32cx'):
        regs_ = [o.strip() for o in ops.split(',')]
        vals = []
        for r in regs_[1:]:
            r = r.split(' ')[0]
            if r[0] in 'xw' and r[1:].isdigit():
                v = uc.reg_read(getattr(arm, 'UC_ARM64_REG_X' + r[1:]))
                vals.append(hex(v & (0xffffffff if r[0] == 'w' else (1 << 64) - 1)))
        st['log'].append((hex(a), mn, ops, vals))
m.uc.hook_add(UC_HOOK_CODE, code, begin=0xC8000, end=0x2F4000)
m.call(REP['memory'][0], (REP['memory'][1],), max_transitions=len(m.st['transitions']) + 400000)
c = collections.Counter(x[1] for x in st['log']); print(c)
for x in st['log']:
    if x[1] in ('mul', 'madd', 'umulh', 'crc32cb', 'crc32b', 'crc32cw', 'crc32w', 'udiv', 'msub'): print(x)
