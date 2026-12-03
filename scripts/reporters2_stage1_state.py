"""Stage-1 cipher state probe (synthetic): taps per-byte (p, c) and the 64-bit context slot
ctx-0x7100838 (state<<32 | position) written in each iteration of the reporter byte loop."""
from reporters2_payload_trace import *
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE
def states(path, rep='memory'):
    VARIANTS['st'] = dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'})
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=VARIANTS['st']['files'])
    it = []; cur = {}
    hook_pc(m, 0x222C4C, lambda m: cur.update(p=m.r(12) & 0xFF))
    def on_c(m): cur['c'] = m.r(22) & 0xFF; it.append(dict(cur))
    hook_pc(m, 0x222D08, on_c)
    def w(uc, ac, ad, sz, val, u):
        if ad == 0x7100838 and sz == 8: cur['s'] = val >> 32; cur['pos'] = val & 0xffffffff
    m.uc.hook_add(UC_HOOK_MEM_WRITE, w, begin=0x7100838, end=0x7100838)
    ct = []
    hook_pc(m, 0x50FD4, lambda m: ct.append(rd(m, m.r(3), m.r(4))))
    m.call(REP[rep][0], (REP[rep][1],), max_transitions=len(m.st['transitions']) + 400000)
    return it, ct[-1] if ct else None
