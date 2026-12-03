"""Item 2 (stage 1): log context-slot writes per iteration of the reporter-side byte cipher loop
(taps 0x222C4C p / 0x222D08 c, see reporters2_cipher_tap.py) to find the state carried between bytes."""
import sys, json, collections
from reporters2_payload_trace import *
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ

def run(var='memory_one', rep='memory'):
    v = VARIANTS[var]
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', property_values=v['props'], files=v['files'])
    it = []; cur = {'w': [], 'r': []}
    def tc(m):
        cur['p'] = None
    def on_p(m): cur['p'] = m.r(12) & 0xFF
    def on_c(m):
        cur['c'] = m.r(22) & 0xFF; it.append(dict(cur)); cur['w'] = []; cur['r'] = []
    hook_pc(m, 0x222C4C, on_p); hook_pc(m, 0x222D08, on_c)
    def mem(uc, ac, ad, sz, val, u):
        pc = uc.reg_read(arm.UC_ARM64_REG_PC)
        if 0x7100000 <= ad < 0x7104000:
            if ac == 17: cur['w'].append((hex(pc), ad, sz, val & ((1 << (8 * sz)) - 1)))
            else: cur['r'].append((hex(pc), ad, sz, int.from_bytes(uc.mem_read(ad, sz), 'little')))
    m.uc.hook_add(UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ, mem)
    fn, this = REP[rep]
    r = m.call(fn, (this,), max_transitions=len(m.st['transitions']) + 400000)
    return it, m

if __name__ == '__main__':
    it, m = run()
    print(len(it))
    # slots written every iteration, with their values per iteration
    per = collections.defaultdict(list)
    for k, x in enumerate(it):
        last = {}
        for pc, ad, sz, val in x['w']:
            last[(ad, sz)] = val
        for key, val in last.items(): per[key].append((k, val))
    for (ad, sz), vals in sorted(per.items()):
        if len(vals) >= len(it) - 2 and len({v for _, v in vals}) > 3:
            print(hex(ad), sz, [hex(v) for _, v in vals[:12]])
    for k, x in enumerate(it[:27]): print(k, '%02x %02x %02x' % (x['p'] or 0, x['c'], (x['p'] or 0) ^ x['c']))
