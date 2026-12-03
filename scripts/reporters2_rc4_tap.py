"""Item 2: stage-2 record transform (protected 0xCEC1C via 0x51240) - tap of the PRGA loop (synthetic).
S-box observed at a stack buffer (256 B) initialised to identity and keyed by a standard RC4 KSA
with the 32-byte trailer (4 PRNG 0x6E340 outputs). This script logs, per payload byte, the S-box
reads and the store, so the output function can be identified."""
import sys, json
from reporters2_payload_trace import *
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

def run(var='memory_one', rep='memory'):
    v = VARIANTS[var]
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', property_values=v['props'], files=v['files'])
    st = {'on': False, 'ev': []}
    hook_pc(m, 0x51240, lambda m: st.update(on=True))
    def mem(uc, ac, ad, sz, val, u):
        if not st['on']: return
        pc = uc.reg_read(arm.UC_ARM64_REG_PC)
        if 0x2F0000 <= pc < 0x2F1000 or 0x29C000 <= pc < 0x29D000:
            if ac == 17:
                st['ev'].append(('w', hex(pc), ad, sz, val & ((1 << (8 * sz)) - 1)))
            else:
                st['ev'].append(('r', hex(pc), ad, sz, int.from_bytes(uc.mem_read(ad, sz), 'little')))
    m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem)
    fn, this = REP[rep]
    r = m.call(fn, (this,), max_transitions=len(m.st['transitions']) + 400000)
    return st['ev'], m

if __name__ == '__main__':
    ev, m = run()
    # print first PRGA iterations (pc 0x2f06xx)
    k = [e for e in ev if e[1].startswith('0x2f0')]
    for e in k[:60]: print(e[0], e[1], hex(e[2]), e[3], hex(e[4]))
