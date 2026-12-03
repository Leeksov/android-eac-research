"""Capture one iteration of the stage-1 byte loop as a concolic trace:
ordered (pc, raw4, regfile_before) for every instruction executed between the
start of the iteration producing byte POS and its ciphertext store, plus the
concrete memory loads/stores (addr,size,val). Saved to a pickle for offline
symbolic re-execution. Synthetic input (fixed path)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, pickle
from reporters2_stage1_state import *   # brings Model, hook_pc, VARIANTS, ROOT, arm, rd, REP
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
import unicorn.arm64_const as a64

POS = int(sys.argv[1]) if len(sys.argv) > 1 else 50
OUT = sys.argv[2] if len(sys.argv) > 2 else _REPO + '/scripts/crypto_stage1_iter_%d.pkl' % POS

path = b'/data/local/tmp/sample.so'
files = {'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'}
m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=files)

GPR = [getattr(a64, 'UC_ARM64_REG_X%d' % i) for i in range(31)]
def regfile(uc):
    r = [uc.reg_read(GPR[i]) for i in range(31)]
    r.append(uc.reg_read(a64.UC_ARM64_REG_SP))
    try: r.append(uc.reg_read(a64.UC_ARM64_REG_NZCV))
    except Exception: r.append(0)
    return r

st = {'it': 0, 'rec': False, 'trace': [], 'mem': []}

def on_c(m):
    st['it'] += 1
    # iteration index of the loop; byte at pos = 38 + (it-1) roughly. Begin recording the
    # iteration that WILL produce byte POS, i.e. right after we store byte POS-1.
    if st['it'] == POS - 38:
        st['rec'] = True
    elif st['it'] == POS - 38 + 1:
        st['rec'] = False
        st['done'] = True
hook_pc(m, 0x222D08, on_c)

def code(uc, addr, size, u):
    if not st.get('rec'): return
    raw = bytes(uc.mem_read(addr, 4))
    st['trace'].append((addr, raw, regfile(uc)))
m.uc.hook_add(UC_HOOK_CODE, code, begin=0xC8000, end=0x2F4000)

def mem(uc, ac, ad, sz, val, u):
    if not st.get('rec'): return
    pc = uc.reg_read(a64.UC_ARM64_REG_PC)
    if ac == UC_HOOK_MEM_WRITE:
        st['mem'].append(('w', pc, ad, sz, val & ((1<<(8*sz))-1)))
    else:
        st['mem'].append(('r', pc, ad, sz, int.from_bytes(uc.mem_read(ad, sz), 'little')))
m.uc.hook_add(UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ, mem, begin=0, end=0xffffffffffffffff)

# also grab the (pos,state,p,c) via existing taps
cur = {}
hook_pc(m, 0x222C4C, lambda m: cur.update(p=m.r(12) & 0xFF))
hook_pc(m, 0x222D08, lambda m: cur.update(c=m.r(22) & 0xFF))
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE as _W
def w838(uc, ac, ad, sz, val, u):
    if ad == 0x7100838 and sz == 8: st.setdefault('states', []).append((val>>32, val & 0xffffffff))
m.uc.hook_add(_W, w838, begin=0x7100838, end=0x7100838)

m.call(REP['memory'][0], (REP['memory'][1],), max_transitions=len(m.st['transitions']) + 400000)
print("iteration count:", st['it'], "trace len:", len(st['trace']), "mem ops:", len(st['mem']))
print("states captured:", len(st.get('states', [])))
pickle.dump({'pos': POS, 'trace': st['trace'], 'mem': st['mem'], 'states': st.get('states'), 'cur': cur}, open(OUT, 'wb'))
print("saved", OUT)
