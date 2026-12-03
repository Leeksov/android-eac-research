"""Dynamic backward slice (synthetic) of the stage-1 next-state value inside one iteration of the
reporter byte loop. Records every executed instruction (protected range) with register/memory defs
and uses (capstone detail), then slices backwards from the first register def equal to the target."""
import sys, json
from reporters2_stage1_state import *
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone import arm64 as A
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True

def full_trace(path, it_lo, it_hi, rep='memory'):
    VARIANTS['sl'] = dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'})
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=VARIANTS['sl']['files'])
    st = {'it': 0, 'tr': [], 'pend': None}
    def on_c(m): st['it'] += 1
    hook_pc(m, 0x222D08, on_c)
    cache = {}
    R = [getattr(arm, 'UC_ARM64_REG_X%d' % i) for i in range(31)]
    def code(uc, a, s, u):
        if not (it_lo <= st['it'] < it_hi): 
            st['pend'] = None; return
        if st['pend'] is not None:
            ent = st['pend']
            ent['out'] = {r: uc.reg_read(R[r]) for r in ent['wregs']}
            st['tr'].append(ent)
        if a not in cache:
            i = next(md.disasm(bytes(uc.mem_read(a, 4)), a), None)
            if i is None:
                cache[a] = None
            else:
                rr, ww = i.regs_access()
                def norm(lst):
                    out = []
                    for r in lst:
                        n = i.reg_name(r)
                        if n and n[0] in 'xw' and n[1:].isdigit(): out.append(int(n[1:]))
                        elif n in ('x29', 'fp'): out.append(29)
                        elif n in ('x30', 'lr'): out.append(30)
                    return out
                cache[a] = (i.mnemonic + ' ' + i.op_str, norm(rr), norm(ww))
        c = cache[a]
        if c is None: st['pend'] = None; return
        ent = dict(pc=a, txt=c[0], rregs=c[1], wregs=c[2], rv={r: uc.reg_read(R[r]) for r in c[1]}, mr=[], mw=[])
        st['pend'] = ent
    def mem(uc, ac, ad, sz, val, u):
        if st['pend'] is None: return
        if ac == 17: st['pend']['mw'].append((ad, sz, val & ((1 << (8 * sz)) - 1)))
        else: st['pend']['mr'].append((ad, sz, int.from_bytes(uc.mem_read(ad, sz), 'little')))
    m.uc.hook_add(UC_HOOK_CODE, code, begin=0xC8000, end=0x2F4000)
    m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem)
    m.call(REP[rep][0], (REP[rep][1],), max_transitions=len(m.st['transitions']) + 400000)
    return st['tr']

def backslice(tr, idx, reg):
    """Return indices of instructions in the dynamic slice of (idx, reg)."""
    need_r = {reg}; need_m = set(); out = []
    for k in range(idx, -1, -1):
        e = tr[k]
        defs_r = set(e['wregs']) & need_r
        defs_m = {(ad + j) for ad, sz, v in e['mw'] for j in range(sz)} & need_m
        if k == idx or defs_r or defs_m:
            out.append(k)
            need_r -= set(e['wregs']); need_m -= {(ad + j) for ad, sz, v in e['mw'] for j in range(sz)}
            need_r |= set(e['rregs']) - {31}
            for ad, sz, v in e['mr']:
                need_m |= {ad + j for j in range(sz)}
            # sp/x20 base registers are address computations; keep them (they are cheap)
    return out[::-1]

if __name__ == '__main__':
    base = b'/data/local/tmp/sample.so'
    TARGET = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x40d34c01
    tr = full_trace(base, 24, 26)   # iterations around position 62/63
    print('trace len', len(tr))
    hit = None
    for k, e in enumerate(tr):
        for r, v in e.get('out', {}).items():
            if v & 0xffffffff == TARGET or v >> 32 == TARGET:
                hit = (k, r); break
        if hit: break
    print('first def of target', hit, tr[hit[0]]['txt'] if hit else None)
    sl = backslice(tr, hit[0], hit[1])
    print('slice size', len(sl))
    with open(ROOT / 'scripts/reporters2_stage1_slice.txt', 'w') as f:
        for k in sl:
            e = tr[k]
            f.write('%5d %x %-40s in=%s out=%s mr=%s mw=%s\n' % (k, e['pc'], e['txt'], {r: hex(v) for r, v in e['rv'].items()},
                    {r: hex(v) for r, v in e.get('out', {}).items()}, [(hex(a), s, hex(v)) for a, s, v in e['mr']], [(hex(a), s, hex(v)) for a, s, v in e['mw']]))
