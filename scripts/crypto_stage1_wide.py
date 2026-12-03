"""Capture per-byte stage-1 signals for several synthetic runs:
 pos, p, c, X(64-bit Weyl state @0x7100840), S(32-bit state @0x7100838>>32).
Save JSON for offline analysis of the finalizer F and the keystream law."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from reporters2_stage1_state import *
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE

def capture(path, rep='memory'):
    files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + path + b'\n'}
    m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=files)
    cur={}; rows=[]
    hook_pc(m, 0x222C4C, lambda m: cur.update(p=m.r(12) & 0xFF))
    def on_c(m):
        cur['c']=m.r(22)&0xFF
        rows.append(dict(cur))
    hook_pc(m, 0x222D08, on_c)
    def w(uc, ac, ad, sz, val, u):
        if ad==0x7100838 and sz==8: cur['S']=val>>32; cur['pos']=val&0xffffffff
        if ad==0x7100840 and sz==8: cur['X']=val
    m.uc.hook_add(UC_HOOK_MEM_WRITE, w, begin=0x7100838, end=0x7100848)
    ct=[]
    hook_pc(m, 0x50FD4, lambda m: ct.append(rd(m, m.r(3), m.r(4))))
    m.call(REP[rep][0], (REP[rep][1],), max_transitions=len(m.st['transitions'])+400000)
    return rows, (ct[-1].hex() if ct else None)

if __name__=='__main__':
    paths = [b'/data/local/tmp/sample.so', b'/data/local/tmp/sampleX.so',
             b'/data/local/tmp/Yample.so', b'/data/AAAAAAAAAAAAAAAA.so',
             b'/data/AAAAAAAAAAAAAAAB.so', b'/data/BAAAAAAAAAAAAAAA.so']
    out=[]
    for p in paths:
        rows, ct = capture(p)
        out.append(dict(path=p.decode(), ct=ct, rows=rows))
        print("captured", p.decode(), "rows", len(rows))
    json.dump(out, open(_REPO + '/scripts/crypto_stage1_wide.json','w'))
    print("saved crypto_stage1_wide.json")
