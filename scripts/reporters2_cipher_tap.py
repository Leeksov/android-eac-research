"""Item 2: tap the per-byte record cipher loop (synthetic).
Taps found by reporters2_xor_locate.py (protected handlers, function sub_3b2e8-family / shared helper):
  0x222c48 -> x12 : plaintext byte p
  0x222d10 -> x8  : keystream byte k
  0x222d04 -> x22 : low byte = ciphertext byte c (= p ^ k)
Values are read at the following instruction. Every iteration's (p,k,c) is logged; the sequence is
aligned to the ciphertext at the Report ctor to recover the plaintext of the whole record."""
import sys, json
from reporters2_payload_trace import *

def tap(reporter, variant, mode=1, snap=None):
    v = VARIANTS[variant]
    m = Model.load(snap or ROOT / ('scripts/reporters2_snapshot_after_begin_session_mode%d.pkl' % mode), jni_unknown='default',
                   property_values=v['props'], files=v['files'])
    it = []
    cur = {}
    def tp(m): cur['p'] = m.r(12)
    def tk(m): cur['k'] = m.r(8)
    def tc(m):
        cur['c'] = m.r(22); cur['ctx'] = m.r(20); it.append(dict(cur)); 
    hook_pc(m, 0x222C4C, tp); hook_pc(m, 0x222D14, tk); hook_pc(m, 0x222D08, tc)
    ctors = []
    hook_pc(m, 0x50FD4, lambda m: ctors.append(dict(type=m.r(1), sub=m.r(2), data=rd(m, m.r(3), m.r(4)), n_it=len(it))))
    fn, this = REP[reporter]
    r = m.call(fn, (this,), phase='tap', max_transitions=len(m.st['transitions']) + 400000)
    return r, it, ctors, m

if __name__ == '__main__':
    rep, var = sys.argv[1], sys.argv[2]
    r, it, ctors, m = tap(rep, var)
    print(r, len(it), [(hex(c['type']), c['sub'], len(c['data']), c['n_it']) for c in ctors])
    for i, x in enumerate(it[:200]):
        p, k, c = x.get('p', -1) & 0xFF, x.get('k', -1) & 0xFF, x['c'] & 0xFF
        print(i, '%02x %02x %02x' % (p, k, c), 'ok' if p ^ k == c else '--', hex(x.get('p', 0)), hex(x.get('k', 0)), hex(x['c']))
