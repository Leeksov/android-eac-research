"""Reconstruct the plaintext record by logging the FIRST byte written to each
offset of the data buffer later handed to the Report ctor 0x50FD4. If the handler
assembles plaintext then encrypts in place, first-written == plaintext (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import reporters3_fields as R
from model2_probe import Model2
from model_probe import u64
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE

ROOT = R.ROOT
CB = R.CB

def capture(name, props=None, files=None, aid=None, fit=None, max_tr=900000):
    m = Model2.load(R.SNAP, block_ring=0)
    m.setup2()
    if props: m.cfg['property_values'].update(props)
    if files: m.cfg['files'].update(files)
    if aid is not None: m._r3_aid = aid
    if fit is not None: m._r3_fit = fit
    b, e = struct.unpack('<QQ', bytes(m.uc.mem_read(0xC29F0, 16)))
    fn = this = None; p = b
    while p < e:
        obj = u64(bytes(m.uc.mem_read(p, 8)))
        if obj:
            rid = struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0]
            if rid in CB and CB[rid][0] == name:
                fn, this = CB[rid][1], obj
        p += 16
    writes = []  # (order, addr, size, val)
    def on_w(uc, ac, ad, sz, val, u):
        if 0x7100000 <= ad < 0x7a00000:
            writes.append((len(writes), ad, sz, val & ((1 << (8 * sz)) - 1)))
    m.uc.hook_add(UC_HOOK_MEM_WRITE, on_w)
    ctor = {}
    def at_ctor(uc, a, s, u):
        if 'data' in ctor: return
        ctor['data'] = m.r(3); ctor['len'] = m.r(4); ctor['type'] = m.r(1) & 0xffffffff
        ctor['seq'] = m.r(2) & 0xffff; ctor['order'] = len(writes)
        ctor['cipher'] = bytes(uc.mem_read(m.r(3), m.r(4))).hex()
    m.uc.hook_add(__import__('unicorn').unicorn_const.UC_HOOK_CODE, at_ctor, begin=0x50FD4, end=0x50FD4)
    m.call(fn, (this,), phase='plain_' + name, max_transitions=len(m.st['transitions']) + max_tr)
    if 'data' not in ctor:
        return dict(name=name, error='no ctor reached')
    d, n = ctor['data'], ctor['len']
    # first and last byte written to each data offset, only writes BEFORE the ctor
    first = [None] * n; last = [None] * n
    for order, ad, sz, val in writes:
        if order >= ctor['order']: break
        for k in range(sz):
            off = ad + k - d
            if 0 <= off < n:
                bval = (val >> (8 * k)) & 0xFF
                if first[off] is None: first[off] = bval
                last[off] = bval
    def tohex(arr): return ''.join('%02x' % (b if b is not None else 0) for b in arr)
    def toascii(arr): return ''.join(chr(b) if b is not None and 32 <= b < 127 else '.' for b in arr)
    return dict(name=name, type=hex(ctor['type']), seq=ctor['seq'], len=n,
                cipher=ctor['cipher'], first_hex=tohex(first), last_hex=tohex(last),
                first_ascii=toascii(first), last_ascii=toascii(last),
                npass=[0 if first[i] is None else sum(1 for o, ad, sz, v in writes if o < ctor['order'] and ad <= d + i < ad + sz) for i in range(n)])

if __name__ == '__main__':
    name = sys.argv[1] if len(sys.argv) > 1 else 'hardware'
    o = capture(name)
    print(name, o.get('type'), 'seq', o.get('seq'), 'len', o.get('len'))
    print('FIRST ascii :', o.get('first_ascii'))
    print('LAST  ascii :', o.get('last_ascii'))
    print('FIRST hex   :', o.get('first_hex'))
    print('CIPHER hex  :', o.get('cipher'))
