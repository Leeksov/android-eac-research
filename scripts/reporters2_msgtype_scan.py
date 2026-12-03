"""Scan the u32 at inbound message body+4 (read by protected 0x4D79C) after a synthetic handshake;
report the number of protected transitions and the readable functions reached per value (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK
FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00}
SC = 0x1122334455667788
def one(word0, word1, extra=b'', seq=0):
    ib = Inbound(ROOT / 'scripts/reporters2_snapshot_after_handshake_mode1.pkl')
    m = ib.m
    t = {'t0': None, 'fns': collections.Counter()}
    hook_pc(m, 0x4D79C, lambda m: t.update(t0=len(m.st['transitions'])))
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: t['fns'].update([hex(a)]) if (t['t0'] is not None and a in FS) else None)
    body = struct.pack('<II', word0, word1) + extra
    ib.receive(pkt(0x3, SC, seq, msg(body)))
    d = ib.drain()
    return len(m.st['transitions']) - (t['t0'] or len(m.st['transitions'])), t['fns'], ib
if __name__ == '__main__':
    res = {}
    for v in list(range(0, 40)) + [0x100, 0x1000, 0xffffffff]:
        n, f, ib = one(0, v, bytes(24))
        res[v] = n
        print(v, n, [k for k in f if k not in ('0x6b100', '0x6b120', '0xaeff4', '0xaf070')][:12], [e['str'] for e in ib.ev if e['kind'].startswith('analytics')])
