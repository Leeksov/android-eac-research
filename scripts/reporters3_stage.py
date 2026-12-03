"""Locate the plaintext staging buffer: watch memory; when a distinctive known
value is written, snapshot the surrounding region and print its ASCII so the full
assembled plaintext record can be read directly (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import reporters3_fields as R
from model2_probe import Model2
from model_probe import u64
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE, UC_HOOK_CODE

CB = R.CB

def run(name, needles, props=None, files=None, aid=None, fit=None, win=(96, 640), max_tr=900000):
    m = Model2.load(R.SNAP, block_ring=0); m.setup2()
    if props: m.cfg['property_values'].update(props)
    if files: m.cfg['files'].update(files)
    if aid is not None: m._r3_aid = aid
    if fit is not None: m._r3_fit = fit
    b, e = struct.unpack('<QQ', bytes(m.uc.mem_read(0xC29F0, 16))); fn = this = None; p = b
    while p < e:
        obj = u64(bytes(m.uc.mem_read(p, 8)))
        if obj and struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0] in CB and CB[struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0]][0] == name:
            fn, this = CB[struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0]][1], obj
        p += 16
    nbytes = [nd.encode() for nd in needles]
    snaps = []
    allco = len(nbytes) > 1
    def on_w(uc, ac, ad, sz, val, u):
        if sz >= 1:
            lo = ad - win[0]
            try:
                reg = bytes(uc.mem_read(lo, win[0] + win[1]))
            except Exception:
                return
            hit = all(nd in reg for nd in nbytes) if allco else nbytes[0] in reg
            if hit and not any(abs(s['base'] - lo) < 48 for s in snaps):
                snaps.append(dict(needle=b'+'.join(nbytes), base=lo, at=ad, reg=reg,
                                  pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC))))
    h = m.uc.hook_add(UC_HOOK_MEM_WRITE, on_w)
    m.call(fn, (this,), phase='stage_' + name, max_transitions=len(m.st['transitions']) + max_tr)
    m.uc.hook_del(h)
    return snaps

def ascii_dump(reg, base):
    out = []
    for i in range(0, len(reg), 64):
        chunk = reg[i:i + 64]
        txt = ''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)
        out.append('%06x %s' % (base + i, txt))
    return '\n'.join(out)

if __name__ == '__main__':
    name = sys.argv[1] if len(sys.argv) > 1 else 'hardware'
    needles = {'hardware': ['SyntheticCo', '0123456789abcdef', 'synboot-1.0'],
               'sandbox': ['com.epicgames.fortnite', 'base.apk', 'lib/arm64'],
               'memory': ['/data/local/tmp/sample.so'],
               'root': ['libzygisk', 'magisk'],
               'integrity': ['libeac.so', 'linker']}[name]
    snaps = run(name, needles,
                props={'ro.dalvik.vm.native.bridge': 'libzygisk.so'} if name == 'root' else None,
                files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 0 fd:01 1 /data/local/tmp/sample.so\n'} if name == 'memory' else None)
    print(name, 'snapshots:', len(snaps))
    for s in snaps[:6]:
        print('\n== needle %r first written near %#x (pc %s) ==' % (s['needle'].decode(), s['at'], s['pc']))
        print(ascii_dump(s['reg'], s['base']))
