"""reporters3 probe: drive one reporter under the semantic-JNI Model2 from the
JNI_OnLoad snapshot and capture its pre-ctor (encrypted) record buffer plus the
ordered collected values. Synthetic only; nothing here is Android evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from model2_probe import Model2
from model_probe import u64
from unicorn import arm64_const as arm

ROOT = Path(_REPO + '')
SNAP = ROOT / 'scripts/model_snapshot_after_jni_onload.pkl'

CB = {0x46: ('hardware', 0x37E5C), 0x47: ('root', 0x3AD80), 0x48: ('memory', 0x3BDA8),
      0x49: ('sandbox', 0x3D334), 0x4A: ('integrity', 0x3FB00)}

def reporter_map(m):
    b, e = struct.unpack('<QQ', bytes(m.uc.mem_read(0xC29F0, 16)))
    out = {}
    p = b
    while p < e:
        obj = u64(bytes(m.uc.mem_read(p, 8)))
        if obj:
            rid = struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0]
            if rid in CB:
                out[CB[rid][0]] = (CB[rid][1], obj, rid)
        p += 16
    return out

def run_one(name, max_tr=600000):
    m = Model2.load(SNAP, block_ring=0)
    m.setup2()
    rmap = reporter_map(m)
    print('reporter map:', {k: (hex(v[0]), hex(v[1]), hex(v[2])) for k, v in rmap.items()})
    if name not in rmap:
        print('NOT FOUND', name); return
    fn, this, rid = rmap[name]
    j0, l0, s0, r0 = len(m.st['jni']), len(m.st['libc']), len(m.st['syscalls']), len(m.st['reports'])
    r = m.call(fn, (this,), phase='rep_' + name, max_transitions=len(m.st['transitions']) + max_tr)
    print('stop:', r)
    print('reports:', json.dumps(m.st['reports'][r0:], default=str)[:2000])
    print('--- jni (name/strings/ret/model) ---')
    for x in m.st['jni'][j0:]:
        print('  JNI', x.get('name'), x.get('strings'), x.get('returned') or x.get('ret'), x.get('model'))
    print('--- properties ---')
    for x in m.st['libc'][l0:]:
        if x.get('name') == '__system_property_get':
            print('  PROP', x.get('str'), '=', x.get('value'))
    print('--- syscalls w/path ---')
    for x in m.st['syscalls'][s0:]:
        if x.get('path'):
            print('  SYS', x.get('nr'), x.get('path'), x.get('ret'))

if __name__ == '__main__':
    run_one(sys.argv[1] if len(sys.argv) > 1 else 'hardware')
