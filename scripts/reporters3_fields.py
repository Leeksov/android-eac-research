"""reporters3: recover per-reporter plaintext field layout.

Method (synthetic): run each reporter under the semantic-JNI Model2 from the
JNI_OnLoad snapshot, capture the pre-ctor (stage-1) record buffer and the ordered
collected values, then perturb one source value at a time and diff the pre-ctor
buffer. Changed byte offsets localize each environment-derived field; bytes that
never change across environment perturbations are fixed/template or nonce/time.

Nothing here is Android-device evidence. Keystream determinism is checked by a
duplicate baseline run (dup must be byte-identical to baseline)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct, json, copy, types
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import model2_probe as mp2
from model2_probe import Model2
from model_probe import u64
from unicorn import arm64_const as arm

ROOT = Path(_REPO + '')
SNAP = ROOT / 'scripts/model_snapshot_after_jni_onload.pkl'
CB = {0x46: ('hardware', 0x37E5C), 0x47: ('root', 0x3AD80), 0x48: ('memory', 0x3BDA8),
      0x49: ('sandbox', 0x3D334), 0x4A: ('integrity', 0x3FB00)}

# ---- overrides: android_id (string, via _jdispatch) and firstInstallTime (long, via _jfield)
_AID_DEFAULT = "0123456789abcdef"
_FIT_DEFAULT = 1700000000000
_orig_disp = Model2._jdispatch
def _disp(self, m, recv, args, ret_t):
    val, how = _orig_disp(self, m, recv, args, ret_t)
    aid = getattr(self, '_r3_aid', None)
    if aid is not None and val == _AID_DEFAULT:
        return aid, how + ' [r3-aid]'
    return val, how
Model2._jdispatch = _disp

_orig_fld = Model2._jfield
def _fld(self, f, target, rec):
    res = _orig_fld(self, f, target, rec)
    fit = getattr(self, '_r3_fit', None)
    if fit is not None and f.get('name') in ('firstInstallTime', 'lastUpdateTime') and res == _FIT_DEFAULT:
        return fit
    ov = getattr(self, '_r3_strov', None)  # override static string fields by field name
    if ov and f.get('name') in ov and isinstance(res, int):
        return self.jstring(ov[f['name']])
    return res
Model2._jfield = _fld

# override String-returning instance methods (getAbsolutePath for filesDir etc.) by receiver path
_orig_disp2 = Model2._jdispatch
def _disp2(self, m, recv, args, ret_t):
    val, how = _orig_disp2(self, m, recv, args, ret_t)
    ov = getattr(self, '_r3_pathov', None)
    if ov and isinstance(val, str) and val in ov:
        return ov[val], how + ' [r3-path]'
    return val, how
Model2._jdispatch = _disp2


def run(name, props=None, files=None, aid=None, fit=None, strov=None, pathov=None, jni_over=None, max_tr=900000):
    m = Model2.load(SNAP, block_ring=0)
    m.setup2()
    if props:
        m.cfg['property_values'].update(props)
    if files:
        m.cfg['files'].update(files)
    if aid is not None:
        m._r3_aid = aid
    if fit is not None:
        m._r3_fit = fit
    if strov:
        m._r3_strov = strov
    if pathov:
        m._r3_pathov = pathov
    # locate reporter
    b, e = struct.unpack('<QQ', bytes(m.uc.mem_read(0xC29F0, 16)))
    fn = this = None
    p = b
    while p < e:
        obj = u64(bytes(m.uc.mem_read(p, 8)))
        if obj:
            rid = struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0]
            if rid in CB and CB[rid][0] == name:
                fn, this = CB[rid][1], obj
        p += 16
    j0, l0, s0, r0 = len(m.st['jni']), len(m.st['libc']), len(m.st['syscalls']), len(m.st['reports'])
    r = m.call(fn, (this,), phase='rep_' + name, max_transitions=len(m.st['transitions']) + max_tr)
    reps = m.st['reports'][r0:]
    # collected values in order
    coll = []
    for x in m.st['jni'][j0:]:
        if x.get('name') == 'GetStringUTFChars' and x.get('strings', {}).get('value'):
            coll.append(('jni_str', x['strings']['value']))
        elif x.get('name') in ('CallStaticObjectMethodV', 'CallObjectMethodV', 'GetLongField', 'CallLongMethodV') and x.get('returned'):
            coll.append((x['name'], x.get('returned')))
    props_seen = [(x.get('str'), x.get('value')) for x in m.st['libc'][l0:] if x.get('name') == '__system_property_get']
    snpr = [(x.get('format'), x.get('out')) for x in m.st['libc'][l0:] if x.get('name') in ('snprintf', 'vsnprintf', '__vsnprintf_chk', 'vasprintf')]
    files_seen = [(x.get('nr'), x.get('path'), x.get('ret')) for x in m.st['syscalls'][s0:] if x.get('path')]
    rec = reps[-1] if reps else None
    return dict(stop=r, rec=rec, props=props_seen, coll=coll, snpr=snpr, files=files_seen,
                jni=[dict(name=x.get('name'), strings=x.get('strings'), returned=x.get('returned'), ret=x.get('ret')) for x in m.st['jni'][j0:]])


def diff_offsets(a_hex, b_hex):
    a, b = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
    n = max(len(a), len(b))
    a += b'\0' * (n - len(a)); b += b'\0' * (n - len(b))
    ch = [i for i in range(n) if a[i] != b[i]]
    return ch, len(a_hex) // 2, len(b_hex) // 2


if __name__ == '__main__':
    name = sys.argv[1] if len(sys.argv) > 1 else 'hardware'
    base = run(name)
    dup = run(name)
    print('=== %s ===' % name)
    print('stop', base['stop'])
    r = base['rec']
    if r:
        print('type', r['type'], 'seq', r['sub'], 'len', r['len'])
        print('pre_ctor', r['input_hex'])
    print('determinism dup==base:', base['rec'] and dup['rec'] and base['rec']['input_hex'] == dup['rec']['input_hex'])
    print('collected:', base['coll'])
    print('props:', base['props'])
    print('snprintf:', base['snpr'])
    print('files:', base['files'])
