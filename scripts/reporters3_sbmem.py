"""Sandbox + Memory reporter field localization via single-source perturbation."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from reporters3_fields import run, diff_offsets, ROOT

def groups(offs, drop=(28, 29, 30, 31)):
    offs = [o for o in offs if o not in drop]
    if not offs: return []
    out = [[offs[0], offs[0]]]
    for o in offs[1:]:
        if o == out[-1][1] + 1: out[-1][1] = o
        else: out.append([o, o])
    return ['%d-%d' % (a, b) if a != b else '%d' % a for a, b in out]

def show(name, base, variants):
    bh = base['rec']['input_hex']
    print('=== %s  type=%s seq=%s len=%d ===' % (name, base['rec']['type'], base['rec']['sub'], base['rec']['len']))
    print('collected:', base['coll'], base['files'])
    out = {}
    for lbl, v in variants:
        if not v['rec']:
            print('  %-20s NO RECORD' % lbl); out[lbl] = 'no_record'; continue
        ch, _, lb = diff_offsets(bh, v['rec']['input_hex'])
        g = groups(ch)
        print('  %-20s len=%d first=%s %s' % (lbl, lb, ch[0] if ch else None, g))
        out[lbl] = dict(len=lb, changed=g, first=ch[0] if ch else None)
    return out

PKG = 'com.epicgames.fortnite'
APK = '/data/app/~~synthetic==/com.epicgames.fortnite-synthetic=='

if __name__ == '__main__':
    which = sys.argv[1] if len(sys.argv) > 1 else 'both'
    res = {}
    if which in ('sandbox', 'both'):
        base = run('sandbox')
        variants = [
            ('filesDir', run('sandbox', pathov={f'/data/user/0/{PKG}/files': '/data/user/0/ZZZ/files'})),
            ('dataDir', run('sandbox', strov={'dataDir': '/data/user/0/ZZZZZZZZZZZZZZZZZZZZZZ'})),
            ('sourceDir', run('sandbox', strov={'sourceDir': f'{APK}/ZZZZ.apk'})),
            ('nativeLibDir', run('sandbox', strov={'nativeLibraryDir': f'{APK}/lib/ZZZZZ'})),
        ]
        res['sandbox'] = show('sandbox', base, variants)
        res['sandbox_baseline_hex'] = base['rec']['input_hex']
    if which in ('memory', 'both'):
        L1 = b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'
        base = run('memory', files={'/proc/self/maps': L1})
        variants = [
            ('path_char', run('memory', files={'/proc/self/maps': L1.replace(b'sample', b'Zample')})),
            ('path_len+1', run('memory', files={'/proc/self/maps': L1.replace(b'sample.so', b'sampleXX.so')})),
            ('perms_rwxp', run('memory', files={'/proc/self/maps': L1.replace(b'r-xp', b'rwxp')})),
            ('two_lines', run('memory', files={'/proc/self/maps': L1 + b'7000000000-7000001000 r-xp 0 fd:01 9 /system/lib64/libfoo.so\n'})),
            ('region_only', run('memory', files={'/proc/self/maps': L1.replace(b'5f0001000', b'5f0002000')})),
        ]
        res['memory'] = show('memory', base, variants)
        res['memory_baseline_hex'] = base['rec']['input_hex']
    (ROOT / 'scripts/reporters3_sbmem.json').write_text(json.dumps(res, indent=1, default=str))
    print('saved work/reporters3_sbmem.json')
