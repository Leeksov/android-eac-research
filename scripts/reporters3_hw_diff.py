"""Hardware reporter field localization by single-source perturbation (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
from reporters3_fields import run, diff_offsets, ROOT

SL = {  # same-length perturbations where possible
  'ro.build.date': 'Tue Feb 2 11:11:11 UTC 2025',
  'ro.product.manufacturer': 'XXXXXXXXXXX',
  'ro.product.model': 'ZZZZZ',
  'ro.product.board': 'YYYYYYYY',
  'ro.soc.model': 'QQQQQQ',
  'ro.build.id': 'IIIIIIIIIIIIII',
  'ro.build.fingerprint': 'F' * len('SyntheticCo/syn/syndevice:14/SYN.240101.001/1:user/release-keys'),
  'ro.product.device': 'DDDDDDDDD',
  'ro.build.version.release': '99',
  'ro.build.version.sdk': '88',
  'ro.bootloader': 'BBBBBBBBBBB',
  'ro.build.version.security_patch': '2099-09-09',
}

def groups(offs):
    if not offs: return []
    out = [[offs[0], offs[0]]]
    for o in offs[1:]:
        if o == out[-1][1] + 1: out[-1][1] = o
        else: out.append([o, o])
    return ['%d-%d' % (a, b) if a != b else '%d' % a for a, b in out]

base = run('hardware')
bh = base['rec']['input_hex']
print('baseline len', base['rec']['len'])
results = {}
# android_id
v = run('hardware', aid='fedcba9876543210')
ch, la, lb = diff_offsets(bh, v['rec']['input_hex'])
results['android_id'] = dict(len=lb, changed=groups(ch), n=len(ch))
print('android_id  len=%d nchg=%d %s' % (lb, len(ch), groups(ch)))
# firstInstallTime
v = run('hardware', fit=1800000000000)
ch, la, lb = diff_offsets(bh, v['rec']['input_hex'])
results['firstInstallTime'] = dict(len=lb, changed=groups(ch), n=len(ch), snpr=v['snpr'])
print('firstInstall len=%d nchg=%d %s snpr=%s' % (lb, len(ch), groups(ch), v['snpr']))
# properties
for k, nv in SL.items():
    v = run('hardware', props={k: nv})
    ch, la, lb = diff_offsets(bh, v['rec']['input_hex'])
    results[k] = dict(len=lb, changed=groups(ch), n=len(ch))
    print('%-34s len=%d nchg=%d %s' % (k, lb, len(ch), groups(ch)))

(ROOT / 'scripts/reporters3_hw_diff.json').write_text(json.dumps(dict(baseline_hex=bh, baseline_len=base['rec']['len'],
    collected=base['coll'], props=base['props'], snpr=base['snpr'], results=results), indent=1, default=str))
print('saved work/reporters3_hw_diff.json')
