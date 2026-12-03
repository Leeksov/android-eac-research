"""Capture the clean hardware flat body (pre-encryption) and TLV-decode it (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
import reporters3_stage as S
from reporters3_fields import ROOT

snaps = S.run('hardware', ['2024-01-01'], win=(320, 96))
reg = None
for s in snaps:
    r = bytes(s['reg'])
    if b'0123456789abcdef' in r and b'2024-01-01' in r:
        reg = r; break
i = reg.find(b'0123456789abcdef')
# the length prefix of android_id sits at i-1
start = i - 1
body = reg[start:]
# TLV decode: [len][value] repeated; stop at long run of zeros
fields = []
p = 0
zeros = 0
while p < len(body):
    ln = body[p]
    if ln == 0:
        fields.append(dict(off=p, len=0, value='', kind='empty_slot'))
        p += 1
        zeros += 1
        if zeros > 6:
            break
        continue
    zeros = 0
    val = body[p + 1:p + 1 + ln]
    if not all(32 <= c < 127 for c in val):
        break
    fields.append(dict(off=p, len=ln, value=val.decode('latin-1')))
    p += 1 + ln

out = dict(evidence='synthetic', body_start_in_snapshot=hex(start),
           body_hex=body[:p + 2].hex(), fields=fields)
(ROOT / 'scripts/reporters3_hw_body.json').write_text(json.dumps(out, indent=1))
for f in fields:
    print('tlv_off=%3d len=%2d  %r' % (f['off'], f['len'], f['value']))
print('body hex:', out['body_hex'])
print('saved work/reporters3_hw_body.json')
