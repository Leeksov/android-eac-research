"""Characterize hardware record framing: vary one field's length, observe total
record length and the shift of a downstream anchor field (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
from reporters3_fields import run, diff_offsets

def first_change(bh, oh):
    ch, _, _ = diff_offsets(bh, oh)
    ch = [c for c in ch if c not in (28, 29, 30, 31)]  # drop content digest
    return ch[0] if ch else None

base = run('hardware')
bh = base['rec']['input_hex']
print('baseline len', base['rec']['len'])

print('\n-- android_id length sweep (value all "a"*L) --')
for L in (0, 1, 4, 8, 16, 24, 32):
    v = run('hardware', aid='a' * L)
    fc_sp = None
    # anchor: security_patch start, found by perturbing it in THIS variant
    vp = run('hardware', aid='a' * L, props={'ro.build.version.security_patch': 'ZZZZZZZZZZ'})
    ch, _, _ = diff_offsets(v['rec']['input_hex'], vp['rec']['input_hex'])
    ch = [c for c in ch if c not in (28, 29, 30, 31)]
    print('  aid_len=%2d  rec_len=%d  security_patch_start=%s' % (L, v['rec']['len'], ch[0] if ch else None))

print('\n-- ro.product.model length sweep --')
for L in (0, 1, 5, 10, 20):
    v = run('hardware', props={'ro.product.model': 'm' * L})
    print('  model_len=%2d rec_len=%d' % (L, v['rec']['len']))
