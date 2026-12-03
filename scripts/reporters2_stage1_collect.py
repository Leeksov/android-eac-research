"""Collect (pos, state_pos, p_pos, c_pos, state_pos+1) tuples from the stage-1 path loop over random
synthetic maps paths (synthetic oracle data for cipher identification)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, random, sys
from reporters2_stage1_state import states
rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
N = int(sys.argv[1]) if len(sys.argv) > 1 else 20
rows = []
for k in range(N):
    path = b'/data/' + bytes(rnd.choice(b'abcdefghijklmnopqrstuvwxyz0123456789_') for _ in range(rnd.randint(8, 20))) + b'.so'
    it, ct = states(path)
    seq = [(x.get('pos'), x.get('s', 0) & 0xffffffff, x['p'], x['c']) for x in it]
    rows.append(dict(path=path.decode(), seq=seq, ct=ct.hex() if ct else None))
json.dump(rows, open(_REPO + '/scripts/reporters2_stage1_samples.json', 'w'))
print(len(rows))
