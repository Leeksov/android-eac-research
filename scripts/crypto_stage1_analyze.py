_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
S = json.load(open(_REPO + '/scripts/reporters2_stage1_samples.json'))
print("num sample sets:", len(S))
for s in S:
    print("  path=%r  seqlen=%d" % (s['path'], len(s['seq'])))

# Use first sample set
runs = []
for s in S:
    seq = [t for t in s['seq'] if t[0] is not None]
    runs.append((s['path'], seq))

def lane_test(runs):
    # find mapping k = (state >> shift)&0xff for shift in {0,8,16,24} chosen by pos%4,
    # using state_before (same row) or next row's state.
    for use in ('before', 'after'):
        for shiftmode in ('posmod4', 'posmod4_rev'):
            ok = 0; tot = 0
            for path, seq in runs:
                for i in range(len(seq) - 1):
                    pos, st, p, c = seq[i]
                    k = p ^ c
                    stt = st if use == 'before' else seq[i+1][1]
                    lane = pos % 4 if shiftmode == 'posmod4' else (3 - pos % 4)
                    byte = (stt >> (8 * lane)) & 0xff
                    tot += 1
                    if byte == k: ok += 1
            print("use=%s shift=%s : %d/%d" % (use, shiftmode, ok, tot))

print("\n== keystream lane mapping tests ==")
lane_test(runs)

# brute: for a handful of rows, which (state, lane) yields k?
print("\n== per-row lane search (first run, first 8 non-null) ==")
path, seq = runs[0]
for i in range(8):
    pos, st, p, c = seq[i]
    k = p ^ c
    hits_before = [l for l in range(4) if (st >> (8*l)) & 0xff == k]
    nb = seq[i+1][1] if i+1 < len(seq) else None
    hits_after = [l for l in range(4) if nb is not None and (nb >> (8*l)) & 0xff == k]
    print("pos=%3d pos%%4=%d state=%08x p=%3d c=%3d k=%3d  before_lanes=%s after_lanes=%s"
          % (pos, pos%4, st, p, c, k, hits_before, hits_after))
