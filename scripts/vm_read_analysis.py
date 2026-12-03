"""vm stream: classify every image-data read of the synthetic JNI_OnLoad replay by reading PC and target section.
Question tested: is there a bytecode/operand stream (a few fetch PCs walking a data blob, addresses keyed by state)?
Evidence: synthetic machine replay (vm_jni_replay_trace.json)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import Counter, defaultdict
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
W = _REPO + '/scripts/'
spans = sorted((h, int(c['first_terminal'], 16)) for h, c in V.handlers().items())
import bisect
starts = [s for s, e in spans]
def owner(pc):
    i = bisect.bisect_right(starts, pc) - 1
    if i >= 0 and spans[i][0] <= pc <= spans[i][1]: return 'handler', hex(spans[i][0])
    if 0xC8000 <= pc < 0xD9000: return 'gateway_or_pad_region', None
    if V.PROT[0] <= pc < V.PROT[1]: return 'prot_other(bridge/tail)', None
    if V.TEXT[0] <= pc < V.TEXT[1]:
        f = V.fde_containing(pc)
        return ('native_text_fde' if f else 'native_text_nofde(thunk/stub)'), (hex(f[0]) if f else None)
    return 'other', None

def main():
    t = json.load(open(W + 'vm_jni_replay_trace.json'))
    rows = []; agg = Counter(); n_by = Counter(); big = []
    for pc, r in t['image_reads_by_pc'].items():
        o, who = owner(int(pc, 16))
        for s in r['segs']: agg[(o, s)] += 1
        n_by[o] += r['n']
        rows.append(dict(pc=pc, owner=o, owner_fn=who, n=r['n'], distinct=r['distinct'], segs=r['segs'], lo=r['lo'], hi=r['hi']))
        if r['distinct'] >= 32: big.append(rows[-1])
    return dict(evidence=__doc__, reading_pcs=len(rows), reads_by_owner=dict(n_by),
                pcs_by_owner_and_section={f'{a}|{b}': n for (a, b), n in sorted(agg.items())},
                high_variability_pcs=sorted(big, key=lambda r: -r['n'])), rows

if __name__ == '__main__':
    s, rows = main()
    print(json.dumps({k: v for k, v in s.items() if k != 'evidence'}, indent=1)[:5000])
    json.dump(dict(summary=s, rows=rows), open(W + 'vm_read_analysis.json', 'w'), indent=1)
