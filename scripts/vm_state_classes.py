"""vm stream: cross-tabulate handler exit target kinds against next_state value classes.
Inputs: published transition graph (derived=z3 / synthetic), stateful synthetic graph, JNI natural trace windows.
Evidence of each tuple is kept: 'z3_derived' vs 'synthetic'."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import Counter, defaultdict
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import insn_at
H = V.H
GK = {int(r['site'], 16): r for r in json.load(open(_REPO + '/scripts/vm_gateway_kinds.json'))['sites']}

def target_kind(t):
    th, hs = V.thunks(), V.handlers()
    if t in GK: return 'gw:' + GK[t]['kind']
    if t == 0xC833C: return 'stack_adjust_0xc833c'
    bt = V.b_target(t)
    if bt in hs: return 'pad_to_handler'
    if t in hs: return 'handler'
    if t in th: return 'thunk'
    if V.PROT[0] <= t < V.PROT[1]: return 'other_prot_code'
    if V.TEXT[0] <= t < V.TEXT[1]: return 'other_text_code'
    return 'other'

def state_class(s):
    plt = V.plt_names()
    if s in plt: return 'plt:' + plt[s]
    if V.PLT[0] <= s < V.PLT[1]: return 'plt_other'
    if V.TEXT[0] <= s < V.TEXT[1]: return 'text_code_addr'
    if V.PROT[0] <= s < V.PROT[1]: return 'prot_code_addr'
    sv = s - (1 << 64) if s >> 63 else s
    if -0x10000 <= sv <= 0x10000: return 'small_const'
    if s < 0x400000: return 'image_addr_other'
    return 'encoded64'

def collect():
    rows = []
    g = json.load(open(V.PUB + 'libeac-state-transition-graph.json'))
    for n in g['nodes']:
        for e in n['derived_exits']:
            if e.get('next_state') and e.get('target'):
                rows.append(dict(src='z3_derived_pair', handler=n['handler'], input_state=n['input_state'], next_state=e['next_state'], target=e['target']))
        for e in n['synthetic_samples']:
            rows.append(dict(src='synthetic_isolated', handler=n['handler'], input_state=n['input_state'], next_state=e['next_state'], target=e['target']))
    s = json.load(open(V.FIN + 'libeac-stateful-transition-graph.json'))
    for e in s['sequential_edges']:
        f = e['from']; rows.append(dict(src='synthetic_stateful', handler=f['handler'], input_state=f['input_state'], next_state=f['next_state'], target=f['target']))
    for e in s['terminal_edges']:
        rows.append(dict(src='synthetic_stateful', handler=e['handler'], input_state=e['input_state'], next_state=e['next_state'], target=e['target']))
    nat = json.load(open(V.FIN + 'libeac-jni-natural-1dea88-exit-synthetic-traces.json'))
    for r in nat['runs']:
        for key in ('transitions_after_exit', 'transitions_after_second_exit', 'last_transitions'):
            for t in r[key]:
                rows.append(dict(src='synthetic_jni_natural', handler=t['handler'], input_state=t['input_state'], next_state=t['next_state'], target=t['target']))
    return rows

def main():
    rows = collect()
    seen = set(); uniq = []
    for r in rows:
        k = (r['src'].split('_')[0], r['handler'], r['input_state'], r['next_state'], r['target'])
        if k in seen: continue
        seen.add(k); uniq.append(r)
    tab = defaultdict(Counter); ex = {}
    for r in uniq:
        tk = target_kind(H(r['target'])); sc = state_class(H(r['next_state']))
        scg = 'plt' if sc.startswith('plt:') else sc
        r['target_kind'] = tk; r['state_class'] = sc
        tab[tk][scg] += 1; ex.setdefault((tk, scg), r)
    # per-kind ok?  callee validity: for call targets check state is code
    res = dict(sample_sha256='a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
               evidence='mixed; each tuple labelled src (z3_derived_pair = conservative z3 set member; synthetic_* = unicorn replay)',
               tuple_count=len(uniq),
               crosstab={k: dict(v) for k, v in tab.items()},
               crosstab_z3_only={},
               examples={f'{a}|{b}': v for (a, b), v in ex.items()},
               plt_callees=Counter(r['state_class'] for r in uniq if r['state_class'].startswith('plt:')).most_common())
    tz = defaultdict(Counter)
    for r in uniq:
        if r['src'] == 'z3_derived_pair':
            sc = r['state_class']; tz[r['target_kind']]['plt' if sc.startswith('plt:') else sc] += 1
    res['crosstab_z3_only'] = {k: dict(v) for k, v in tz.items()}
    return res, uniq

if __name__ == '__main__':
    res, uniq = main()
    print(json.dumps({k: res[k] for k in ('tuple_count', 'crosstab', 'crosstab_z3_only')}, indent=1))
    json.dump(dict(res, tuples=uniq), open(_REPO + '/scripts/vm_state_classes.json', 'w'), indent=1)
