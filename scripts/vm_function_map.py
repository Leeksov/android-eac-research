"""vm stream: map protected handlers to the original native function (entry stub) they were carved from.

Same-function link sources, each labelled:
  static   : entry stub -> save site -> entry thunk -> handler ; call-site gateway -> post-call resave -> return thunk -> handler
  z3       : handler exit target (derived conservative set) -> pad->handler / call-site gateway
  synthetic: isolated-sample exit target, consecutive transitions of continuous-context runs, JNI natural trace windows
Callee edges (inter-function) come from next_state at call_state_target / tailjump gateways."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import defaultdict, Counter
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_eval_thunks import eval_thunk
H = V.H
W = _REPO + '/scripts/'
GK = {int(r['site'], 16): r for r in json.load(open(W + 'vm_gateway_kinds.json'))['sites']}
ENT = json.load(open(W + 'vm_entries_raw.json'))
UT = {int(r['start'], 16): r for r in json.load(open(W + 'vm_unrecognised_thunks.json'))}  # machine-replayed non-literal thunks

class UF:
    def __init__(s): s.p = {}
    def f(s, x):
        s.p.setdefault(x, x)
        while s.p[x] != x: s.p[x] = s.p[s.p[x]]; x = s.p[x]
        return x
    def u(s, a, b): s.p[s.f(a)] = s.f(b)

def site_of_target(t):
    """normalise a handler BR target onto a gateway site (ADR X17 address)"""
    for cand in (t, t - 4, t - 8):
        if cand in GK and GK[cand]['core'] != 'save_context': return cand
    return None

def dest_handler(x, depth=0):
    """follow thunk / pad chains from a code address to a handler start (static)"""
    th, hs = V.thunks(), V.handlers()
    if x is None or depth > 6: return None
    if x in hs: return x
    if x in th: return th[x]['handler']
    b = V.b_target(x)
    if b is not None and b in th: return th[b]['handler']
    if x not in UT and b is None and (V.TEXT[0] <= x < V.TEXT[1] or V.PROT[0] <= x < V.PROT[1]):
        res, w = eval_thunk(x)  # machine replay of short non-literal thunk / pad
        st = res.get('stop')
        UT[x] = dict(start=hex(x), stop=st[0] if st else None, br_target=hex(st[2]) if st and len(st) > 2 and st[2] is not None else None,
                     ctx_writes={hex(k): hex(v[1]) for k, v in w.items()}, error=res.get('error'), on_demand=True)
    if x in UT and UT[x]['br_target']:
        t = int(UT[x]['br_target'], 16)
        s = site_of_target(t)
        if s is not None: return ('site', s)
        cw = UT[x]['ctx_writes']
        if t == 0xC833C and '0x318' in cw: return dest_handler(int(cw['0x318'], 16), depth + 1)
        if t == 0xCAA70 and '0x328' in cw: return dest_handler(int(cw['0x328'], 16), depth + 1)
        if t in (0xC833C, 0xCAA70): return None
        return dest_handler(t, depth + 1)
    if b is not None and (V.PROT[0] <= b < V.PROT[1]) and b not in GK and b not in (V.SAVE, V.RESTORE, V.RESTORE_CALL): return ('B', b) if b not in hs else b
    return None

def resolve(d, ret_handler):
    if d is None: return None
    if isinstance(d, tuple):
        if d[0] == 'B': return d[1]
        if d[0] == 'site':
            r = ret_handler.get(d[1])
            return r if not isinstance(r, tuple) else None
    return d

def main():
    uf = UF(); links = Counter(); edges = []  # (a,b,src)
    def link(a, b, src):
        if a is None or b is None: return
        uf.u(('h', a), ('h', b)); links[src] += 1
    # return continuations of every call-ish gateway site (static + replayed non-literal thunks)
    raw_ret = {}
    for site, g in GK.items():
        if 'return_continuation' in g and g['return_continuation']:
            raw_ret[site] = H(g['return_continuation'])
    ret_handler = {}
    for _ in range(4):  # resolve chains (return thunk that immediately calls again)
        for site, x in raw_ret.items():
            r = resolve(dest_handler(x), ret_handler)
            if r is not None: ret_handler[site] = r
    for site, x in raw_ret.items():
        ret_handler.setdefault(site, ('t', x))
    entry_of = {}
    for e in ENT:
        st = e['stubs'][0]; name = st['export'] or f"sub_{int(st['stub'],16):x}"
        thunk = H(e['entry_thunk']); d = dest_handler(thunk); h = resolve(d, ret_handler)
        node = ('e', H(st['stub']))
        uf.f(node)
        how = 'literal_thunk' if thunk in V.thunks() else 'replayed_nonliteral_thunk'
        if h: uf.u(node, ('h', h)); links['static_entry_' + how] += 1
        else: uf.u(node, ('t', thunk)); links['entry_unresolved'] += 1
        entry_of[H(st['stub'])] = dict(name=name, save_site=e['save_site'], entry_thunk=e['entry_thunk'], entry_thunk_kind=how,
                                       entry_first_hop=(f'{d[0]}:{d[1]:#x}' if isinstance(d, tuple) else (hex(d) if d else None)),
                                       entry_handler=hex(h) if h else None, entry_state=e['entry_state'])
    # tuples
    tuples = json.load(open(W + 'vm_state_classes.json'))['tuples']
    sp = json.load(open(V.FIN + 'libeac-stateful-synthetic-paths.json'))
    for ent in sp['entries']:
        for run in ent['runs']:
            tr = run['transitions']
            for a, b in zip(tr, tr[1:]):
                link(H(a['handler']), H(b['handler']), 'synthetic_consecutive')
                tuples.append(dict(src='synthetic_stateful', handler=a['handler'], input_state=a['input_state'], next_state=a['next_state'], target=a['target']))
            if tr: tuples.append(dict(src='synthetic_stateful', handler=tr[-1]['handler'], input_state=tr[-1]['input_state'], next_state=tr[-1]['next_state'], target=tr[-1]['target']))
    nat = json.load(open(V.FIN + 'libeac-jni-natural-1dea88-exit-synthetic-traces.json'))
    for r in nat['runs']:
        for key in ('transitions_after_exit', 'transitions_after_second_exit'):
            tr = r[key]
            # consecutive natural transitions are on one real call stack; only link when context pointer unchanged and target is not a call/return gateway
            for a, b in zip(tr, tr[1:]):
                s = site_of_target(H(a['target']))
                if s is None and H(a['target']) != 0xC833C:
                    link(H(a['handler']), H(b['handler']), 'synthetic_jni_consecutive')
    callee = defaultdict(Counter); site_users = defaultdict(set); exits = defaultdict(Counter)
    for t in tuples:
        h = H(t['handler']); tg = H(t['target']); ns = H(t['next_state']); src = 'z3' if t['src'].startswith('z3') else 'synthetic'
        uf.f(('h', h))
        s = site_of_target(tg)
        if s is not None:
            k = GK[s]['kind']; site_users[s].add(h); exits[h][k] += 1
            if s in ret_handler:
                r = ret_handler[s]
                if isinstance(r, tuple): uf.u(('h', h), r); links[src + '_callsite_to_unrecognised_return_thunk'] += 1
                else: link(h, r, src + '_callsite_return')
            if k in ('call_state_target', 'tailjump_state_target'):
                callee[h][(ns, k, src)] += 1
            continue
        d = dest_handler(tg)
        if isinstance(d, tuple) and d[0] == 'site': d = resolve(d, ret_handler)
        if isinstance(d, tuple): link(h, d[1], src + '_pad_to_bridge'); exits[h]['pad_to_bridge'] += 1
        elif d: link(h, d, src + '_pad'); exits[h]['pad_to_handler'] += 1
        elif tg in (0xC833C, 0xCAA70): exits[h]['stack_adjust'] += 1
        else:
            # intrinsic gateway: continuation is the state value (code address)
            dn = dest_handler(ns)
            if isinstance(dn, tuple) and dn[0] == 'site': dn = resolve(dn, ret_handler)
            if dn and not isinstance(dn, tuple): link(h, dn, src + '_intrinsic_continuation')
            elif isinstance(dn, tuple): link(h, dn[1], src + '_intrinsic_continuation')
            exits[h]['intrinsic_or_other'] += 1
    # components
    comp = defaultdict(lambda: dict(entries=[], handlers=set(), thunks=set()))
    for node in list(uf.p):
        r = uf.f(node); c = comp[r]
        if node[0] == 'e': c['entries'].append(node[1])
        elif node[0] == 'h': c['handlers'].add(node[1])
        elif node[0] == 't': c['thunks'].add(node[1])
    hs = V.handlers()
    funcs = []; orphans = []; merged = []
    for r, c in comp.items():
        inv = sorted(h for h in c['handlers'] if h in hs); extra = sorted(h for h in c['handlers'] if h not in hs)
        rec = dict(entries=[dict(stub=hex(s), **entry_of[s]) for s in sorted(c['entries'])],
                   inventory_handlers=[hex(h) for h in inv], other_handlers=[hex(h) for h in extra])
        if len(c['entries']) == 1: funcs.append(rec)
        elif len(c['entries']) > 1: merged.append(rec)
        elif inv or extra: orphans.append(rec)
    # callees per function
    plt = V.plt_names(); stub_name = {s: entry_of[s]['name'] for s in entry_of}
    def callee_name(a):
        if a in plt: return plt[a]
        if a in stub_name: return 'protected:' + stub_name[a]
        f = V.fde_containing(a)
        if f and f[0] == a: return f'native_fn_{a:x}'
        if f: return f'native_mid_{a:x}(fde {f[0]:x})'
        return f'unknown_{a:x}'
    for rec in funcs + merged + orphans:
        cs = Counter()
        for h in rec['inventory_handlers'] + rec['other_handlers']:
            for (ns, k, src), n in callee[H(h)].items():
                cs[(callee_name(ns), k, src)] += n
        rec['callees'] = [dict(callee=a, via=k, evidence=s) for (a, k, s) in sorted(cs)]
    covered = set(h for f in funcs for h in f['inventory_handlers'])
    cov_m = set(h for f in merged for h in f['inventory_handlers'])
    summary = dict(entry_functions=len(ENT), functions_with_linked_handlers=sum(1 for f in funcs if f['inventory_handlers']),
                   inventory_handlers_total=len(hs), inventory_handlers_assigned_to_single_entry=len(covered),
                   inventory_handlers_in_multi_entry_components=len(cov_m),
                   inventory_handlers_orphan=len(hs) - len(covered) - len(cov_m),
                   orphan_components=len(orphans), multi_entry_components=len(merged), link_counts=dict(links))
    return dict(sample_sha256='a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
                method=__doc__, summary=summary, functions=sorted(funcs, key=lambda f: f['entries'][0]['stub']),
                multi_entry_components=merged, orphan_components=orphans,
                handler_exit_kinds={hex(h): dict(c) for h, c in sorted(exits.items())})

if __name__ == '__main__':
    res = main()
    print(json.dumps(res['summary'], indent=1))
    for m in res['multi_entry_components']: print('MERGED', [e['name'] for e in m['entries']], len(m['inventory_handlers']))
    for f in res['functions']: print(f['entries'][0]['name'], len(f['inventory_handlers']), len(f['other_handlers']), len(f['callees']))
    json.dump(res, open(W + 'vm_function_map.json', 'w'), indent=1)
