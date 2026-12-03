"""vm stream: prototype lifter for protected libeac functions.

Model (see outputs/libeac-vm-architecture.md): a protected function is a set of *virtual blocks*
(handler start, input state word).  A handler ends in BR to a target whose *kind* fixes how the state word
written to ctx+0x310 is interpreted:
  pad->handler            next virtual block = (handler', state)
  call_state_target gw    native BL: callee = state, then post-call resave -> static return thunk
  call_x8 gw              native BLR X8 (X8 = ctx+0x2d0), then return thunk     (state ignored)
  syscall_x8 gw           SVC #0 (X8 = nr), then return thunk                    (state ignored)
  return_to_native_caller RET with X0 = ctx+0x1d8                                (state ignored)
  tailjump_state_target   BR X16 = state (tail call)
  stack_adjust 0xC833C    SP += (int64)state; continue at ctx+0x318 (0xCAA70: 0x320/0x328)
  intrinsic gateways      MRS TPIDR_EL0 / CNTVCT_EL0, LDAR/STLR ...; continue at state
Edges carry evidence labels: static (ELF gateway templates), z3 (member of a published derived exit set),
synthetic (observed in the unicorn replay).  Handler bodies are NOT lifted (obfuscated native code)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import defaultdict, Counter, OrderedDict
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
H = V.H
W = _REPO + '/scripts/'
GK = {int(r['site'], 16): r for r in json.load(open(W + 'vm_gateway_kinds.json'))['sites']}
FM = json.load(open(W + 'vm_function_map.json'))
ENT = {int(e['stubs'][0]['stub'], 16): e for e in json.load(open(W + 'vm_entries_raw.json'))}
NAME = {s: (e['stubs'][0]['export'] or f'sub_{s:x}') for s, e in ENT.items()}
JNI_ENV = {4: 'GetVersion', 6: 'FindClass', 17: 'ExceptionClear', 21: 'NewGlobalRef', 22: 'DeleteGlobalRef', 23: 'DeleteLocalRef',
           31: 'GetObjectClass', 33: 'GetMethodID', 34: 'CallObjectMethod', 35: 'CallObjectMethodV', 113: 'GetStaticMethodID',
           115: 'CallStaticObjectMethodV', 167: 'NewStringUTF', 169: 'GetStringUTFChars', 170: 'ReleaseStringUTFChars', 228: 'ExceptionCheck'}
SYSCALLS = {56: 'openat', 57: 'close', 63: 'read', 93: 'exit', 94: 'exit_group', 113: 'clock_gettime', 172: 'getpid', 178: 'gettid', 278: 'getrandom', 129: 'kill', 131: 'tgkill'}

def derived_sets():
    g = json.load(open(V.PUB + 'libeac-state-transition-graph.json'))
    pairs = defaultdict(set); targets = defaultdict(set)
    for n in g['nodes']:
        k = (H(n['handler']), H(n['input_state']))
        for e in n['derived_exits']:
            if e.get('next_state'): pairs[k].add((H(e['next_state']), H(e['target'])))
            else: targets[k].add(H(e['target']))
    return pairs, targets

def site_of(t):
    for c in (t, t - 4, t - 8):
        if c in GK and GK[c]['core'] != 'save_context': return c
    return None

def callee_name(a):
    plt = V.plt_names()
    if a in plt: return plt[a]
    if a in NAME: return NAME[a] + '  /*protected*/'
    f = V.fde_containing(a)
    if f and f[0] == a: return f'native_{a:x}'
    if 0x7300000 <= a < 0x7300100: return 'JavaVM->GetEnv  /*synthetic stub*/'
    if 0x7300100 <= a < 0x7300500: return f'JNIEnv->{JNI_ENV.get((a - 0x7300100) // 4, "fn%d" % ((a - 0x7300100) // 4))}  /*synthetic stub*/'
    return f'code_{a:x}'

def hop_text(ev):
    k = ev['kind']
    if k == 'call_state_target':
        return f"x0 = {callee_name(H(ev['callee']))}({', '.join(ev['x0_3'])});", f"native call via gw {ev['site']} (callee = state word)"
    if k == 'call_x8':
        return f"x0 = (*x8={callee_name(H(ev['x8']))})({', '.join(ev['x0_3'])});", f"indirect call via gw {ev['site']} (target = ctx+0x2d0)"
    if k == 'syscall_x8':
        nr = H(ev['x8']); return f"x0 = svc_{SYSCALLS.get(nr, nr)}({', '.join(ev['x0_3'])});", f"SVC #0 via gw {ev['site']} (nr = ctx+0x2d0)"
    if k == 'tailjump_state_target':
        return f"return {callee_name(H(ev['callee']))}(...);", f"tail jump via gw {ev['site']}"
    if k == 'return_to_native_caller':
        return f"return x0 /*{ev['x0_3'][0]}*/;", f"RET via gw {ev['site']} (x0 = ctx+0x1d8)"
    if k == 'stack_adjust':
        d = ev['delta']; return (f"sp -= {-d:#x};" if d < 0 else f"sp += {d:#x};"), f"stack gw {ev['gateway']} cont {ev['continuation']}"
    if k == 'intrinsic':
        op = ev['op'].split(';')[1].strip() if ';' in ev['op'] else ev['op']
        return f"/* {op} */", f"in-context intrinsic gw {ev['gateway']} cont {ev['continuation']}"
    return None, None

def split_by_function(trace):
    """Assign each transition / event to the protected function on top of a shadow stack."""
    tr, evs = trace['transitions'], trace['events']
    byt = defaultdict(list)
    for e in evs: byt[e['t']].append(e)
    stack = []; items = defaultdict(list); depth_max = 0
    def top(): return stack[-1] if stack else None
    for i in range(len(tr) + 1):
        for e in byt.get(i, []):
            k = e['kind']
            if k == 'entry_save':
                if top() is not None: items[top()].append(('callee_entered', e))
                stack.append(H(e['stub'])); depth_max = max(depth_max, len(stack))
                items[top()].append(('entry', e)); continue
            if k == 'post_call_resave': continue
            items[top()].append(('event', e))
            if k in ('return_to_native_caller', 'tailjump_state_target') and stack: stack.pop()
        if i < len(tr): items[top()].append(('node', i, tr[i]))
    return items, depth_max

def lift(fn_stub, trace, title=None):
    items, _ = split_by_function(trace)
    seq = items.get(fn_stub, [])
    pairs, tsets = derived_sets()
    blocks = OrderedDict(); edges = OrderedDict(); prev = None; pending = []; invocations = 0; prev_exit = None
    def bkey(t): return (H(t['handler']), H(t['input_state']) if t['input_state'] else None)
    for it in seq:
        if it[0] == 'entry':
            invocations += 1; prev = ('ENTRY', None); pending = []; prev_exit = None; continue
        if it[0] in ('event', 'callee_entered'):
            if it[0] == 'event': pending.append(it[1])
            if it[0] == 'event' and it[1]['kind'] in ('return_to_native_caller', 'tailjump_state_target') and prev is not None:
                key = (prev, tuple(json.dumps(hop_sig(e)) for e in pending), ('EXIT', None))
                edges.setdefault(key, dict(count=0, hops=pending[:], via=prev_exit))['count'] += 1
                prev = None; pending = []
            continue
        _, i, t = it; k = bkey(t)
        b = blocks.setdefault(k, dict(handler=hex(k[0]), state=hex(k[1]) if k[1] is not None else None, visits=0, exits=Counter(), first_index=i))
        b['visits'] += 1
        tgt = H(t['target']); ns = H(t['next_state'])
        b['exits'][(hex(ns), hex(tgt))] += 1
        if prev is not None:
            key = (prev, tuple(json.dumps(hop_sig(e)) for e in pending), k)
            ed = edges.setdefault(key, dict(count=0, hops=pending[:], via=prev_exit))
            ed['count'] += 1
        prev = k; pending = []; prev_exit = (t['next_state'], t['target'])
        # evidence for this block's exit
        b.setdefault('exit_evidence', {})
        ev = []
        if (ns, tgt) in pairs.get(k, ()): ev.append('z3_pair_member')
        elif tgt in tsets.get(k, ()): ev.append('z3_target_member')
        b['exit_evidence'][f'{ns:#x}->{tgt:#x}'] = ev or ['synthetic_only']
    if prev is not None and prev != ('ENTRY', None):
        # trace ended inside this function (e.g. callee never returned in the synthetic run)
        key = (prev, tuple(json.dumps(hop_sig(e)) for e in pending), ('OPEN', None))
        edges.setdefault(key, dict(count=0, hops=pending[:], via=prev_exit))['count'] += 1
    # z3 alternatives never observed in this trace
    for k, b in blocks.items():
        alts = []
        for ns, tg in sorted(pairs.get(k, ())):
            if (hex(ns), hex(tg)) not in b['exits']:
                alts.append(dict(next_state=hex(ns), target=hex(tg), target_kind=tkind(tg), semantic_check=semantic_check(ns, tg)))
        for tg in sorted(tsets.get(k, ())):
            if not any(H(x[1]) == tg for x in b['exits']):
                alts.append(dict(next_state=None, target=hex(tg), target_kind=tkind(tg), semantic_check='n/a (target-only set)'))
        b['z3_unobserved_alternatives'] = alts
    return dict(function=title or NAME.get(fn_stub, hex(fn_stub)), stub=hex(fn_stub), invocations=invocations, blocks=blocks, edges=edges)

def hop_sig(e):
    k = e['kind']
    if k == 'call_state_target': return [k, e['site'], e['callee']]
    if k in ('call_x8', 'syscall_x8'): return [k, e['site'], e['x8']]
    if k == 'stack_adjust': return [k, e['gateway'], e['delta']]
    if k == 'intrinsic': return [k, e['gateway']]
    return [k, e.get('site') or e.get('gateway')]

def tkind(t):
    s = site_of(t)
    if s is not None: return GK[s]['kind']
    if t in (0xC833C, 0xCAA70): return 'stack_adjust'
    b = V.b_target(t)
    if b in V.handlers(): return 'pad_to_handler'
    if b is not None and V.PROT[0] <= b < V.PROT[1]: return 'pad_to_bridge'
    return 'intrinsic_or_other'

def semantic_check(ns, tg):
    """gateway semantics constrain what the state word may be at each target kind"""
    k = tkind(tg); sv = ns - (1 << 64) if ns >> 63 else ns
    code = V.TEXT[0] <= ns < V.PLT[1]
    if k in ('call_state_target', 'tailjump_state_target'):
        return 'consistent (state is a code address)' if code else 'IMPLAUSIBLE: callee would be a non-code value'
    if k == 'stack_adjust':
        return 'consistent (small SP delta)' if -0x10000 <= sv <= 0x10000 and ns % 16 == 0 else 'IMPLAUSIBLE: SP delta not small/16-aligned'
    if k == 'pad_to_handler':
        return 'consistent (encoded key)' if not code else 'unusual: code-address key'
    return 'unconstrained (state ignored or continuation)'

def render_c(L):
    """pseudo-C rendering: one label per virtual block; hops between blocks rendered from gateway semantics."""
    blocks, edges = L['blocks'], L['edges']
    lab = {k: f"blk_{k[0]:x}_{(k[1] or 0) >> 40:06x}" for k in blocks}
    lab[('ENTRY', None)] = 'entry'; lab[('EXIT', None)] = 'exit'; lab[('OPEN', None)] = 'open'
    out = [f"/* {L['function']} (native stub {L['stub']}) -- lifted control skeleton of the protected chain.",
           f"   invocations in trace: {L['invocations']}; virtual blocks: {len(blocks)}; distinct edges: {len(edges)}.",
           "   Block bodies are obfuscated native ARM64 over the X20 register context and are NOT lifted here.",
           "   Evidence per exit: [z3] member of published derived set, [syn] observed in synthetic unicorn replay only,",
           "   [static] gateway template decoded from ELF.  Argument values are synthetic-run values, not semantics. */",
           f"long {L['function']}(...) {{"]
    succ = defaultdict(list)
    for (src, hops, dst), e in edges.items(): succ[src].append((dst, e))
    order = [('ENTRY', None)] + list(blocks)
    for k in order:
        if k == ('ENTRY', None):
            out.append('entry:')
        else:
            b = blocks[k]
            out.append(f"{lab[k]}:   /* handler {b['handler']}, state {b['state']}, visits {b['visits']} */")
            for ex, n in b['exits'].most_common():
                ns, tg = ex; evd = ','.join(b['exit_evidence'][f'{ns}->{tg}'])
                out.append(f"    /* exit: state' = {ns}, BR {tg} ({tkind(H(tg))}) x{n}  [{evd}] */")
            for a in b['z3_unobserved_alternatives']:
                out.append(f"    /* z3-only alternative (unobserved): state' = {a['next_state']}, BR {a['target']} ({a['target_kind']}) -- {a['semantic_check']} */")
        ss = succ.get(k, [])
        if not ss and k != ('ENTRY', None) and False:
            out.append('    /* successor not observed in trace (run ended / unmodelled) */')
        multi = len(ss) > 1
        for dst, e in sorted(ss, key=lambda x: -x[1]['count']):
            ind = '    '
            via = e.get('via'); vtxt = f"exit state'={via[0]} BR {via[1]} ({tkind(H(via[1]))})" if via else 'entry'
            if multi: out.append(f"    if (/* selector unresolved -- {vtxt}, observed x{e['count']} */) {{"); ind = '        '
            if via and tkind(H(via[1])) == 'pad_to_bridge':
                out.append(f"{ind}/* via bridge handler {V.b_target(H(via[1])):#x} (outside 451-inventory, its own transitions not instrumented) */")
            for ev in e['hops']:
                c, note = hop_text(ev)
                if c: out.append(f"{ind}{c:<60} /* [static][syn] {note} */")
            if dst == ('EXIT', None):
                pass
            elif dst == ('OPEN', None):
                out.append(f"{ind}/* trace ends here: callee did not return before the synthetic run stopped */")
            else:
                out.append(f"{ind}goto {lab[dst]};" + ('' if multi else f"   /* x{e['count']} */"))
            if multi: out.append('    }')
    out.append('exit: ;')
    out.append('}')
    return '\n'.join(out)

def to_json(L):
    def kk(k): return f'{k[0]}' if isinstance(k[0], str) else f'{k[0]:#x}/{(k[1] or 0):#x}'
    return dict(function=L['function'], stub=L['stub'], invocations=L['invocations'],
                blocks=[dict(id=kk(k), handler=b['handler'], state=b['state'], visits=b['visits'], first_trace_index=b['first_index'],
                             exits=[dict(next_state=a, target=t, target_kind=tkind(H(t)), count=n, evidence=b['exit_evidence'][f'{a}->{t}']) for (a, t), n in b['exits'].items()],
                             z3_unobserved_alternatives=b['z3_unobserved_alternatives']) for k, b in L['blocks'].items()],
                edges=[dict(src=kk(s), dst=kk(d), count=e['count'], via_exit=e.get('via'), hops=[dict(kind=h['kind'], **{x: h[x] for x in h if x not in ('t', 'kind')}) for h in e['hops']])
                       for (s, hs, d), e in L['edges'].items()])

if __name__ == '__main__':
    trace = json.load(open(sys.argv[1] if len(sys.argv) > 1 else W + 'vm_jni_replay_trace.json'))
    stub = H(sys.argv[2]) if len(sys.argv) > 2 else 0x355B0
    L = lift(stub, trace)
    print(render_c(L)[:6000])
