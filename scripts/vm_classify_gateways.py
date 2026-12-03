"""vm stream: refine all 2,208 ADR X17;B gateway sites into semantic kinds (static)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import Counter, defaultdict
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import insn_at

def txt(va):
    i = insn_at(va); return f'{i.mnemonic} {i.op_str}'.strip() if i else '<undecoded>'

def classify_dest(x):
    th, hs, gs, plt = V.thunks(), V.handlers(), V.gateway_sites(), V.plt_names()
    if x in th: return 'thunk'
    if x in hs: return 'handler'
    bt = V.b_target(x)
    if bt in hs: return 'pad_to_handler'
    if bt in th: return 'pad_to_thunk'
    if x in gs: return 'gateway_site'
    if x in plt: return 'plt'
    return 'other'

def main():
    gs = V.gateway_sites(); th = V.thunks()
    out = []; kinds = Counter()
    for site, g in sorted(gs.items()):
        c = g['cont']; r = dict(site=hex(site), core=g['core'])
        if g['core'] == 'save_context':
            x = V.b_target(c)
            r['kind'] = 'save_then_branch'; r['continue_to'] = hex(x) if x else None
            r['continue_kind'] = classify_dest(x) if x else 'none'
            if x in th: r['continue_state'] = hex(th[x]['state']); r['continue_handler'] = hex(th[x]['handler'] or 0)
        else:
            seq = [txt(c), txt(c + 4), txt(c + 8)]
            assert seq[0] == 'ldur x17, [sp, #0x78]' and seq[1] == 'add sp, sp, #0x340', (hex(site), seq)
            t = seq[2]
            kind = {('restore_for_call', 'blr x16'): 'call_state_target',      # X16 = ctx+0x310
                    ('restore_for_call', 'br x16'): 'tailjump_state_target',
                    ('restore_context', 'blr x8'): 'call_x8',                  # X8 = ctx+0x2d0
                    ('restore_context', 'svc #0'): 'syscall_x8',               # X8 = ctx+0x2d0 (syscall nr)
                    ('restore_context', 'ret'): 'return_to_native_caller'}.get((g['core'], t), 'unknown:' + t)
            r['kind'] = kind
            nx = c + 12
            if kind in ('call_state_target', 'call_x8', 'syscall_x8'):
                a = V.adr_x17(nx); b = V.b_target(nx + 4)
                if a == nx + 8 and b == V.SAVE:
                    x = V.b_target(nx + 8)
                    r['resave_site'] = hex(nx); r['return_continuation'] = hex(x) if x else None
                    r['return_continuation_kind'] = classify_dest(x) if x else 'none'
                    if x in th: r['return_state'] = hex(th[x]['state']); r['return_handler'] = hex(th[x]['handler'] or 0)
                else:
                    r['after'] = [txt(nx), txt(nx + 4), txt(nx + 8)]
        kinds[r['kind']] += 1; out.append(r)
    # who enters the save sites that are not post-call resaves
    resaves = {int(r['resave_site'], 16) for r in out if 'resave_site' in r}
    for r in out:
        if r['core'] == 'save_context': r['is_post_call_resave'] = int(r['site'], 16) in resaves
    summ = dict(by_kind=dict(kinds),
                save_split=Counter('post_call_resave' if r['is_post_call_resave'] else 'other_save' for r in out if r['core'] == 'save_context'),
                save_continue_kind=Counter(r['continue_kind'] for r in out if r['core'] == 'save_context'),
                return_cont_kind=Counter(r.get('return_continuation_kind', 'n/a') for r in out if r['kind'] in ('call_state_target', 'call_x8', 'syscall_x8')))
    return out, summ

if __name__ == '__main__':
    out, summ = main()
    print(json.dumps(summ, indent=1, default=dict))
    json.dump(dict(sample_sha256='a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191', evidence='static (ELF bytes, capstone)', summary=summ, sites=out),
              open(_REPO + '/scripts/vm_gateway_kinds.json', 'w'), indent=1, default=dict)
