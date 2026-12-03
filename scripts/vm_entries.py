"""vm stream: find unprotected native entry stubs (B -> save site -> B thunk) and how they are referenced (static)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct, sys
from collections import defaultdict, Counter
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import read, insn_at, SEGS, DATA, off
GK = json.load(open(_REPO + '/scripts/vm_gateway_kinds.json'))['sites']
entry_saves = {int(r['site'], 16): r for r in GK if r['core'] == 'save_context' and not r['is_post_call_resave']}

def scan_branches():
    """all B/BL words in executable segments -> (src, dst, is_bl)"""
    out = []
    for v, o, fs, ms, fl in SEGS:
        if not fl & 1: continue
        for i in range(0, fs - 3, 4):
            w = struct.unpack_from('<I', DATA, o + i)[0]
            top = w >> 26
            if top in (0b000101, 0b100101):
                imm = w & ((1 << 26) - 1)
                if imm & (1 << 25): imm -= 1 << 26
                out.append((v + i, v + i + imm * 4, top == 0b100101))
    return out

def main():
    br = scan_branches()
    to = defaultdict(list)
    for s, d, bl in br: to[d].append((s, bl))
    relocs = defaultdict(list)
    for o, a in V.relative_relocs(): relocs[a].append(o)
    dyn = {0x355B0: 'JNI_OnLoad', 0x35DE0: 'EOS_AntiCheatClient_GetInterface'}
    init = {}
    e = V.elf()
    for nm in ('.init_array', '.fini_array'):
        s = e.get_section_by_name(nm)
        for k in range(0, s['sh_size'], 8):
            slot = s['sh_addr'] + k
            for o, a in V.relative_relocs():
                if o == slot: init[a] = nm
    entries = []
    for site, r in sorted(entry_saves.items()):
        stubs = [s for s, bl in to.get(site, []) if not bl]
        # each stub: who references the stub
        st = []
        for s in stubs:
            refs = dict(bl_callers=[hex(x) for x, bl in to.get(s, []) if bl],
                        b_jumps=[hex(x) for x, bl in to.get(s, []) if not bl],
                        data_ptrs=[hex(x) for x in relocs.get(s, [])],
                        export=dyn.get(s), init_fini=init.get(s), fde=V.fde_containing(s) is not None)
            st.append(dict(stub=hex(s), **refs))
        direct_refs = dict(data_ptrs=[hex(x) for x in relocs.get(site, [])], bl_callers=[hex(x) for x, bl in to.get(site, []) if bl])
        entries.append(dict(save_site=hex(site), entry_thunk=r.get('continue_to'), entry_thunk_kind=r.get('continue_kind'),
                            entry_state=r.get('continue_state'), entry_handler=r.get('continue_handler'),
                            stubs=st, site_direct_refs=direct_refs))
    return entries

if __name__ == '__main__':
    ents = main()
    c = Counter(len(e['stubs']) for e in ents); print('stubs per entry save', c)
    for e in ents:
        print(e['save_site'], e['entry_thunk'], e['entry_handler'], [(s['stub'], s['export'], len(s['bl_callers']), len(s['b_jumps']), len(s['data_ptrs']), s['init_fini']) for s in e['stubs']], e['site_direct_refs'])
    json.dump(ents, open(_REPO + '/scripts/vm_entries_raw.json', 'w'), indent=1)
