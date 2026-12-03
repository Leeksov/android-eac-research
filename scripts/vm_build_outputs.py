"""vm stream: assemble outputs/libeac-vm-*.json from work/vm_* intermediates."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import Counter
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
W = _REPO + '/scripts/'; O = _REPO + '/reports/'
SHA = 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191'
import vm_jni_replay as R

def gateway_semantics():
    gk = json.load(open(W + 'vm_gateway_kinds.json')); sc = json.load(open(W + 'vm_state_classes.json'))
    ut = json.load(open(W + 'vm_unrecognised_thunks.json'))
    intr = Counter()
    for a, s in R.INTRINSIC_HEADS.items():
        if s.startswith('ldr x30') and (a - 4) in R.INTRINSIC_HEADS: continue  # overlapping head of a 'ldr x0; ldr x30' gateway
        intr[s] += 1
    core = {
        '0xC816C save_context': 'SUB SP,#0x340; store X0..X30,Q regs,NZCV into permuted slots; ctx+0x310<-X0, ctx+0x318<-X1 (copies), ctx+0x8<-image delta (-0xB62), ctx+0x2C8<-caller SP; X20=SP; BR X17 (=ADR-supplied continuation)',
        '0xC800C restore_context': 'reload all slots (X0 from ctx+0x1D8, X1 from 0x1C0, X8 from 0x2D0, X30 from 0x2E8); does NOT read ctx+0x310; BR X17 -> continuation does LDUR X17,[SP,#0x78]; ADD SP,#0x340; then RET | BLR X8 | SVC #0',
        '0xC83B8 restore_for_call': 'identical reload but X16 <- ctx+0x310 (the state word); continuation: LDUR X17; ADD SP,#0x340; BLR X16 | BR X16',
        '0xC833C stack_adjust': 'delta=(int64)ctx+0x310, cont=ctx+0x318; moves the 0x310-byte register frame by delta (SUB/ADD SP of the original function), X20=SP, BR cont',
        '0xCAA70 stack_adjust_alt': 'same with delta=ctx+0x320, cont=ctx+0x328',
    }
    reg_slots = {'x0': '0x1d8', 'x1': '0x1c0', 'x2': '0x0', 'x3': '0x258', 'x4': '0xa0', 'x5': '0xf0', 'x6': '0x98', 'x7': '0x1f8', 'x8': '0x2d0', 'x9': '0x2c0',
                 'x10': '0x148', 'x11': '0xe0', 'x12': '0x40', 'x13': '0x2a8', 'x14': '0xa8', 'x15': '0x200', 'x16': '0x160 (restore only)', 'x17': '0x78 (continuation reload)',
                 'x18': '0x270', 'x19': '0x80', 'x20': '0x2b8', 'x21': '0x248', 'x22': '0x120', 'x23': '0x168', 'x24': '0x1e8', 'x25': '0x1e0', 'x26': '0x250',
                 'x27': '0x2b0', 'x28': '0x1f0', 'x29': '0xe8', 'x30': '0x2e8', 'sp(caller)': '0x2c8', 'nzcv': '0x108', 'image_delta': '0x8',
                 'state_words': '0x310,0x318,0x320 (0x328 for 0xCAA70)'}
    return dict(sample_sha256=SHA, evidence_levels={'core_templates': 'static (capstone over ELF bytes)', 'site_kinds': 'static',
                'state_class_crosstab': 'mixed: z3 derived-set members and synthetic replay tuples, counted separately'},
                core_templates=core, register_slot_map_from_save_template=reg_slots,
                site_kind_counts=gk['summary']['by_kind'], save_site_split=gk['summary']['save_split'],
                call_site_return_continuation_kinds=gk['summary']['return_cont_kind'],
                in_context_intrinsic_gateways={k: v for k, v in intr.most_common()},
                state_class_by_target_kind_all=sc['crosstab'], state_class_by_target_kind_z3_only=sc['crosstab_z3_only'],
                plt_callees_observed=sc['plt_callees'],
                non_literal_thunks_replayed=dict(count=len(ut), stop_kinds=Counter(r['stop'] for r in ut)),
                sites=gk['sites'])

def function_map():
    fm = json.load(open(W + 'vm_function_map.json'))
    th = V.thunks(); sg = json.load(open(V.FIN + 'libeac-stateful-transition-graph.json'))
    from collections import defaultdict
    st = defaultdict(set)
    for t in th.values():
        if t['handler']: st[t['handler']].add(t['state'])
    for n in sg['nodes']: st[int(n['handler'], 16)].add(int(n['input_state'], 16))
    fm['summary']['input_states_per_handler_histogram'] = dict(sorted(Counter(len(v) for v in st.values()).items()))
    fm['summary']['virtual_blocks_observed'] = sum(len(v) for v in st.values())
    fm['sample_sha256'] = SHA
    return fm

if __name__ == '__main__':
    json.dump(gateway_semantics(), open(O + 'libeac-vm-gateway-semantics.json', 'w'), indent=1)
    json.dump(function_map(), open(O + 'libeac-vm-function-map.json', 'w'), indent=1)
    tt = json.load(open(W + 'vm_state_taint.json')); sp = json.load(open(W + 'vm_sink_probe.json'))
    ra = json.load(open(W + 'vm_read_analysis.json'))
    json.dump(dict(sample_sha256=SHA,
                   static_handler_code=dict(evidence='static', handlers=451, note='ADR/ADRP/literal-pool loads, conditional branches inside 451 handler spans', **json.load(open(W + 'vm_handler_static_counts.json'))),
                   static_state_taint=tt['summary'], replay_sink_probe=sp['summary'],
                   replay_sink_probe_handlers=sp['handlers'], jni_replay_image_reads=ra['summary'],
                   state_taint_per_handler=tt['handlers']),
              open(O + 'libeac-vm-bytecode-test.json', 'w'), indent=1)
    print('ok')
