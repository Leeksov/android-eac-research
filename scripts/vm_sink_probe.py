"""vm stream: machine-replay test of the statically state-tainted memory operands (vm_state_taint.json).
For every handler with such a sink, run the handler span on the exact ELF bytes with one fixed random context,
once per valid input state (literal thunk states + computed states seen in synthetic stateful runs) and once per
random 64-bit state, and record the effective address at each sink PC.
If the address is identical for all valid states the state term is an opaque (keyed) zero, not an operand fetch.
Evidence: machine replay (unicorn), synthetic context bytes; per-sink result is conservative to the states tried."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, random, sys
from collections import defaultdict
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_CODE
from unicorn.arm64_const import *
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import SEGS, DATA
W = _REPO + '/scripts/'
CTX = 0x7000000

def run(h, term, state, sinks, seed=7):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); uc.mem_map(0, 0x305000, UC_PROT_ALL)
    for v, o, fs, ms, fl in SEGS: uc.mem_write(v, DATA[o:o+fs])
    uc.mem_map(CTX - 0x100000, 0x200000, UC_PROT_ALL)
    rng = random.Random(seed)
    # pointer-like context: every slot points into a mapped scratch area so loads through saved registers succeed
    for off in range(0, 0x400, 8):
        uc.mem_write(CTX + off, (0x7400000 + rng.randrange(0, 0x80000) * 8).to_bytes(8, 'little'))
    uc.mem_map(0x7400000, 0x500000, UC_PROT_ALL); uc.mem_write(0x7400000, rng.randbytes(0x500000))
    uc.mem_write(CTX + 8, ((-0xB62) & (2**64 - 1)).to_bytes(8, 'little'))
    uc.mem_write(CTX + 0x310, state.to_bytes(8, 'little'))
    uc.reg_write(UC_ARM64_REG_X20, CTX); uc.reg_write(UC_ARM64_REG_SP, CTX)
    seen = defaultdict(list); mapped = [0]
    def on_mem(u, acc, addr, size, val, _):
        pc = u.reg_read(UC_ARM64_REG_PC)
        if pc in sinks: seen[pc].append(addr)
    def on_inv(u, acc, addr, size, val, _):
        if mapped[0] > 64 or addr < 0x10000: return False
        try: u.mem_map(addr & ~0xfff, 0x1000, UC_PROT_ALL); mapped[0] += 1; return True
        except Exception: return False
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem); uc.hook_add(UC_HOOK_MEM_INVALID, on_inv)
    err = None
    try: uc.emu_start(h, term, count=50000)
    except Exception as e: err = str(e)
    reached = uc.reg_read(UC_ARM64_REG_PC) == term
    return {pc: v[0] for pc, v in seen.items()}, reached, err

def main():
    taint = json.load(open(W + 'vm_state_taint.json'))['handlers']
    states = defaultdict(set)
    for t in V.thunks().values():
        if t['handler']: states[t['handler']].add(t['state'])
    sg = json.load(open(V.FIN + 'libeac-stateful-transition-graph.json'))
    for n in sg['nodes']: states[int(n['handler'], 16)].add(int(n['input_state'], 16))
    out = []; tot = defaultdict(int)
    rnd = random.Random(1234)
    for r in taint:
        if not r['state_dependent_memory_ops']: continue
        h = int(r['handler'], 16); term = int(r['terminal'], 16)
        sinks = {int(s['pc'], 16) for s in r['state_dependent_memory_ops']}
        valid = sorted(states[h]); randoms = [rnd.getrandbits(64) for _ in range(4)]
        va = []; ra = []
        for s in valid: va.append(run(h, term, s, sinks))
        for s in randoms: ra.append(run(h, term, s, sinks))
        per = []
        for pc in sorted(sinks):
            vv = [x[0].get(pc) for x in va]; rv = [x[0].get(pc) for x in ra]
            vset = {x for x in vv if x is not None}; rset = {x for x in rv if x is not None}
            cls = ('not_reached' if not vset else 'invariant_over_valid_states' if len(vset) == 1 else 'varies_with_valid_state')
            rcls = ('n/a' if not rset or not vset else 'random_states_same_address' if rset <= vset else 'random_states_change_address')
            tot[cls] += 1; tot[cls + '|' + rcls] += 1
            per.append(dict(pc=hex(pc), valid_state_class=cls, random_state_class=rcls, valid_addresses=sorted(hex(x) for x in vset)[:6]))
        out.append(dict(handler=hex(h), valid_states=[hex(s) for s in valid], reached_terminal=[x[1] for x in va], sinks=per))
    return dict(evidence=__doc__, totals=dict(tot)), out

if __name__ == '__main__':
    s, out = main()
    print(json.dumps(s['totals'], indent=1))
    for r in out:
        for p in r['sinks']:
            if p['valid_state_class'] == 'varies_with_valid_state': print(r['handler'], len(r['valid_states']), p)
    json.dump(dict(summary=s, handlers=out), open(W + 'vm_sink_probe.json', 'w'), indent=1)
