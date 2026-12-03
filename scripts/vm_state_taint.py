"""vm stream: static straight-line taint of the protection state word inside each of the 451 handler spans.
Source: loads from [X20,#0x310/#0x318/#0x320] (state words). Propagation: register data-flow plus X20-relative
context slots. Sinks reported: memory-address operands (would indicate a table/bytecode fetch indexed by state),
the terminal BR register, and stores of tainted values to ctx+0x310 (next state).
Evidence: static (capstone over exact ELF bytes); linear span only (start .. first terminal from the inventory)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from collections import Counter
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_REG
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import CS, read
STATE_SLOTS = {0x310, 0x318, 0x320}

def norm(cs, r):
    n = cs.reg_name(r)
    if n is None: return None
    if n[0] == 'w': return 'x' + n[1:]
    if n in ('wzr', 'xzr'): return None
    return n

def analyse(start, end):
    code = read(start, end - start + 4)
    taint = set(); slot_taint = set(); res = Counter(); mem_sinks = []; br_tainted = None
    x20_alias = {'x20'}
    for i in CS.disasm(code, start):
        mem = [op for op in i.operands if op.type == ARM64_OP_MEM]
        rr, ww = i.regs_access()
        rd = {norm(i, r) for r in rr} - {None}; wr = {norm(i, r) for r in ww} - {None}
        m = i.mnemonic
        if mem:
            op = mem[0]; base = norm(i, op.mem.base) if op.mem.base else None; idx = norm(i, op.mem.index) if op.mem.index else None
            is_ctx = base in x20_alias and idx is None
            disp = op.mem.disp
            if (base in taint) or (idx in taint):
                kind = 'load' if m.startswith('ld') else 'store'
                mem_sinks.append(dict(pc=hex(i.address), insn=f'{m} {i.op_str}', kind=kind)); res['state_dependent_address'] += 1
            if m.startswith('ld'):
                dst = [norm(i, o.reg) for o in i.operands if o.type == ARM64_OP_REG]
                t = is_ctx and (disp in STATE_SLOTS or disp in slot_taint)
                if is_ctx and disp in STATE_SLOTS: res['state_word_loads'] += 1
                if is_ctx: res['ctx_loads'] += 1
                elif base and base.startswith('x') and idx is None: res['other_loads'] += 1
                if idx is not None: res['reg_indexed_loads'] += 1
                for d in dst:
                    if d and d != base: (taint.add(d) if t else taint.discard(d))
            elif m.startswith('st'):
                srcs = [norm(i, o.reg) for o in i.operands if o.type == ARM64_OP_REG]
                if is_ctx:
                    res['ctx_stores'] += 1
                    if any(s in taint for s in srcs): slot_taint.add(disp)
                    else: slot_taint.discard(disp)
                    if disp == 0x310: res['next_state_store_tainted' if any(s in taint for s in srcs) else 'next_state_store_untainted'] += 1
                else: res['other_stores'] += 1
            continue
        if m in ('br', 'blr', 'ret'):
            r = norm(i, i.operands[0].reg) if i.operands else 'x30'
            br_tainted = r in taint; break
        if rd & taint: taint |= wr
        else: taint -= wr
        if m in ('cmp', 'cmn', 'tst', 'ccmp') and rd & taint: res['state_compares'] += 1
        if m in ('csel', 'cset', 'csetm', 'csinc', 'cinc', 'csneg'): res['csel_like'] += 1
        if m in ('mul', 'madd', 'msub', 'umulh', 'smulh'): res['mul_like'] += 1
    return res, mem_sinks, br_tainted

def main():
    out = []; agg = Counter(); sinks_total = 0; br = Counter()
    for h, c in sorted(V.handlers().items()):
        end = int(c['first_terminal'], 16)
        res, sinks, bt = analyse(h, end)
        agg.update(res); sinks_total += len(sinks); br[str(bt)] += 1
        out.append(dict(handler=hex(h), terminal=hex(end), counts=dict(res), state_dependent_memory_ops=sinks, br_target_depends_on_state=bt))
    return dict(evidence=__doc__, handlers=len(out), aggregate=dict(agg), br_target_tainted=dict(br),
                handlers_with_state_dependent_address=sum(1 for r in out if r['state_dependent_memory_ops'])), out

if __name__ == '__main__':
    s, out = main()
    print(json.dumps(s, indent=1)[:3000])
    for r in out:
        if r['state_dependent_memory_ops']: print(r['handler'], r['state_dependent_memory_ops'][:4])
    json.dump(dict(summary=s, handlers=out), open(_REPO + '/scripts/vm_state_taint.json', 'w'), indent=1)
