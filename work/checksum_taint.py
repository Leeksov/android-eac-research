"""Register/memory taint slice of a straight-line protected block run in Unicorn.

machine replay: unmodified bytes, concrete frame; taint labels attached to
selected context slots; prints every instruction whose inputs are tainted.
Usage (library): slice_block(frame, cp, start, end, labels={offset: name}, sp=...)
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone import arm64_const as ca
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from checksum_lib import Machine

cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True


def canon(cs_ins, r):
    n = cs_ins.reg_name(r)
    if n is None: return None
    if n[0] == 'w' and n[1:].isdigit(): n = 'x' + n[1:]
    if n in ('wzr', 'xzr'): return None
    if n[0] in 'qdsbhv' and n[1:].isdigit(): n = 'v' + n[1:]
    return n


def slice_block(frame: bytes, cp: int, start: int, end: int, labels: dict[int, str], sp: int):
    m = Machine(); uc = m.uc
    uc.mem_write(cp, frame)
    uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, sp)
    rt: dict[str, frozenset] = {}
    mt: dict[int, frozenset] = {}
    for off, name in labels.items():
        for b in range(8): mt[cp + off + b] = frozenset([name])
    out = []
    cur = {}

    def on_mem(u, access, addr, size, value, _):
        cur.setdefault('mem', []).append((access, addr, size))

    def finish():
        ins = cur.get('ins')
        if ins is None: return
        reads, writes = ins.regs_access()
        rr = {canon(ins, r) for r in reads} - {None}
        ww = {canon(ins, r) for r in writes} - {None}
        t = frozenset().union(*[rt.get(r, frozenset()) for r in rr]) if rr else frozenset()
        mem = cur.get('mem', [])
        ld_t = frozenset()
        for acc, addr, size in mem:
            if acc == 16 or acc == 0x10 or acc in (16,):  # UC_MEM_READ
                pass
        loads = [(a, s) for acc, a, s in mem if acc == 16]
        stores = [(a, s) for acc, a, s in mem if acc == 17]
        for a, s in loads:
            for b in range(s): ld_t |= mt.get(a + b, frozenset())
        if ins.mnemonic.startswith(('st',)) and stores:
            # value regs = operands except the memory operand
            vals = [canon(ins, op.reg) for op in ins.operands if op.type == ca.ARM64_OP_REG]
            # stp: two regs map to consecutive halves
            per = stores[0][1] if len(stores) == 1 else None
            if len(vals) == 2 and len(stores) == 1 and ins.mnemonic.startswith('stp'):
                half = stores[0][1] // 2
                for k, v in enumerate(vals):
                    for b in range(half): mt[stores[0][0] + k * half + b] = rt.get(v, frozenset())
            elif len(vals) == 2 and len(stores) == 2:
                for (a, s), v in zip(stores, vals):
                    for b in range(s): mt[a + b] = rt.get(v, frozenset())
            else:
                v = vals[0] if vals else None
                for a, s in stores:
                    for b in range(s): mt[a + b] = rt.get(v, frozenset())
        else:
            full = t | ld_t
            if ins.mnemonic.startswith('ld'):
                # address regs do not propagate into loaded value
                addr_regs = {canon(ins, op.mem.base) for op in ins.operands if op.type == ca.ARM64_OP_MEM} | {canon(ins, op.mem.index) for op in ins.operands if op.type == ca.ARM64_OP_MEM}
                full = ld_t
                if any(rt.get(r) for r in addr_regs if r): full |= frozenset(['ADDR_DEP'])
            for w in ww:
                if w == 'sp' : continue
                rt[w] = full
            if full:
                out.append((ins.address, f"{ins.mnemonic} {ins.op_str}", sorted(full)))
        cur.clear()

    def on_code(u, address, size, _):
        finish()
        cur['ins'] = next(cs.disasm(bytes(u.mem_read(address, 4)), address))

    uc.hook_add(UC_HOOK_CODE, on_code, begin=start, end=end)
    uc.hook_add(UC_HOOK_MEM_READ, on_mem)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_mem)
    uc.emu_start(start, end, count=200_000)
    finish()
    return out, uc
