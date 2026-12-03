"""Scan readable + protected code for references to specific struct offsets,
with resync so a data gap does not abort the sweep. Static-only."""
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'reporters_lib'))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from elfimg import Image

I = Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True

RANGES = {'readable': (0x35550, 0xb4a00), 'protected': (0xc8000, 0x304000)}

# offsets of interest (cEAC members + hydra members + worker node + task struct)
OFFS = {0x1d68: 'cEAC.parked_list', 0x1a78: 'cEAC.worker', 0x8: 'cEAC.hydra',
        0x1d60: 'cEAC+0x1D60', 0x1d70: 'cEAC+0x1D70', 0x1d88: 'parked.size?',
        0x1a70: 'cEAC+0x1A70', 0x1a80: 'cEAC+0x1A80',
        0x98: 'worker.multiset', 0x90: 'task.size?', 0x80: 'task.p0', 0x84: 'task.p1', 0x70: 'task.id'}

def sweep(lo, hi):
    code = bytes(I.mem[lo:hi])
    a = lo
    while a < hi:
        progressed = False
        for ins in md.disasm(code[a - lo:], a):
            progressed = True
            yield ins
            a = ins.address + 4
        if a < hi:
            a += 4  # resync past a bad/padding word
        if not progressed:
            a += 4

def scan(lo, hi, offs):
    hits = {o: [] for o in offs}
    # track pending adrp/add-shift to catch offsets built as two adds
    prev = {}  # reg -> ('addsh', val) partial from add #,lsl#12
    for ins in sweep(lo, hi):
        ops = ins.operands
        # single imm/disp match
        for op in ops:
            v = op.imm if op.type == ARM64_OP_IMM else (op.mem.disp if op.type == ARM64_OP_MEM else None)
            if v in offs:
                hits[v].append((ins.address, ins.mnemonic + ' ' + ins.op_str))
        # add Rd,Rn,#imm,lsl#12  then add Rd,Rd,#imm2  -> composite
        if ins.mnemonic == 'add' and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
            # capstone encodes lsl via op_str containing 'lsl'
            if 'lsl' in ins.op_str:
                base = ops[2].imm << 12
                prev[ops[0].reg] = base
            else:
                rn = ops[1].reg
                if rn in prev:
                    comp = prev[rn] + ops[2].imm
                    if comp in offs:
                        hits[comp].append((ins.address, 'COMPOSITE ' + ins.op_str + f' => {comp:#x}'))
                    prev.pop(rn, None)
    return hits

out = {}
for name, (lo, hi) in RANGES.items():
    h = scan(lo, hi, set(OFFS))
    out[name] = {hex(o): v for o, v in h.items() if v}
    print(f"===== {name} [{lo:#x},{hi:#x}) =====")
    for o in sorted(OFFS):
        lst = h[o]
        if lst:
            print(f"[+{o:#x}] {OFFS[o]}: {len(lst)} hits")
            for addr, s in lst[:40]:
                print(f"    {addr:#x}: {s}")

json.dump(out, open(os.path.join(os.path.dirname(__file__), 'objmap_offscan.json'), 'w'), indent=1)
print("\n-> objmap_offscan.json")
