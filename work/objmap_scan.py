"""objmap: structural map of runtime object graph + task scheduler for libeac.so.
Static-only (capstone + relocated ELF image). READ-ONLY on the sample.
Reuses the reporters_lib relocated Image/xref helpers (imported, not modified)."""
import sys, os, re, json, struct
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'reporters_lib'))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG, ARM64_OP_MEM
from elfimg import Image
import xrefs as XR

I = Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True

READ_LO, READ_HI = 0x35550, 0xb4a00       # readable native .text
PROT_LO, PROT_HI = 0xc8000, 0x304000       # protected handler segment

# ---- RTTI / vtable inventory -------------------------------------------------
TI_LO, TI_HI = 0xb9160, 0xb9160 + 0x5028
RO_LO, RO_HI = 0x123e0, 0x123e0 + 0x83cc

def build_rtti():
    ti = {}  # typeinfo-object addr -> mangled name
    for a in range(TI_LO, TI_HI, 8):
        p = I.q(a)
        if RO_LO <= p < RO_HI:
            s = I.cstr(p)
            if re.match(r'^(N|[0-9]+[A-Za-z_])', s) and len(s) > 3 and (a - 8) not in ti:
                ti[a - 8] = s
    vts = {}
    for a in range(TI_LO, TI_HI, 8):
        p = I.q(a)
        if p in ti and (a - 8) not in ti:
            fns = []
            b = a + 8
            while b < TI_HI and READ_LO <= I.q(b) < PROT_HI:
                fns.append(I.q(b)); b += 8
            ott = I.q(a - 8)
            if ott >> 63:
                ott -= (1 << 64)
            vts[a + 8] = {'class': ti[p], 'typeinfo': p, 'offset_to_top': ott, 'methods': fns}
    return ti, vts

TI, VT = build_rtti()

def vt_name(vaddr):
    v = VT.get(vaddr)
    return v['class'] if v else None

# ---- disasm helper -----------------------------------------------------------
def disasm(start, n=400, stop_ret=True):
    out = []
    code = bytes(I.mem[start:start + 4 * n + 32])
    for ins in md.disasm(code, start):
        out.append(ins)
        if stop_ret and ins.mnemonic == 'ret':
            break
        if len(out) >= n:
            break
    return out

def fmt(ins):
    s = f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
    if ins.mnemonic in ('bl', 'b') and ins.op_str.startswith('#'):
        t = int(ins.op_str[1:], 16)
        nm = XRA.get(t)
        if nm:
            s += f"   ; {nm}"
    return s

# PLT names
import a64 as A64
XRA = dict(A64.PLT)

# ---- find the cEAC global: 0x4961C returns it -------------------------------
def track_global(func, n=60):
    """Return list of (pc, global_addr) for ADRP+ADD/LDR that form a pointer, and
    any returned global (adrp;add;ret / adrp;ldr;ret)."""
    regs = {}  # reg -> ('page', val) after adrp ; or ('ptr', addr)
    results = []
    for ins in disasm(func, n=n):
        if ins.mnemonic == 'adrp':
            rd = ins.operands[0].reg
            page = ins.operands[1].imm
            regs[rd] = ('page', page)
        elif ins.mnemonic == 'add' and len(ins.operands) == 3 and ins.operands[2].type == ARM64_OP_IMM:
            rs = ins.operands[1].reg
            if regs.get(rs, (None,))[0] == 'page':
                addr = regs[rs][1] + ins.operands[2].imm
                regs[ins.operands[0].reg] = ('ptr', addr)
                results.append((ins.address, addr))
        elif ins.mnemonic in ('ldr',) and ins.operands[-1].type == ARM64_OP_MEM:
            m = ins.operands[-1].mem
            rs = m.base
            if regs.get(rs, (None,))[0] == 'page':
                addr = regs[rs][1] + m.disp
                regs[ins.operands[0].reg] = ('load', addr)
                results.append((ins.address, addr))
    return results

# 0x4961C: cEAC accessor
acc = disasm(0x4961C, n=20)
cEAC_candidates = track_global(0x4961C, n=20)

print("=== 0x4961C (cEAC accessor) ===")
for ins in acc[:14]:
    print(" ", fmt(ins))
print("globals touched:", [hex(a) for _, a in cEAC_candidates])

# ---- scan readable code for add/ldr/str with a target displacement ----------
TARGETS = {0x1d68: 'parked_list(+0x1D68)', 0x1a78: 'worker(+0x1A78)',
           0x8: 'hydra(+0x8)', 0xc: 'state(+0xC)', 0x1638: 'hydra.worker(+0x1638)'}

def scan_offsets(lo, hi, offs):
    """Find instructions whose immediate/disp equals one of offs."""
    hits = {o: [] for o in offs}
    code = bytes(I.mem[lo:hi])
    a = lo
    for ins in md.disasm(code, lo):
        for op in ins.operands:
            val = None
            if op.type == ARM64_OP_IMM:
                val = op.imm
            elif op.type == ARM64_OP_MEM:
                val = op.mem.disp
            if val in offs:
                hits[val].append((ins.address, ins.mnemonic, ins.op_str))
    return hits

off_hits = scan_offsets(READ_LO, READ_HI, set(TARGETS))
print("\n=== readable-code references to key offsets (add/ldr/str imm==off) ===")
for o, lst in off_hits.items():
    print(f"[+{o:#x}] {TARGETS[o]}: {len(lst)} hits")
    for addr, m, ops in lst[:30]:
        print(f"    {addr:#x}: {m} {ops}")

# dump RTTI inventory
inv = []
for v, info in sorted(VT.items()):
    inv.append({'vtable': hex(v), 'class': info['class'], 'typeinfo': hex(info['typeinfo']),
                'offset_to_top': info['offset_to_top'],
                'n_methods': len(info['methods']),
                'methods': [hex(m) for m in info['methods'][:16]]})
json.dump(inv, open(os.path.join(os.path.dirname(__file__), 'objmap_rtti.json'), 'w'), indent=1)
print(f"\n=== RTTI: {len(inv)} vtables -> objmap_rtti.json ===")
for e in inv:
    print(f"  {e['vtable']:>9} {e['class'][:70]:70} ott={e['offset_to_top']:>4} m={e['n_methods']}")
