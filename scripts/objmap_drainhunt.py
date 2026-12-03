"""Exhaustive hunt for any reference to the delay/period enqueue wrappers and
the parked vector, across the WHOLE relocated image: direct b/bl, ADR/ADRP+ADD
address materialization, and 64-bit data pointers (callback/vtable installs)."""
import sys, os, struct, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'reporters_lib'))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from elfimg import Image

I = Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
TEXT_LO, TEXT_HI = 0x35550, 0x304000   # readable + protected native code

TARGETS = {0x6bc24: 'enq_wrap3(flag0,delay,period)', 0x6bc14: 'enq_wrap2(flag1,delay)',
           0x6b988: 'Enqueue', 0x6b978: 'enq_oneshot', 0x6bf10: 'worker_loop'}

def sweep(lo, hi):
    code = bytes(I.mem[lo:hi]); a = lo
    while a < hi:
        prog = False
        for ins in md.disasm(code[a - lo:], a):
            prog = True; yield ins; a = ins.address + 4
        if a < hi: a += 4
        if not prog: a += 4

# 1) direct branches + ADR/ADRP+ADD materialization of the target addresses
direct = {t: [] for t in TARGETS}
materialize = {t: [] for t in TARGETS}
adrp_reg = {}
print("sweeping native code for direct/branch/ADR references ...", file=sys.stderr)
for ins in sweep(TEXT_LO, TEXT_HI):
    m, ops = ins.mnemonic, ins.operands
    if m in ('b', 'bl') and ins.op_str.startswith('#'):
        t = int(ins.op_str[1:], 16)
        if t in direct: direct[t].append((ins.address, m))
    elif m == 'adr':
        t = ops[1].imm if len(ops) > 1 and ops[1].type == ARM64_OP_IMM else None
        if t in materialize: materialize[t].append((ins.address, 'adr'))
    elif m == 'adrp':
        adrp_reg[ops[0].reg] = ops[1].imm
    elif m == 'add' and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and 'lsl' not in ins.op_str:
        base = adrp_reg.get(ops[1].reg)
        if base is not None:
            t = base + ops[2].imm
            if t in materialize: materialize[t].append((ins.address, 'adrp+add'))

# 2) 64-bit data pointers equal to a target (callback / vtable install), scan all PT_LOAD
dataptr = {t: [] for t in TARGETS}
mem = I.mem
for a in range(0, len(mem) - 8, 8):
    v = struct.unpack_from('<Q', mem, a)[0]
    if v in dataptr:
        dataptr[v].append(a)

print("=== direct b/bl to targets (whole native range) ===")
for t, nm in TARGETS.items():
    print(f"0x{t:x} {nm}: {[ (hex(a),m) for a,m in direct[t] ]}")
print("\n=== ADR/ADRP+ADD materialization of target addresses ===")
for t, nm in TARGETS.items():
    print(f"0x{t:x} {nm}: {[ (hex(a),m) for a,m in materialize[t] ]}")
print("\n=== 64-bit data pointers equal to a target (callback/vtable install) ===")
for t, nm in TARGETS.items():
    locs = dataptr[t]
    print(f"0x{t:x} {nm}: {[hex(a) for a in locs]}")

json.dump({'direct': {hex(t): [[hex(a), m] for a, m in v] for t, v in direct.items()},
           'materialize': {hex(t): [[hex(a), m] for a, m in v] for t, v in materialize.items()},
           'dataptr': {hex(t): [hex(a) for a in v] for t, v in dataptr.items()}},
          open(os.path.join(os.path.dirname(__file__), 'objmap_drainhunt.json'), 'w'), indent=1)
print("\n-> objmap_drainhunt.json")
