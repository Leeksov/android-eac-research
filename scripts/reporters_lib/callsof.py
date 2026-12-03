import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elfimg import Image
from funcs import func_of
from a64 import PLT
I = Image(); md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for t in sys.argv[1:]:
    a = int(t, 16); f = func_of(a); s, e = f if f else (a, a + 0x400)
    out = []
    for ins in md.disasm(bytes(I.mem[s:e]), s):
        if ins.mnemonic in ('bl', 'b', 'blr', 'br') :
            op = ins.op_str
            if op.startswith('#'):
                tt = int(op[1:], 16)
                if ins.mnemonic == 'b' and s <= tt < e: continue
                op = PLT.get(tt, op)
            out.append(f"{ins.address:#x}:{ins.mnemonic} {op}")
        elif ins.mnemonic in ('mov', 'movk') and '#0x' in ins.op_str and ins.op_str.startswith('w') and int(ins.op_str.split('#')[1].split(',')[0], 16) >= 0x100:
            out.append(f"{ins.address:#x}:{ins.mnemonic} {ins.op_str}")
    print(f"== {hex(s)}-{hex(e)} ({e-s} bytes)"); print('  ' + '\n  '.join(out))
