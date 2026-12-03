import sys, re
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elfimg import Image
from funcs import func_of
I = Image(); md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
pat = re.compile(sys.argv[1])
lo, hi = (int(sys.argv[2], 16), int(sys.argv[3], 16)) if len(sys.argv) > 3 else (0x35550, 0xb4a00)
a = lo
while a < hi:
    for ins in md.disasm(bytes(I.mem[a:hi]), a):
        s = f"{ins.mnemonic} {ins.op_str}"
        if pat.search(s):
            f = func_of(ins.address)
            print(hex(ins.address), s, 'in', f and hex(f[0]))
        a = ins.address + 4
    a += 4
