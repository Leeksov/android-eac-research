import sys, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elfimg import Image
I = Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = False
PLT = {}
# map PLT stubs to names via .rela.plt (JUMP_SLOT) order
from elftools.elf.elffile import ELFFile
with I.__class__.__init__.__globals__['LIB'].open('rb') as f:
    elf = ELFFile(f)
    relplt = elf.get_section_by_name('.rela.plt'); syms = elf.get_section(relplt.header.sh_link)
    got2name = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name for r in relplt.iter_relocations()}
# decode plt stubs: adrp x16; ldr x17,[x16,#off]; add; br
for a in range(0xb4a20, 0xb4a00+0x760, 16):
    ins = list(md.disasm(bytes(I.mem[a:a+16]), a))
    if len(ins) >= 2 and ins[0].mnemonic == 'adrp':
        page = int(ins[0].op_str.split('#')[1], 16)
        off = int(ins[1].op_str.split('#')[1].rstrip(']'), 16)
        PLT[a] = got2name.get(page+off, '?')
def name(a):
    if a in PLT: return PLT[a]
    return hex(a)
def dis(start, end=None, n=None):
    out = []
    end = end or start + 4*(n or 200)
    for ins in md.disasm(bytes(I.mem[start:end]), start):
        s = f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
        if ins.mnemonic in ('bl', 'b') and ins.op_str.startswith('#'):
            t = int(ins.op_str[1:], 16)
            if t in PLT: s += f"   ; {PLT[t]}"
        out.append(s)
        if n is None and ins.mnemonic in ('ret',) and end is None: break
    return out
if __name__ == '__main__':
    a = int(sys.argv[1], 16); n = int(sys.argv[2]) if len(sys.argv) > 2 else 80
    print('\n'.join(dis(a, n=n)))
