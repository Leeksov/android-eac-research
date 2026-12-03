"""vm stream helper: ELF loader + capstone disassembly by vaddr (IDA base 0)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
BIN = _REPO + '/reports/libeac.so'
_f = open(BIN, 'rb'); DATA = _f.read()
_elf = ELFFile(open(BIN, 'rb'))
SEGS = [(s['p_vaddr'], s['p_offset'], s['p_filesz'], s['p_memsz'], s['p_flags']) for s in _elf.iter_segments() if s['p_type'] == 'PT_LOAD']
def off(va):
    for v, o, fs, ms, fl in SEGS:
        if v <= va < v + fs: return o + va - v
    return None
def read(va, n):
    o = off(va); return DATA[o:o+n] if o is not None else None
def u64(va): return struct.unpack('<Q', read(va, 8))[0]
CS = Cs(CS_ARCH_ARM64, CS_MODE_ARM); CS.detail = True
def insn_at(va):
    b = read(va, 4)
    if b is None: return None
    l = list(CS.disasm(b, va))
    return l[0] if l else None
def dis(va, n=40, stop_on_branch=False):
    out = []
    for i in range(n):
        x = insn_at(va + 4*i)
        if x is None: out.append((va+4*i, '<undecoded>', '')); continue
        out.append((x.address, x.mnemonic, x.op_str))
        if stop_on_branch and x.mnemonic in ('b', 'br', 'ret', 'blr'): break
    return out
if __name__ == '__main__':
    va = int(sys.argv[1], 16); n = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    stop = len(sys.argv) > 3
    for a, m, o in dis(va, n, stop): print(f'{a:#x}: {m} {o}')
