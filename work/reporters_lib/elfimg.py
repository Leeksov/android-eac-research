"""Relocated static image of libeac.so for reporter pipeline analysis (static only)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[2])
from collections import Counter
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import struct

LIB = Path(_REPO + '/outputs/libeac.so')

class Image:
    def __init__(self, path=LIB):
        self.raw = path.read_bytes()
        f = path.open('rb'); elf = ELFFile(f)
        self.segs = [(s.header.p_vaddr, s.header.p_memsz, s.header.p_offset, s.header.p_filesz, s.header.p_flags)
                     for s in elf.iter_segments() if s.header.p_type == 'PT_LOAD']
        size = max(v + m for v, m, *_ in self.segs)
        self.mem = bytearray(size)
        for v, m, o, fs, fl in self.segs:
            self.mem[v:v+fs] = self.raw[o:o+fs]
        self.sections = {s.name: (s.header.sh_addr, s.header.sh_size) for s in elf.iter_sections()}
        self.imports = {}   # slot addr -> symbol name
        self.reltypes = Counter()
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            syms = elf.get_section(sec.header.sh_link)
            for r in sec.iter_relocations():
                t = r['r_info_type']; self.reltypes[t] += 1
                off = r['r_offset']
                if t == 1027:  # RELATIVE
                    struct.pack_into('<Q', self.mem, off, r['r_addend'])
                elif r['r_info_sym']:
                    name = syms.get_symbol(r['r_info_sym']).name
                    self.imports[off] = name
        self.dynsyms = {}
        for sec in elf.iter_sections():
            if sec.name == '.dynsym':
                for s in sec.iter_symbols():
                    if s['st_value']:
                        self.dynsyms[s['st_value']] = s.name
        f.close()
    def q(self, a): return struct.unpack_from('<Q', self.mem, a)[0]
    def d(self, a): return struct.unpack_from('<I', self.mem, a)[0]
    def cstr(self, a, n=256):
        b = bytes(self.mem[a:a+n]); return b.split(b'\0', 1)[0].decode('latin1')
