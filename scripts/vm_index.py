"""vm stream: shared static index of libeac.so protection structure (static evidence only)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct, functools
from collections import defaultdict
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from elftools.elf.relocation import RelocationSection
import sys; sys.path.insert(0, _REPO + '/scripts')
from vm_dis import BIN, read, insn_at, off, u64
PUB = _REPO + '/reports/'
FIN = _REPO + '/reports/'
SAVE, RESTORE, RESTORE_CALL = 0xC816C, 0xC800C, 0xC83B8
TEXT = (0x35550, 0xB4A00); PLT = (0xB4A00, 0xB5160); PROT = (0xC8000, 0x304000)
H = lambda x: int(x, 16) if isinstance(x, str) else x

def b_target(va):
    b = read(va, 4)
    if b is None: return None
    w = struct.unpack('<I', b)[0]
    if w >> 26 != 0b000101: return None
    imm = w & ((1 << 26) - 1)
    if imm & (1 << 25): imm -= 1 << 26
    return va + imm * 4

def adr_x17(va):
    i = insn_at(va)
    if i and i.mnemonic == 'adr' and i.op_str.startswith('x17,'):
        return int(i.op_str.split('#')[1], 16)
    return None

@functools.lru_cache(None)
def elf():
    return ELFFile(open(BIN, 'rb'))

@functools.lru_cache(None)
def plt_names():
    e = elf(); rp = e.get_section_by_name('.rela.plt'); ds = e.get_section_by_name('.dynsym')
    got2name = {r['r_offset']: ds.get_symbol(r['r_info_sym']).name for r in rp.iter_relocations()}
    out = {}
    for va in range(PLT[0], PLT[1], 4):  # adrp x16; ldr x17,[x16,#o]; add x16; br x17
        i0, i1 = insn_at(va), insn_at(va + 4)
        if i0 and i1 and i0.mnemonic == 'adrp' and i0.op_str.startswith('x16') and i1.mnemonic == 'ldr':
            page = int(i0.op_str.split('#')[1], 16)
            o = int(i1.op_str.split('#')[1].rstrip(']'), 16)
            if page + o in got2name: out[va] = got2name[page + o]
    return out

@functools.lru_cache(None)
def fdes():
    d = elf().get_dwarf_info(follow_links=False)
    return sorted((f['initial_location'], f['initial_location'] + f['address_range']) for f in d.EH_CFI_entries() if isinstance(f, FDE))

def fde_containing(va):
    for a, b in fdes():
        if a <= va < b: return (a, b)
    return None

@functools.lru_cache(None)
def thunks():
    d = json.load(open(PUB + 'libeac-state-thunks.json'))
    out = {}
    for r in d['recognized']:
        t = H(r['target']); h = b_target(t)
        out[H(r['start'])] = dict(state=H(r['state']), pad=t, handler=h)
    return out

@functools.lru_cache(None)
def handlers():
    d = json.load(open(PUB + 'libeac-handler-inventory.json'))
    return {H(c['start']): c for c in d['candidates']}

@functools.lru_cache(None)
def gateway_sites():
    """site address (the ADR X17) -> dict(kind, branch, cont, refined)"""
    d = json.load(open(PUB + 'libeac-gateways.json'))
    out = {}
    for c in d['candidates']:
        br = H(c['branch']); site = br - 4
        out[site] = dict(core=c['kind'], branch=br, cont=H(c['continuation']))
    return out

def relative_relocs():
    e = elf(); s = e.get_section_by_name('.rela.dyn'); out = []
    for r in s.iter_relocations():
        if r['r_info_type'] == 1027: out.append((r['r_offset'], r['r_addend']))  # R_AARCH64_RELATIVE
    return out
