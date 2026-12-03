"""Common helpers for crypto stream analysis of libeac.so (Fortnite Android 43.11 ARM64).
VA<->file mapping, capstone disassembly, raw byte reads. Read-only on the binary.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import struct
import capstone

LIBEAC = _REPO + "/outputs/libeac.so"

with open(LIBEAC, "rb") as _f:
    DATA = _f.read()

# PT_LOAD segments: (file_offset, vaddr, filesz, memsz, flags)
def _load_segs():
    d = DATA
    e_phoff = struct.unpack_from('<Q', d, 0x20)[0]
    e_phentsize = struct.unpack_from('<H', d, 0x36)[0]
    e_phnum = struct.unpack_from('<H', d, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from('<II', d, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from('<QQQQQQ', d, off + 8)
        if p_type == 1:
            segs.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
    return segs

SEGS = _load_segs()

def va_to_off(va):
    for p_offset, p_vaddr, p_filesz, p_memsz, p_flags in SEGS:
        if p_vaddr <= va < p_vaddr + p_memsz:
            if va - p_vaddr < p_filesz:
                return p_offset + (va - p_vaddr)
            return None  # bss, no file bytes
    return None

def read_va(va, n):
    """Read n bytes at va. bss region returns zeros."""
    out = bytearray()
    for i in range(n):
        off = va_to_off(va + i)
        if off is None:
            out.append(0)
        else:
            out.append(DATA[off])
    return bytes(out)

_md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
_md.detail = True

def disasm(va, n_bytes, show=True):
    code = read_va(va, n_bytes)
    insns = list(_md.disasm(code, va))
    if show:
        for ins in insns:
            print("%08x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
    return insns

def disasm_until_ret(va, maxn=4096, show=True):
    code = read_va(va, maxn)
    insns = []
    for ins in _md.disasm(code, va):
        insns.append(ins)
        if show:
            print("%08x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
        if ins.mnemonic == 'ret':
            break
    return insns

if __name__ == "__main__":
    import sys
    va = int(sys.argv[1], 16)
    n = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x200
    disasm(va, n)
