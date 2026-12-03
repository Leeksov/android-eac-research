import crypto_common as cc
import struct

d = cc.DATA

def find_all(needle):
    out = []
    i = d.find(needle)
    while i != -1:
        out.append(i)
        i = d.find(needle, i + 1)
    return out

def off_to_va(off):
    for p_offset, p_vaddr, p_filesz, p_memsz, p_flags in cc.SEGS:
        if p_offset <= off < p_offset + p_filesz:
            return p_vaddr + (off - p_offset)
    return None

print("== ChaCha20 sigma 'expand 32-byte k' ==")
for n in [b"expand 32-byte k", b"expand 16-byte k"]:
    for o in find_all(n):
        print("  file %08x va %s : %r" % (o, hex(off_to_va(o)) if off_to_va(o) else None, n))

print("== AES S-box (first 16 bytes) ==")
aes_sbox = bytes([0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76])
for o in find_all(aes_sbox):
    print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))
print("== AES inv S-box (first 16) ==")
aes_inv = bytes([0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb])
for o in find_all(aes_inv):
    print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))
print("== AES Te0 table start 0xc66363a5 (LE) ==")
for n in [struct.pack('<I',0xc66363a5), struct.pack('>I',0xc66363a5)]:
    for o in find_all(n):
        print("  file %08x va %s %r" % (o, hex(off_to_va(o)) if off_to_va(o) else None, n))
print("== Rijndael Rcon 01 02 04 08 10 20 40 80 1b 36 ==")
rcon = bytes([0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36])
for o in find_all(rcon):
    print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))

print("== SHA-256 IV 0x6a09e667 (LE) ==")
for o in find_all(struct.pack('<I',0x6a09e667)):
    print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))
print("== SHA-256 K 0x428a2f98 (LE/BE) ==")
for n in [struct.pack('<I',0x428a2f98), struct.pack('>I',0x428a2f98)]:
    for o in find_all(n):
        print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))
print("== MD5 const 0xd76aa478 ==")
for o in find_all(struct.pack('<I',0xd76aa478)):
    print("  file %08x va %s" % (o, hex(off_to_va(o)) if off_to_va(o) else None))
print("== Poly1305 / Curve: 0x3ffffff mask, clamp 0x0ffffffc ==")
for c in [0x0ffffffc, 0x03ffffff]:
    for o in find_all(struct.pack('<I', c)):
        print("  const %08x file %08x va %s" % (c, o, hex(off_to_va(o)) if off_to_va(o) else None))

# count armv8 crypto instructions in the first RX segment
import capstone
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
cnt = {}
for p_offset, p_vaddr, p_filesz, p_memsz, p_flags in cc.SEGS:
    if not (p_flags & 1):
        continue
    code = d[p_offset:p_offset+p_filesz]
    for ins in md.disasm(code, p_vaddr):
        m = ins.mnemonic
        if m.startswith('aes') or m.startswith('sha') or m.startswith('pmull') or m=='eor3' or m.startswith('rax') or m.startswith('bcax'):
            cnt[m] = cnt.get(m, 0) + 1
print("== ARMv8 crypto insn counts across RX segs ==")
for k in sorted(cnt):
    print("  %-8s %d" % (k, cnt[k]))
