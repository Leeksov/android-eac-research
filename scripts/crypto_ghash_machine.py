"""[machine] Confirm the native GHASH-table generator in 0x7db48 (0x7dbf0..0x7dd1c)
computes mbedTLS gcm_gen_table(H) for H = E_K(0^128).

We do NOT run the virtualized AES block. Instead we supply H directly to the native
table-build snippet and compare the table it writes against a faithful Python port of
mbedTLS gcm_gen_table. We also verify, via pyca cryptography, that H = AES-256-ECB(key,0).
No key material is printed.
"""
import struct
from unicorn import *
from unicorn.arm64_const import *
import crypto_common as cc

KEY_VA = 0x1758b
KEY_LEN = 32
SNIPPET_START = 0x7dbf0
SNIPPET_END = 0x7dd1c  # 'b #0x7dd24'

def aes256_ecb_zero(key):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = Cipher(algorithms.AES(key), modes.ECB())
    e = c.encryptor()
    return e.update(b"\x00" * 16) + e.finalize()

def mbedtls_gen_table(H):
    # H is 16 bytes, big-endian split
    vh = int.from_bytes(H[0:8], "big")
    vl = int.from_bytes(H[8:16], "big")
    M = (1 << 64) - 1
    HH = [0] * 16
    HL = [0] * 16
    HH[8] = vh
    HL[8] = vl
    i = 4
    while i > 0:
        T = (vl & 1) * 0xe1000000
        vl = ((vh << 63) | (vl >> 1)) & M
        vh = ((vh >> 1) ^ (T << 32)) & M
        HL[i] = vl
        HH[i] = vh
        i >>= 1
    i = 2
    while i < 16:
        vh = HH[i]; vl = HL[i]
        for j in range(1, i):
            HH[i + j] = vh ^ HH[j]
            HL[i + j] = vl ^ HL[j]
        i <<= 1
    return HH, HL

def run_snippet(H):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    # map RX segments containing the snippet
    for p_off, p_va, p_fsz, p_msz, fl in cc.SEGS:
        if fl & 1:
            base = p_va & ~0xfff
            end = (p_va + p_msz + 0xfff) & ~0xfff
            size = end - base
            mu.mem_map(base, size, UC_PROT_ALL)
            mu.mem_write(p_va, cc.DATA[p_off:p_off + p_fsz])
    STACK = 0x40000000; mu.mem_map(STACK, 0x10000)
    CTX = 0x41000000; mu.mem_map(CTX, 0x1000)
    sp = STACK + 0x800
    mu.reg_write(UC_ARM64_REG_SP, sp)
    mu.reg_write(UC_ARM64_REG_X19, CTX)
    # place H at sp+8 .. sp+0x18 (output of block encrypt)
    mu.mem_write(sp + 8, H)
    mu.emu_start(SNIPPET_START, SNIPPET_END)
    table = mu.mem_read(CTX + 0x50, 0x118)  # cover +0x50..+0x168
    return bytes(table)

def main():
    key = cc.read_va(KEY_VA, KEY_LEN)
    H = aes256_ecb_zero(key)
    print("[machine] H = AES256_ECB(default_key, 0) computed (16 bytes, value withheld)")
    HH, HL = mbedtls_gen_table(H)
    table = run_snippet(H)
    # The context stores 16 stp pairs from +0x58. Read them as 8-byte LE words.
    words = [struct.unpack_from("<Q", table, off - 0x50)[0] for off in range(0x50, 0x168, 8)]
    # Print the raw words captured (offset -> word) so we can match layout.
    captured = {}
    for idx, off in enumerate(range(0x50, 0x168, 8)):
        captured[off] = words[idx]

    # mbedTLS stores HL[i]/HH[i] as native-endian u64. The code did 'rev' => big-endian H
    # handling. Try to match: build the set of expected 8-byte values.
    exp_vals = set()
    for i in range(16):
        exp_vals.add(HH[i]); exp_vals.add(HL[i])
    cap_vals = set(words)
    # how many captured words are explained by the mbedTLS table?
    intable = sum(1 for w in words if w in exp_vals or w == 0)
    print("[machine] captured %d context words in +0x50..+0x168" % len(words))
    print("[machine] words explained by mbedTLS gen_table(H) (as LE u64): %d / %d" % (intable, len(words)))
    # Also try byteswapped match
    def bswap(x): return int.from_bytes(x.to_bytes(8, "little"), "big")
    intable_be = sum(1 for w in words if bswap(w) in exp_vals or w == 0)
    print("[machine] words explained if interpreted byteswapped: %d / %d" % (intable_be, len(words)))

    # Now attempt the precise mapping: find for each context slot which (HH/HL, index) it is.
    lookup = {}
    for i in range(16):
        lookup.setdefault(HH[i], []).append(("HH", i))
        lookup.setdefault(HL[i], []).append(("HL", i))
    print("\n[machine] context word layout (offset: matches):")
    for off in range(0x50, 0x168, 8):
        w = captured[off]
        m = lookup.get(w) or lookup.get(bswap(w))
        tag = "ZERO" if w == 0 else (",".join("%s[%d]" % (t, i) for t, i in m) if m else "??")
        print("  +%03x: %016x  %s" % (off, w, tag))

if __name__ == "__main__":
    main()
