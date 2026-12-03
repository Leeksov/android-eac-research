"""CRC-32C (Castagnoli, reflected 0x82F63B78) exactly as libeac 0x5390C: table at 0x1694C, caller-supplied
init, no final xor. Static evidence: table[1] = 0xF26B8303."""
def _tab():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t
T = _tab()
def crc(data, init=0):
    c = init
    for b in data:
        c = T[(b ^ c) & 0xFF] ^ (c >> 8)
    return c
