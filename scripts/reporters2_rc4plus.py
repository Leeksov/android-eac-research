"""Record stage-2 cipher as reconstructed from the synthetic tap (reporters2_rc4_tap.py):
RC4 KSA keyed with the 32-byte record trailer (4 x PRNG 0x6E340 u64, little-endian), then an
RC4+-style PRGA. `variant` selects the output-combination hypothesis under test."""
def ksa(key):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255; S[i], S[j] = S[j], S[i]
    return S

def keystream(key, n, variant='C'):
    S = ksa(key); i = j = 0; out = []
    for _ in range(n):
        i = (i + 1) & 255; j = (j + S[i]) & 255; S[i], S[j] = S[j], S[i]
        t = (S[i] + S[j]) & 255
        t2 = (S[((i << 5) ^ (j >> 3)) & 255] + S[((j << 5) ^ (i >> 3)) & 255]) & 255
        a = (S[t] + S[t2 ^ 0xAA]) & 255
        if variant == 'A':          # published RC4+ third index
            out.append(a ^ S[(j + S[j]) & 255])
        elif variant == 'B':
            out.append(a ^ S[t])
        else:                       # 'C' = observed in libeac: index j + S[i] (after swap)
            out.append(a ^ S[(j + S[i]) & 255])
    return bytes(out)

def crypt(data, key, variant='C'):
    return bytes(x ^ y for x, y in zip(data, keystream(key, len(data), variant)))
