"""checksum2: recover (K1,K2) of a black-box map  T(a) = K2*g(K1*a),  g(y)=y^((y>>32)>>(y>>60))
from T(2^j), j=63..0 (bit-lifting DFS on K1, consistency on K2). Pure arithmetic."""
MASK = (1 << 64) - 1


def g(y):
    return y ^ ((y >> 32) >> (y >> 60))


def tz(x):
    return (x & -x).bit_length() - 1 if x else 64


def solve(Tpow):
    """Tpow[j] = T(2^j). returns list of (K1,K2)."""
    sols = []
    def dfs(j, k1, k2, k2bits):
        # k1 known mod 2^(64-j-1) -> extend by bit (63-j)... we iterate j from 63 down
        if j < 0:
            sols.append((k1, k2)); return
        nb = 63 - j  # new bit index of K1 needed for y = K1*2^j  (needs K1 mod 2^(64-j))
        for bit in ((1,) if nb == 0 else (0, 1)):
            c1 = k1 | (bit << nb)
            y = (c1 << j) & MASK
            gy = g(y); t = tz(gy)
            T = Tpow[j]
            if t == 64:
                if T == 0: dfs(j - 1, c1, k2, k2bits)
                continue
            if tz(T) < t: continue
            m = 64 - t
            kk = ((T >> t) * pow(gy >> t, -1, 1 << m)) & ((1 << m) - 1)
            common = min(m, k2bits)
            if (kk ^ k2) & ((1 << common) - 1): continue
            if m > k2bits: dfs(j - 1, c1, kk, m)
            else: dfs(j - 1, c1, k2, k2bits)
    dfs(63, 0, 0, 0)
    return sols


def T_of(k1, k2, a):
    return (k2 * g((k1 * a) & MASK)) & MASK
