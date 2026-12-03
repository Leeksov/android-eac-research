"""checksum2: pure-Python end-to-end model of both JNI_OnLoad code checksums (no Unicorn).

  mix(a, w, K) = K*g(K*(a^w)),  g(y) = y ^ ((y>>32) >> (y>>60))          (all mod 2^64)
  T(a, K)      = mix(a, 0, K) ^ a                                          (Davies-Meyer style feed-forward)

  pass p in {1,2}:
    acc_i  = seed_i ; for each 32-byte stripe s of [0x35550, 0xB7FF0): acc_i = mix(acc_i, s[8i], Kh)
    n_i    = T(acc_i, Kt_i)                      (0x266344 v1 / 0x1F9094 v1)
    n      = native(n, [0xC8000, 0x304000), Kh)  (0x36BD8 / 0x36C9C: same lane update)
    U = T(n_0, Kt_0) ^ T(n_1, Kt_1) ; V = T(n_2, Kt_2) ^ T(n_3, Kt_3)
    pass  <=>  U ^ V == mix(R, 0, Kr)  and  (ctx[0x168] & 1)
  The image is read through the PT_LOAD mapping (read_q from checksum_model).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_jni_text_checksum import SEGMENTS

M = (1 << 64) - 1
RX1 = (0x35550, 0xB7FF0)          # protected-loop range (16 725 stripes; the last 16 bytes of the segment unread)
RX2 = (0xC8000, 0x304000)         # native-helper range (73 728 stripes)

PASSES = {
    1: dict(seeds=(0x12670, 0x12678, 0x127C0, 0x127C8), Kh=0xC7A70E11B1D5A9F7,
            Kt=(0x6BE067FFEDE22C5F, 0xE92FCB9F091DAA65, 0xA04A269122424079, 0xBCB3117B2C415DA1),
            Kt_slots=(0x80, 0x250, 0x248, 0x1F0), R=0x12978, Kr=0x9B83C5576CF55287,
            lane_slots=(0x2D0, 0x2C0, 0x148, 0xE0), enc_U=0xEB8339E556F5883D, enc_V=0xDB3B4DE2FAB16E6F,
            enc_note="U = 0xEB8339E556F5883D*ctx[0x2C0], V = 0xDB3B4DE2FAB16E6F*ctx[0x2D0] (decode at 0x15E7B8/0x15E788)"),
    2: dict(seeds=(0x127D0, 0x127D8, 0x12650, 0x12658), Kh=0x0B670DE75B11D669,
            Kt=(0x0F3B5AD1A158B369, 0x42E525C58FEF6C69, 0x9BFA743A22BC35CF, 0x05EF864524F2C4A9),
            Kt_slots=(0x1F0, 0x2B0, 0x250, 0x248), R=0x129D8, Kr=0x79298C6F09973729,
            lane_slots=(0x2D0, 0x2C0, 0x148, 0xE0), enc_U=0xAB56E64E7751821F, enc_V=0xCE13E3D426A26B7D,
            enc_note="ctx[0x2C0] = 0xAB56E64E7751821F*U, ctx[0x2D0] = 0xCE13E3D426A26B7D*V at the dispatch entry"),
}


def g(y): return y ^ ((y >> 32) >> (y >> 60))
def mix(a, w, K): return (K * g((K * (a ^ w)) & M)) & M
def T(a, K): return mix(a, 0, K) ^ a


class Image:
    """virtual-address view of the PT_LOAD segments, with optional byte patches"""
    def __init__(self, patch: dict[int, int] | None = None):
        self.segs = [(v, bytearray(d)) for v, _, d, _ in SEGMENTS]
        for a, b in (patch or {}).items():
            for v, d in self.segs:
                if v <= a < v + len(d): d[a - v] = b

    def q(self, a):
        for v, d in self.segs:
            if v <= a < v + len(d): return int.from_bytes(d[a - v:a - v + 8], 'little')
        return 0

    def byte(self, a):
        for v, d in self.segs:
            if v <= a < v + len(d): return d[a - v]
        return 0

    def words(self, lo, hi):
        for v, d in self.segs:
            if v <= lo and hi <= v + len(d):
                mv = memoryview(bytes(d[lo - v:hi - v])).cast('Q'); return mv
        raise ValueError(hex(lo))


def lanes(acc, img, lo, hi, K):
    a0, a1, a2, a3 = acc
    w = img.words(lo, hi)
    for i in range(0, len(w), 4):
        a0 = mix(a0, w[i], K); a1 = mix(a1, w[i + 1], K); a2 = mix(a2, w[i + 2], K); a3 = mix(a3, w[i + 3], K)
    return [a0, a1, a2, a3]


def run_pass(p, img, seeds=None, flag168=1):
    P = PASSES[p]
    acc = list(seeds) if seeds else [img.q(a) for a in P['seeds']]
    loop = lanes(acc, img, *RX1, P['Kh'])
    nin = [T(a, k) for a, k in zip(loop, P['Kt'])]
    nout = lanes(nin, img, *RX2, P['Kh'])
    U = T(nout[0], P['Kt'][0]) ^ T(nout[1], P['Kt'][1])
    V = T(nout[2], P['Kt'][2]) ^ T(nout[3], P['Kt'][3])
    ref = mix(img.q(P['R']), 0, P['Kr'])
    return dict(seeds=acc, loop=loop, native_in=nin, native_out=nout, U=U, V=V, X=U ^ V, ref=ref,
                natural=(U ^ V) == ref and bool(flag168 & 1))


if __name__ == '__main__':
    img = Image()
    for p in (1, 2):
        r = run_pass(p, img)
        print(p, {k: ([hex(x) for x in v] if isinstance(v, list) else hex(v) if isinstance(v, int) and not isinstance(v, bool) else v) for k, v in r.items()})
