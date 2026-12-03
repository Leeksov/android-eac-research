"""Conservative paired transition sets for divergent handler 0x280388."""

import z3


MASK = (1 << 64) - 1
DELTA = MASK + 1 - 0xB62
K1 = 0xBBF80BC5F7AEFE0D
K2 = 0xDC0E90034312695F
K3 = 0xA2787BD508F97243
K4 = 0x25157C16029D2D79
K5 = 0x4405A2A3B663A598
K6 = 0x5667AA9F8ADAF22E
CASES = {
    0x12605EA5828093A9: {(0x95470, 0xCF8EC), (0x32763AA2CDED5B8D, 0xD4EBC)},
    0xC88884122910B0ED: {(0xC9D83A77699935AC, 0xCF8EC), (0x32763AA2CDED5B8D, 0xD4EBC), (0xF8E0267493D46471, 0xCE090), (0x4DEC8, 0xD4628)},
    0x49454110EF046F0D: {(0x4924F574A38577CC, 0xCF8EC), (0x32763AA2CDED5B8D, 0xD4EBC), (0xF8E0267493D46471, 0xCE090)},
}
for state, allowed_pairs in CASES.items():
    assert state & 1
    b44 = int(state > 0x17B87CF3A7F2C59F)
    b31 = int(state > 0xA35EED16645F1D6F)
    a = z3.BitVec(f"v43_{state:x}", 64)
    b = z3.BitVec(f"v44_{state:x}", 64)
    c = z3.BitVec(f"w_{state:x}", 64)
    proof = z3.Solver()
    for selector in (a, b, c):
        proof.add(z3.Or(selector == 0, selector == 1))
    if not b44:
        proof.add(b == 0)
    if not b31:
        proof.add(c == 0)

    delta = z3.BitVecVal(DELTA, 64)
    s = z3.BitVecVal(state, 64)
    p = delta + (s ^ K1)
    q = p + a * (K2 - p)
    next_state = (
        q + (K3 - q) * b
        + ((s ^ K4) - (s ^ K1) - a * (K2 - p) - (K3 - q) * b - K5) * c
        + K6
    )
    target = delta + 21968 * a + (-21968 * a - 6236) * b + (
        -21968 * a - (-21968 * a - 6236) * b + 19772
    ) * c + 853070
    proof.add(z3.And(*[z3.Or(next_state != n, target != t) for n, t in allowed_pairs]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"transition-set proof failed for {state:#x}: {proof.check()}")
    print(hex(state),"pairs",[(hex(n),hex(t)) for n,t in sorted(allowed_pairs)])
