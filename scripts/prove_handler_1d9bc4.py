"""Conservative paired transition sets for divergent handler 0x1D9BC4."""

import z3


MASK = (1 << 64) - 1
DELTA = MASK + 1 - 0xB62
X = 0xFB975BEF51BD2F05
A = 0x2470FDC64F03F552
C2 = 0x175118DC7726DC57
J = 0xD8DF9962F8D1FB00
CJ = 0x72A7B580ECF69865
K = 0x03C73B1EA6329145
CK = 0x329A5143F2493C42
D = 0x3B5B5573A9E61512
CASES = {
    0xF4F9C0CEEE5A9AEB: {(0x4D91C, 0xD3804)},
    0x89236C6991FBF40B: {(0x6B120, 0xCF39C), (0x4E760, 0xD6E20), (0x4E760, 0xD2808)},
    0x3F33F16307A3914D: {(0x4C7F8, 0xCECCC), (0x4C7F8, 0xCC6CC)},
}
for state, allowed_pairs in CASES.items():
    assert state & 1
    b36 = int(state > 0x870458FED501EC7B)
    b18 = int(state > 0xC2468380681ED19F)
    p = z3.BitVec(f"v39_{state:x}", 64)
    q = z3.BitVec(f"v38_{state:x}", 64)
    r = z3.BitVec(f"v44_{state:x}", 64)
    m = z3.BitVec(f"v54_{state:x}", 64)
    proof = z3.Solver()
    for selector in (p, q, r, m):
        proof.add(z3.Or(selector == 0, selector == 1))
    if not b36:
        proof.add(p == 0, q == 0)
    if b18:
        proof.add(r == 1)
    else:  # v9 is forced zero at 0x1D9D40, and v18 is zero
        proof.add(r == 0)

    delta = z3.BitVecVal(DELTA, 64)
    s = z3.BitVecVal(state, 64)
    v55 = 9728 * m + 15164
    v56 = 9728 * m - v55 * b36
    target = (
        delta - 9728 * m + v55 * b36 + p * (v56 + 33108)
        + (v56 - p * (v56 + 33108) + 1744) * q
        + (v56 - p * (v56 + 33108)
           - (v56 - p * (v56 + 33108) + 1744) * q + 19256) * r
        + 849966
    )
    v43 = s ^ X
    v52 = (p | b36) * ((s ^ A) - (s ^ X) + C2)
    v60 = ((s ^ J) - (v43 + v52) + CJ) * q
    next_state = (
        delta + v43 + v52 + v60
        + ((s ^ K) - (v43 + v52) - v60 - CK) * r + D
    )
    proof.add(z3.And(*[z3.Or(next_state != n, target != t) for n, t in allowed_pairs]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"transition-set proof failed for {state:#x}: {proof.check()}")
    print(hex(state),"pairs",[(hex(n),hex(t)) for n,t in sorted(allowed_pairs)])
