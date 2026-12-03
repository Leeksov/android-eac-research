"""Prove paired (next-state, target) sets for block 0x23FA04."""

import z3


MASK = (1 << 64) - 1
DELTA = MASK + 1 - 0xB62
C1 = 0x6C9B200BD939E8FB
K = 0x209D824E7D8B8948
M = 0x0E62C29100C4A0DB
C2 = 0xCD33A89EEEC89D63
N = 0x1552EAB3B0922884
P = 0x209D824E7D7E6042
CASES = {
    0x4C06A245A4B05F9F: {(0xB4BC0, 0xD173C), (0xB4BC0, 0xCAC20)},
    0x90940429AFEE6883: {(0xD1DA4, 0xC8CA8), (0xEDC5404283464099, 0xCB5F0)},
    0xC6793F042239B9A3: {(0x4E1A0, 0xCAC20)},
    0x0C54A0CBF39EDE8B: {(0x4031FE71AD28CACC, 0xD2510)},
}
for state, allowed_pairs in CASES.items():
    assert state & 1
    a = int(state > 0x47494BCDD3609A1D)
    p = int(state > 0x5D6C7EAB1CBC0EE3)
    r = int(state > 0x90A72322BB6829F5)
    v45 = z3.BitVec(f"v45_{state:x}", 64)
    v37 = z3.BitVec(f"v37_{state:x}", 64)
    proof = z3.Solver()
    proof.add(z3.Or(v45 == 0, v45 == 1), z3.Or(v37 == 0, v37 == 1))
    if not a:  # v9 is forced zero at 0x23FE7C
        proof.add(v45 == 0)
    if not p:  # v34 is forced zero at 0x23FDA0
        proof.add(v37 == 0)

    v46 = 3540 * a - 30960
    v49 = 3540 * a - v45 * v46
    delta = z3.BitVecVal(DELTA, 64)
    target = (
        delta - 3540 * a + v45 * v46
        + (v49 - 39016) * p
        + (v49 - (v49 - 39016) * p - 28448) * v37
        + (v49 - (v49 - 39016) * p
           - (v49 - (v49 - 39016) * p - 28448) * v37 - 30960) * r
        + 864370
    )
    s = z3.BitVecVal(state, 64)
    v44 = (s ^ C1) + p * (K - (s ^ C1))
    next_state = (
        v44 + delta + v37 * (M - (v44 + delta))
        + ((s ^ C2) - v44 - v37 * (M - (v44 + delta)) + N) * r - P
    )
    proof.add(z3.And(*[z3.Or(next_state != n, target != t) for n, t in allowed_pairs]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"paired transition proof failed for {state:#x}: {proof.check()}")
    print(hex(state),"transitions",[(hex(n),hex(t)) for n,t in sorted(allowed_pairs)])
