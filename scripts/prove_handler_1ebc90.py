"""Prove paired (next-state, target) sets for block 0x1EBC90."""

import z3


MASK = (1 << 64) - 1
DELTA = MASK + 1 - 0xB62
H = 0x847F083E90F6CD0A
A = 0x7B80F7C16F0932F6
K = 0x69FA3B33052613F8
B = 0x25B9C0C30E637394
C = 0x3EC1097A02754806
D = 0x744B28FAC687227D
assert (H + A) & MASK == 0

CASES = {
    0xBF9B29DBAFBA4383: {(0xA50EDC7C1610E85, 0xC8728), (0xEFCC20BC35905573, 0xD10D4)},
    0x37FC016DB6AD46F7: {(D, 0xCCB14)},
    0xEFCC20BC35905573: {(0x4F5FC, 0xD7B5C)},
    0x676F91EE8BD5177B: {(D, 0xCE550), (0xEFCC20BC35905573, 0xD10D4)},
}
for state, allowed_pairs in CASES.items():
    assert state & 1
    a = int(state > 0x5C4FC6CE577193E3)
    b = int(state > 0x9CD22E19EF4B1FFD)
    d = int(state > 0xC1527D0503CC00EF)
    v15 = z3.BitVec(f"v15_{state:x}", 64)
    c = z3.BitVec(f"v35_{state:x}", 64)
    v17 = H * v15
    v22 = 17856 - 6716 * a
    v27 = -6716 * a - v15 * v22
    v29 = (v27 - 17388) * b
    v32 = v27 - v29
    v37 = z3.BitVecVal(DELTA, 64) + 6716 * a + v15 * v22
    target = v37 + v29 + (v32 + 17856) * c + (v32 - (v32 + 17856) * c + 45128) * d + 841334

    v30 = (v17 - K) * b
    v34 = v17 - v30
    next_state = (
        v30 + A * v15 + (v34 + A) * c
        + (v34 + DELTA + (state ^ B) - (v34 + A) * c - C) * d + D
    )
    proof = z3.Solver()
    proof.add(z3.Or(v15 == 0, v15 == 1), z3.Or(c == 0, c == 1))
    if not a:
        proof.add(v15 == 0)
    if not b:
        proof.add(c == 0)
    proof.add(z3.And(*[z3.Or(next_state != n, target != t) for n, t in allowed_pairs]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"paired transition proof failed for {state:#x}: {proof.check()}")
    print(hex(state),"transitions",[(hex(n),hex(t)) for n,t in sorted(allowed_pairs)])
