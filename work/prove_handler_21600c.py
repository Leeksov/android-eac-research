"""Prove paired (next-state, target) sets for block 0x21600C."""

import z3


MASK = (1 << 64) - 1
DELTA = MASK + 1 - 0xB62
A = 0xA95480F72FE9A506
B = 0x62364894B46E7DE0
C = 0x7C00D53CC5DA7ADC
D = 0x7F679F8CC5B787F9
E = 0xD481A17968214DEC
F = 0x602ACF4BEE415F28
G = 0x93E9141BE82B824E
H = 0x53D94CF9AFF67014
I = 0x92F2B9EB4D4F0C32
CASES = {
    0x4798B9770268512F: {(0x4DFE4, 0xCA7D0), (0x125A59781306942B, 0xC99F0)},
    0x29CCE08415A4F547: {(0x4CCD8, 0xCB7D0), (0x4CCD8, 0xD67F0)},
    0x34428EC640AF8CBD: {(0x4DEC0, 0xCFBCC)},
    0x9EAF7D24B449C2A5: {(0x4C100, 0xCAE04), (0x4C100, 0xD3E04)},
}
for state, allowed_pairs in CASES.items():
    assert state & 1
    b16 = int(state > 0x68856B77CF1F617B)
    b31 = int(state > 0x3CB267A1098CEA47)
    b33 = int(state > 0x2CF3F2D01828889B)
    v17 = z3.BitVec(f"v17_{state:x}", 64)
    v32 = z3.BitVec(f"v32_{state:x}", 64)
    v44 = z3.BitVec(f"v44_{state:x}", 64)
    proof = z3.Solver()
    for selector in (v17, v32, v44):
        proof.add(z3.Or(selector == 0, selector == 1))
    if not b16:
        proof.add(v17 == 0)
    if not b31:
        proof.add(v32 == 0)

    delta = z3.BitVecVal(DELTA, 64)
    s = z3.BitVecVal(state, 64)
    v18 = v17 | b16
    v45 = -45088 * v44 + 17404
    v47 = -45088 * v44 - b33 * v45
    v50 = (v47 - 4096) * b31
    v52 = v47 - v50
    v51 = delta + 45088 * v44 + b33 * v45
    target = (
        v51 + v50 + (v52 - 7648) * v32
        + (v52 - (v52 - 7648) * v32 - 2508) * b16
        + (v52 - (v52 - 7648) * v32
           - (v52 - (v52 - 7648) * v32 - 2508) * b16 + 34356) * v17
        + 836402
    )

    v48 = b33 * ((s ^ E) - (s ^ A) - F)
    v54 = ((s ^ G) - ((s ^ A) + v48) - H) * b31
    v55 = (I - ((s ^ A) + v48 + delta) - v54) * v32
    next_state = (
        delta + (s ^ A) + v48 + v54 + v55
        + ((s ^ B) - ((s ^ A) + v48) - v54 - v55 - C) * v18 + D
    )
    proof.add(z3.And(*[z3.Or(next_state != n, target != t) for n, t in allowed_pairs]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"paired transition proof failed for {state:#x}: {proof.check()}")
    print(hex(state),"transitions",[(hex(n),hex(t)) for n,t in sorted(allowed_pairs)])
