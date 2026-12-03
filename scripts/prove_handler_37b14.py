"""Entry-state exit and next-state proofs for protected block 0x37B14."""

import z3


DELTA = (1 << 64) - 0xB62
THRESHOLD = 0x86F271ABD3764631
STATES = {
    0x963CDFA1D5DB2615: {0xD1CD0},
    0x222A8C2B799C43CB: {0xCE908, 0xCCB28},
}
MASK = (1 << 64) - 1
for state, allowed in STATES.items():
    # Hex-Rays 0x37D14..0x37D34: v29 is 1 for an odd state above the
    # threshold; below it, v28 is forced 0 and v29 is 0.
    v29 = int(state > THRESHOLD and bool(state & 1))
    assert state & 1
    v33 = z3.BitVec(f"v33_{state:x}", 64)
    target = z3.BitVecVal(DELTA, 64) - 7648 * v33 + v29 * (7648 * v33 + 13256) + 849002
    solver = z3.Solver()
    solver.add(z3.Or(v33 == 0, v33 == 1))
    solver.add(z3.And(*[target != candidate for candidate in allowed]))
    if solver.check() != z3.unsat:
        raise SystemExit(f"exit-set proof failed for {state:#x}")
    next_state = (DELTA - 0x6339928E3A552A18 + (state ^ 0x41131EA543C1534D)) & MASK
    print(hex(state),"next state",hex(next_state),"exits",sorted(hex(x) for x in allowed))
