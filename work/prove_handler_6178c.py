"""State-specific next-state and successor proofs for block 0x6178C."""

import z3


M = (1 << 64) - 1
DELTA = M + 1 - 0xB62
A = 0x4AAED34CF3A6921E
B = 0x32F375418B108A34
C = 0x68C456C14408C84C
D = 0x8BC26C85C147521A
K = 0x1C5F07311FF1CB2D
E = 0x0E858693588072A4
F = 0x1C5F07311FE5368F
CASES = {
    0x56F1D47DEC4C944F: (0x4C460, {0xD3134, 0xD6488}),
    0x8824EBEBBECD297F: (0xC893C, {0xD0AD4}),
    0xA126E141B92C953F: (0x61290, {0xD6488}),
    0x8169C52E50F20601: (0x61290, {0xCC06C, 0xD5AAC}),
}
for state, (expected_state, allowed_targets) in CASES.items():
    assert state & 1
    a = int(state > 0x66DA254D835CCB1D)
    q = int(state > 0x855903F4C0BA09DB)
    r = int(state > 0x9B196FB775847F7F)
    s = z3.BitVecVal(state, 64)
    delta = z3.BitVecVal(DELTA, 64)
    v40 = (s ^ A) + a * ((s ^ B) - (s ^ A) + C)
    next_state = v40 + delta + (K - v40) * q + ((s ^ D) - v40 - (K - v40) * q - E) * r - F
    proof = z3.Solver()
    proof.add(next_state != expected_state)
    if proof.check() != z3.unsat:
        raise SystemExit(f"next-state proof failed for {state:#x}")

    p = z3.BitVec(f"v23_{state:x}", 64)
    v37 = z3.BitVec(f"v37_{state:x}", 64)
    p_effective = p if a else z3.BitVecVal(0, 64)
    v38 = -13140 * v37 - 28872
    v39 = -13140 * v37 - v38 * a
    target = (
        delta + 13140 * v37 + v38 * a
        + (v39 + 10616) * p_effective
        + (v39 - (v39 + 10616) * p_effective - 9824) * q
        + (v39 - (v39 + 10616) * p_effective
           - (v39 - (v39 + 10616) * p_effective - 9824) * q + 13140) * r
        + 867478
    )
    proof = z3.Solver()
    proof.add(z3.Or(p == 0, p == 1), z3.Or(v37 == 0, v37 == 1))
    proof.add(z3.And(*[target != candidate for candidate in allowed_targets]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"target-set proof failed for {state:#x}")
    print(hex(state),"next state",hex(expected_state),"targets",sorted(hex(x) for x in allowed_targets))
