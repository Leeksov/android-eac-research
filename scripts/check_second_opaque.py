"""Check whether block 0x169E34's loop selector can be true.

This models the three equality expressions feeding v28/v37 in the Hex-Rays
listing. A solver timeout is inconclusive; do not turn it into a false-branch
claim. Confirmed instruction widths/shifts are a prerequisite to any proof.
"""

import z3


x = z3.BitVec("v14", 64)


def transform(constant: int) -> z3.BitVecRef:
    c = z3.BitVecVal(constant, 64)
    product = c * (x ^ c)
    shifted = z3.LShR(z3.LShR(product, 32), z3.LShR(product, 60))
    return c * (shifted ^ product)


requirements = [
    (0xD1EB8963F0903483, 0x6A0C4AC9993FCDBD),
    (0xE459D1CED6838DC7, 0x49DEB8607EE0ED22),
    (0xCA3A59A4B8859BC1, 0x100555CA500D2499),
]
solver = z3.Solver()
solver.set(timeout=20000)
first_constant, first_expected = requirements[0]
first_transform = transform(first_constant)
for constant, expected in requirements[1:]:
    # Eliminate v22: each equality must imply the same value of v22.
    solver.add((first_transform ^ transform(constant)) == (first_expected ^ expected))
result = solver.check()
print("v37 can be true (solver result):", result)
if result == z3.sat:
    model = solver.model()
    xv = model[x].as_long()
    yv = z3.simplify(z3.substitute(first_transform, (x, z3.BitVecVal(xv, 64)))).as_long() ^ first_expected
    print("witness v14/v22:", hex(xv), hex(yv))
elif result == z3.unknown:
    print("reason:", solver.reason_unknown())
