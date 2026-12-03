"""Prove the entry-derived successor of libeac block 0x1804B4.

Preconditions come from the directly preceding JNI_OnLoad trampoline: the
context base offset at +0x8 and the state literal written at +0x310.
"""

import z3


v83, v148, v150, v142, v118, v117 = z3.BitVecs(
    "v83 v148 v150 v142 v118 v117", 64
)
b = v148 - v150
original = (
    v83 - v148 + v150 + b * v142
    + (b - b * v142 + 2080) * v118
    + (b - b * v142 - (b - b * v142 + 2080) * v118 + 40940) * v117
    + 830834
)
c = b * (1 - v142)
reduced = v83 + 830834 - c + (c + 2080) * v118 + (
    c - (c + 2080) * v118 + 40940
) * v117
solver = z3.Solver()
solver.add(original != reduced)
result = solver.check()
print("64-bit rewrite equivalence:", result)
if result != z3.unsat:
    raise SystemExit("rewrite is not proven")

observed = {
    v83: (1 << 64) - 0xB62,
    v148: 0x1ED4,
    v150: 0,
    v142: 0,
    v118: 0,
    v117: 0,
}
value = z3.simplify(
    z3.substitute(reduced, *((variable, z3.BitVecVal(number, 64)) for variable, number in observed.items()))
).as_long()
print("observed-path successor:", hex(value))
if value != 0xC833C:
    raise SystemExit("observed-path successor mismatch")

# 0x2ADD68 writes this state at context+0x310 before the straight-line block.
state = 0x68DF3E0A9EBABA53
assert state <= 0x9802FD4C48BCA371  # forces v170=0 and v173=0
assert state <= 0x792E7B9A28B53DC3  # forces v167=0 and v168=0
assert state > 0x61D4375458E511F1   # forces v108=1
assert state & 1                      # forces v129 low bit=1, hence v133=1

# v128 is a Boolean expression whose value need not be solved. v116 is also
# unrestricted here. The selected path algebra cancels both of them.
unknown_v128 = z3.BitVec("unknown_v128", 64)
unknown_v116 = z3.BitVec("unknown_v116", 32)
state32 = z3.BitVecVal(state & 0xFFFFFFFF, 32)
v133_from_entry = z3.ZeroExt(32, unknown_v116 | state32) & 1
solver = z3.Solver()
solver.add(v133_from_entry != 1)
if solver.check() != z3.unsat:
    raise SystemExit("v133=1 was not proven")

v137_low32 = z3.BitVecVal(-7892, 32) - z3.BitVecVal(41296, 32) * z3.Extract(31, 0, unknown_v128)
v148_from_entry = -41296 * unknown_v128 - z3.SignExt(32, v137_low32)
solver = z3.Solver()
solver.add(z3.Or(unknown_v128 == 0, unknown_v128 == 1))
solver.add(v148_from_entry != 0x1ED4)
if solver.check() != z3.unsat:
    raise SystemExit("v148=0x1ED4 was not proven")

# The fixed comparisons above imply v117=v118=v142=v167=0, so v150=0.
# 0xC817C..0xC818C sets context+0x8 to -0xB62 in this zero-based image.
entry_target = ((-0xB62) + 830834 - 0x1ED4) & ((1 << 64) - 1)
if entry_target != 0xC833C:
    raise SystemExit("entry-derived successor mismatch")
print("entry-derived successor under stated preconditions:", hex(entry_target))

# The same handler has two other literal-state predecessors. Prove a safe
# successor set for each without assuming opaque predicates are dead.
all_states = {
    0x7E40F9176C9A60AB: {0xCAB4C, 0xCA210},
    0x68DF3E0A9EBABA53: {0xC833C},
    0x434C94AB251826B1: {0xCA210, 0xD4360},
}
for literal, allowed in all_states.items():
    assert literal <= 0x9802FD4C48BCA371  # forces v117=v118=0
    b128 = z3.BitVec(f"v128_{literal:x}", 64)
    b142 = z3.BitVec(f"v142_{literal:x}", 64)
    v133_lit = int(literal > 0x61D4375458E511F1 and bool(literal & 1))
    v167_lit = int(literal > 0x792E7B9A28B53DC3 and bool(literal & 1))
    v142_lit = b142 if literal > 0x792E7B9A28B53DC3 else z3.BitVecVal(0, 64)
    v137_lit = z3.BitVecVal(-7892, 32) - z3.BitVecVal(41296, 32) * z3.Extract(31, 0, b128)
    v148_lit = -41296 * b128 - z3.SignExt(32, v137_lit) * v133_lit
    v150_lit = (v148_lit + 2364) * v167_lit
    target_lit = z3.BitVecVal((1 << 64) - 0xB62, 64) + 830834 - (v148_lit - v150_lit) * (1 - v142_lit)
    proof = z3.Solver()
    proof.add(z3.Or(b128 == 0, b128 == 1), z3.Or(b142 == 0, b142 == 1))
    proof.add(z3.And(*[target_lit != address for address in allowed]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"successor-set proof failed for {literal:#x}")
    print(f"state {literal:#x} successors:", ", ".join(hex(a) for a in sorted(allowed)))
