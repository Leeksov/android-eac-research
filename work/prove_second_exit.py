"""Prove the two-successor set for protected block 0x169E34.

This block is reached from the synthetic JNI_OnLoad/FindClass path via
0x253D90 -> 0xCCF30, which supplies the state literal at context+0x310.
The proof does not establish whether the loop successor is reachable.
"""

import z3


state = 0xF54A78FB34929C45
assert state > 0xF05967AEB7FB1D29  # v33 = state & 1
assert state > 0x797BF130EC9DB0C3  # v44 = state & 1
assert state & 1

v64, v44, v46, v58, v33, v37 = z3.BitVecs(
    "v64 v44 v46 v58 v33 v37", 64
)
v50 = -17256 * v44
v53 = v50 - 3172
v54 = v50 - v46 * v53
original = (
    v64 + 17256 * v44 + v46 * v53 + v58
    + (v54 - v58 - 6884) * v33
    + (v54 - v58 - (v54 - v58 - 6884) * v33 + 8380) * v37
    + 834006
)
entry_reduced = v64 + 827122 + 15264 * v37
solver = z3.Solver()
solver.add(v44 == 1, v33 == 1, original != entry_reduced)
if solver.check() != z3.unsat:
    raise SystemExit("entry-constrained algebraic rewrite not proven")
print("entry-constrained 64-bit rewrite: unsat")

base = z3.BitVecVal((1 << 64) - 0xB62, 64)
target = z3.simplify(z3.substitute(entry_reduced, (v64, base)))
solver = z3.Solver()
solver.add(z3.Or(v37 == 0, v37 == 1))
solver.add(z3.And(target != 0xC9390, target != 0xCCF30))
if solver.check() != z3.unsat:
    raise SystemExit("two-successor set not proven")
print("entry-derived successor set: 0xC9390 or 0xCCF30")

# The other three exact state-thunk predecessors to this handler fix the same
# threshold selectors differently. v46 and v37 remain symbolic Booleans where
# not already forced by the literal.
all_states = {
    0x4EF7B0DE35763AA5: {0xCAE74},
    0xE7E027F354A7C017: {0xD5074},
    0xF54A78FB34929C45: {0xC9390, 0xCCF30},
    0x7E055A19DC1DF1F5: {0xCA210, 0xCF1DC},
}
for literal, allowed in all_states.items():
    assert literal & 1
    b46 = z3.BitVec(f"v46_{literal:x}", 64)
    b37 = z3.BitVec(f"v37_{literal:x}", 64)
    s33 = int(literal > 0xF05967AEB7FB1D29)
    s44 = int(literal > 0x797BF130EC9DB0C3)
    s55 = int(literal > 0xA7C70C341EE64D49)
    s37 = b37 if s33 else z3.BitVecVal(0, 64)
    s46 = b46 if s44 else z3.BitVecVal(0, 64)
    s50 = -17256 * s44
    s53 = s50 - 3172
    s54 = s50 - s46 * s53
    s58 = (s54 + 41472) * s55
    lit_target = (
        z3.BitVecVal((1 << 64) - 0xB62, 64)
        + 17256 * s44 + s46 * s53 + s58
        + (s54 - s58 - 6884) * s33
        + (s54 - s58 - (s54 - s58 - 6884) * s33 + 8380) * s37
        + 834006
    )
    proof = z3.Solver()
    proof.add(z3.Or(b46 == 0, b46 == 1), z3.Or(b37 == 0, b37 == 1))
    proof.add(z3.And(*[lit_target != address for address in allowed]))
    if proof.check() != z3.unsat:
        raise SystemExit(f"successor-set proof failed for {literal:#x}")
    print(f"state {literal:#x} successors:", ", ".join(hex(a) for a in sorted(allowed)))
