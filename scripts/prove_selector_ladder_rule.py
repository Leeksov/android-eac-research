"""Prove the arithmetic selector-ladder normalization used by EAC handlers.

If each selector is Boolean, `current += (replacement-current)*selector`
selects the last true replacement. This rule captures the repeated nested
MBA control-transfer shape but says nothing about selector reachability.
"""

import itertools
import z3


def arithmetic_ladder(initial, selectors, replacements):
    current = initial
    for selector, replacement in zip(selectors, replacements):
        current = current + (replacement - current) * selector
    return current


def priority_form(initial, selectors, replacements):
    current = initial
    for selector, replacement in zip(selectors, replacements):
        current = z3.If(selector == 1, replacement, current)
    return current


def prove_boolean_cases(left, right, selectors, label):
    for values in itertools.product((0, 1), repeat=len(selectors)):
        substitutions = tuple((selector, z3.BitVecVal(value, 64)) for selector, value in zip(selectors, values))
        difference = z3.simplify(z3.substitute(left - right, *substitutions))
        solver = z3.Solver()
        solver.set(timeout=1000)
        solver.add(difference != 0)
        if solver.check() != z3.unsat:
            raise SystemExit(f"{label} failed for selector values {values}")
    print(label, "exhaustive Boolean cases:", 1 << len(selectors))


for count in range(1, 5):
    initial = z3.BitVec(f"initial_{count}", 64)
    selectors = [z3.BitVec(f"selector_{count}_{i}", 64) for i in range(count)]
    replacements = [z3.BitVec(f"replacement_{count}_{i}", 64) for i in range(count)]
    prove_boolean_cases(
        arithmetic_ladder(initial, selectors, replacements),
        priority_form(initial, selectors, replacements),
        selectors,
        f"{count}-selector 64-bit ladder",
    )

# Match the raw target expression at libeac 0x280960 to this normal form.
base = z3.BitVec("base_280388", 64)
a, b, c = z3.BitVecs("v43_280388 v44_280388 w_280388", 64)
raw = (
    base + 853070 + 21968 * a
    + (-21968 * a - 6236) * b
    + (-21968 * a - (-21968 * a - 6236) * b + 19772) * c
)
normalized = arithmetic_ladder(
    base + 853070,
    (a, b, c),
    (base + 875038, base + 846834, base + 872842),
)
prove_boolean_cases(raw, normalized, (a, b, c), "0x280960 raw expression")

# Independent instance at 0x1DA22C, with an unknown residual v56.
base2, residual = z3.BitVecs("base_1da22c residual_v56", 64)
p, q, r = z3.BitVecs("v39_1da22c v38_1da22c v44_1da22c", 64)
raw2 = (
    base2 - residual
    + p * (residual + 33108)
    + (residual - p * (residual + 33108) + 1744) * q
    + (residual - p * (residual + 33108)
       - (residual - p * (residual + 33108) + 1744) * q + 19256) * r
    + 849966
)
normalized2 = arithmetic_ladder(
    base2 + 849966 - residual,
    (p, q, r),
    (base2 + 883074, base2 + 851710, base2 + 869222),
)
prove_boolean_cases(raw2, normalized2, (p, q, r), "0x1DA22C raw expression")
