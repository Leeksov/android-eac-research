"""Is the hashed predicate v674 of 0x1DEA88 true only at v750 = 0x3F?

v674 (0x1E0664) is a conjunction of three 64-bit hash equalities over
v750 = 0x89BFE1D53611BDA1*ctx[0]. It holds at v750 = 0x3F (checked
concretely). This asks a bit-blasted SAT solver for any other solution.
"""
import json, sys, time
from pathlib import Path
import z3
from analyze_1dea88_selector import hexrays_selector, STATE

ROOT = Path(__file__).resolve().parents[1]
timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 600
v750 = z3.BitVec("v750", 64)
model = hexrays_selector(v750, z3.BitVecVal(STATE, 64))
assert z3.is_true(z3.simplify(z3.substitute(model["v674"], (v750, z3.BitVecVal(0x3F, 64)))))
goal = z3.Goal(); goal.add(model["v674"], v750 != 0x3F)
tactic = z3.Then("simplify", "bit-blast", "sat")
solver = tactic.solver(); solver.add(goal.as_expr()); solver.set("timeout", timeout * 1000)
t = time.time(); status = str(solver.check()); seconds = round(time.time() - t, 1)
res = {"claim": "v674 => v750 == 0x3F", "query": "v674 && v750 != 0x3F", "status": status, "seconds": seconds,
       "model": hex(solver.model()[v750].as_long()) if status == "sat" else None}
(ROOT / "outputs/libeac-jni-1dea88-v674-uniqueness.json").write_text(json.dumps(res, indent=2) + "\n")
print(res)
