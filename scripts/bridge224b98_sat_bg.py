"""Background bit-blast SAT attempt: v664 && v166 != 0 at 0x2225F8 (long timeout).
Expected to time out; recorded only as evidence of SAT difficulty."""
import json, sys, time
from pathlib import Path
import z3
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hashpred_solve import sat_uniqueness
spec = json.loads((Path(__file__).resolve().parent / "hashpred_spec_2225f8_v664.json").read_text())
spec = {"c0": int(spec["c0"], 16), "equations": [[int(c, 16), int(k, 16)] for c, k in spec["equations"]]}
t = int(sys.argv[1]) if len(sys.argv) > 1 else 3600
r = sat_uniqueness(spec, [0], t)
(Path(__file__).resolve().parent / "bridge224b98_sat_bg.json").write_text(json.dumps(r, indent=2) + "\n")
print(r)
