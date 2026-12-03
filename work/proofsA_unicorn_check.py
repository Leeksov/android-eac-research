"""proofs-A: extra Unicorn cross-check of newly derived exit sets on real bytes.

Usage: python3 work/proofsA_unicorn_check.py work/proof_<addr>_<kind>.json [...]
Runs devirt_probe (ARM64 Unicorn over outputs/libeac.so) from the handler
start with ctx+0x310 = literal state for extra random-context seeds and checks
that each observed (next state, target) - or target, for target-only proofs -
lies in the derived set.  Prints one JSON line per proof file.  Synthetic
samples only; agreement is a consistency check, not a proof.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BASE = Path(str(Path(__file__).resolve().parents[1]) + "")
sys.path.insert(0, str(BASE / "work"))
import devirt_probe  # noqa: E402

SEEDS = range(100, 108)
sampled = json.loads((BASE / "outputs/libeac-sampled-handler-exits.json").read_text())
entry_of = {(r["handler"], r["state"]): r for r in sampled["entries"]}

for path in sys.argv[1:]:
    proof = json.loads(Path(path).read_text())
    handler = proof["handler"]
    report = {"proof": Path(path).name, "handler": handler, "runs": 0, "incomplete": 0, "outside": [], "distinct_observed": {}}
    for state, case in proof["cases"].items():
        entry = entry_of[(handler, state)]
        allowed = {(t["next_state"], t["target"]) for t in case["transitions"]}
        paired = all(n is not None for n, _ in allowed)
        seen = set()
        for seed in SEEDS:
            regs: dict = {}
            _, _, pc, _mapped, error = devirt_probe.run(seed, block_start=int(handler, 16), context_state=int(state, 16), stop=int(entry["terminal"], 16), registers=regs)
            if error is not None or pc != int(entry["terminal"], 16):
                report["incomplete"] += 1
                continue
            report["runs"] += 1
            pair = (hex(int(regs["ctx_state"])), hex(int(regs[entry["branch_register"]])))
            seen.add(pair)
            ok = pair in allowed if paired else pair[1] in {t for _, t in allowed}
            if not ok:
                report["outside"].append({"state": state, "seed": seed, "observed": pair})
        report["distinct_observed"][state] = sorted(seen)
    print(json.dumps(report), flush=True)
