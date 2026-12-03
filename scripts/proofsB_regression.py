"""proofs-B regression: rerun the automatic executor on every handler that already
has a machine-readable proof (work/proof_*.json) and compare exit sets."""
import glob, json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from proofsB_symexec import Executor, Unsupported, enumerate_pairs

ROOT = Path(__file__).resolve().parents[1]
rows = []
for path in sorted(glob.glob(str(ROOT / "scripts/proof_*.json"))):
    if "proof_config_" in path or "bridge" in path:
        continue
    rec = json.loads(Path(path).read_text())
    if "cases" not in rec or "handler" not in rec:
        continue
    h = rec["handler"]
    srcs = glob.glob(str(ROOT / f"scripts/ida_decompile_*/{h}_{h}.c"))
    if not srcs:
        rows.append({"file": Path(path).name, "handler": h, "status": "no source"}); continue
    src = Path(srcs[0]).read_text()
    for state, case in rec["cases"].items():
        old = case.get("transitions", [])
        if not old: continue
        paired = old[0]["next_state"] is not None
        old_set = {(o["next_state"] if paired else None, o["target"]) for o in old}
        try:
            ex = Executor(src, int(state, 16)); ex.run(); T, N = ex.outputs()
            st, found = enumerate_pairs(T, N, pair_mode=paired)
            new_set = {(hex(a) if a is not None else None, hex(b)) for a, b in found}
            rel = "equal" if new_set == old_set else "new_subset" if new_set < old_set else "new_superset" if new_set > old_set else "different"
            rows.append({"file": Path(path).name, "handler": h, "state": state, "status": st, "relation": rel,
                         "old": sorted(map(str, old_set)), "new": sorted(map(str, new_set))})
        except Unsupported as exc:
            rows.append({"file": Path(path).name, "handler": h, "state": state, "status": "unsupported: " + str(exc)})
        print(rows[-1]["file"], state, rows[-1]["status"], rows[-1].get("relation"), flush=True)
(ROOT / "reports/libeac-proofsB-regression.json").write_text(json.dumps({"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191", "scope": "automatic proofs-B executor re-run on previously proven inputs; comparison only", "rows": rows}, indent=1))
