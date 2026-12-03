"""proofs-B: prospective coverage counts if the proofs-B handlers were added.

Runs the published build_coverage_ledger.py logic on a scratch copy with the
PROVEN / TARGET_ONLY / PARTIAL_PAIRED_INPUTS tables extended from
outputs/libeac-proofsB-triage.json.  Writes only to the scratch directory and
outputs/libeac-proofsB-prospective-ledger-summary.json; the real ledger is untouched.
"""
import json, re, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT.parent / "android-eac-research"
SCRATCH = Path("/private/tmp/claude-501/-Users-leeksov-Desktop-researches/2fa98e5c-29d1-4ed5-a9b2-59d730d4ac36/scratchpad/ledger_copy")
triage = json.loads((ROOT / "reports/libeac-proofsB-triage.json").read_text())

if SCRATCH.exists():
    shutil.rmtree(SCRATCH)
(SCRATCH / "work").mkdir(parents=True)
shutil.copytree(PUBLISHED / "outputs", SCRATCH / "outputs")
for row in triage["emitted"]:
    shutil.copy(ROOT / row["report"], SCRATCH / row["report"])
text = (PUBLISHED / "scripts/build_coverage_ledger.py").read_text()
add_proven = "".join(f'    "{r["handler"]}": "{Path(r["report"]).name}",\n' for r in triage["emitted"])
text = text.replace('    "0x1b33e0": "libeac-handler-1b33e0-pairs.md",\n}', '    "0x1b33e0": "libeac-handler-1b33e0-pairs.md",\n' + add_proven + "}")
targets = [r["handler"] for r in triage["emitted"] if r["kind"] == "targets"]
mixed = {r["handler"]: r["paired_inputs"] for r in triage["emitted"] if r["kind"] == "mixed"}
text = text.replace('TARGET_ONLY = {', 'TARGET_ONLY = {' + "".join(f'"{h}", ' for h in targets + list(mixed)), 1)
text = text.replace('PARTIAL_PAIRED_INPUTS = {', 'PARTIAL_PAIRED_INPUTS = {' + "".join(f'"{h}": {n}, ' for h, n in mixed.items()), 1)
text = re.sub(r"\nassert len\(handlers\) == 451 and proven_inputs == 128 and paired_inputs == 106\n", "\nassert len(handlers) == 451\n", text)
(SCRATCH / "scripts/build_coverage_ledger.py").write_text(text)
subprocess.run([sys.executable, str(SCRATCH / "scripts/build_coverage_ledger.py")], check=True, stdout=subprocess.DEVNULL)
summary = json.loads((SCRATCH / "scripts/coverage_ledger.json").read_text())["summary"]
published = json.loads((PUBLISHED / "reports/libeac-coverage-ledger.json").read_text())["summary"]
keys = ["handlers_with_proven_exit_sets_for_identified_literals", "handlers_with_proven_paired_state_target_sets",
        "handlers_with_mixed_paired_and_target_only_sets", "handlers_with_proven_target_sets_only",
        "literal_inputs_with_proven_exit_sets", "literal_inputs_with_proven_paired_state_target_sets", "literal_inputs_with_proven_target_sets_only"]
out = {"sample_sha256": triage["sample_sha256"],
       "scope": "prospective counts only (scratch copy of build_coverage_ledger.py with proofs-B handlers added); published ledger not modified; does not include the parallel proofs-A stream",
       "published": {k: published[k] for k in keys},
       "prospective_with_proofsB": {k: summary[k] for k in keys}}
(ROOT / "reports/libeac-proofsB-prospective-ledger-summary.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
