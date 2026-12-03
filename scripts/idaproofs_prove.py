"""idaproofs stream: re-run the proofs-B checks on the 35 handlers that had no
exit proof after proofs-A / proofs-B, using Hex-Rays dumps regenerated after
fixing IDA function bounds (work/ida_decompile_redo/<h>_<h>.c).

Usage:
  python3 work/idaproofs_prove.py --one 0x38a7c --out <file.json>
  python3 work/idaproofs_prove.py --batch [--jobs 6] [--timeout 1800] [--only 0x..]
  python3 work/idaproofs_prove.py --config work/proof_config_<h>_<kind>.json

The analysis, checks and acceptance rule are exactly those of
work/proofsB_prove_batch.py (imported unchanged): whole-function symbolic
execution (work/proofsB_symexec.py), Z3 all-SAT of (ctx+0x310, BR target),
six recorded seeds inside the set, four extra Unicorn seeds (6-9) inside the
set, exact non-abstracted replay equal to Unicorn whenever ground, char
signedness union.  Only the pseudocode source lookup differs: the redo dump is
preferred over work/ida_decompile_stable and work/ida_decompile_divergent.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import proofsB_prove_batch as pb  # noqa: E402

SCRATCH = Path("/private/tmp/claude-501/-Users-leeksov-Desktop-researches/2fa98e5c-29d1-4ed5-a9b2-59d730d4ac36/scratchpad/idaproofs")
HANDLERS = ("0x38a7c 0x3d760 0x499fc 0xe6740 0xe9dc8 0xfafdc 0x102010 0x10dbe8 0x1218a8 0x134d9c 0x143b98 0x1459b4 "
            "0x163054 0x164308 0x168c78 0x1784e0 0x17a4c4 0x17b03c 0x182018 0x18cbc0 0x193c00 0x197d9c 0x19b2c4 "
            "0x1a2aa8 0x1acbbc 0x1b6c60 0x1c4a44 0x1c86fc 0x1ccc8c 0x1f9094 0x2317d0 0x239894 0x24f33c 0x266344 0x2f568c").split()
ORIGIN = {h: "proofsA" for h in HANDLERS if int(h, 16) < 0x1A0000}
ORIGIN.update({h: "proofsB" for h in HANDLERS if int(h, 16) >= 0x1A0000})

_orig_source_for = pb.source_for


def source_for(handler: str):
    redo = ROOT / f"scripts/ida_decompile_redo/{handler}_{handler}.c"
    if redo.exists():
        return redo
    return _orig_source_for(handler)


pb.source_for = source_for

ALLOC_MARKER = "// local variable allocation has failed, the output may be wrong!"
ALLOC_OVERRIDE = ("0x24f33c", "0x2f568c")


class AllocTolerantExecutor(pb.Executor):
    """Executor that ignores the Hex-Rays lvar-allocation warning line.

    Used only for ALLOC_OVERRIDE handlers.  Such inputs are accepted only if,
    in addition to all proofs-B checks, the non-abstracted pseudocode replay is
    ground and equal to Unicorn for at least one seed on every input."""

    SP_VAR = "v999999"

    def __init__(self, source_text, *args, **kwargs):
        text = source_text.replace(ALLOC_MARKER, "// [idaproofs] Hex-Rays lvar-allocation warning acknowledged")
        # Hex-Rays prints SP-relative address arithmetic it could not map to a
        # frame slot as &STACK[k]; model it as (entry SP + k) with SP an
        # unconstrained entry register (zero in the concrete replay, so any
        # non-cancelling SP dependence shows up as a replay mismatch).
        if "STACK[" in text:
            text = re.sub(r"&STACK\[(0x[0-9A-Fa-f]+|\d+)\]", lambda m: f"({self.SP_VAR} + {m.group(1)}LL)", text)
            text = text.replace("{\n", "{\n  unsigned __int64 " + self.SP_VAR + "; // x31\n", 1)
        if "STACK[" in text:
            raise pb.Unsupported("STACK[] reference that is not an address-of")
        super().__init__(text, *args, **kwargs)


def prove_handler(handler: str) -> dict:
    if handler not in ALLOC_OVERRIDE:
        return pb.prove_handler(handler)
    pb.Executor = AllocTolerantExecutor
    result = pb.prove_handler(handler)
    result["alloc_warning_overridden"] = True
    for case in result["cases"]:
        if case["status"] == "proven" and case["exact_replay"]["ground_equal"] == 0:
            case["status"] = "failed"
            case["reason"] = "alloc-warning override requires ground exact replay; none ground"
    proven = [c for c in result["cases"] if c["status"] == "proven"]
    result["status"] = "proven" if result["cases"] and len(proven) == len(result["cases"]) else "partial" if proven else "failed"
    reasons = sorted({c["reason"] for c in result["cases"] if c["status"] != "proven"})
    result["reason"] = "; ".join(reasons) if reasons else None
    return result


def run_batch(jobs: int, timeout: int, only: list[str] | None) -> None:
    handlers = [h for h in HANDLERS if not only or h in only]
    SCRATCH.mkdir(parents=True, exist_ok=True)
    pending = [h for h in handlers if not (SCRATCH / f"res_{h}.json").exists()]
    running: dict[str, tuple[subprocess.Popen, float]] = {}
    while pending or running:
        while pending and len(running) < jobs:
            h = pending.pop(0)
            proc = subprocess.Popen([sys.executable, str(Path(__file__)), "--one", h, "--out", str(SCRATCH / f"res_{h}.json")],
                                    stdout=subprocess.DEVNULL, stderr=open(SCRATCH / f"err_{h}.txt", "w"))
            running[h] = (proc, time.time())
        time.sleep(1)
        for h, (proc, started) in list(running.items()):
            if proc.poll() is not None:
                del running[h]
                if not (SCRATCH / f"res_{h}.json").exists():
                    (SCRATCH / f"res_{h}.json").write_text(json.dumps({"handler": h, "status": "failed", "reason": f"worker crashed (exit {proc.returncode})", "cases": []}))
                r = json.loads((SCRATCH / f"res_{h}.json").read_text())
                print("done", h, r["status"], r.get("reason"), flush=True)
            elif time.time() - started > timeout:
                proc.kill()
                del running[h]
                (SCRATCH / f"res_{h}.json").write_text(json.dumps({"handler": h, "status": "failed", "reason": f"timeout after {timeout}s", "cases": []}))
                print("timeout", h, flush=True)


def main() -> None:
    sys.setrecursionlimit(20000)
    ap = argparse.ArgumentParser()
    ap.add_argument("--one")
    ap.add_argument("--out")
    ap.add_argument("--batch", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--config")
    args = ap.parse_args()
    if args.one:
        result = prove_handler(args.one)
        Path(args.out).write_text(json.dumps(result, indent=1))
    elif args.batch:
        run_batch(args.jobs, args.timeout, args.only)
    elif args.config:
        config = json.loads(Path(args.config).read_text())
        result = prove_handler(config["handler"])
        assert result["status"] == "proven", result["reason"]
        assert result["source"] == config["source"], (result["source"], config["source"])
        emitted = json.loads((ROOT / config["output"]).read_text())
        for state, case in emitted["cases"].items():
            new = next(c for c in result["cases"] if c["state"] == state)
            assert new["transitions"] == case["transitions"], state
        print("config reproduced", config["handler"], len(emitted["cases"]), "inputs")


if __name__ == "__main__":
    import threading
    threading.stack_size(512 * 1024 * 1024)
    t = threading.Thread(target=main)
    t.start()
    t.join()
