"""proofs-A batch runner: symbolic exit sets for unproved handlers < 0x1A0000.

Usage: python3 work/proofsA_batch.py [--limit N] [--only 0xADDR,...] [--jobs J]
Writes work/proofsA_batch_results.json (raw per-state engine output plus a
six-seed Unicorn sample cross-check).  Proof/config/md emission is done by
work/proofsA_emit.py from this file.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import time
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(str(Path(__file__).resolve().parents[1]) + "")
WORK = ROOT / "work"
OUT = ROOT / "outputs"
sys.path.insert(0, str(WORK))
SAMPLE_HASH = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
LIMIT_ADDR = 0x1A0000


def ledger_proven() -> set[str]:
    text = (WORK / "build_coverage_ledger.py").read_text()
    start = text.index("PROVEN = {")
    end = text.index("}", start)
    return set(ast.literal_eval(text[start + len("PROVEN = "): end + 1]))


def load_samples():
    sampled = json.loads((OUT / "libeac-sampled-handler-exits.json").read_text())
    expanded = json.loads((OUT / "libeac-expanded-samples-2-5.json").read_text())
    assert sampled["sample_sha256"] == expanded["sample_sha256"] == SAMPLE_HASH
    by_handler: dict[str, list[str]] = {}
    runs: dict[tuple[str, str], list[dict]] = {}
    for row in sampled["entries"]:
        by_handler.setdefault(row["handler"], []).append(row["state"])
        runs.setdefault((row["handler"], row["state"]), []).extend(row["runs"])
    for row in expanded["entries"]:
        runs.setdefault((row["handler"], row["state"]), []).extend(row["runs"])
    return by_handler, runs


def worklist(proven: set[str]):
    manifest = json.loads((OUT / "libeac-decompiler-corpus-manifest.json").read_text())
    rows = []
    for row in manifest["handlers"]:
        if int(row["handler"], 16) >= LIMIT_ADDR or row["handler"] in proven:
            continue
        rows.append(row)
    return rows


def run_handler(handler: str, source_file: str | None, states: list[str], cap: int, timeout_ms: int) -> dict:
    from proofsA_symexec import Unsupported, analyze_state
    result = {"handler": handler, "source": source_file, "states": {}}
    if not source_file:
        result["error"] = "no Hex-Rays dump exported for this handler"
        return result
    source = (ROOT / source_file).read_text()
    for state in states:
        start = time.time()
        try:
            row = analyze_state(source, int(state, 16), cap=cap, timeout_ms=timeout_ms)
        except Unsupported as exc:
            row = {"error": f"unsupported: {exc}"}
        except RecursionError:
            row = {"error": "unsupported: recursion depth (expression too deep)"}
        except Exception as exc:  # engine bug: record, never hide
            row = {"error": f"engine exception: {type(exc).__name__}: {str(exc)[:200]}"}
        row["seconds"] = round(time.time() - start, 2)
        result["states"][state] = row
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int)
    parser.add_argument("--only")
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--cap", type=int, default=32)
    parser.add_argument("--timeout-ms", type=int, default=30000)
    parser.add_argument("--handler-wall", type=int, default=900)
    parser.add_argument("--include-proven", action="store_true", help="regression mode: run on already proven handlers")
    parser.add_argument("--output", default=str(WORK / "proofsA_batch_results.json"))
    parser.add_argument("--worker")
    args = parser.parse_args()
    sys.setrecursionlimit(20000)
    if args.worker:
        import threading
        threading.stack_size(512 * 1024 * 1024)
        box = {}
        def go():
            manifest = json.loads((OUT / "libeac-decompiler-corpus-manifest.json").read_text())
            row = next(r for r in manifest["handlers"] if r["handler"] == args.worker)
            by_handler, _ = load_samples()
            box["r"] = run_handler(args.worker, row["pseudocode_file"], by_handler[args.worker], args.cap, args.timeout_ms)
        t = threading.Thread(target=go)
        t.start()
        t.join()
        print(json.dumps(box["r"]))
        return

    proven = ledger_proven()
    by_handler, runs = load_samples()
    if args.include_proven:
        manifest = json.loads((OUT / "libeac-decompiler-corpus-manifest.json").read_text())
        rows = [r for r in manifest["handlers"] if r["handler"] in proven]
    else:
        rows = worklist(proven)
    if args.only:
        wanted = set(args.only.split(","))
        rows = [r for r in rows if r["handler"] in wanted]
    if args.limit:
        rows = rows[: args.limit]
    print("handlers", len(rows), flush=True)

    out_path = Path(args.output)
    results = json.loads(out_path.read_text())["handlers"] if out_path.exists() else {}
    todo = [r for r in rows if r["handler"] not in results or args.only]
    def isolated(r):
        cmd = [sys.executable, __file__, "--worker", r["handler"], "--cap", str(args.cap), "--timeout-ms", str(args.timeout_ms)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.handler_wall)
        except subprocess.TimeoutExpired:
            return {"handler": r["handler"], "source": r["pseudocode_file"], "states": {}, "error": f"handler wall-clock limit {args.handler_wall}s exceeded (solver/engine timeout)"}
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"handler": r["handler"], "source": r["pseudocode_file"], "states": {}, "error": f"worker crashed rc={proc.returncode}: {proc.stderr.strip()[-200:]}"}
        return json.loads(proc.stdout.strip().splitlines()[-1])

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for r, res in zip(todo, pool.map(isolated, todo)):
            # six-seed cross-check
            for state, row in res["states"].items():
                observed = runs[(r["handler"], state)]
                pairs = sorted({(int(x["next_state"], 16), int(x["target"], 16)) for x in observed})
                row["sampled_pairs"] = [[hex(a), hex(b)] for a, b in pairs]
                row["sample_runs"] = len(observed)
                if "targets" in row:
                    row["samples_in_target_set"] = all(b in set(row["targets"]) for a, b in pairs)
                    if row.get("pair_status") == "exact":
                        row["samples_in_pair_set"] = all(tuple(p) in {tuple(x) for x in row["pairs"]} for p in pairs)
                    row["targets"] = [hex(x) for x in row["targets"]]
                    row["pairs"] = [[hex(a), hex(b)] for a, b in row["pairs"]]
            results[r["handler"]] = res
            summary = {s: (v.get("error") or f"{v.get('target_status')}/{v.get('pair_status')} in={v.get('samples_in_pair_set', v.get('samples_in_target_set'))}") for s, v in res["states"].items()}
            print(r["handler"], res.get("error", ""), summary, flush=True)
            out_path.write_text(json.dumps({"sample_sha256": SAMPLE_HASH, "handlers": results}, indent=1))
    out_path.write_text(json.dumps({"sample_sha256": SAMPLE_HASH, "handlers": results}, indent=1))


if __name__ == "__main__":
    main()
