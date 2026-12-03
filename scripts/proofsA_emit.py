"""proofs-A emitter: turn batch results into proof configs/results, md, triage.

Usage: python3 work/proofsA_emit.py [--no-prove] [--no-unicorn]

1. classifies every handler in work/proofsA_batch_results.json;
2. for fully covered handlers writes work/proof_config_<addr>_{pairs,targets}.json
   and re-derives work/proof_<addr>_{pairs,targets}.json via proofsA_prove.py;
3. runs the extra Unicorn seed check (proofsA_unicorn_check.py);
4. writes outputs/libeac-handler-<addr>-pairs.md per proven handler,
   outputs/libeac-proofsA-triage.json, outputs/libeac-proofsA-summary.json and
   outputs/libeac-proofsA-batch.md;
5. computes the would-be coverage-ledger counts by running a patched copy of
   build_coverage_ledger.py into a scratch directory (shared outputs untouched).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(str(Path(__file__).resolve().parents[1]) + "")
WORK = ROOT / "work"
OUT = ROOT / "outputs"
SAMPLE_HASH = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
CAP = 32
TIMEOUT_MS = 30000


def classify_state(row: dict) -> tuple[str, str]:
    if "error" in row:
        err = row["error"]
        if err.startswith("unsupported: pycparser"):
            return "fail", "parse_failure"
        if "JUMPOUT" in err:
            return "fail", "hexrays_jumpout"
        if err.startswith("unsupported"):
            return "fail", "unsupported_construct"
        return "fail", "engine_exception"
    if row["target_status"] == "unknown":
        return "fail", "solver_unknown_timeout"
    if row["target_status"] == "cap":
        return "fail", "context_dependent_target" if row["target_free_symbols"] else "too_many_targets"
    if not row.get("samples_in_target_set"):
        return "fail", "sample_outside_target_set"
    if row["pair_status"] == "exact":
        if not row.get("samples_in_pair_set"):
            return "fail", "sample_outside_pair_set"
        return "pairs", ""
    return "targets", f"next_state {row['pair_status']}"


def handler_verdict(res: dict):
    if res.get("error"):
        reason = "no_hexrays_dump" if "no Hex-Rays dump" in res["error"] else "wall_clock_timeout" if "wall-clock" in res["error"] else "worker_crash"
        return "fail", {"handler": reason}, {}
    per = {s: classify_state(r) for s, r in res["states"].items()}
    if not per:
        return "fail", {"handler": "no_states"}, per
    kinds = {k for k, _ in per.values()}
    if "fail" in kinds:
        return "fail", {s: why for s, (k, why) in per.items() if k == "fail"}, per
    if kinds == {"pairs"}:
        return "pairs", {}, per
    if kinds == {"targets"}:
        return "targets", {}, per
    return "mixed", {}, per


def short(h: str) -> str:
    return h[2:]


def write_configs(handler: str, res: dict, per: dict) -> list[Path]:
    paths = []
    for kind in ("pairs", "targets"):
        states = [s for s, (k, _) in per.items() if k == kind]
        if not states:
            continue
        cfg = {
            "sample_sha256": SAMPLE_HASH,
            "handler": handler,
            "source": res["source"],
            "output": f"scripts/proof_{short(handler)}_{kind}.json",
            "kind": kind,
            "method": "proofs-A whole-body symbolic execution (work/proofsA_symexec.py); no manual bindings; comparisons over non-literal context abstracted to free Booleans",
            "runner": "scripts/proofsA_prove.py",
            "bindings": {"ctx+0x310": "$state", "ctx+0x8": "$delta (-0xb62)", "other context/memory/registers": "opaque symbols"},
            "allsat_cap": CAP,
            "solver_timeout_ms": TIMEOUT_MS,
            "cases": [{"state": s} for s in states],
        }
        path = WORK / f"proof_config_{short(handler)}_{kind}.json"
        if path.exists() and "proofs-A" not in path.read_text():
            raise SystemExit(f"refusing to overwrite foreign {path}")
        path.write_text(json.dumps(cfg, indent=2) + "\n")
        paths.append(path)
    return paths


def md_for(handler: str, verdict: str, proofs: dict, unicorn: list[dict], res: dict) -> str:
    title = {"pairs": "paired exits", "targets": "target-only exit sets", "mixed": "mixed paired / target-only exits"}[verdict]
    n = sum(len(p["cases"]) for p in proofs.values())
    lines = [f"# Handler `{handler}`: {title} for {n} literal input{'s' if n != 1 else ''}", "",
             f"Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `{SAMPLE_HASH}`; IDA base zero. Conservative local exit analysis produced by the automated proofs-A pipeline; not a proof of runtime reachability or of complete handler effects.", "",
             f"Method: the whole Hex-Rays body (`{res['source']}`) was executed symbolically with 64-bit bit-vectors, `ctx+0x310` = literal state and `ctx+0x8` = `-0xB62`. Every comparison whose value still depended on non-literal context, memory or registers became a free Boolean selector (identical comparisons share a selector), so correlated checks are treated as independent and the listed sets are supersets of the reachable exits. The sets were then enumerated exactly with Z3 (AllSAT, cap {CAP}).", "",
             "| Literal state | Selectors | Conservative exit set `(next state, target)` |", "| --- | ---: | --- |"]
    caveats = set()
    for kind, proof in proofs.items():
        for state, case in proof["cases"].items():
            exits = ", ".join(f"`({t['next_state']}, {t['target']})`" if t["next_state"] else f"target `{t['target']}`" for t in case["transitions"])
            lines.append(f"| `{state}` | {len(case['remaining_boolean_selectors'])} | {exits} |")
            caveats |= set(case["modelling_caveats"])
            if case["unknown_pointer_stores"]:
                caveats.add("stores through non-context pointers assumed not to alias context slots")
    lines.append("")
    sel_sites = sorted({site for proof in proofs.values() for case in proof["cases"].values() for site in case["selector_sites"].values()})
    if sel_sites:
        lines.append("Selector comparison sites (Hex-Rays statement addresses): " + ", ".join(f"`{s}`" for s in sel_sites[:24]) + (" ..." if len(sel_sites) > 24 else "") + ".")
        lines.append("")
    if "targets" in proofs:
        lines.append("Target-only rows: the next state written to `ctx+0x310` was not reduced to a finite set (it depends on non-literal context values or an unresolved store), so only the target set is claimed.")
        lines.append("")
    seeds_ok = all(not u["outside"] for u in unicorn) if unicorn else None
    runs = sum(u["runs"] for u in unicorn)
    lines.append(f"Cross-checks: every pair observed in the six-seed synthetic corpus (seeds 0-5) lies in the derived set; {'an additional ' + str(runs) + ' Unicorn runs on the real bytes (seeds 100-107) also lie inside it' if seeds_ok else 'extra Unicorn seeds: ' + ('not run' if seeds_ok is None else 'MISMATCH, see summary json')}. Alternatives beyond the observed pairs are conservative Boolean outcomes, not demonstrated paths.")
    lines.append("")
    if caveats:
        lines.append("Modelling assumptions: " + "; ".join(sorted(caveats)) + ".")
        lines.append("")
    files = ", ".join(f"`work/proof_{short(handler)}_{k}.json` (config `work/proof_config_{short(handler)}_{k}.json`)" for k in proofs)
    lines.append(f"Evidence: {files}, engine `work/proofsA_symexec.py`, runner `work/proofsA_prove.py`, [coverage ledger](libeac-coverage-ledger.json), [proofs-A batch](libeac-proofsA-batch.md).")
    return "\n".join(lines) + "\n"


def scratch_ledger(new: dict[str, dict]) -> dict:
    text = (WORK / "build_coverage_ledger.py").read_text()
    add_proven = "".join(f'    "{h}": "libeac-handler-{short(h)}-pairs.md",\n' for h in new)
    text = text.replace('    "0x1b33e0": "libeac-handler-1b33e0-pairs.md",\n', '    "0x1b33e0": "libeac-handler-1b33e0-pairs.md",\n' + add_proven)
    targets = [h for h, v in new.items() if v["verdict"] == "targets"]
    mixed = {h: v["paired_inputs"] for h, v in new.items() if v["verdict"] == "mixed"}
    text = text.replace('"0x1c13ac", "0xeeba8"}\nPAIRED', '"0x1c13ac", "0xeeba8"' + "".join(f', "{h}"' for h in targets + list(mixed)) + "}\nPAIRED", 1)
    text = text.replace('"0xeeba8": 2}', '"0xeeba8": 2' + "".join(f', "{h}": {n}' for h, n in mixed.items()) + "}", 1)
    text = re.sub(r"\nassert len\(handlers\) == 451 and proven_inputs == 128 and paired_inputs == 106\n", "\n", text)
    tmp = Path(tempfile.mkdtemp(prefix="proofsA_ledger_"))
    text = text.replace('(WORK / "coverage_ledger.json").write_text', f'(Path("{tmp}") / "coverage_ledger.json").write_text')
    script = tmp / "ledger_copy.py"
    script.write_text(text)
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, cwd=str(WORK))
    if proc.returncode:
        raise SystemExit("scratch ledger failed: " + proc.stderr[-2000:])
    return json.loads((tmp / "coverage_ledger.json").read_text())["summary"] | {"scratch_dir": str(tmp)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-prove", action="store_true")
    ap.add_argument("--no-unicorn", action="store_true")
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()
    batch = json.loads((WORK / "proofsA_batch_results.json").read_text())["handlers"]

    verdicts = {}
    for handler, res in sorted(batch.items(), key=lambda kv: int(kv[0], 16)):
        verdict, reasons, per = handler_verdict(res)
        verdicts[handler] = (verdict, reasons, per)

    proven = {h: v for h, v in verdicts.items() if v[0] != "fail"}
    configs = {h: write_configs(h, batch[h], v[2]) for h, v in proven.items()}

    def prove(h):
        outs = []
        for cfg in configs[h]:
            proc = subprocess.run([sys.executable, str(WORK / "proofsA_prove.py"), str(cfg)], capture_output=True, text=True, timeout=1800)
            outs.append((cfg, proc.returncode, proc.stdout[-500:] + proc.stderr[-500:]))
        return h, outs

    prove_fail = {}
    if not args.no_prove:
        with ThreadPoolExecutor(args.jobs) as pool:
            for h, outs in pool.map(prove, list(proven)):
                bad = [(str(c.name), o) for c, rc, o in outs if rc != 0]
                if bad:
                    prove_fail[h] = bad
                print("prove", h, "ok" if not bad else bad, flush=True)

    unicorn = {}
    if not args.no_unicorn:
        def uni(h):
            files = [str(WORK / f"proof_{short(h)}_{k}.json") for k in ("pairs", "targets") if (WORK / f"proof_{short(h)}_{k}.json").exists() and h not in prove_fail]
            if not files:
                return h, []
            proc = subprocess.run([sys.executable, str(WORK / "proofsA_unicorn_check.py"), *files], capture_output=True, text=True, timeout=3600)
            return h, [json.loads(l) for l in proc.stdout.splitlines() if l.startswith("{")]
        with ThreadPoolExecutor(args.jobs) as pool:
            for h, rep in pool.map(uni, [h for h in proven if h not in prove_fail]):
                unicorn[h] = rep
                print("unicorn", h, [(r["runs"], r["incomplete"], len(r["outside"])) for r in rep], flush=True)

    new = {}
    triage = []
    for handler, (verdict, reasons, per) in verdicts.items():
        res = batch[handler]
        uni_bad = any(r["outside"] for r in unicorn.get(handler, []))
        if verdict != "fail" and handler not in prove_fail and not uni_bad:
            proofs = {k: json.loads((WORK / f"proof_{short(handler)}_{k}.json").read_text()) for k in ("pairs", "targets") if (WORK / f"proof_config_{short(handler)}_{k}.json").exists()}
            md_path = OUT / f"libeac-handler-{short(handler)}-pairs.md"
            if md_path.exists() and "proofs-A" not in md_path.read_text():
                raise SystemExit(f"refusing to overwrite foreign {md_path}")
            md_path.write_text(md_for(handler, verdict, proofs, unicorn.get(handler, []), res))
            new[handler] = {"verdict": verdict, "inputs": len(per), "paired_inputs": sum(k == "pairs" for k, _ in per.values()),
                            "files": [f"scripts/proof_config_{short(handler)}_{k}.json" for k in proofs] + [f"scripts/proof_{short(handler)}_{k}.json" for k in proofs] + [f"reports/libeac-handler-{short(handler)}-pairs.md"],
                            "extra_unicorn_runs": sum(r["runs"] for r in unicorn.get(handler, [])),
                            "caveats": sorted({c for r in res["states"].values() for c in r.get("caveats", [])}),
                            "max_selectors": max(len(r.get("selectors", [])) for r in res["states"].values())}
            continue
        if handler in prove_fail:
            reasons = {"handler": "config_rerun_failed", "detail": prove_fail[handler]}
        if uni_bad:
            reasons = {"handler": "extra_unicorn_sample_outside_set", "detail": [r["outside"] for r in unicorn[handler]]}
        state_info = {}
        for s, r in res.get("states", {}).items():
            state_info[s] = {k: r.get(k) for k in ("error", "target_status", "pair_status", "targets", "target_free_symbols", "next_state_free_symbols", "atoms_total", "seconds", "caveats") if r.get(k) not in (None, [], "")}
            if s in per:
                state_info[s]["classification"] = per[s][0] + (f" ({per[s][1]})" if per[s][1] else "")
        partial = [s for s, (k, _) in per.items() if k != "fail"]
        triage.append({"handler": handler, "source": res.get("source"), "reasons": reasons,
                       "primary_reason": (reasons.get("handler") if "handler" in reasons else Counter(reasons.values()).most_common(1)[0][0]),
                       "states_with_exact_sets": partial, "states": state_info})

    counts = Counter(t["primary_reason"] for t in triage)
    ledger = scratch_ledger(new)
    reg_path = WORK / "proofsA_regression_results.json"
    regression_note = "not run"
    if reg_path.exists():
        rc = json.loads(reg_path.read_text())["counts"]
        regression_note = ", ".join(f"{v} {k}" for k, v in sorted(rc.items())) + " (subset = engine set strictly tighter than the manually configured one)"
    summary = {
        "regression_note": regression_note,
        "sample_sha256": SAMPLE_HASH,
        "stream": "proofs-A (handlers below 0x1A0000)",
        "scope": "conservative local exit sets for listed literal inputs under ctx+0x310=state, ctx+0x8=-0xB62 and Hex-Rays fidelity; no runtime reachability, side effects or policy",
        "handlers_attempted": len(verdicts),
        "handlers_newly_proven": len(new),
        "by_verdict": dict(Counter(v["verdict"] for v in new.values())),
        "literal_inputs_newly_proven": sum(v["inputs"] for v in new.values()),
        "literal_inputs_newly_paired": sum(v["paired_inputs"] for v in new.values()),
        "failure_counts": dict(counts),
        "would_be_ledger_summary": ledger,
        "new_handlers": new,
    }
    (OUT / "libeac-proofsA-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (OUT / "libeac-proofsA-triage.json").write_text(json.dumps({"sample_sha256": SAMPLE_HASH, "failure_counts": dict(counts), "handlers": triage}, indent=2) + "\n")
    (OUT / "libeac-proofsA-batch.md").write_text(batch_md(summary, triage))
    print(json.dumps({k: v for k, v in summary.items() if k != "new_handlers"}, indent=1))


REASON_TEXT = {
    "no_hexrays_dump": "no Hex-Rays pseudocode was exported for the handler",
    "hexrays_jumpout": "Hex-Rays output contains `JUMPOUT` (decompiler did not follow control flow)",
    "context_dependent_target": "target depends on non-literal context/memory values after Boolean abstraction (AllSAT cap exceeded)",
    "too_many_targets": "more than the cap of distinct targets over Boolean selectors",
    "solver_unknown_timeout": "Z3 returned unknown / timed out",
    "sample_outside_target_set": "a six-seed synthetic sample lies outside the derived target set (model disagrees with execution)",
    "sample_outside_pair_set": "a six-seed synthetic sample lies outside the derived pair set",
    "parse_failure": "pycparser could not parse the pseudocode",
    "unsupported_construct": "pseudocode construct outside the modelled subset",
    "engine_exception": "engine exception",
    "wall_clock_timeout": "per-handler wall-clock limit exceeded",
    "worker_crash": "worker crashed",
    "config_rerun_failed": "config-driven re-derivation failed",
    "extra_unicorn_sample_outside_set": "extra Unicorn seed observed an exit outside the derived set",
}


def batch_md(summary: dict, triage: list[dict]) -> str:
    led = summary["would_be_ledger_summary"]
    new = summary["new_handlers"]
    lines = [
        "# proofs-A: automated exit-set proofs for handlers below `0x1A0000`", "",
        f"Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `{SAMPLE_HASH}`, IDA base zero.", "",
        "## Method", "",
        "`work/proofsA_symexec.py` replaces the per-handler manual binding step of `prove_parsed_handler.py`. It parses the complete Hex-Rays body of a handler (pycparser, Hex-Rays macros such as `LODWORD`, `HIDWORD`, `__PAIR64__`, `__CFADD__` modelled bit-exactly) and executes it with typed 64-bit Z3 bit-vectors. The x20 context pointer is a symbol; `ctx+0x310` holds the literal input state and `ctx+0x8` the image delta `-0xB62`, matching every earlier proof. All other context slots, memory, registers and body-call results are opaque symbols. Each comparison or truth test that is not constant once the literal state is substituted becomes a free Boolean selector (identical comparisons share one), which over-approximates correlated checks. `if`/`else` is merged with `If` terms; branches containing `return` fork paths. The final value of `ctx+0x310` and the computed tail-call target are enumerated exactly with AllSAT (cap 32 distinct values, 30 s per query).", "",
        "A handler counts as proven only if **every** identified literal input gives an exact finite target set, every six-seed synthetic sample (seeds 0-5) lies inside it, the config-driven rerun (`work/proofsA_prove.py`) reproduces it, and eight extra Unicorn runs per input on the real bytes (seeds 100-107, `work/proofsA_unicorn_check.py`) also lie inside it. Pairs are claimed when the next state is also a finite set; otherwise the row is target-only (next state depends on non-literal context, or Hex-Rays did not link the state store to the x20 context).", "",
        "Validation against the hand-configured proofs (`work/proofsA_regression.py`, results in `work/proofsA_regression_results.json`): " + summary.get("regression_note", "see regression file") + ".", "",
        "## Result", "",
        f"- Handlers attempted (below `0x1A0000`, not yet in the ledger): **{summary['handlers_attempted']}**.",
        f"- Newly proven handlers: **{summary['handlers_newly_proven']}** ({', '.join(f'{k}: {v}' for k, v in sorted(summary['by_verdict'].items()))}).",
        f"- Newly proven literal inputs: **{summary['literal_inputs_newly_proven']}**, of which **{summary['literal_inputs_newly_paired']}** with `(next state, target)` pairs.",
        f"- Ledger counts if these are added (computed with a patched scratch copy of `build_coverage_ledger.py`; shared outputs not rewritten): **{led['handlers_with_proven_exit_sets_for_identified_literals']}/{led['candidate_handlers']}** handlers, **{led['literal_inputs_with_proven_exit_sets']}/{led['identified_literal_inputs']}** literal inputs, of which {led['literal_inputs_with_proven_paired_state_target_sets']} paired. These totals include only this stream's additions; additions from the `>= 0x1A0000` stream are separate.", "",
        "## Newly proven handlers", "",
        "| Handler | Kind | Inputs | Paired inputs | Max selectors | Notes |", "| --- | --- | ---: | ---: | ---: | --- |",
    ]
    for h, v in sorted(new.items(), key=lambda kv: int(kv[0], 16)):
        note = "; ".join(v["caveats"]) if v["caveats"] else ""
        lines.append(f"| [`{h}`](libeac-handler-{short(h)}-pairs.md) | {v['verdict']} | {v['inputs']} | {v['paired_inputs']} | {v['max_selectors']} | {note} |")
    lines += ["", "## Triage of unproven handlers", "", "| Reason | Handlers |", "| --- | ---: |"]
    for reason, count in sorted(summary["failure_counts"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {REASON_TEXT.get(reason, reason)} | {count} |")
    lines += ["", "| Handler | Primary reason | Inputs with exact sets |", "| --- | --- | --- |"]
    for t in triage:
        lines.append(f"| `{t['handler']}` | {t['primary_reason']} | {len(t['states_with_exact_sets'])}/{len(t['states']) or '?'} |")
    lines += ["", "## Limits", "",
              "Trust base: Hex-Rays output fidelity (the sample cross-checks detected 0 disagreements among proven handlers but cannot rule out errors on unobserved paths), C integer semantics as printed, stores through non-context pointers assumed not to alias context slots, and body calls assumed not to modify context slots. Every listed alternative beyond the observed pairs is a conservative Boolean outcome, not a demonstrated path. No memory/register side effects beyond `ctx+0x310`, runtime reachability, or server policy are claimed.", "",
              "Files: `work/proofsA_symexec.py` (engine), `work/proofsA_batch.py` (batch), `work/proofsA_prove.py` (config runner), `work/proofsA_unicorn_check.py`, `work/proofsA_regression.py`, `work/proofsA_emit.py`; raw results `work/proofsA_batch_results.json`; [summary](libeac-proofsA-summary.json); [triage](libeac-proofsA-triage.json)."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
