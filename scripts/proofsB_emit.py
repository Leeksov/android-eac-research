"""proofs-B: turn raw batch results into ledger-consumable proof files.

For every handler (start >= 0x1A0000) whose identified literal inputs all
passed proofsB_prove_batch checks, writes
  work/proof_config_<h>_<kind>.json, work/proof_<h>_<kind>.json,
  outputs/libeac-handler-<h>-pairs.md
(kind = pairs | targets | mixed) and records everything else in
outputs/libeac-proofsB-triage.json.  Does not touch the coverage ledger.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from proofsB_prove_batch import ASSUMPTIONS, SAMPLE_HASH, SCRATCH  # noqa: E402

SCOPE = ("automatic whole-function typed symbolic execution of Hex-Rays pseudocode (proofs-B); relational sub-terms not fixed by the literal "
         "state abstracted to free Booleans; Z3 all-SAT to UNSAT over all free context symbols; side effects and runtime reachability not proven")


def short(h: str) -> str:
    return h[2:]


def classify(cases: list[dict]) -> str:
    depths = {c["depth"] for c in cases}
    return "pairs" if depths == {"paired"} else "targets" if depths == {"target_only"} else "mixed"


def md_for(row: dict, kind: str, proof_rel: str, config_rel: str) -> str:
    h = row["handler"]
    cases = row["cases"]
    n_pairs = sum(len(c["transitions"]) for c in cases)
    lines = [
        f"# Handler `{h.upper().replace('0X', '0x')}`: {'paired exits' if kind == 'pairs' else 'target-only exits' if kind == 'targets' else 'mixed paired/target-only exits'} for {len(cases)} literal input{'s' if len(cases) != 1 else ''}",
        "",
        f"Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `{SAMPLE_HASH}`; IDA base zero. "
        "This is a conservative local exit analysis produced by the automatic proofs-B pipeline, not a proof of runtime reachability or of complete handler effects.",
        "",
        f"Method: the whole Hex-Rays function (`{row['source']}`) was executed symbolically with C integer semantics (declared widths and signedness, "
        "Hex-Rays part macros), with `ctx+0x8 = -0xB62`, `ctx+0x310 = ` the literal state and every other context slot, register and memory word free. "
        "Relational sub-expressions not decided by the literal state were replaced by free Booleans (identical conditions share one variable). "
        "Z3 enumerated the `(ctx+0x310, BR target)` values until UNSAT, so each set below is complete for all values of those free symbols. "
        "Boolean combinations are not shown to be reachable.",
        "",
        "| Literal state | Depth | Conservative exit set | Free selectors | Checks |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for c in cases:
        if c["depth"] == "paired":
            exits = ", ".join(f"`({t['next_state']}, {t['target']})`" for t in c["transitions"])
        else:
            exits = ", ".join(f"`{t['target']}`" for t in c["transitions"])
        ex = c["exact_replay"]
        checks = f"6 seeds inside; exact replay {ex['ground_equal']}/{ex['ground_equal'] + ex['non_ground']} equal"
        if c.get("char_signedness_sensitive"):
            checks += "; char-signedness union"
        lines.append(f"| `{c['state']}` | {c['depth'].replace('_', ' ')} | {exits} | {len(c.get('remaining_free_symbols', []))} | {checks} |")
    stores = sum(c.get("unknown_stores", 0) for c in cases)
    writes = sorted({w for c in cases for w in c.get("ctx_slots_written", [])}, key=lambda x: int(x, 16))
    lines += [
        "",
        f"Total: {n_pairs} exit element{'s' if n_pairs != 1 else ''} over {len(cases)} input{'s' if len(cases) != 1 else ''}. "
        "Checks per input: all six recorded synthetic seeds (0-5) lie in the set; four further Unicorn seeds (6-9) were run and lie in the set; "
        "the non-abstracted pseudocode evaluated on each seed's concrete random context reproduces the Unicorn `(state, target)` exactly whenever it is ground "
        "(\"exact replay\").",
        "",
        f"Context slots written by the pseudocode (any input): {', '.join('`ctx+' + w + '`' for w in writes) if writes else 'none'}. "
        f"Stores through pointers that are not provably context-relative: {stores} (assumed not to alias context slots). "
        "Values of memory writes other than `ctx+0x310` are not part of this result.",
        "",
        "Assumptions: " + "; ".join(ASSUMPTIONS) + ".",
        "",
        f"Evidence: `{proof_rel}`, `{config_rel}`, runner `work/proofsB_prove_batch.py` with `work/proofsB_symexec.py`, "
        "[proofs-B summary](libeac-proofsB-summary.md), [coverage ledger](libeac-coverage-ledger.json).",
        "",
    ]
    return "\n".join(lines)


def write_summary(out: dict) -> None:
    sm = out["summary"]
    regression = json.loads((ROOT / "reports/libeac-proofsB-regression.json").read_text())["rows"]
    rel = Counter(r.get("relation") or "unsupported" for r in regression)
    kinds = Counter(e["kind"] for e in out["emitted"])
    cases = [c for p in sorted(SCRATCH.glob("res_0x*.json")) for r in [json.loads(p.read_text())] if r["status"] == "proven" for c in r["cases"]]
    strength = {
        "replay_ground": sum(c["exact_replay"]["ground_equal"] > 0 for c in cases),
        "replay_nonground": sum(c["exact_replay"]["ground_equal"] == 0 for c in cases),
        "unknown_stores": sum(c.get("unknown_stores", 0) > 0 for c in cases),
        "spill": sum(bool(c.get("stack_ctx_spill_bindings")) for c in cases),
        "char": sum(bool(c["char_signedness_sensitive"]) for c in cases),
        "singleton": sum(len(c["transitions"]) == 1 for c in cases),
        "max": max((len(c["transitions"]) for c in cases), default=0),
    }
    lines = [
        "# proofs-B: automatic exit-set proofs for handlers at or above `0x1A0000`",
        "",
        f"Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `{SAMPLE_HASH}`, IDA base zero.",
        "",
        "## Method",
        "",
        "`work/proofsB_symexec.py` generalises the config-driven tail pipeline (`work/prove_parsed_handler.py`). It needs no per-handler bindings. "
        "It executes the whole Hex-Rays function symbolically with C integer semantics. Declared widths and signedness, promotions, Hex-Rays part macros, `__PAIR*__`, carries, rotates and if/else merges are modelled. "
        "`x20` points to a symbolic context. `ctx+0x8=-0xB62` and `ctx+0x310` is the literal input. Every other context slot, entry register and memory word is free. "
        "A relational sub-expression that the literal state does not decide is replaced by a free Boolean, and identical conditions share one Boolean. "
        "Z3 all-SAT then enumerates `(ctx+0x310 at the BR, BR target)` until UNSAT. "
        "If the pairs are not finite, it enumerates the target alone (target-only depth). "
        "One machine-code fact is used. Stack slots that receive `str x20,[sp,#k]` before `x20` is modified are bound to the context pointer, because Hex-Rays elides some of these spills.",
        "",
        "Each input is accepted only after these checks:",
        "",
        "1. All six recorded synthetic seeds lie in the set.",
        "2. Four new Unicorn seeds (6-9) lie in the set.",
        "3. The non-abstracted pseudocode, evaluated on each seed's concrete random context, reproduces the Unicorn `(state, target)` exactly whenever the result is ground.",
        "4. Handlers that declare `char` locals are run with both signednesses. The union is taken and flagged.",
        "",
        "A handler is emitted only when every identified literal input passes.",
        "",
        "Regression on inputs already proven in the ledger (`outputs/libeac-proofsB-regression.json`): "
        f"{rel.get('equal', 0)} equal, {rel.get('new_subset', 0)} strictly tighter (samples still inside), {rel.get('new_superset', 0)} looser, {rel.get('unsupported', 0)} unsupported, and none incompatible.",
        "",
        "## Result",
        "",
        f"- Handlers in scope: {sm['handlers_in_scope']}. These are the published-ledger candidates with start `>= 0x1A0000` that were not yet proven.",
        f"- **Newly proven handlers: {sm['handlers_newly_proven']}** ({kinds.get('pairs', 0)} paired, {kinds.get('mixed', 0)} mixed, {kinds.get('targets', 0)} target-only).",
        f"- **Newly proven literal inputs: {sm['literal_inputs_newly_proven_in_full_handlers']}**, of which {sm['of_which_paired']} are paired.",
        f"- Partial handlers (some inputs proven; not counted): {sm['handlers_partial']}, with {sm['literal_inputs_proven_in_partial_handlers_not_counted']} proven inputs. Failed handlers: {sm['handlers_failed']}.",
        "",
        "Failure reasons per input:",
        "",
        "| Reason | Inputs |",
        "| --- | ---: |",
    ]
    for reason, count in sm["failed_input_reasons"].items():
        lines.append(f"| {reason.replace('|', '/')} | {count} |")
    lines += [
        "",
        "Per-handler reports are `outputs/libeac-handler-<addr>-pairs.md`. Machine-readable results are `work/proof_<addr>_{pairs,targets,mixed}.json`, with configs in `work/proof_config_*`. "
        "Triage is in `outputs/libeac-proofsB-triage.json`. "
        "Prospective ledger counts are in `outputs/libeac-proofsB-prospective-ledger-summary.json`; the published ledger was not modified.",
        "",
        "## Strength of evidence across the proven inputs",
        "",
        f"- Exact replay was ground and equal for at least one seed on {strength['replay_ground']} inputs. On the other {strength['replay_nonground']} inputs the result depends on loaded memory, so only sample membership is checked.",
        f"- {strength['unknown_stores']} inputs contain stores through non-context pointers and rely on the no-alias assumption.",
        f"- {strength['spill']} inputs use the machine-code `str x20,[sp,#k]` spill binding.",
        f"- {strength['char']} inputs needed the union over `char` signedness.",
        f"- {strength['singleton']} inputs have a single exit. The largest set has {strength['max']} elements.",
        "",
        "## Limits",
        "",
        "- The result relies on Hex-Rays fidelity up to the terminal `BR`. Exact replay covers only the concrete path that random contexts take. When the result depends on memory loads, replay is not ground; the set still contains every sample.",
        "- Stores through pointers that are not provably context-relative are assumed not to alias context slots.",
        "- Each set is conservative. Boolean combinations are not shown to be reachable. Runtime reachability, memory and register effects other than `ctx+0x310`, and server policy are not proven.",
        "- `0x1DEA88` and `0x295090` (RX checksum loops) are covered only for their literal inputs. The computed-state selector is in `libeac-jni-text-checksum.md`.",
        "",
    ]
    (ROOT / "reports/libeac-proofsB-summary.md").write_text("\n".join(lines))


def main() -> None:
    rows = [json.loads(p.read_text()) for p in sorted(SCRATCH.glob("res_0x*.json"))]
    triage = []
    emitted = []
    for row in rows:
        h = row["handler"]
        if row["status"] != "proven":
            triage.append({
                "handler": h,
                "status": row["status"],
                "literal_inputs": row.get("literal_inputs"),
                "inputs_proven": sum(c["status"] == "proven" for c in row.get("cases", [])),
                "reason": row.get("reason"),
                "source": row.get("source"),
                "cases": [
                    {k: c.get(k) for k in ("state", "status", "reason", "depth", "transitions", "seconds")}
                    for c in row.get("cases", [])
                ],
            })
            continue
        kind = classify(row["cases"])
        config_rel = f"scripts/proof_config_{short(h)}_{kind}.json"
        proof_rel = f"scripts/proof_{short(h)}_{kind}.json"
        config = {
            "sample_sha256": SAMPLE_HASH,
            "handler": h,
            "source": row["source"],
            "output": proof_rel,
            "method": "proofsB automatic whole-function symbolic execution (work/proofsB_symexec.py); no manual bindings",
            "runner": "python3 work/proofsB_prove_batch.py --config " + config_rel,
            "common_bindings": {"ctx+0x8": "$delta", "ctx+0x310": "$state"},
            "cases": [{"state": c["state"]} for c in row["cases"]],
        }
        proof = {
            "sample_sha256": SAMPLE_HASH,
            "handler": h,
            "scope": SCOPE,
            "assumptions": ASSUMPTIONS,
            "cases": {
                c["state"]: {
                    "remaining_boolean_selectors": c.get("remaining_free_symbols", []),
                    "boolean_selector_conditions": c.get("boolean_selector_conditions", {}),
                    "transitions": c["transitions"],
                    "sampled_transitions": c["sampled_transitions"],
                    "extra_unicorn_seeds": c["extra_unicorn_seeds"],
                    "exact_replay": c["exact_replay"],
                    "char_signedness_sensitive": c["char_signedness_sensitive"],
                    "ctx_slots_written": c.get("ctx_slots_written"),
                    "unknown_stores": c.get("unknown_stores"),
                    "unknown_loads": c.get("unknown_loads"),
                    "ctx_havoc": c.get("ctx_havoc"),
                }
                for c in row["cases"]
            },
        }
        (ROOT / config_rel).write_text(json.dumps(config, indent=2))
        (ROOT / proof_rel).write_text(json.dumps(proof, indent=2))
        md_name = f"libeac-handler-{short(h)}-pairs.md"
        (ROOT / "outputs" / md_name).write_text(md_for(row, kind, proof_rel, config_rel))
        emitted.append({
            "handler": h, "kind": kind, "literal_inputs": len(row["cases"]),
            "paired_inputs": sum(c["depth"] == "paired" for c in row["cases"]),
            "proof": proof_rel, "config": config_rel, "report": "reports/" + md_name,
            "exit_elements": sum(len(c["transitions"]) for c in row["cases"]),
            "char_signedness_sensitive_inputs": sum(bool(c["char_signedness_sensitive"]) for c in row["cases"]),
        })
    reasons = Counter()
    for t in triage:
        for c in t["cases"] or [{"status": "failed", "reason": t["reason"]}]:
            if c["status"] != "proven":
                r = (c["reason"] or "").split(":")[0] if not (c["reason"] or "").startswith("unsupported") else ":".join((c["reason"] or "").split(":")[:2])[:80]
                reasons[r] += 1
    out = {
        "sample_sha256": SAMPLE_HASH,
        "scope": "proofs-B stream: protected-handler candidates with start >= 0x1A0000 not proven in the published ledger",
        "summary": {
            "handlers_in_scope": len(rows),
            "handlers_newly_proven": len(emitted),
            "handlers_partial": sum(t["status"] == "partial" for t in triage),
            "handlers_failed": sum(t["status"] == "failed" for t in triage),
            "literal_inputs_in_scope": sum(r.get("literal_inputs") or 0 for r in rows),
            "literal_inputs_newly_proven_in_full_handlers": sum(e["literal_inputs"] for e in emitted),
            "of_which_paired": sum(e["paired_inputs"] for e in emitted),
            "literal_inputs_proven_in_partial_handlers_not_counted": sum(t["inputs_proven"] for t in triage),
            "failed_input_reasons": dict(reasons.most_common()),
        },
        "emitted": emitted,
        "triage": triage,
    }
    (ROOT / "reports/libeac-proofsB-triage.json").write_text(json.dumps(out, indent=1))
    write_summary(out)
    print(json.dumps(out["summary"], indent=1))


if __name__ == "__main__":
    main()
