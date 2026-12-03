"""idaproofs stream: turn raw idaproofs_prove results into proof files.

For every one of the 35 handlers whose identified literal inputs all passed
the proofs-B checks (run by work/idaproofs_prove.py on the IDA-repaired
Hex-Rays dumps), writes
  work/proof_config_<h>_<kind>.json, work/proof_<h>_<kind>.json,
  outputs/libeac-handler-<h>-pairs.md
and writes outputs/libeac-idaproofs-summary.{json,md} (emitted list in the
proofs-B triage shape plus a triage of remaining failures).  Does not touch
the coverage ledger or any proofs-A/proofs-B output.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from proofsB_prove_batch import ASSUMPTIONS, SAMPLE_HASH  # noqa: E402
from idaproofs_prove import HANDLERS, ORIGIN, SCRATCH  # noqa: E402

SCOPE = ("automatic whole-function typed symbolic execution of Hex-Rays pseudocode regenerated after IDA function-bound / code repair "
         "(idaproofs stream; engine work/proofsB_symexec.py); relational sub-terms not fixed by the literal state abstracted to free Booleans; "
         "Z3 all-SAT to UNSAT over all free context symbols; side effects and runtime reachability not proven")

ALLOC_ASSUMPTION = ("Hex-Rays reported 'local variable allocation has failed' for this function; the pseudocode was used anyway, "
                    "&STACK[k] was modelled as (entry SP + k) with SP unconstrained, and the input was accepted only with ground, "
                    "Unicorn-equal exact replay")

# IDA database repairs made in this stream (libeac.so IDB, not saved by the agent).
IDA_REPAIR = {
    "0x38a7c": "function entry moved from 0x38a74 to 0x38a7c (two dead instructions after thunk `B` at 0x38a70 were the old entry)",
    "0x3d760": "function entry moved from 0x3d758 to 0x3d760 (dead bytes after thunk `B` at 0x3d754)",
    "0x499fc": "function entry moved from 0x499f4 to 0x499fc (dead bytes after thunk `B` at 0x499f0)",
    "0x102010": "entry of sub_10234C moved to 0x102010 (handler prefix 0x102010-0x10234c was code outside any function)",
    "0x2317d0": "entry of sub_231E7C moved to 0x2317d0 (handler prefix was code outside any function)",
    "0x1b6c60": "function created; tail chunk 0x1b7648-0x1b8400 detached from thunk owner sub_D5490 and the function end set to 0x1b8400",
    "0x1f9094": "function created at the handler start (end 0x200384 = terminal + 4)",
    "0x266344": "function created at the handler start (end 0x27016c = terminal + 4)",
    "0xe9dc8": "data items at thunk-entry targets 0xea29c and 0xec2a8-0xec2b4 converted to code; tail 0xec48c-0xeeba8 detached from sub_CB1C0; function created",
    "0x19b2c4": "data item at thunk-entry target 0x19b438 converted to code; function created through the sampling terminal 0x19c4ec",
    "0x1a2aa8": "bounds already correct; dumped with ida_hexrays.decompile_many (single-call decompilation exceeded the IDA Assist script budget)",
    "0x239894": "bounds already correct; dumped with ida_hexrays.decompile_many",
    "0xfafdc": "data item at the JUMPOUT target 0xfcb24 (16 bytes) converted to code; function created",
    "0x134d9c": "data item at the JUMPOUT target 0x1359f8 converted to code; function created",
    "0x143b98": "data item at the JUMPOUT target 0x14450c converted to code; function created",
    "0x1459b4": "data item at the JUMPOUT target 0x146288 converted to code; function created",
    "0x164308": "data item at the JUMPOUT target 0x166884 converted to code; function created",
    "0x168c78": "data item at the JUMPOUT target 0x168fec converted to code; function created",
    "0x1784e0": "tail chunk 0x178e14-0x17a4c4 (the JUMPOUT target) detached from thunk owner sub_CDCE4; function end set to 0x17a4c4",
    "0x17a4c4": "data items at the JUMPOUT target 0x17ac44 and at 0x17ae54 converted to code; function created",
    "0x17b03c": "data item at the JUMPOUT target 0x17f078 converted to code; function created",
    "0x182018": "data item at the JUMPOUT target 0x182460 converted to code; function created",
    "0x193c00": "data item at the JUMPOUT target 0x194194 converted to code; function created",
    "0x1acbbc": "data item at the JUMPOUT target 0x1ad628 (16 bytes) converted to code; function created",
    "0x1c4a44": "data item at the JUMPOUT target 0x1c4bd4 (16 bytes) converted to code; function created",
    "0x1c86fc": "data item at the JUMPOUT target 0x1c8eb8 converted to code; function created",
    "0x1ccc8c": "data item at the JUMPOUT target 0x1ccd00 converted to code; function created",
    "0x24f33c": "function created; Hex-Rays decompiler information reset; lvar-allocation warning persists",
    "0x2f568c": "Hex-Rays decompiler information reset; lvar-allocation warning persists",
    "0x197d9c": "function created (no IDA function existed); redo dump identical in its terminal expression",
    "0x10dbe8": "function created (no IDA function existed); stable dump reused",
}
PREVIOUS_REASON = {
    "0x38a7c": "no Hex-Rays dump", "0x3d760": "no Hex-Rays dump", "0x499fc": "no Hex-Rays dump", "0xe9dc8": "no Hex-Rays dump",
    "0x102010": "no Hex-Rays dump", "0x19b2c4": "no Hex-Rays dump", "0x1a2aa8": "no Hex-Rays dump", "0x1b6c60": "no Hex-Rays dump",
    "0x1f9094": "no Hex-Rays dump", "0x2317d0": "no Hex-Rays dump", "0x239894": "no Hex-Rays dump", "0x266344": "no Hex-Rays dump",
    "0xe6740": "proofs-A: context-dependent target", "0x1218a8": "proofs-A: context-dependent target",
    "0x163054": "proofs-A: context-dependent target", "0x197d9c": "proofs-A: context-dependent target / solver timeout",
    "0x18cbc0": "proofs-A: solver timeout", "0x10dbe8": "proofs-A: unsupported construct (__CFSUB__)",
    "0x24f33c": "Hex-Rays local variable allocation failed", "0x2f568c": "Hex-Rays local variable allocation failed",
}
for _h in ("0xfafdc 0x134d9c 0x143b98 0x1459b4 0x164308 0x168c78 0x1784e0 0x17a4c4 0x17b03c 0x182018 0x193c00 "
           "0x1acbbc 0x1c4a44 0x1c86fc 0x1ccc8c").split():
    PREVIOUS_REASON[_h] = "JUMPOUT in Hex-Rays output"


def short(h: str) -> str:
    return h[2:]


def classify(cases: list[dict]) -> str:
    depths = {c["depth"] for c in cases}
    return "pairs" if depths == {"paired"} else "targets" if depths == {"target_only"} else "mixed"


def md_for(row: dict, kind: str, proof_rel: str, config_rel: str) -> str:
    h = row["handler"]
    cases = row["cases"]
    n_pairs = sum(len(c["transitions"]) for c in cases)
    title = "paired exits" if kind == "pairs" else "target-only exits" if kind == "targets" else "mixed paired/target-only exits"
    lines = [
        f"# Handler `{h.upper().replace('0X', '0x')}`: {title} for {len(cases)} literal input{'s' if len(cases) != 1 else ''}",
        "",
        f"Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `{SAMPLE_HASH}`; IDA base zero. "
        "This is a conservative local exit analysis produced by the idaproofs stream (proofs-B engine on IDA-repaired pseudocode), "
        "not a proof of runtime reachability or of complete handler effects.",
        "",
        f"Previous status: {PREVIOUS_REASON.get(h, 'unproven')}. IDA repair: {IDA_REPAIR.get(h, 'none; existing Hex-Rays dump reused')}.",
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
        checks = f"6 seeds inside; extra seeds 6-9 inside; exact replay {ex['ground_equal']}/{ex['ground_equal'] + ex['non_ground']} equal"
        if c.get("char_signedness_sensitive"):
            checks += "; char-signedness union"
        lines.append(f"| `{c['state']}` | {c['depth'].replace('_', ' ')} | {exits} | {len(c.get('remaining_free_symbols', []))} | {checks} |")
    stores = sum(c.get("unknown_stores", 0) for c in cases)
    writes = sorted({w for c in cases for w in c.get("ctx_slots_written", [])}, key=lambda x: int(x, 16))
    assumptions = ASSUMPTIONS + ([ALLOC_ASSUMPTION] if row.get("alloc_warning_overridden") else [])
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
        "Assumptions: " + "; ".join(assumptions) + ".",
        "",
        f"Evidence: `{proof_rel}`, `{config_rel}`, runner `work/idaproofs_prove.py` (proofs-B checks via `work/proofsB_prove_batch.py`, "
        "engine `work/proofsB_symexec.py`), [idaproofs summary](libeac-idaproofs-summary.md).",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    rows = {h: json.loads((SCRATCH / f"res_{h}.json").read_text()) for h in HANDLERS if (SCRATCH / f"res_{h}.json").exists()}
    emitted, triage = [], []
    for h in HANDLERS:
        row = rows.get(h)
        if row is None:
            triage.append({"handler": h, "origin": ORIGIN[h], "status": "not_run", "previous_reason": PREVIOUS_REASON.get(h)})
            continue
        if row["status"] != "proven":
            triage.append({
                "handler": h,
                "origin": ORIGIN[h],
                "status": row["status"],
                "previous_reason": PREVIOUS_REASON.get(h),
                "ida_repair": IDA_REPAIR.get(h),
                "literal_inputs": row.get("literal_inputs"),
                "inputs_proven": sum(c["status"] == "proven" for c in row.get("cases", [])),
                "reason": row.get("reason"),
                "source": row.get("source"),
                "cases": [
                    {k: c.get(k) for k in ("state", "status", "reason", "depth", "transitions", "exact_replay",
                                           "six_seed_samples_inside", "extra_unicorn_outside", "target_non_boolean_symbols", "seconds")}
                    for c in row.get("cases", [])
                ],
            })
            continue
        kind = classify(row["cases"])
        config_rel = f"scripts/proof_config_{short(h)}_{kind}.json"
        proof_rel = f"scripts/proof_{short(h)}_{kind}.json"
        assumptions = ASSUMPTIONS + ([ALLOC_ASSUMPTION] if row.get("alloc_warning_overridden") else [])
        config = {
            "sample_sha256": SAMPLE_HASH,
            "handler": h,
            "source": row["source"],
            "output": proof_rel,
            "method": "idaproofs: proofs-B automatic whole-function symbolic execution (work/proofsB_symexec.py) on IDA-repaired Hex-Rays pseudocode; no manual bindings",
            "runner": "python3 work/idaproofs_prove.py --config " + config_rel,
            "ida_repair": IDA_REPAIR.get(h),
            "common_bindings": {"ctx+0x8": "$delta", "ctx+0x310": "$state"},
            "cases": [{"state": c["state"]} for c in row["cases"]],
        }
        proof = {
            "sample_sha256": SAMPLE_HASH,
            "handler": h,
            "scope": SCOPE,
            "assumptions": assumptions,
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
            "origin": ORIGIN[h],
            "previous_reason": PREVIOUS_REASON.get(h),
            "source": row["source"],
            "replay_ground_inputs": sum(c["exact_replay"]["ground_equal"] > 0 for c in row["cases"]),
        })
    reasons = Counter()
    for t in triage:
        for c in t.get("cases") or [{"status": "failed", "reason": t.get("reason")}]:
            if c["status"] != "proven":
                reasons[(c["reason"] or "").split(":")[0][:90]] += 1
    out = {
        "sample_sha256": SAMPLE_HASH,
        "scope": "idaproofs stream: the 35 handlers without exit proofs after proofs-A and proofs-B (JUMPOUT, no dump, lvar-allocation failure, context-dependent target, timeout, unsupported construct)",
        "summary": {
            "handlers_in_scope": len(HANDLERS),
            "handlers_newly_proven": len(emitted),
            "handlers_partial": sum(t["status"] == "partial" for t in triage),
            "handlers_failed": sum(t["status"] in ("failed", "not_run") for t in triage),
            "literal_inputs_in_scope": sum(r.get("literal_inputs") or 0 for r in rows.values()),
            "literal_inputs_newly_proven_in_full_handlers": sum(e["literal_inputs"] for e in emitted),
            "of_which_paired": sum(e["paired_inputs"] for e in emitted),
            "literal_inputs_proven_in_partial_handlers_not_counted": sum(t.get("inputs_proven", 0) for t in triage),
            "failed_input_reasons": dict(reasons.most_common()),
            "by_origin": {o: sum(e["origin"] == o for e in emitted) for o in ("proofsA", "proofsB")},
        },
        "emitted": emitted,
        "triage": triage,
    }
    (ROOT / "reports/libeac-idaproofs-summary.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out["summary"], indent=1))


if __name__ == "__main__":
    main()
