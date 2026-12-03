"""proofs-B batch prover for protected handlers with start >= 0x1A0000.

Usage:
  python3 work/proofsB_prove_batch.py --one 0x29e068 --out <file.json>   # one handler -> raw result
  python3 work/proofsB_prove_batch.py --batch [--jobs 8] [--timeout 900]   # all handlers in scope
  python3 work/proofsB_prove_batch.py --config work/proof_config_<h>_pairs.json  # re-run one emitted config

Per literal input state (from outputs/libeac-sampled-handler-exits.json):
 1. abstract symbolic execution of the full Hex-Rays function (proofsB_symexec);
 2. Z3 all-SAT of (ctx+0x310, BR target) until UNSAT; if the pair set is not
    finite (>32 or solver unknown), all-SAT of the target alone;
 3. if pseudocode declares `char` locals, repeat with unsigned char and take
    the union when they differ (flagged);
 4. checks: every six-seed synthetic sample lies in the set; exact
    (non-abstracted) evaluation with the seed's concrete context equals the
    Unicorn result whenever it is ground; four further Unicorn seeds (6..9)
    are run and checked the same way.
A handler is emitted as a proof only when every identified literal input
passes all checks.  Nothing here proves runtime reachability or side effects.
"""

from __future__ import annotations

import argparse
import glob
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import z3  # noqa: E402
from proofsB_symexec import Executor, Unsupported, enumerate_pairs  # noqa: E402

SAMPLE_HASH = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
EXTRA_SEEDS = (6, 7, 8, 9)
SCRATCH = Path("/private/tmp/claude-501/-Users-leeksov-Desktop-researches/2fa98e5c-29d1-4ed5-a9b2-59d730d4ac36/scratchpad/proofsB")
ASSUMPTIONS = [
    "Hex-Rays pseudocode (work/ida_decompile_*/<h>_<h>.c) faithfully represents the instructions from the handler start to the terminal BR",
    "ctx = x20; ctx+0x8 = -0xB62 (image delta), ctx+0x310 = literal input state; every other ctx slot, register and memory word is unconstrained",
    "stores through pointers that are not provably ctx-relative do not alias ctx slots (counted as unknown_stores)",
    "relational sub-expressions not decided by the literal state are replaced by free Booleans; the set is conservative (Boolean combinations are not shown reachable)",
]


def load_samples():
    sampled = json.loads((ROOT / "reports/libeac-sampled-handler-exits.json").read_text())
    expanded = json.loads((ROOT / "reports/libeac-expanded-samples-2-5.json").read_text())
    assert sampled["sample_sha256"] == expanded["sample_sha256"] == SAMPLE_HASH
    exp = {(row["handler"], row["state"]): row for row in expanded["entries"]}
    by_handler: dict[str, list[dict]] = {}
    for row in sampled["entries"]:
        runs = list(row["runs"]) + list(exp[(row["handler"], row["state"])]["runs"])
        by_handler.setdefault(row["handler"], []).append({**row, "all_runs": runs})
    return by_handler


def source_for(handler: str) -> Path | None:
    hits = sorted(glob.glob(str(ROOT / f"scripts/ida_decompile_stable/{handler}_{handler}.c"))) + \
        sorted(glob.glob(str(ROOT / f"scripts/ida_decompile_divergent/{handler}_{handler}.c")))
    return Path(hits[0]) if hits else None


_SEGMENTS = None


def ctx_spill_offsets(start: int, terminal: int) -> set[int]:
    """SP offsets receiving `str/stp x20` in the linear instruction stream from
    the handler start, before any instruction writes x20 (machine-code fact)."""
    global _SEGMENTS
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    from capstone.arm64 import ARM64_OP_MEM, ARM64_REG_SP, ARM64_REG_X20
    if _SEGMENTS is None:
        from elftools.elf.elffile import ELFFile
        with (ROOT / "reports/libeac.so").open("rb") as fh:
            elf = ELFFile(fh)
            _SEGMENTS = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD"]
    data = next(d[start - v:terminal + 4 - v] for v, d in _SEGMENTS if v <= start < v + len(d))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    offsets = set()
    for index, insn in enumerate(md.disasm(data, start)):
        _, written_regs = insn.regs_access()
        if ARM64_REG_SP in written_regs and index >= 2:
            # frame changes after the prologue: Hex-Rays [xsp+N] offsets no longer comparable
            return set()
        if insn.mnemonic in ("str", "stp", "stur"):
            mem = [op for op in insn.operands if op.type == ARM64_OP_MEM]
            regs = [op.reg for op in insn.operands if op.type != ARM64_OP_MEM]
            if mem and mem[0].mem.base == ARM64_REG_SP and ARM64_REG_X20 in regs and not insn.writeback:
                offsets.add(mem[0].mem.disp + 8 * regs.index(ARM64_REG_X20))
            continue
        _, written = insn.regs_access()
        if ARM64_REG_X20 in written or insn.mnemonic in ("b", "br", "ret", "bl", "blr") or insn.mnemonic.startswith(("b.", "cb", "tb")):
            break
    return offsets


def selectors_in(*exprs) -> list[str]:
    names = set()
    for e in exprs:
        if e is None:
            continue
        stack, seen = [e], set()
        while stack:
            n = stack.pop()
            if n.get_id() in seen:
                continue
            seen.add(n.get_id())
            if z3.is_const(n) and n.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                names.add(str(n))
            else:
                stack.extend(n.children())
    return sorted(names)


def exact_pair(src: str, state: int, seed: int, spills: set[int]):
    ctx = random.Random(seed).randbytes(0x340)
    ex = Executor(src, state, abstract=False, ctx_init=ctx, zero_registers=True, stack_ctx_spills=spills)
    ex.run()
    target, nxt = ex.outputs()
    target, nxt = z3.simplify(target), z3.simplify(nxt)
    return (nxt.as_long() if z3.is_bv_value(nxt) else None, target.as_long() if z3.is_bv_value(target) else None)


def prove_input(src: str, handler: str, entry: dict, unicorn_runs: list[dict]) -> dict:
    state = int(entry["state"], 16)
    spills = ctx_spill_offsets(int(handler, 16), int(entry["terminal"], 16))
    t0 = time.time()
    variants = [True, False] if "char v" in src or "char *" in src else [True]
    sets = []
    info = {}
    for char_signed in variants:
        ex = Executor(src, state, char_signed=char_signed, stack_ctx_spills=spills)
        ex.run()
        target, nxt = ex.outputs()
        status, found = enumerate_pairs(target, nxt, limit=32, timeout_ms=120000, pair_mode=True)
        depth = "paired"
        if status != "complete":
            status_t, found_t = enumerate_pairs(target, nxt, limit=32, timeout_ms=120000, pair_mode=False)
            if status_t != "complete":
                data_syms = sorted({re.sub(r"_\d+$", "_*", n) if n.startswith(("mem_", "stackmem_", "havoc_", "stackhavoc_", "regbits_")) else n
                                    for n in selectors_in(target) if not n.startswith("B_")})
                kind = "data-dependent target" if status_t == "unbounded" else "solver " + status_t
                return {"state": entry["state"], "status": "failed",
                        "reason": f"{kind}: pair enumeration {status} ({len(found)}+), target enumeration {status_t} ({len(found_t)}+)",
                        "target_non_boolean_symbols": data_syms[:12],
                        "seconds": round(time.time() - t0, 1)}
            found, depth, status = found_t, "target_only", status_t
        sets.append((depth, found))
        if char_signed:
            sel = selectors_in(target) + selectors_in(nxt) if depth == "paired" else selectors_in(target)
            info = {
                "remaining_free_symbols": sorted(set(sel)),
                "boolean_selector_conditions": {k: v for k, v in ex.bool_desc.items() if k in set(sel)},
                "abstracted_conditions": len(ex.bools),
                "ctx_slots_read": sorted(hex(i * 8) for i in ex.ctx_reads),
                "ctx_slots_written": sorted(hex(i * 8) for i in ex.ctx_writes),
                "unknown_loads": ex.unknown_loads,
                "unknown_stores": ex.unknown_stores,
                "ctx_havoc": ex.ctx_havoc,
                "stack_havocs": ex.stack_havocs,
                "partial_register_overreads": ex.partial_register_overreads,
                "stack_ctx_spill_bindings": sorted(ex.used_ctx_spills),
            }
    depths = {d for d, _ in sets}
    char_sensitive = len(sets) > 1 and sets[0][1] != sets[1][1]
    if len(depths) > 1:
        depth = "target_only"
        found = {(None, t) for _, f in sets for _, t in f}
    else:
        depth = depths.pop()
        found = set().union(*(f for _, f in sets))
    paired = depth == "paired"
    # check samples
    samples = {(int(r["next_state"], 16) if paired else None, int(r["target"], 16)) for r in entry["all_runs"] if "target" in r}
    outside = samples - found
    # exact replay of the six recorded seeds and the extra Unicorn seeds
    exact = {"ground_equal": 0, "non_ground": 0, "mismatch": []}
    recorded = [(r["seed"], int(r["next_state"], 16), int(r["target"], 16)) for r in entry["all_runs"] if "target" in r]
    recorded += [(r["seed"], int(r["next_state"], 16), int(r["target"], 16)) for r in unicorn_runs if "target" in r]
    extra_outside = []
    for seed, ns, tg in recorded:
        if seed in EXTRA_SEEDS and ((ns if paired else None), tg) not in found:
            extra_outside.append(seed)
        try:
            pn, pt = exact_pair(src, state, seed, spills)
        except Unsupported as exc:
            exact["non_ground"] += 1
            continue
        if pt is None or (paired and pn is None):
            exact["non_ground"] += 1
        elif pt == tg and (pn == ns or not paired):
            exact["ground_equal"] += 1
        else:
            exact["mismatch"].append({"seed": seed, "unicorn": [hex(ns), hex(tg)], "pseudocode": [hex(pn) if pn is not None else None, hex(pt)]})
    ok = not outside and not extra_outside and not exact["mismatch"]
    return {
        "state": entry["state"],
        "status": "proven" if ok else "failed",
        "reason": None if ok else ("six-seed sample outside set" if outside else "extra Unicorn seed outside set" if extra_outside else "exact replay mismatch"),
        "depth": depth,
        "char_signedness_sensitive": char_sensitive,
        "transitions": [{"next_state": hex(s) if s is not None else None, "target": hex(t)} for s, t in sorted(found, key=lambda x: (x[0] or 0, x[1]))],
        "sampled_transitions": sorted(({"next_state": r["next_state"] if paired else None, "target": r["target"]} for r in entry["runs"] if "target" in r), key=lambda x: (x["next_state"] or "", x["target"])),
        "six_seed_samples_inside": not outside,
        "extra_unicorn_seeds": [{"seed": r["seed"], "next_state": r.get("next_state"), "target": r.get("target"), "error": r.get("error")} for r in unicorn_runs],
        "extra_unicorn_outside": extra_outside,
        "exact_replay": exact,
        **info,
        "seconds": round(time.time() - t0, 1),
    }


def unicorn_extra(handler: str, entry: dict) -> list[dict]:
    import devirt_probe
    out = []
    for seed in EXTRA_SEEDS:
        regs: dict = {}
        _, _, pc, mapped, error = devirt_probe.run(seed, block_start=int(handler, 16), context_state=int(entry["state"], 16),
                                                   stop=int(entry["terminal"], 16), registers=regs)
        if error is None and pc == int(entry["terminal"], 16):
            out.append({"seed": seed, "next_state": hex(int(regs["ctx_state"])), "target": hex(int(regs[entry["branch_register"]]))})
        else:
            out.append({"seed": seed, "error": str(error), "stop_pc": hex(pc)})
    return out


def prove_handler(handler: str) -> dict:
    samples = load_samples()
    entries = samples.get(handler, [])
    src_path = source_for(handler)
    base = {"handler": handler, "literal_inputs": len(entries)}
    if src_path is None:
        return {**base, "status": "failed", "reason": "no Hex-Rays dump available", "cases": []}
    base["source"] = str(src_path.relative_to(ROOT))
    src = src_path.read_text()
    cases = []
    for entry in entries:
        try:
            extra = unicorn_extra(handler, entry)
            cases.append(prove_input(src, handler, entry, extra))
        except Unsupported as exc:
            cases.append({"state": entry["state"], "status": "failed", "reason": f"unsupported: {exc}"})
        except Exception as exc:  # translation bug -> triage, never a proof
            cases.append({"state": entry["state"], "status": "failed", "reason": f"error: {type(exc).__name__}: {str(exc)[:160]}"})
    proven = [c for c in cases if c["status"] == "proven"]
    status = "proven" if cases and len(proven) == len(cases) else "partial" if proven else "failed"
    reasons = sorted({c["reason"] for c in cases if c["status"] != "proven"})
    return {**base, "status": status, "reason": "; ".join(reasons) if reasons else None, "cases": cases}


def run_batch(jobs: int, timeout: int, only: list[str] | None) -> None:
    inventory = json.loads((ROOT / "reports/libeac-handler-inventory.json").read_text())
    ledger = json.loads((ROOT.parent / "android-eac-research/reports/libeac-coverage-ledger.json").read_text())
    proven = {h["start"] for h in ledger["handlers"] if h["proof_file"]}
    handlers = [c["start"] for c in inventory["candidates"] if int(c["start"], 16) >= 0x1A0000 and c["start"] not in proven]
    if only:
        handlers = [h for h in handlers if h in only]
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
                print("done", h, json.loads((SCRATCH / f"res_{h}.json").read_text())["status"], flush=True)
            elif time.time() - started > timeout:
                proc.kill()
                del running[h]
                (SCRATCH / f"res_{h}.json").write_text(json.dumps({"handler": h, "status": "failed", "reason": f"timeout after {timeout}s", "cases": []}))
                print("timeout", h, flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--one")
    ap.add_argument("--out")
    ap.add_argument("--batch", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=900)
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
        emitted = json.loads((ROOT / config["output"]).read_text())
        for state, case in emitted["cases"].items():
            new = next(c for c in result["cases"] if c["state"] == state)
            assert new["transitions"] == case["transitions"], state
        print("config reproduced", config["handler"], len(emitted["cases"]), "inputs")


if __name__ == "__main__":
    main()
