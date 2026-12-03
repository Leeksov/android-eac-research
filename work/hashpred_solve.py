"""Reusable solver/auditor for hash-conjunction predicates in libeac.so.

Predicate family (seen at 0x2225F8 v664 and 0x1DEA88 v674):

    P(x) = AND_j ( h_{c_j}(x) ^ h_{c_0}(x) == K_j ),
    h_c(x) = c * f(c * (x ^ c)),   f(y) = y ^ ((y >> 32) >> (y >> 60))     (mod 2^64, LSR)

Structure used here:
  * f is an involution: the top 32 bits are unchanged and the shift amount
    32 + (y >> 60) only reads bits >= 32, so f(f(y)) = y (z3-proven below).
  * c odd  =>  h_c is a bijection with h_c^-1(w) = (c^-1 * f(c^-1 * w)) ^ c.
  * Therefore P is typically an *encoded equality* x == C with
    K_j = h_{c_j}(C) ^ h_{c_0}(C); C is not visible in the code.

What this tool can and cannot establish:
  1. FIND planted solutions C by scanning structured candidates
     (small +-ints, sparse bit patterns, shifted small values, extra constants).
  2. EXHAUSTIVELY decide P over bounded domains (arithmetic progressions,
     e.g. [0,2^B), [-2^B,0), or a loop counter's reachable values) with the
     multithreaded C scanner hashpred_scan.c.  This is a complete proof for
     that domain.
  3. Attempt a global uniqueness proof (P && x not in found) with z3
     bit-blast + SAT under a timeout, and measure how SAT time scales with
     the number of free bits (cube experiment).
  Global uniqueness over all 2^64 inputs is NOT decided by (1)/(2); see the
  report for why the 2^64 problem does not decompose (f feeds high bits into
  low bits, so neither T-function bit-slicing nor a 32/32 meet-in-the-middle
  separates the halves).

usage: python3 work/hashpred_solve.py SPEC.json OUT.json
  SPEC: {"name", "c0", "equations": [[c,K],...], "extra_candidates": [...],
         "scan_ranges": [[lo,count,step,label],...], "threads": 10,
         "sat_timeout_s": 0, "cube_free_bits": [..], "cube_timeout_s": 60}
"""
from __future__ import annotations

import json, os, random, subprocess, sys, time
from pathlib import Path

import z3

M64 = (1 << 64) - 1
HERE = Path(__file__).resolve().parent


def f(y: int) -> int:
    return y ^ ((y >> 32) >> (y >> 60))


def h(c: int, x: int) -> int:
    return (c * f((c * (x ^ c)) & M64)) & M64


def h_inv(c: int, w: int) -> int:
    ci = pow(c, -1, 1 << 64)
    return ((ci * f((ci * w) & M64)) & M64) ^ c


def pred(spec: dict, x: int) -> list[bool]:
    c0 = spec["c0"]
    return [h(c, x) ^ h(c0, x) == k for c, k in spec["equations"]]


def z3_h(c: int, x):
    c = z3.BitVecVal(c, 64)
    y = c * (x ^ c)
    return c * (z3.LShR(z3.LShR(y, 32), z3.LShR(y, 60)) ^ y)


def z3_pred(spec: dict, x):
    h0 = z3_h(spec["c0"], x)
    return z3.And(*[z3_h(c, x) ^ h0 == k for c, k in spec["equations"]])


def prove(claim, timeout_ms=60000) -> str:
    s = z3.Solver(); s.set("timeout", timeout_ms); s.add(z3.Not(claim))
    r = s.check()
    return "proven" if r == z3.unsat else ("REFUTED" if r == z3.sat else f"unknown({s.reason_unknown()})")


def structural_facts(spec: dict) -> dict:
    y = z3.BitVec("y", 64)
    fy = lambda v: v ^ z3.LShR(z3.LShR(v, 32), z3.LShR(v, 60))
    facts = {"f_involution_z3": prove(fy(fy(y)) == y),
             "all_multipliers_odd": all(c & 1 for c in [spec["c0"]] + [c for c, _ in spec["equations"]])}
    rng = random.Random(1)
    facts["h_inverse_random_checks"] = all(h_inv(c, h(c, x)) == x for c in [spec["c0"]] + [c for c, _ in spec["equations"]]
                                           for x in (rng.getrandbits(64) for _ in range(2000)))
    return facts


def structured_candidates(spec: dict):
    seen = set()
    def emit(v):
        v &= M64
        if v not in seen:
            seen.add(v); return True
        return False
    R = spec.get("small_radius", 1 << 16)
    for v in range(-R, R):
        if emit(v): yield v, "small"
    for a in range(64):
        for b in range(a, 64):
            for c in range(b, 64):
                v = (1 << a) | (1 << b) | (1 << c)
                if emit(v): yield v, "weight<=3"
                if emit(~v): yield ~v & M64, "~weight<=3"
    for s in range(1, 64):
        for v in range(1, 256):
            for w in (v << s, -(v << s)):
                if emit(w): yield w & M64, "small<<k"
    for v in spec.get("extra_candidates", []):
        for w in (v, -v, v + 1, v - 1, ~v):
            if emit(w): yield w & M64, "extra"


def find_planted(spec: dict) -> dict:
    hits, n = [], 0
    eq_hits = [[] for _ in spec["equations"]]
    for v, why in structured_candidates(spec):
        n += 1
        p = pred(spec, v)
        for j, ok in enumerate(p):
            if ok: eq_hits[j].append(hex(v))
        if all(p): hits.append({"x": hex(v), "class": why})
    return {"candidates_checked": n, "solutions": hits, "single_equation_hits": eq_hits}


def scanner_binary() -> Path:
    src = HERE / "hashpred_scan.c"
    out = HERE / "hashpred_scan"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        subprocess.run(["cc", "-O3", "-pthread", "-o", str(out), str(src)], check=True)
    return out


def scan(spec: dict, lo: int, count: int, step: int, label: str) -> dict:
    args = [str(scanner_binary()), str(spec.get("threads", os.cpu_count() or 4)), hex(lo & M64), str(count), hex(step & M64),
            hex(spec["c0"])] + [hex(v) for ck in spec["equations"] for v in ck]
    t = time.time()
    out = subprocess.run(args, check=True, capture_output=True, text=True).stdout
    sols = [l.split()[1] for l in out.splitlines() if l.startswith("SOLUTION")]
    done = [l for l in out.splitlines() if l.startswith("DONE")][0]
    for s in sols:  # independent re-check in Python
        assert all(pred(spec, int(s, 16))), s
    return {"label": label, "lo": hex(lo & M64), "count": count, "step": hex(step & M64), "solutions": sorted(sols),
            "scanner_summary": done, "seconds": round(time.time() - t, 1)}


def sat_uniqueness(spec: dict, known: list[int], timeout_s: int) -> dict:
    x = z3.BitVec("x", 64)
    goal = z3.Goal(); goal.add(z3_pred(spec, x), *[x != k for k in known])
    solver = z3.Then("simplify", "bit-blast", "sat").solver(); solver.add(goal.as_expr()); solver.set("timeout", timeout_s * 1000)
    t = time.time(); st = str(solver.check())
    return {"query": "P(x) && x not in known", "known": [hex(k) for k in known], "status": st,
            "seconds": round(time.time() - t, 1), "model": hex(solver.model()[x].as_long()) if st == "sat" else None}


def cube_scaling(spec: dict, known: list[int], free_bits: list[int], timeout_s: int) -> list[dict]:
    """SAT time for P(x) && x not in known && x[63:k] fixed to 0 (k free low bits)."""
    rows = []
    x = z3.BitVec("x", 64)
    for k in free_bits:
        solver = z3.Then("simplify", "bit-blast", "sat").solver()
        solver.add(z3_pred(spec, x), *[x != v for v in known], z3.LShR(x, k) == 0)
        solver.set("timeout", timeout_s * 1000)
        t = time.time(); st = str(solver.check())
        rows.append({"free_low_bits": k, "status": st, "seconds": round(time.time() - t, 1)})
        if st == "unknown":
            break
    return rows


def main():
    spec_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    raw = json.loads(spec_path.read_text())
    num = lambda v: int(v, 0) if isinstance(v, str) else v
    spec = dict(raw)
    spec["c0"] = num(raw["c0"])
    spec["equations"] = [[num(c), num(k)] for c, k in raw["equations"]]
    spec["extra_candidates"] = [num(v) for v in raw.get("extra_candidates", [])]
    res = {"name": raw["name"], "predicate": "AND_j h_cj(x) ^ h_c0(x) == K_j; h_c(x)=c*f(c*(x^c)); f(y)=y^((y>>32)>>(y>>60))",
           "c0": hex(spec["c0"]), "equations": [[hex(c), hex(k)] for c, k in spec["equations"]]}
    res["structure"] = structural_facts(spec)
    res["planted_search"] = find_planted(spec)
    known = sorted({int(s["x"], 16) for s in res["planted_search"]["solutions"]})
    res["exhaustive_scans"] = []
    for lo, count, step, label in raw.get("scan_ranges", []):
        r = scan(spec, num(lo), num(count), num(step), label)
        res["exhaustive_scans"].append(r); print(r, flush=True)
        known = sorted(set(known) | {int(s, 16) for s in r["solutions"]})
    res["all_solutions_found"] = [hex(k) for k in known]
    if raw.get("sat_timeout_s"):
        res["sat_global_uniqueness"] = sat_uniqueness(spec, known, raw["sat_timeout_s"]); print(res["sat_global_uniqueness"], flush=True)
    if raw.get("cube_free_bits"):
        res["sat_cube_scaling"] = cube_scaling(spec, known, raw["cube_free_bits"], raw.get("cube_timeout_s", 60)); print(res["sat_cube_scaling"], flush=True)
    n_eq = len(spec["equations"])
    res["random_function_estimate"] = {
        "note": "heuristic only: if h_cj ^ h_c0 behaved like independent random 64-bit functions, the expected number of solutions other than the planted one is 2^64 * 2^(-64*n_eq)",
        "log2_expected_spurious_solutions": 64 - 64 * n_eq}
    out_path.write_text(json.dumps(res, indent=2) + "\n")
    print("solutions", res["all_solutions_found"], "->", out_path)


if __name__ == "__main__":
    main()
