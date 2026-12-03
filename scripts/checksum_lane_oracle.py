"""Random-input machine oracle and z3 checks for the 0x1DEA88 per-iteration update.

  * machine: one pass of unmodified 0x1DEA88 bytes from synthetic frame 0 with
    random K (ctx+0x2B0), random encoded accumulators and random loaded qwords
    (forced into the load destination registers at 0x1DED78/0x1DF400/0x1DF9C0/0x1DFF68);
    compared with checksum_model.mix and the loop encodings.
  * z3: the store lines 0x1E0BAC..0x1E0BFC (Hex-Rays) reduce to C*value for
    v689=1, v692=0 and v682 in {0,1}.
"""
import json, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import z3
from checksum_lib import frames, one_iteration, put, q, MASK, LOADS1
from checksum_model import LANES, mix, inv

ROOT = Path(__file__).resolve().parents[1]
LOAD_LANE = dict(zip(LOADS1, (0x2D0, 0x2C0, 0x148, 0x0E0)))


def machine_random(trials=200, seed=7):
    fr, cp = frames(); f0 = fr[0]
    rng = random.Random(seed); bad = []
    for t in range(trials):
        k = rng.getrandbits(64)
        f = put(f0, 0x2B0, k)
        acc = {}
        for s, (_, c, _) in LANES.items():
            acc[s] = rng.getrandbits(64); f = put(f, s, c * acc[s])
        words = {pc: rng.getrandbits(64) for pc in LOADS1}
        out, reads, left = one_iteration(f, cp, load_override=words)
        for pc, s in LOAD_LANE.items():
            exp = (LANES[s][1] * mix(acc[s], words[pc], k)) & MASK
            if q(out, s) != exp: bad.append({"trial": t, "slot": hex(s)})
    return {"trials": trials, "mismatches": bad}


def z3_stores():
    B = lambda n: z3.BitVec(n, 64)
    v682 = z3.BitVec("v682", 64); v689 = z3.BitVecVal(1, 64); v692 = z3.BitVecVal(0, 64)
    v745, v747, v748, v714, v744, v768, v749, v760, v727 = (B(n) for n in "v745 v747 v748 v714 v744 v768 v749 v760 v727".split())
    v719 = (0x5B5B30F19F8EF019 * v747 - v745) * v689 + (-v745 - 0x158C63CB13586D5 * v747 - (0x5B5B30F19F8EF019 * v747 - v745) * v689) * v682
    s148 = v719 + v745 - v719 * v692
    v718 = (0xA283CB5EB41E9BD * v714 - v748) * v689 + (0x2BC17536C038AC89 * v714 - v748 - (0xA283CB5EB41E9BD * v714 - v748) * v689) * v682
    s0e0 = (v718 + v748) + (-(v718 * v692))
    v773 = 0x47687F04E5D4F333 * v744 - v768
    v725 = (0x134733C721EADDFB * v744 - v768) * v689 + (v773 - (0x134733C721EADDFB * v744 - v768) * v689) * v682
    s2c0 = v725 + v768 - v725 * v692
    v728 = v727 + v760
    v729 = (0xDD528E0450B0D42B * v749 - v728) * v689
    v735 = (0x7B2CDE1998B0BDD5 * v749 - v728 - v729) * v682
    v737 = v727 + v729 + v735
    s2d0 = v728 + v729 + v735 - v737 * v692
    res = {}
    for name, expr, val in (("0x148", s148, v747), ("0x0E0", s0e0, v714), ("0x2C0", s2c0, v744), ("0x2D0", s2d0, v749)):
        s = int(name, 16)
        for b in (0, 1):
            c = LANES[s][1] if b else LANES[s][2]
            sol = z3.Solver(); sol.add(v682 == b, expr != c * val)
            res[f"{name} v682={b}: slot == {hex(c)}*value"] = str(sol.check())
    return res


def main():
    z = z3_stores(); print(z)
    mr = machine_random(); print(len(mr["mismatches"]), "mismatches over", mr["trials"])
    out = {"z3_store_reductions(unsat=proved)": z, "machine_random_one_iteration": mr,
           "decode_check": {hex(s): hex((inv(c) * c) & MASK) for s, (_, c, _) in LANES.items()},
           "read_side_decode_0x2D0": "Hex-Rays 0x1DED54: v35 = 0x53B40637B0EA937D*ctx[0x2D0]; 0x53B40637B0EA937D*0x7B2CDE1998B0BDD5 == 1 mod 2^64 -> " + str((0x53B40637B0EA937D * 0x7B2CDE1998B0BDD5) & MASK == 1)}
    (ROOT / "reports/libeac-checksum-1dea88-lane-oracle.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
