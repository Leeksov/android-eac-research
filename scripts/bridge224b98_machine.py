"""Unicorn cross-check of bridge 0x2225F8 / state site 0x224B98.

Runs the unmodified handler bytes 0x2225F8..0x224BB0 (stop at BR X0) from
synthetic contexts with ctx+0x310 = 0x2EF4BCCB21A6C373 and reads:
  v166 = x8 after 0x222DA4 (madd), v664 = x23 after 0x222EA4 (and),
  written state ctx+0x310 after 0x224B98, target x0 at 0x224BB0.
Modes: random context; v166 forced to 0 via ctx[41] odd and ctx[90]=0;
v166 forced to 0 via the v660 path (ctx[41] = 0, v683 = 0) and to 1
(ctx[41] = 2*M^-1, v683 = 2);
v166 forced to random nonzero values. Checks every (state, target) pair
against work/bridge224b98_proof_pairs.json and v664 against the hash
predicate solved in work/hashpred_solve.py (v664 == (v166 == 0)).
Synthetic contexts only; not Android runtime evidence.
"""
import json, random, sys
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X8, UC_ARM64_REG_X20, UC_ARM64_REG_X23, UC_ARM64_REG_SP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "reports/libeac.so"
M64 = (1 << 64) - 1
STATE = 0x2EF4BCCB21A6C373
CTX, STACK, PAGE = 0x7000000, 0x7100000, 0x1000
M41 = 0x69ED85D3C36E9EDD
C0 = 0xC8AFC2F5C5C3B65D
EQS = [(0xC15BC89A7E1B357F, 0x699FD4249DF3FB98), (0xC3AACC80CA87A2C9, 0x1B928B7E9928DA07), (0xC18CE3FE3ECC6AA5, 0xCE5A456D58EE4810)]

def h(c, x):
    y = (c * (x ^ c)) & M64
    return (c * (((y >> 32) >> (y >> 60)) ^ y)) & M64

def pred(x):
    return int(all(h(c, x) ^ h(C0, x) == k for c, k in EQS))

with LIB.open("rb") as f:
    SEGS = [(int(s.header.p_vaddr), s.data()) for s in ELFFile(f).iter_segments() if s.header.p_type == "PT_LOAD"]

def run(seed, overrides):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0, 0x400000, UC_PROT_ALL)
    for va, data in SEGS:
        if data: uc.mem_write(va, data)
    uc.mem_map(CTX, PAGE, UC_PROT_ALL); uc.mem_map(STACK, PAGE * 4, UC_PROT_ALL)
    rng = random.Random(seed)
    uc.mem_write(CTX, rng.randbytes(0x340))
    uc.mem_write(CTX + 8, ((0xC817C - 0xC8CDE) & M64).to_bytes(8, "little"))
    uc.mem_write(CTX + 0x310, STATE.to_bytes(8, "little"))
    for off, val in overrides.items():
        uc.mem_write(CTX + off, (val & M64).to_bytes(8, "little"))
    uc.reg_write(UC_ARM64_REG_X20, CTX); uc.reg_write(UC_ARM64_REG_SP, STACK + PAGE * 3)
    out, mapped = {}, []
    def code(u, addr, size, _):
        if addr == 0x222DA8: out["v166"] = u.reg_read(UC_ARM64_REG_X8)
        elif addr == 0x222EA8: out["v664"] = u.reg_read(UC_ARM64_REG_X23)
        elif addr == 0x224BB0:
            out["target"] = u.reg_read(UC_ARM64_REG_X0)
            out["state"] = int.from_bytes(u.mem_read(CTX + 0x310, 8), "little")
            u.emu_stop()
    def unmapped(u, access, addr, size, value, _):
        base = addr & ~(PAGE - 1); u.mem_map(base, PAGE, UC_PROT_ALL); mapped.append(base); return True
    uc.hook_add(UC_HOOK_CODE, code, begin=0x2225F8, end=0x224BB0)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)
    uc.emu_start(0x2225F8, 0x224BB4, count=200000)
    out["mapped_pages"] = len(mapped)
    return out

proof = json.loads((ROOT / "scripts/bridge224b98_proof_pairs.json").read_text())
proven = {(int(t["next_state"], 16), int(t["target"], 16)) for t in proof["cases"][hex(STATE)]["transitions"]}
inv41 = pow(M41, -1, 1 << 64)
n = int(sys.argv[1]) if len(sys.argv) > 1 else 300
rows, seen, bad = [], {}, []
for seed in range(n):
    r = random.Random(10**6 + seed)
    modes = {
        "random": {},
        "v166_zero_via_ctx90": {0x148: (r.getrandbits(64) | 1), 0x2D0: 0},
        "v166_zero_via_v660": {0x148: 0},                      # v683 = 0 -> v660 = 0
        "v166_one_via_v660": {0x148: (2 * inv41) & M64},       # v683 = 2 -> v660 = 1
        "v166_random_ctx90": {0x148: (r.getrandbits(64) | 1), 0x2D0: r.getrandbits(64)},
    }
    for mode, ov in modes.items():
        o = run(seed, ov)
        pair = (o["state"], o["target"])
        ok_pair = pair in proven
        ok_pred = o["v664"] == pred(o["v166"])
        if not (ok_pair and ok_pred): bad.append({"seed": seed, "mode": mode, **{k: hex(v) for k, v in o.items()}})
        key = (mode, hex(o["state"]), hex(o["target"]), o["v664"])
        seen[key] = seen.get(key, 0) + 1
summary = [{"mode": m, "next_state": s, "target": t, "v664": v, "runs": c} for (m, s, t, v), c in sorted(seen.items())]
res = {"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
       "handler": "0x2225f8", "site": "0x224b98", "entry_state": hex(STATE), "seeds": n,
       "scope": "unmodified handler bytes in Unicorn from synthetic contexts; not Android runtime evidence",
       "mismatches": bad, "observed": summary}
(ROOT / "scripts/bridge224b98_machine.json").write_text(json.dumps(res, indent=2) + "\n")
print(json.dumps(summary, indent=1)); print("mismatches", len(bad))
