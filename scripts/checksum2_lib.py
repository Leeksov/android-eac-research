"""checksum2 helpers: load the per-visit machine states and run between visits with memory tracing."""
import pickle, sys, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from checksum_replay import machine_from

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
_S = {}


def states(name):
    if name not in _S:
        _S[name] = pickle.loads(zlib.decompress((ROOT / f"scripts/checksum2_states_{name}.pkl.zlib").read_bytes()))
    return _S[name]


def state(name, pc, visit):
    return next(s for _, a, v, s in states(name) if a == pc and v == visit)


def rq(uc, a):
    return int.from_bytes(uc.mem_read(a, 8), "little")


def wq(uc, a, v):
    uc.mem_write(a, (v & MASK).to_bytes(8, "little"))


def run(st, stops, u64=None, patch=None, trace_mem=False, count=3_000_000_000, hooks=()):
    """run from state until first hit of any pc in stops; returns (uc, hit_pc, log)"""
    uc, pc, cp = machine_from(st, patch=patch, u64=u64)
    log = []; hit = {}
    started = {"n": 0}
    def stop(u, a, s, _):
        if a == pc and started["n"] == 0:
            started["n"] = 1; return
        hit["pc"] = a; u.emu_stop()
    for a in stops:
        uc.hook_add(UC_HOOK_CODE, stop, begin=a, end=a)
    if trace_mem:
        def mem(u, acc, a, size, val, _):
            pcv = u.reg_read(arm.UC_ARM64_REG_PC)
            if acc == 17:
                log.append(("W", pcv, a, size, val & ((1 << (8 * size)) - 1)))
            else:
                log.append(("R", pcv, a, size, int.from_bytes(u.mem_read(a, size), "little")))
        uc.hook_add(UC_HOOK_MEM_READ, mem); uc.hook_add(UC_HOOK_MEM_WRITE, mem)
    for b, e, cb in hooks:
        uc.hook_add(UC_HOOK_CODE, cb, begin=b, end=e)
    try:
        uc.emu_start(pc, 1 << 48, count=count)
    except Exception as ex:
        hit["err"] = str(ex)
    return uc, hit.get("pc"), log, cp
