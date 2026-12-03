"""Standalone machine replay from a dumped synthetic machine state (checksum_dump_state.py).
Unmodified code; optional image byte changes / slot overrides. Evidence: machine replay
from a synthetic starting state (inherits the synthetic model's inputs)."""
from __future__ import annotations
import pickle, sys, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED

ROOT = Path(__file__).resolve().parents[1]
_CACHE = {}


def load(addr: int):
    if addr not in _CACHE:
        _CACHE[addr] = pickle.loads(zlib.decompress((ROOT / f"scripts/checksum_state_{addr:x}.pkl.zlib").read_bytes()))
    return _CACHE[addr]


def machine(addr: int, patch: dict[int, bytes] | None = None, u64: dict[int, int] | None = None):
    st = load(addr)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for b, e, p, data in st["regions"]:
        uc.mem_map(b, e - b + 1, p); uc.mem_write(b, data)
    for n, v in st["regs"].items():
        if n != "PC": uc.reg_write(getattr(arm, "UC_ARM64_REG_" + n), v)
    for a, b in (patch or {}).items(): uc.mem_write(a, b)
    for a, v in (u64 or {}).items(): uc.mem_write(a, (v & (2**64 - 1)).to_bytes(8, "little"))
    faults = []
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda u, acc, a, s, v, _: faults.append((u.reg_read(arm.UC_ARM64_REG_PC), a)) or False)
    uc.faults = faults
    return uc, st["regs"]["PC"], st["regs"]["X20"]


def run_until(uc, start: int, stop_pcs: set[int], hooks=(), count=3_000_000_000):
    hit = {}

    def stop(u, a, s, _):
        hit["pc"] = a; u.emu_stop()
    for a in stop_pcs:
        uc.hook_add(UC_HOOK_CODE, stop, begin=a, end=a)
    for b, e, cb in hooks:
        uc.hook_add(UC_HOOK_CODE, cb, begin=b, end=e)
    err = None
    try:
        uc.emu_start(start, 1 << 48, count=count)
    except Exception as ex:
        err = str(ex)
    return hit.get("pc"), err


def snapshot(uc) -> dict:
    regs = {}
    for n in [f"X{i}" for i in range(29)] + ["X29", "X30", "SP", "NZCV", "PC"]:
        regs[n] = uc.reg_read(getattr(arm, "UC_ARM64_REG_" + n))
    for i in range(32):
        regs[f"Q{i}"] = uc.reg_read(getattr(arm, f"UC_ARM64_REG_Q{i}"))
    return {"regs": regs, "regions": [(b, e, p, bytes(uc.mem_read(b, e - b + 1))) for b, e, p in uc.mem_regions()]}


def machine_from(st: dict, patch=None, u64=None):
    key = id(st)
    _CACHE[("mem", key)] = st
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for b, e, p, data in st["regions"]:
        uc.mem_map(b, e - b + 1, p); uc.mem_write(b, data)
    for n, v in st["regs"].items():
        if n != "PC": uc.reg_write(getattr(arm, "UC_ARM64_REG_" + n), v)
    for a, b in (patch or {}).items(): uc.mem_write(a, b)
    for a, v in (u64 or {}).items(): uc.mem_write(a, (v & (2**64 - 1)).to_bytes(8, "little"))
    faults = []
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda u, acc, a, s, v, _: faults.append((u.reg_read(arm.UC_ARM64_REG_PC), a)) or False)
    uc.faults = faults
    return uc, st["regs"]["PC"], st["regs"]["X20"]
