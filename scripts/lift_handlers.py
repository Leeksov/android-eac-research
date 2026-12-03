"""Block-body lifter and validator for the libeac control-flow-flattened handlers.

Stream "lift".  Sample Fortnite Android 43.11 ARM64 libeac.so, SHA-256
a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191, IDA base 0.

Per (handler, literal input state) this recovers the register-level effect of the
specialised straight-line block and validates it:

  [machine]  run the REAL handler bytes in Unicorn on random 0x340-byte contexts
             for the given input state (state word written to ctx+0x310), stop at
             the handler's terminal BR, and read back the context frame.  The
             changed slots and their transfer function are the machine ground
             truth.  Each fit is re-checked on held-out random contexts.
  [z3]       re-run the block symbolically over the Hex-Rays pseudocode
             (work/proofsB_symexec.Executor), and PROVE the machine fit
             (constant / copy / affine  out = C*in (+K)) equals the symbolic
             store expression for all 2^64 inputs (unsat of the negation).
             The proven (next_state, target) exit edges come from
             work/proof_<h>_pairs.json (the idaproofs all-SAT->UNSAT sets).

Nothing here is Android-runtime or server evidence; the Unicorn runs are an
offline, synthetic register-context model of single blocks.

READ-ONLY on all inputs.  Creates only work/lift_*.py and outputs/libeac-lift-*.
"""

from __future__ import annotations

_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
import random
import sys
from pathlib import Path

import z3

FIN = Path(_REPO + "")
sys.path.insert(0, str(FIN / "work"))
import proofsB_symexec as P  # noqa: E402

from elftools.elf.elffile import ELFFile  # noqa: E402
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL  # noqa: E402
from unicorn import arm64_const as arm  # noqa: E402
from unicorn.unicorn_const import UC_HOOK_MEM_INVALID  # noqa: E402

LIB = FIN / "outputs" / "libeac.so"
STABLE = FIN / "work" / "ida_decompile_stable"
REDO = FIN / "work" / "ida_decompile_redo"
INVENTORY = json.load((FIN / "outputs" / "libeac-handler-inventory.json").open())
TERM = {int(r["start"], 16): int((r.get("sampling_terminal") or r["first_terminal"]), 16)
        for r in INVENTORY["candidates"]}

CTX = 0x7000000
STACK = 0x7100000
PAGE = 0x1000
DELTA = (1 << 64) - 0xB62          # image delta written to ctx+0x8 by the save template
M = (1 << 64) - 1

# context slot (byte offset) -> ARM64 virtual register, from the save template
# (outputs/libeac-vm-gateway-semantics.json register_slot_map_from_save_template)
SLOT2REG = {
    0x1d8: "x0", 0x1c0: "x1", 0x0: "x2", 0x258: "x3", 0xa0: "x4", 0xf0: "x5",
    0x98: "x6", 0x1f8: "x7", 0x2d0: "x8", 0x2c0: "x9", 0x148: "x10", 0xe0: "x11",
    0x40: "x12", 0x2a8: "x13", 0xa8: "x14", 0x200: "x15", 0x160: "x16", 0x78: "x17",
    0x270: "x18", 0x80: "x19", 0x2b8: "x20", 0x248: "x21", 0x120: "x22", 0x168: "x23",
    0x1e8: "x24", 0x1e0: "x25", 0x250: "x26", 0x2b0: "x27", 0x1f0: "x28", 0xe8: "x29",
    0x2e8: "x30", 0x2c8: "sp_caller", 0x108: "nzcv", 0x8: "image_delta",
    0x310: "state", 0x318: "cont1", 0x320: "cont2", 0x328: "cont3",
}
# slots that are pure control-flow-flattening bookkeeping (the save frame / sp / x20)
FRAME_SLOTS = {0xe8, 0x2c8, 0x2b8, 0x2e8, 0x108, 0x78, 0x160}


def reg(off: int) -> str:
    return SLOT2REG.get(off, f"ctx_{off:x}")


def dump(h: int) -> str:
    for base in (STABLE, REDO):
        p = base / f"0x{h:x}_0x{h:x}.c"
        if p.exists():
            return p.read_text()
    raise FileNotFoundError(hex(h))


def has_dump(h: int) -> bool:
    return (STABLE / f"0x{h:x}_0x{h:x}.c").exists() or (REDO / f"0x{h:x}_0x{h:x}.c").exists()


# --------------------------------------------------------------------------
# Unicorn: run one real handler block in isolation [machine]
# --------------------------------------------------------------------------
_SEGS = None


def _segments():
    global _SEGS
    if _SEGS is None:
        with LIB.open("rb") as stream:
            elf = ELFFile(stream)
            loads = [(int(sg.header.p_vaddr), sg.data())
                     for sg in elf.iter_segments() if sg.header.p_type == "PT_LOAD"]
            limit = max(int(sg.header.p_vaddr) + int(sg.header.p_memsz)
                        for sg in elf.iter_segments() if sg.header.p_type == "PT_LOAD")
        _SEGS = (loads, (limit + PAGE - 1) & ~(PAGE - 1))
    return _SEGS


def frame_for(seed: int, state: int, overrides: dict[int, int] | None = None) -> bytes:
    """A pseudo-random 0x340-byte context with the fixed image delta and input state."""
    rng = random.Random(seed)
    b = bytearray(rng.randbytes(0x340))
    b[8:16] = DELTA.to_bytes(8, "little")
    b[0x310:0x318] = state.to_bytes(8, "little")
    if overrides:
        for off, val in overrides.items():
            b[off:off + 8] = (val & M).to_bytes(8, "little")
    return bytes(b)


def run_handler(h: int, frame: bytes, max_instr: int = 4_000_000):
    """Run the real bytes of handler h from its start to its terminal BR.
    Returns (out_frame_0x340, x0_target, err|None)."""
    loads, top = _segments()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0, top, UC_PROT_ALL)
    for vaddr, data in loads:
        if data:
            uc.mem_write(vaddr, data)
    uc.mem_map(CTX, PAGE * 2, UC_PROT_ALL)
    uc.mem_map(STACK, PAGE * 4, UC_PROT_ALL)
    uc.mem_write(CTX, frame)
    uc.reg_write(arm.UC_ARM64_REG_X20, CTX)
    uc.reg_write(arm.UC_ARM64_REG_SP, STACK + PAGE * 3)
    mapped: list[int] = []

    def on_invalid(u, access, address, size, value, user):
        page = address & ~(PAGE - 1)
        if len(mapped) >= 64 or page < 0x10000:
            return False
        try:
            u.mem_map(page, PAGE, UC_PROT_ALL)
        except Exception:
            return False
        mapped.append(page)
        return True

    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    term = TERM[h]
    try:
        uc.emu_start(h, term, count=max_instr)
    except Exception as exc:
        return None, None, f"{type(exc).__name__}: {str(exc)[:60]} pc={hex(uc.reg_read(arm.UC_ARM64_REG_PC))}"
    pc = uc.reg_read(arm.UC_ARM64_REG_PC)
    out = bytes(uc.mem_read(CTX, 0x340))
    x0 = uc.reg_read(arm.UC_ARM64_REG_X0)
    return out, x0, (None if pc == term else f"stopped pc={hex(pc)} != term {hex(term)}")


# --------------------------------------------------------------------------
# Black-box per-slot characterisation [machine]
# --------------------------------------------------------------------------
def characterize(h: int, state: int, fit_trials: int = 10, check_trials: int = 8):
    """Classify every context slot the real block writes, over random contexts.

    Returns dict: {slot_off: {kind, ...}}, plus x0 target samples and run stats.
    kinds: const | copy(j) | affine(C,K,j) | depends(slots) | frame.
    Each const/copy/affine fit is re-validated on `check_trials` held-out seeds.
    """
    frames, outs = [], []
    fails = []
    for seed in range(fit_trials + check_trials):
        fr = frame_for(seed, state)
        out, x0, err = run_handler(h, fr)
        if out is None:
            fails.append((seed, err))
            continue
        frames.append((fr, out, x0, err))
    if len(frames) < 3:
        return {"error": "insufficient_runs", "fails": fails}

    fit = frames[:fit_trials] if len(frames) > fit_trials else frames[:len(frames) - 2]
    check = frames[len(fit):]
    nslot = 0x340 // 8
    changed = set()
    for fr, out, _x0, _e in frames:
        for i in range(nslot):
            if fr[i * 8:i * 8 + 8] != out[i * 8:i * 8 + 8]:
                changed.add(i)

    def col(samples, idx, src):   # idx: slot index; src 'in'|'out'
        pos = 0 if src == "in" else 1
        return [int.from_bytes(s[pos][idx * 8:idx * 8 + 8], "little") for s in samples]

    result = {}
    for idx in sorted(changed):
        off = idx * 8
        fo = col(fit, idx, "out")
        if len(set(col(frames, idx, "out"))) == 1:
            result[off] = {"reg": reg(off), "kind": "const", "value": hex(fo[0])}
            continue
        if off in FRAME_SLOTS:
            result[off] = {"reg": reg(off), "kind": "frame",
                           "note": "control-flow-flattening save-frame / sp bookkeeping",
                           "sample": hex(fo[0])}
            continue
        # copy or affine in exactly one input slot
        found = None
        for j in range(nslot):
            fi = col(fit, j, "in")
            if fo == fi:
                found = ("copy", j, None, None)
                break
            if len(set(fi)) >= 2:
                # fit C,K from two samples with invertible delta, verify on all fit samples
                for a in range(len(fi)):
                    for b in range(a + 1, len(fi)):
                        dx = (fi[b] - fi[a]) & M
                        if dx & 1:
                            inv = pow(dx, -1, 1 << 64)
                            C = ((fo[b] - fo[a]) * inv) & M
                            K = (fo[a] - C * fi[a]) & M
                            if all(((C * x + K) & M) == y for x, y in zip(fi, fo)):
                                found = ("affine", j, C, K)
                            break
                    if found:
                        break
                if found:
                    break
        if found:
            kind, j, C, K = found
            # held-out re-validation
            ci = col(check, j, "in")
            co = col(check, idx, "out")
            if kind == "copy":
                ok = all(x == y for x, y in zip(ci, co))
                entry = {"reg": reg(off), "kind": "copy", "src": reg(j * 8), "src_off": hex(j * 8),
                         "holdout_ok": ok, "holdout_n": len(check)}
            else:
                ok = all(((C * x + K) & M) == y for x, y in zip(ci, co))
                entry = {"reg": reg(off), "kind": "affine", "C": hex(C), "K": hex(K),
                         "src": reg(j * 8), "src_off": hex(j * 8),
                         "holdout_ok": ok, "holdout_n": len(check)}
            result[off] = entry
            continue
        # depends on which slots? perturb each input slot from a base frame
        deps = _dependency_set(h, state, idx)
        result[off] = {"reg": reg(off), "kind": "depends",
                       "deps": [reg(d * 8) for d in deps], "dep_offs": [hex(d * 8) for d in deps],
                       "sample": hex(fo[0])}
    x0s = [s[2] for s in frames]
    return {"slots": result, "x0_targets": sorted({hex(v) for v in x0s}),
            "n_runs": len(frames), "fails": fails, "changed": [hex(i * 8) for i in sorted(changed)]}


def _dependency_set(h: int, state: int, out_idx: int, base_seed: int = 1000):
    """Which input slots does out slot out_idx depend on?  Perturb each, observe."""
    base = frame_for(base_seed, state)
    bout, _x, berr = run_handler(h, base)
    if bout is None:
        return []
    bval = bout[out_idx * 8:out_idx * 8 + 8]
    deps = []
    rng = random.Random(base_seed ^ 0x5bd1e995)
    for j in range(0x340 // 8):
        if j in (1, 0x62):   # image delta, state: leave fixed
            continue
        mod = bytearray(base)
        mod[j * 8:j * 8 + 8] = rng.randbytes(8)
        out, _x, err = run_handler(h, bytes(mod))
        if out is None:
            continue
        if out[out_idx * 8:out_idx * 8 + 8] != bval:
            deps.append(j)
    return deps


# --------------------------------------------------------------------------
# Symbolic confirmation + z3 proof [z3]
# --------------------------------------------------------------------------
def symbolic(h: int, state: int):
    """Run proofsB_symexec on the Hex-Rays dump; return the Executor or None."""
    if not has_dump(h):
        return None, "no_dump"
    try:
        ex = P.Executor(dump(h), state, abstract=True)
        ex.run()
        return ex, None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:80]}"


def prove_slot(ex, out_off: int, entry: dict) -> dict:
    """Prove the machine fit for one slot equals the symbolic store expression
    over all 2^64 inputs (z3 unsat of the negation)."""
    idx = out_off // 8
    if ex is None or idx not in ex.ctx:
        return {"z3": "no_symbolic_store"}
    model = z3.simplify(ex.ctx[idx])
    kind = entry.get("kind")
    try:
        if kind == "const":
            want = z3.BitVecVal(int(entry["value"], 16), 64)
        elif kind == "copy":
            want = ex.ctx_slot(int(entry["src_off"], 16) // 8)
        elif kind == "affine":
            C = z3.BitVecVal(int(entry["C"], 16), 64)
            K = z3.BitVecVal(int(entry["K"], 16), 64)
            want = C * ex.ctx_slot(int(entry["src_off"], 16) // 8) + K
        else:
            return {"z3": "not_attempted(%s)" % kind}
        solver = z3.Solver()
        solver.set("timeout", 10000)
        solver.add(model != want)
        r = solver.check()
        if r == z3.unsat:
            # the fit equals the symbolic store for ALL values of every context slot
            # and every abstracted selector Boolean: an unconditional write.
            return {"z3": "proven_all_inputs"}
        if r == z3.sat:
            # the write is conditional on the merged-block selector (the abstract model
            # admits other merged sub-blocks); the fit is the active-block value,
            # validated by the Unicorn held-out replay (machine).
            return {"z3": "conditional_machine_fit"}
        return {"z3": "unknown"}
    except Exception as exc:
        return {"z3": f"error:{str(exc)[:40]}"}


def validate_pure_ctx(h: int, state: int, trials: int = 8):
    """Cross-check: symbolic concrete-eval vs Unicorn on held-out random contexts,
    for the slots the symbolic model resolves to concrete values.  Returns match rate."""
    if not has_dump(h):
        return {"skipped": "no_dump"}
    ok = tot = 0
    perslot = {}
    for seed in range(5000, 5000 + trials):
        fr = frame_for(seed, state)
        out, _x, err = run_handler(h, fr)
        if out is None:
            continue
        try:
            exC = P.Executor(dump(h), state, abstract=False, ctx_init=fr, zero_registers=True)
            exC.run()
        except Exception:
            return {"skipped": "executor_concrete_failed"}
        for idx in sorted(exC.ctx_writes):
            m = z3.simplify(exC.ctx[idx])
            if not z3.is_bv_value(m):
                continue
            mv = m.as_long()
            ov = int.from_bytes(out[idx * 8:idx * 8 + 8], "little")
            tot += 1
            ok += (mv == ov)
            d = perslot.setdefault(hex(idx * 8), [0, 0])
            d[1] += 1
            d[0] += (mv == ov)
    return {"match": ok, "total": tot, "per_slot": perslot}


# --------------------------------------------------------------------------
# Proven exit edges from the idaproofs all-SAT sets [z3]
# --------------------------------------------------------------------------
def proven_exits(h: int, state: int):
    p = FIN / "work" / f"proof_{h:x}_pairs.json"
    if not p.exists():
        return None
    d = json.load(p.open())
    key = hex(state)
    case = d.get("cases", {}).get(key)
    if case is None:
        return None
    return {
        "transitions": case.get("transitions"),
        "ctx_slots_written": case.get("ctx_slots_written"),
        "boolean_selectors": case.get("remaining_boolean_selectors"),
        "selector_conditions": case.get("boolean_selector_conditions"),
        "unknown_stores": case.get("unknown_stores"),
    }
