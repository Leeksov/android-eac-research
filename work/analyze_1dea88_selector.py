"""Formalize the 0x1DEA88 selector v682 = v680 & v677 for the JNI control cycle.

Layers kept separate in the output:
  * synthetic: bounded JNI_OnLoad Unicorn replay (artificial Java/libc/clock),
    used only to obtain concrete entry frames and the set of changing slots;
  * machine oracle: unmodified handler bytes executed in Unicorn from a frame,
    stopping at 0x1E072C (after AND X16,X28,X8), reading X28/X8/X16;
  * z3: Hex-Rays model of the selector chain with ctx[0] symbolic and the
    input state fixed, checked against the closed form.
Nothing here is Android runtime evidence.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

import z3
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UcError
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_MEM_UNMAPPED

from devirt_probe import LIB, run

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
M = 0x89BFE1D53611BDA1           # v750 = M * ctx[0]          (0x1DEC84)
K = 0x3ABF5A932E6999F            # ctx[0]' = -K*v673 + ...    (0x1E06F8, 0x1E0B78)
M_INV = pow(M, -1, 1 << 64)
STATE = 0x803648207FD9ECED
HANDLER = 0x1DEA88
AFTER_AND = 0x1E072C
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
assert (K * M) & MASK == MASK, "K*M must be -1 mod 2^64"
STRIDE = (32 * K) & MASK
assert STRIDE == 0x757EB5265CD333E0


# --------------------------------------------------------------- synthetic replay
def synthetic_frames(seed: int, limit: int) -> tuple[list[dict], list[dict]]:
    transitions: list[dict] = []
    snapshots = {HANDLER: []}
    stop_info: dict = {}
    _, _, _, _, error = run(
        seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
        jni_responses=JNI, syscall_responses={113: 0}, stop=0x7400000,
        stateful_transitions=transitions, max_transitions=limit,
        stop_info=stop_info, max_instructions=10_000_000,
        snapshot_addresses=snapshots,
    )
    assert error is None, error
    return snapshots[HANDLER], transitions


def changing_slots(frames: list[bytes]) -> list[int]:
    slots = []
    for offset in range(0, 0x340, 8):
        if len({frame[offset:offset + 8] for frame in frames}) > 1:
            slots.append(offset)
    return slots


# --------------------------------------------------------------- machine oracle
class Oracle:
    """Run the unmodified handler bytes from a given frame up to 0x1E072C."""

    def __init__(self) -> None:
        self.segments = []
        with LIB.open("rb") as stream:
            elf = ELFFile(stream)
            for seg in elf.iter_segments():
                if seg.header.p_type == "PT_LOAD":
                    self.segments.append((int(seg.header.p_vaddr), int(seg.header.p_memsz), seg.data()))

    def selector(self, frame: bytes, ctx_pointer: int, sp: int = 0x7180000) -> dict:
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        limit = max(v + s for v, s, _ in self.segments)
        uc.mem_map(0, (limit + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        for vaddr, _, data in self.segments:
            uc.mem_write(vaddr, data)
        base = ctx_pointer & ~0xFFF
        uc.mem_map(base, 0x2000, UC_PROT_ALL)
        uc.mem_write(ctx_pointer, frame)
        stack_base = (sp - 0x8000) & ~0xFFF
        uc.mem_map(stack_base, 0x10000, UC_PROT_ALL)
        unmapped: list[int] = []

        def on_unmapped(_uc, access, address, size, value, _user):
            unmapped.append(address)
            return False

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
        uc.reg_write(arm.UC_ARM64_REG_X20, ctx_pointer)
        uc.reg_write(arm.UC_ARM64_REG_SP, sp)
        try:
            uc.emu_start(HANDLER, AFTER_AND, count=200_000)
        except UcError as exc:
            return {"error": str(exc), "unmapped": [hex(a) for a in unmapped],
                    "pc": hex(uc.reg_read(arm.UC_ARM64_REG_PC))}
        pc = uc.reg_read(arm.UC_ARM64_REG_PC)
        assert pc == AFTER_AND, hex(pc)
        return {"v680": uc.reg_read(arm.UC_ARM64_REG_X28),
                "v677": uc.reg_read(arm.UC_ARM64_REG_X8),
                "v682": uc.reg_read(arm.UC_ARM64_REG_X16)}


def with_slot(frame: bytes, offset: int, value: int) -> bytes:
    return frame[:offset] + (value & MASK).to_bytes(8, "little") + frame[offset + 8:]


# --------------------------------------------------------------- Hex-Rays model
def hexrays_selector(v750_in, v8, v674_free=None):
    """Hex-Rays 0x1DEA88 lines 0x1DEC14..0x1E0728, with C widths made explicit.

    v750_in = 0x89BFE1D53611BDA1*ctx[0] (a bijection of ctx[0]), v8=ctx[0x310].
    v674_free: if given, the opaque hash predicate v674 is replaced by this
    free Boolean so the arithmetic part can be proven independently.
    """
    B = z3.BitVecVal
    ext = lambda x, n=64: z3.ZeroExt(n - x.size(), x)
    b2v = lambda c, n=32: z3.If(c, B(1, n), B(0, n))
    v14 = v750_in                                        # u64, = M*ctx[0]
    v750 = v14
    v18 = z3.Extract(31, 0, v14)                         # 907132321*v3 as int
    v16 = z3.LShR(v14, 24)                               # u64
    v19 = z3.Extract(31, 0, v16) + b2v((v14 & 0xFFFFFF) != 0)   # int
    v21 = z3.Or((-v19 & 0xFFFFFF) != 0, (v18 & 0xFFFFFF) != 0)  # v755
    v22 = (B(63, 32) - v18) & 0xFFFFFF                   # unsigned int
    lt = z3.ULT(v22, 0x3F)
    v26 = b2v(((b2v(lt) - v19) & 0xFFFFFF) == 0)
    v28 = z3.If(lt, v26, B(0, 32))                       # v753
    v754 = v18 - 32
    v25 = v754 & 0xFFFFFF
    ge = z3.UGE(v25, 0xFFFFE0)
    v30 = z3.If(ge, z3.Extract(31, 0, v16), z3.Extract(31, 0, v16) + 1)   # v751
    v33 = z3.And((v30 & 0xFFFFFF) == 0, z3.Not(ge))     # v752
    v667 = ext(v30 - 1)                                  # (unsigned int)(v751-1)
    v670 = z3.Or((~z3.Extract(31, 0, v667) & 0xFFFFFF) != 0, v33)
    hi = z3.Extract(63, 48, v750)
    v671 = hi + z3.If(v670, B(1, 16), B(0, 16)) - 1      # u16

    def h(c):
        c = B(c, 64)
        x = c * (v750 ^ c)
        return c * (z3.LShR(z3.LShR(x, 32), z3.LShR(x, 60)) ^ x)

    v665 = h(0xDDB645C3C3419785)
    v672 = z3.And(h(0xED5ED9BC8468506B) ^ v665 == 0xD84459E8B8375E03,
                  h(0xF5B14FF5DF39C529) ^ v665 == 0x509B7B815614AC46)
    v674 = z3.And(v672, h(0xE38919526F9983C5) ^ v665 == 0x9FE37A0FA900691D)
    if v674_free is not None:
        v674 = v674_free
    s = (v671 & 0x8000) != 0
    d = z3.Extract(15, 0, v28) - (z3.Extract(15, 0, b2v(v21)) + hi)
    dneg = d < 0                                          # signed int16
    v675 = z3.And(z3.Not(v674), z3.And(s, dneg) == dneg)
    v779_bit = (z3.Extract(0, 0, v8) ^ 1) == 1
    v677 = z3.Xor(z3.Or(z3.And(v779_bit, s), z3.And(v675, z3.Not(s))), True)
    v680 = z3.And(z3.Not(v674), z3.UGT(v8, 0x7600F39DB09468AD))
    return {"v750": v750, "v674": v674, "v680": v680, "v677": v677,
            "v682": z3.And(v680, v677), "v671": v671}


def hexrays_v673(v750):
    """v673 at 0x1E0658, the 24/24/16-limb reconstruction used by ctx[0]'."""
    B = z3.BitVecVal
    v14 = v750
    v18 = z3.Extract(31, 0, v14)
    v16 = z3.LShR(v14, 24)
    v754 = z3.ZeroExt(32, v18 - 32)
    v25 = z3.Extract(31, 0, v754) & 0xFFFFFF
    ge = z3.UGE(v25, 0xFFFFE0)
    v30 = z3.If(ge, z3.Extract(31, 0, v16), z3.Extract(31, 0, v16) + 1)
    v33 = z3.And((v30 & 0xFFFFFF) == 0, z3.Not(ge))
    v667 = z3.ZeroExt(32, v30 - 1)
    v670 = z3.Or((~z3.Extract(31, 0, v667) & 0xFFFFFF) != 0, v33)
    v671 = z3.Extract(63, 48, v14) + z3.If(v670, B(1, 16), B(0, 16)) - 1
    return (v754 & 0xFFFFFF) | ((v667 << 24) & 0xFFFFFFFFFFFF) | (z3.ZeroExt(48, v671) << 48)


def prove(claim, timeout_ms=600_000) -> str:
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(z3.Not(claim))
    return str(solver.check())


def main() -> None:
    # ---- 1. synthetic reproduction of the changing-slot observation
    frames_rows, transitions = synthetic_frames(0, 200)
    frames = [bytes.fromhex(row["frame_hex"]) for row in frames_rows]
    ctx_pointers = {row["context_pointer"] for row in frames_rows}
    assert len(frames) == 32, len(frames)
    slots = changing_slots(frames)
    ctx0 = [int.from_bytes(f[:8], "little") for f in frames]
    v750_seq = [(M * x) & MASK for x in ctx0]
    strides = {(b - a) & MASK for a, b in zip(ctx0, ctx0[1:])}
    slot_deltas = {}
    for offset in slots:
        values = [int.from_bytes(f[offset:offset + 8], "little") for f in frames]
        slot_deltas[hex(offset)] = sorted({hex((b - a) & MASK) for a, b in zip(values, values[1:])})[:4]
    print("changing slots", [hex(s) for s in slots], "ctx pointers", ctx_pointers)

    # ---- 2. machine oracle: replay each captured frame
    oracle = Oracle()
    ctx_pointer = int(frames_rows[0]["context_pointer"], 16)
    replay = [oracle.selector(f, ctx_pointer) for f in frames]
    assert all("error" not in r for r in replay), replay[0]
    assert all(r["v682"] == 1 for r in replay)

    # ---- 3. sensitivity: perturb every slot except ctx+0 and ctx+0x310
    rng = random.Random(1)
    base = frames[0]
    reference = oracle.selector(base, ctx_pointer)
    sensitive = []
    for offset in range(0, 0x340, 8):
        if offset in (0, 0x310):
            continue
        for _ in range(4):
            r = oracle.selector(with_slot(base, offset, rng.getrandbits(64)), ctx_pointer)
            if "error" in r:
                continue  # perturbed pointer faulted before 0x1E072C
            if (r["v680"], r["v677"], r["v682"]) != (reference["v680"], reference["v677"], reference["v682"]):
                sensitive.append(offset)
                break
    print("slots other than 0x0/0x310 affecting selector:", [hex(s) for s in sensitive])

    # ---- 4. z3: closed form with the opaque predicate abstracted
    v750 = z3.BitVec("v750", 64)           # = M*ctx[0]; M odd so this is a bijection of ctx[0]
    v674 = z3.Bool("v674")
    state = z3.BitVecVal(STATE, 64)
    abstract = hexrays_selector(v750, state, v674_free=v674)
    window = z3.And(z3.UGE(v750, 0x20), z3.ULE(v750, 0x3F))
    proofs = {
        "v680 == !v674 (state fixed)": prove(abstract["v680"] == z3.Not(v674)),
        "v677 == !(0x20 <= v750 <= 0x3F) when !v674": prove(z3.Implies(z3.Not(v674), abstract["v677"] == z3.Not(window))),
        "v682 == !v674 && !(0x20 <= v750 <= 0x3F)": prove(abstract["v682"] == z3.And(z3.Not(v674), z3.Not(window))),
        "v673 == v750 - 32": prove(hexrays_v673(v750) == v750 - 32),
        "M * (-K * v673) == v750 - 32": prove(M * (-(z3.BitVecVal(K, 64) * hexrays_v673(v750))) == v750 - 32),
    }
    print(proofs)
    # opaque predicate alone: may time out (nonlinear 64-bit multiplications)
    full = hexrays_selector(v750, state)
    opaque = prove(z3.Not(full["v674"]), 60_000)
    print("v674 never true:", opaque)

    def model_eval(v750_value: int) -> int:
        sub = z3.simplify(z3.substitute(full["v682"], (v750, z3.BitVecVal(v750_value, 64))))
        return 1 if z3.is_true(sub) else 0

    # ---- 5. machine oracle vs full Hex-Rays model (including hashes) at boundaries and random points
    probe_v750 = set()
    for centre in (0, 0x20, 0x40, 0x8000_0000_0000_0000, 0x82AB0, 1 << 48, 1 << 24, (1 << 63) - 1, MASK):
        for delta in range(-70, 71):
            probe_v750.add((centre + delta) & MASK)
    for _ in range(2000):
        probe_v750.add(rng.getrandbits(64))
    mismatches, zeros, v680_zero = [], [], 0
    for value in sorted(probe_v750):
        r = oracle.selector(with_slot(base, 0, (M_INV * value) & MASK), ctx_pointer)
        assert "error" not in r, (hex(value), r)
        v680_zero += r["v680"] == 0
        if r["v682"] == 0:
            zeros.append(value)
        if model_eval(value) != r["v682"] or r["v682"] != int(not (0x20 <= value <= 0x3F)):
            mismatches.append({"v750": hex(value), "oracle": r["v682"], "model": model_eval(value)})
    print("oracle/model points", len(probe_v750), "mismatches", len(mismatches), "v680=0 hits", v680_zero)

    # ---- 6. machine free run of the unmodified loop from the first captured frame
    free = free_run(oracle, base, ctx_pointer)
    start = v750_seq[0]
    predicted = (start - 0x20) // 32 if start >= 0x20 else None
    print("free run", free, "predicted continues", predicted)
    result = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "handler": hex(HANDLER),
        "input_state": hex(STATE),
        "scope": ("Selector of the 0x1DEA88 computed-state tail. Synthetic JNI frames supply concrete inputs; "
                  "machine oracle executes unmodified handler bytes in Unicorn to 0x1E072C; z3 proves Hex-Rays "
                  "identities. Android runtime reachability, timing and side effects are not established."),
        "synthetic_reproduction": {
            "seed": 0, "transition_limit": 200, "frames": len(frames),
            "context_pointers": sorted(ctx_pointers),
            "changing_qword_slots": [hex(s) for s in slots],
            "ctx0_strides": sorted(hex(s) for s in strides),
            "slot_deltas_sample": slot_deltas,
            "decoded_v750_first": [hex(v) for v in v750_seq[:8]],
            "frame_sha256_first": [hashlib.sha256(f).hexdigest() for f in frames[:4]],
        },
        "algebra": {
            "v750": "0x89BFE1D53611BDA1 * ctx[0]  (0x1DEC84)",
            "K_times_M_mod_2_64": "-1 (K = 0x3ABF5A932E6999F from 0x1E06F8)",
            "ctx0_stride_32K": hex(STRIDE),
            "ctx0_update": "0x1E0B78: ctx[0]' = v717 + ctx[0] - v717*v692; with v692=0, v682=1: v717 = -ctx[0] - K*v673",
        },
        "z3_hexrays_proofs": proofs,
        "z3_v674_never_true": opaque,
        "selector_closed_form": "v682 = !v674 && !(0x20 <= v750 <= 0x3F) (unsigned)",
        "machine_oracle": {
            "description": "unmodified bytes 0x1DEA88..0x1E072C in Unicorn from synthetic frame 0, only ctx[0] varied",
            "points": len(probe_v750),
            "mismatches_vs_closed_form_and_model": mismatches,
            "v682_zero_points": [hex(v) for v in zeros],
            "v680_zero_points": v680_zero,
            "slots_other_than_0x0_0x310_changing_selector": [hex(s) for s in sensitive],
        },
        "machine_free_run": {
            "description": "unmodified code from synthetic frame 0, no patch, range hooks only; no unmapped access allowed",
            "start_v750": hex(start),
            "predicted_continue_count": predicted,
            **free,
        },
    }
    out = ROOT / "outputs/libeac-jni-1dea88-selector-formalization.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print("wrote", out)


def free_run(oracle: Oracle, frame: bytes, ctx_pointer: int, sp: int = 0x7180000) -> dict:
    from unicorn.unicorn_const import UC_HOOK_CODE
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    limit = max(v + s for v, s, _ in oracle.segments)
    uc.mem_map(0, (limit + 0xFFF) & ~0xFFF, UC_PROT_ALL)
    for vaddr, _, data in oracle.segments:
        uc.mem_write(vaddr, data)
    uc.mem_map(ctx_pointer & ~0xFFF, 0x2000, UC_PROT_ALL)
    uc.mem_write(ctx_pointer, frame)
    uc.mem_map((sp - 0x8000) & ~0xFFF, 0x10000, UC_PROT_ALL)
    entries = [0]
    last = {}

    def at_entry(u, address, size, _):
        entries[0] += 1
        last["v750"] = (M * int.from_bytes(u.mem_read(ctx_pointer, 8), "little")) & MASK
        last["state"] = int.from_bytes(u.mem_read(ctx_pointer + 0x310, 8), "little")

    def stop(u, address, size, _):
        last["stop"] = address
        u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, at_entry, begin=HANDLER, end=HANDLER)
    uc.hook_add(UC_HOOK_CODE, stop, begin=0xD4D50, end=0xD4D50)
    uc.reg_write(arm.UC_ARM64_REG_X20, ctx_pointer)
    uc.reg_write(arm.UC_ARM64_REG_SP, sp)
    uc.emu_start(HANDLER, 1 << 48, count=500_000_000)
    frame_after = bytes(uc.mem_read(ctx_pointer, 0x340))
    return {
        "handler_entries": entries[0],
        "continue_transitions": entries[0] - 1,
        "last_entry_v750": hex(last["v750"]),
        "last_entry_state": hex(last["state"]),
        "stop_pc": hex(last.get("stop", uc.reg_read(arm.UC_ARM64_REG_PC))),
        "state_after": hex(int.from_bytes(frame_after[0x310:0x318], "little")),
        "v750_after": hex((M * int.from_bytes(frame_after[:8], "little")) & MASK),
    }


if __name__ == "__main__":
    sys.exit(main())
