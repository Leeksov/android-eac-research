"""Shared helpers for the checksum stream (0x1DEA88 / 0x295090 accumulators).

machine replay only: unmodified handler bytes in Unicorn from synthetic frames.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED, UC_HOOK_BLOCK
from analyze_jni_text_checksum import SEGMENTS, LIMIT
import checksum_frames

MASK = (1 << 64) - 1
SP = 0x7180000
H1, T1 = 0x1DEA88, 0xD0B68
LOADS1 = (0x1DED78, 0x1DF400, 0x1DF9C0, 0x1DFF68)
SLOTS = (0xE0, 0x148, 0x2C0, 0x2D0)


def q(b: bytes, off: int) -> int:
    return int.from_bytes(b[off:off + 8], "little")


def put(b: bytes, off: int, v: int) -> bytes:
    return b[:off] + (v & MASK).to_bytes(8, "little") + b[off + 8:]


def frames():
    rows = checksum_frames.load()
    return [bytes.fromhex(r["frame_hex"]) for r in rows], int(rows[0]["context_pointer"], 16)


class Machine:
    def __init__(self, image_patch: dict[int, bytes] | None = None):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(0, (LIMIT + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        for vaddr, _, data, _ in SEGMENTS:
            self.uc.mem_write(vaddr, data)
        for a, b in (image_patch or {}).items():
            self.uc.mem_write(a, b)
        self.uc.mem_map(0x7100000, 0x4000, UC_PROT_ALL)
        self.uc.mem_map((SP - 0x8000) & ~0xFFF, 0x10000, UC_PROT_ALL)
        self.faults = []
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda u, a, addr, s, v, _: self.faults.append(addr) or False)

    def read_image(self, addr, n=8):
        return int.from_bytes(self.uc.mem_read(addr, n), "little")


def one_iteration(frame: bytes, cp: int, handler=H1, thunk=T1, loads=LOADS1, image_patch=None,
                  load_override: dict[int, int] | None = None):
    """Run one pass handler->next entry of handler. Returns (frame_after, reads, left_to).
    load_override maps load-PC -> value forced into the destination register (after the load executes)."""
    m = Machine(image_patch)
    uc = m.uc
    uc.mem_write(cp, frame)
    uc.reg_write(arm.UC_ARM64_REG_X20, cp)
    uc.reg_write(arm.UC_ARM64_REG_SP, SP)
    reads = {}
    pending = {}
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True

    def on_read(u, access, address, size, value, _):
        pc = u.reg_read(arm.UC_ARM64_REG_PC)
        if pc in loads:
            reads[pc] = (address, m.read_image(address, size))

    def on_code(u, address, size, _):
        if address in pending:
            reg, val = pending.pop(address)
            u.reg_write(reg, val)
        if load_override and address in load_override:
            ins = next(cs.disasm(bytes(u.mem_read(address, 4)), address))
            rd = ins.operands[0].reg
            name = ins.reg_name(rd).upper()
            pending[address + 4] = (getattr(arm, "UC_ARM64_REG_" + name), load_override[address])
    state = {}

    def on_block(u, address, size, _):
        if state.get("started") and (address == handler or not (handler <= address <= handler + 0x40000) and address != thunk):
            state["left_to"] = address
            u.emu_stop()
        state["started"] = True

    uc.hook_add(UC_HOOK_MEM_READ, on_read)
    if load_override:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=min(load_override), end=max(load_override) + 4)
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.emu_start(handler, 1 << 48, count=5_000_000)
    assert not m.faults, [hex(a) for a in m.faults]
    return bytes(uc.mem_read(cp, 0x340)), reads, state.get("left_to")
