"""Inventory direct AArch64 branches into known libeac context trampolines.

This decodes only unconditional B words in executable ELF segments. A candidate
is not treated as reachable merely because random bytes decode as a branch.
IDA xrefs and bounded traces provide separate validation.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
OUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/protected_entry_inventory.json")
TARGETS = {0xC816C: "save_context", 0xC800C: "restore_context", 0xC83B8: "restore_for_call"}


def signed26(value: int) -> int:
    value &= (1 << 26) - 1
    return value - (1 << 26) if value & (1 << 25) else value


def inventory() -> dict:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    candidates = []
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        executable = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD" and int(seg.header.p_flags) & 1]
        def decode_at(address: int) -> str:
            for base, data in executable:
                offset = address - base
                if 0 <= offset <= len(data) - 4:
                    insns = list(md.disasm(data[offset : offset + 4], address))
                    return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else "<undecoded>"
            return "<outside executable segment>"
        for base, data in executable:
            for offset in range(4, len(data) - 3, 4):
                word = struct.unpack_from("<I", data, offset)[0]
                if word >> 26 != 0b000101:
                    continue
                address = base + offset
                target = address + signed26(word) * 4
                if target not in TARGETS:
                    continue
                prev = data[offset - 4 : offset]
                decoded = list(md.disasm(prev, address - 4))
                previous = f"{decoded[0].mnemonic} {decoded[0].op_str}" if decoded else "<undecoded>"
                continuation = None
                if decoded and decoded[0].mnemonic == "adr" and decoded[0].op_str.startswith("x17, #"):
                    continuation = int(decoded[0].op_str.split("#", 1)[1], 0)
                next_insn = decode_at(continuation) if continuation is not None else None
                third_insn = decode_at(continuation + 8) if continuation is not None else None
                candidates.append({"branch": hex(address), "target": hex(target), "kind": TARGETS[target], "previous": previous, "continuation": hex(continuation) if continuation is not None else None, "continuation_first": next_insn, "continuation_third": third_insn})
    by_kind = {kind: sum(row["kind"] == kind for row in candidates) for kind in TARGETS.values()}
    return {"sample": LIB.name, "sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191", "scope": "structural direct-branch candidates; reachability is not established by this inventory", "by_kind": by_kind, "candidates": candidates}


if __name__ == "__main__":
    result = inventory()
    OUT.write_text(json.dumps(result, indent=2))
    print(result["by_kind"])
    for kind in TARGETS.values():
        rows = [r for r in result["candidates"] if r["kind"] == kind]
        print(kind, "ADR X17 preceding:", sum(r["continuation"] is not None for r in rows), "next-address continuations:", sum(r["continuation"] == hex(int(r["branch"], 16) + 4) for r in rows), "examples:", rows[:3])
        counts = {}
        for row in rows:
            mnemonic = (row["continuation_first"] or "").split(" ", 1)[0]
            counts[mnemonic] = counts.get(mnemonic, 0) + 1
        print("continuation mnemonics:", sorted(counts.items(), key=lambda item: -item[1])[:12])
        if kind != "save_context":
            third_counts = {}
            for row in rows:
                mnemonic = (row["continuation_third"] or "").split(" ", 1)[0]
                third_counts[mnemonic] = third_counts.get(mnemonic, 0) + 1
            print("third instruction:", sorted(third_counts.items(), key=lambda item: -item[1])[:12])
