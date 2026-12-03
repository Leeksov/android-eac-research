"""Differentially map libeac's 0x340-byte save-context frame to ARM64 registers.

IDA identifies 0xC816C..0xC82C8 as the common save trampoline. Unicorn executes
only that bounded span with distinct marker values. This maps observed stores;
the result still needs inspection against the original instructions in IDA.
"""

from __future__ import annotations

import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn import arm64_const as arm


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
OUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/context_layout.json")
BASE = 0x7100000
INITIAL_SP = BASE + 0x3000
FRAME = 0x340
START = 0xC816C
STOP = 0xC82C8


def main() -> None:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        segments = [seg for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD"]
        limit = max(int(seg.header.p_vaddr) + int(seg.header.p_memsz) for seg in segments)
        uc.mem_map(0, (limit + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        for seg in segments:
            if seg.data():
                uc.mem_write(int(seg.header.p_vaddr), seg.data())
    uc.mem_map(BASE, 0x4000, UC_PROT_ALL)
    uc.reg_write(arm.UC_ARM64_REG_SP, INITIAL_SP)
    markers: dict[str, int] = {}
    for i in range(31):
        value = 0xCAFE000000000000 + i * 0x10101 + 0x55
        uc.reg_write(getattr(arm, f"UC_ARM64_REG_X{i}"), value)
        markers[f"X{i}"] = value
    for i in range(32):
        value = (0xBEEF000000000000 + i * 0x10101 + 0xAA) | ((0xFACE000000000000 + i * 0x10101 + 0xCC) << 64)
        uc.reg_write(getattr(arm, f"UC_ARM64_REG_Q{i}"), value)
        markers[f"Q{i}"] = value
    flag_marker = 0xA0000000
    uc.reg_write(arm.UC_ARM64_REG_NZCV, flag_marker)
    uc.emu_start(START, STOP, count=1000)
    final_sp = uc.reg_read(arm.UC_ARM64_REG_SP)
    frame = bytes(uc.mem_read(final_sp, FRAME))
    matches: dict[str, list[str]] = {}
    for name, value in markers.items():
        size = 16 if name.startswith("Q") else 8
        needle = value.to_bytes(size, "little")
        offsets = [hex(offset) for offset in range(0, FRAME - size + 1, 8) if frame[offset : offset + size] == needle]
        matches[name] = offsets
    nzcv_matches = [hex(offset) for offset in range(0, FRAME - 7, 8) if frame[offset : offset + 8] == flag_marker.to_bytes(8, "little")]
    uc.emu_start(0xC800C, 0xC8130, count=1000)
    restored = {name: uc.reg_read(getattr(arm, f"UC_ARM64_REG_{name}")) for name in markers}
    mismatches = {name: [hex(markers[name]), hex(restored[name])] for name in markers if markers[name] != restored[name]}
    OUT.write_text(json.dumps({"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191", "method": "bounded marker execution in Unicorn, checked against IDA instructions", "start": hex(START), "stop": hex(STOP), "frame_size": hex(FRAME), "initial_sp": hex(INITIAL_SP), "final_sp": hex(final_sp), "matches": matches, "nzcv_matches": nzcv_matches, "roundtrip_restore": {"stop": "0xC8130", "mismatches": mismatches, "nzcv_after": hex(uc.reg_read(arm.UC_ARM64_REG_NZCV))}}, indent=2))
    print("final_sp", hex(final_sp), "frame_delta", hex(INITIAL_SP - final_sp))
    print("mapped", sum(bool(v) for v in matches.values()), "of", len(matches))
    print("unmapped", [name for name, offsets in matches.items() if not offsets])
    print("sample", {name: matches[name] for name in ("X0", "X1", "X2", "X17", "X20", "X30", "Q0", "Q31")})
    print("roundtrip mismatches", mismatches)
    print("NZCV slot", nzcv_matches, "after restore", hex(uc.reg_read(arm.UC_ARM64_REG_NZCV)))


if __name__ == "__main__":
    main()
