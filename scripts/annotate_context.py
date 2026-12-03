"""Annotate verified protected block instructions with saved-register slots.

This is a readable register-context listing, not a semantic devirtualizer. The
input span is the entry-derived straight-line block 0x1804B4..0x181178.
"""

from __future__ import annotations

import json
import argparse
import re
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
LAYOUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/context_layout.json")
OUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/context_annotated_first_block.txt")
START = 0x1804B4
END = 0x181178  # exclusive; BR X0 at END is emitted separately


def get_bytes(start: int, end: int) -> bytes:
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        for segment in elf.iter_segments():
            if segment.header.p_type != "PT_LOAD":
                continue
            base = int(segment.header.p_vaddr)
            if base <= start and end <= base + int(segment.header.p_filesz):
                stream.seek(int(segment.header.p_offset) + start - base)
                return stream.read(end - start)
    raise ValueError("span is not file-backed in one PT_LOAD")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--start", type=lambda text: int(text, 0), default=START)
    parser.add_argument("--end", type=lambda text: int(text, 0), default=END, help="address of terminal BR/B/BLR/RET instruction")
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    layout = json.loads(LAYOUT.read_text())
    slots: dict[int, str] = {}
    for register, offsets in layout["matches"].items():
        if not offsets:
            continue
        slot = int(offsets[0], 16)
        slots[slot] = register
    for offset in layout["nzcv_matches"]:
        slots[int(offset, 16)] = "NZCV"
    slots[0x310] = "control_310"  # duplicate initial X0, overwritten by protected code
    slots[0x318] = "control_318"  # duplicate initial X1, overwritten by protected code
    slots[0x2C8] = "original_SP"  # 0xC82A4..0xC82A8 stores pre-frame SP
    slots[0x8] = "image_delta"  # 0xC817C..0xC818C derives relocation/base value
    pattern = re.compile(r"\[x20(?:, #(?P<offset>0x[0-9a-f]+|[0-9]+))?\]", re.IGNORECASE)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    data = get_bytes(args.start, args.end + 4)
    instructions = list(md.disasm(data, args.start))
    if not instructions or instructions[-1].address != args.end:
        raise ValueError("the bounded block did not decode through terminal instruction")
    accesses: Counter[str] = Counter()
    lines = [f"# original libeac.so SHA-256 {layout.get('sample_sha256', 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191')}", f"# bounded straight-line block {args.start:#x}..{args.end:#x} ({instructions[-1].mnemonic} {instructions[-1].op_str})"]
    for insn in instructions:
        op = insn.op_str
        annotations = []
        for match in pattern.finditer(op):
            offset = int(match.group("offset") or "0", 0)
            field = slots.get(offset, f"unknown_{offset:#x}")
            accesses[field] += 1
            annotations.append(f"[X20+{offset:#x}]={field}")
        lines.append(f"{insn.address:#010x}: {insn.mnemonic:<8} {op:<50}" + (" ; " + ", ".join(annotations) if annotations else ""))
    args.output.write_text("\n".join(lines) + "\n")
    print("instructions", len(instructions), "context accesses", sum(accesses.values()))
    print("top fields", accesses.most_common(15))
    print("unknown fields", [(k, v) for k, v in accesses.items() if k.startswith("unknown_")])


if __name__ == "__main__":
    main()
