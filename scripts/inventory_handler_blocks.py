"""Inventory candidate native blocks behind exact state-setting thunks.

Each source thunk computes a target containing a direct B. This script follows
that B once, then linearly decodes until the first control-flow instruction.
It is a structural lower bound on block length, not a proof of reachability or
semantic devirtualization.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
STATE = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/state_thunks.json")
OUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/handler_inventory.json")
STOP_MNEMONICS = {"b", "bl", "br", "blr", "ret", "svc", "cbz", "cbnz", "tbz", "tbnz", "eret", "brk", "udf"}
MAX_SCAN = 0x10000
SPECIAL_TERMINALS = {
    # IDA-inspected internal CBZ at 0x19B598, followed by final state write
    # at 0x19C4E4 and BR X0 at 0x19C4EC on both branch arms.
    0x19B2C4: (0x19C4EC, "x0"),
}


def main() -> None:
    state = json.loads(STATE.read_text())
    assert state["sample_sha256"] == "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"
    incoming: dict[int, list[str]] = defaultdict(list)
    for row in state["recognized"]:
        first = row["target_first"]
        if first.startswith("b #"):
            incoming[int(first.split("#", 1)[1], 0)].append(row["start"])
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        executable = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD" and int(seg.header.p_flags) & 1]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rows = []
    for start, sources in sorted(incoming.items()):
        blob = None
        for base, data in executable:
            offset = start - base
            if 0 <= offset < len(data):
                blob = data[offset : offset + MAX_SCAN + 4]
                break
        if blob is None:
            rows.append({"start": hex(start), "incoming_thunks": len(sources), "status": "outside executable image"})
            continue
        terminal = None
        count = 0
        for insn in md.disasm(blob, start):
            count += 1
            if insn.mnemonic in STOP_MNEMONICS or insn.mnemonic.startswith("b."):
                terminal = insn
                break
        row = {"start": hex(start), "incoming_thunks": len(sources), "first_terminal": hex(terminal.address) if terminal else None, "terminal_instruction": f"{terminal.mnemonic} {terminal.op_str}" if terminal else None, "linear_instructions": count, "status": "bounded" if terminal else f"no terminal within {MAX_SCAN:#x} bytes"}
        if start in SPECIAL_TERMINALS:
            final, register = SPECIAL_TERMINALS[start]
            row["sampling_terminal"] = hex(final)
            row["sampling_branch_register"] = register
            row["sampling_note"] = "branching block; both arms inspected in IDA, but synthetic samples do not prove all runtime outcomes"
        rows.append(row)
    kinds = Counter((row["terminal_instruction"] or "none").split(" ", 1)[0] for row in rows)
    result = {"sample_sha256": state["sample_sha256"], "scope": "candidate first straight-line spans behind exact state-setting thunks; no reachability or semantic proof", "max_scan_bytes": MAX_SCAN, "candidate_count": len(rows), "terminal_kinds": dict(kinds), "candidates": rows}
    OUT.write_text(json.dumps(result, indent=2))
    print("candidates",len(rows),"terminal kinds",kinds)
    print("largest",sorted(rows,key=lambda x:x["linear_instructions"],reverse=True)[:5])
    print("without terminal",[r["start"] for r in rows if r["first_terminal"] is None][:10])


if __name__ == "__main__":
    main()
