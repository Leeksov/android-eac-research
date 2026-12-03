"""Recognize exact libeac state-setting trampoline templates.

Each accepted 9-instruction sequence constructs X8, writes context+0x310,
computes X0 from context+0x8 plus immediates, then BR X0. This resolves the
edge only under the validated context+0x8 image-delta precondition.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
OUT = Path(str(Path(__file__).resolve().parents[1]) + "/scripts/state_thunks.json")
SIGNATURE = bytes.fromhex("888a01f900001fd6")
IMAGE_DELTA = -0xB62
MANUALLY_VERIFIED_VARIANTS = {
    # IDA disassembly verifies each arithmetic expression. Side effects remain.
    "0x35b54": {"state": "0x53744", "target": "0xd1d30", "expression": "state=delta+0x54000+0x2A6; target=delta+0xD2000+0x892"},
    "0x604a4": {"state": "0x6e340", "target": "0xd7a04", "expression": "state=delta+0x6E000+0xEA2; target=delta+0xD8000+0x566"},
    "0x234510": {"state": "0xc8c40", "target": "0xc9498", "expression": "state=delta+0xC9000+0x7A2; target=state+0x858"},
    "0x2ac08c": {"state": "0x7ece0", "target": "0xd454c", "expression": "state=delta+522306; target=delta+872622; other context writes depend on ctx+0xE8"},
}
STATE_SPECIFIC_VARIANTS = {
    "0x37de4": {
        "handler": "0x37b14",
        "proof": "scripts/prove_handler_37b14.py",
        "input_states": [
            {"state": "0x963cdfa1d5db2615", "next_state": "0x73f62e765bc53fde", "targets": ["0xd1cd0"]},
            {"state": "0x222a8c2b799c43cb", "next_state": "0x7db0c", "targets": ["0xccb28", "0xce908"], "unresolved_selector": "v33"},
        ],
    },
    "0x61dac": {
        "handler": "0x6178c",
        "proof": "scripts/prove_handler_6178c.py",
        "input_states": [
            {"state": "0x56f1d47dec4c944f", "next_state": "0x4c460", "targets": ["0xd3134", "0xd6488"], "unresolved_selector": "v37"},
            {"state": "0x8824ebebbecd297f", "next_state": "0xc893c", "targets": ["0xd0ad4"]},
            {"state": "0xa126e141b92c953f", "next_state": "0x61290", "targets": ["0xd6488"]},
            {"state": "0x8169c52e50f20601", "next_state": "0x61290", "targets": ["0xcc06c", "0xd5aac"], "unresolved_selector": "v23"},
        ],
    },
    "0x1ec108": {
        "handler": "0x1ebc90",
        "proof": "scripts/prove_handler_1ebc90.py",
        "input_states": [
            {"state": "0xbf9b29dbafba4383", "transitions": [{"next_state": "0xa50edc7c1610e85", "target": "0xc8728"}, {"next_state": "0xefcc20bc35905573", "target": "0xd10d4"}], "unresolved_selector": "v35"},
            {"state": "0x37fc016db6ad46f7", "transitions": [{"next_state": "0x744b28fac687227d", "target": "0xccb14"}]},
            {"state": "0xefcc20bc35905573", "transitions": [{"next_state": "0x4f5fc", "target": "0xd7b5c"}]},
            {"state": "0x676f91ee8bd5177b", "transitions": [{"next_state": "0x744b28fac687227d", "target": "0xce550"}, {"next_state": "0xefcc20bc35905573", "target": "0xd10d4"}], "unresolved_selector": "v15"},
        ],
    },
    "0x23ffc8": {
        "handler": "0x23fa04",
        "proof": "scripts/prove_handler_23fa04.py",
        "input_states": [
            {"state": "0x4c06a245a4b05f9f", "transitions": [{"next_state": "0xb4bc0", "target": "0xcac20"}, {"next_state": "0xb4bc0", "target": "0xd173c"}], "unresolved_selector": "v45"},
            {"state": "0x90940429afee6883", "transitions": [{"next_state": "0xd1da4", "target": "0xc8ca8"}, {"next_state": "0xedc5404283464099", "target": "0xcb5f0"}], "unresolved_selector": "v37"},
            {"state": "0xc6793f042239b9a3", "transitions": [{"next_state": "0x4e1a0", "target": "0xcac20"}]},
            {"state": "0xc54a0cbf39ede8b", "transitions": [{"next_state": "0x4031fe71ad28cacc", "target": "0xd2510"}]},
        ],
    },
    "0x2166d4": {
        "handler": "0x21600c",
        "proof": "scripts/prove_handler_21600c.py",
        "input_states": [
            {"state": "0x4798b9770268512f", "transitions": [{"next_state": "0x4dfe4", "target": "0xca7d0"}, {"next_state": "0x125a59781306942b", "target": "0xc99f0"}], "unresolved_selector": "v32"},
            {"state": "0x29cce08415a4f547", "transitions": [{"next_state": "0x4ccd8", "target": "0xcb7d0"}, {"next_state": "0x4ccd8", "target": "0xd67f0"}], "unresolved_selector": "v44"},
            {"state": "0x34428ec640af8cbd", "transitions": [{"next_state": "0x4dec0", "target": "0xcfbcc"}]},
            {"state": "0x9eaf7d24b449c2a5", "transitions": [{"next_state": "0x4c100", "target": "0xcae04"}, {"next_state": "0x4c100", "target": "0xd3e04"}], "unresolved_selector": "v17"},
        ],
    },
}
PATTERNS = [
    ("mov", r"x8, #(0x[0-9a-f]+|[0-9]+)"),
    ("ldr", r"x9, \[x20, #8\]"),
    ("movk", r"x8, #(0x[0-9a-f]+|[0-9]+), lsl #16"),
    ("movk", r"x8, #(0x[0-9a-f]+|[0-9]+), lsl #32"),
    ("add", r"x9, x9, #(0x[0-9a-f]+|[0-9]+), lsl #12"),
    ("movk", r"x8, #(0x[0-9a-f]+|[0-9]+), lsl #48"),
    ("add", r"x0, x9, #(0x[0-9a-f]+|[0-9]+)"),
    ("str", r"x8, \[x20, #0x310\]"),
    ("br", r"x0"),
]


def main() -> None:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        executable = [(int(seg.header.p_vaddr), seg.data()) for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD" and int(seg.header.p_flags) & 1]
    def decode_target(address: int) -> str:
        for base, data in executable:
            offset = address - base
            if 0 <= offset <= len(data) - 4:
                insns = list(md.disasm(data[offset : offset + 4], address))
                return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else "<undecoded>"
        return "<outside executable image>"

    recognized = []
    unmatched = []
    for base, data in executable:
        offset = data.find(SIGNATURE)
        while offset >= 0:
            site = base + offset
            start = site - 28
            if offset < 28 or start % 4:
                unmatched.append(hex(site))
            else:
                insns = list(md.disasm(data[offset - 28 : offset + 8], start))
                captures = []
                if len(insns) == 9:
                    for insn, (mnemonic, operand_pattern) in zip(insns, PATTERNS):
                        if insn.mnemonic != mnemonic:
                            break
                        match = re.fullmatch(operand_pattern, insn.op_str)
                        if not match:
                            break
                        captures.append(int(match.group(1), 0) if match.groups() else None)
                if len(captures) == 9:
                    low, _, mid1, mid2, page, top, tail, _, _ = captures
                    state = low | (mid1 << 16) | (mid2 << 32) | (top << 48)
                    target = (IMAGE_DELTA + (page << 12) + tail) & ((1 << 64) - 1)
                    recognized.append({"start": hex(start), "store": hex(site), "state": hex(state), "target": hex(target), "target_first": decode_target(target)})
                else:
                    unmatched.append(hex(site))
            offset = data.find(SIGNATURE, offset + 1)

    resolved_variants = [{"store": site, **record, "target_first": decode_target(int(record["target"], 16))} for site, record in MANUALLY_VERIFIED_VARIANTS.items() if site in unmatched]
    state_specific_variants = [{"store": site, **record} for site, record in STATE_SPECIFIC_VARIANTS.items() if site in unmatched]
    unresolved_variants = [site for site in unmatched if site not in MANUALLY_VERIFIED_VARIANTS and site not in STATE_SPECIFIC_VARIANTS]
    result = {"sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191", "precondition": "context+0x8 is -0xB62 (IDA base zero)", "coverage_note": "Covers the 1146 observed STR X8,[X20+0x310]; BR X0 endings structurally or for listed literal inputs. Zero unresolved endings does not prove all runtime input states, side effects, reachable handlers, or full library devirtualization.", "signature_occurrences": len(recognized) + len(unmatched), "recognized_count": len(recognized), "recognized": recognized, "resolved_variants": resolved_variants, "state_specific_variants": state_specific_variants, "unresolved_variants": unresolved_variants}
    OUT.write_text(json.dumps(result, indent=2))
    print("signature occurrences", result["signature_occurrences"], "exact template", len(recognized), "fixed variants", len(resolved_variants), "state-specific variants", len(state_specific_variants), "unresolved variants", len(unresolved_variants))
    print("known samples", [r for r in recognized if r["start"] in ("0x2add68", "0x253d90", "0x36abc")])
    print("unresolved", unresolved_variants)


if __name__ == "__main__":
    main()
