"""Differentially identify dispatcher slots versus restored ABI GPR slots.

This executes only libeac's static save and restore trampolines under Unicorn.
It does not emulate Android or any protected handler.
"""

import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1


ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'outputs/libeac.so'
OUT = ROOT / 'outputs/libeac-dispatch-slot-restore-probe.json'
INITIAL_SP = 0x7103000
IN_X0 = 0x1122334455667788
IN_X1 = 0x99AABBCCDDEEFF00
CHANGED_X0 = 0xA1B2C3D4E5F60718
CHANGED_X1 = 0x1827364554637281


def make_emulator():
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with LIB.open('rb') as stream:
        elf = ELFFile(stream)
        segments = [seg for seg in elf.iter_segments() if seg.header.p_type == 'PT_LOAD']
        limit = max(int(seg.header.p_vaddr) + int(seg.header.p_memsz) for seg in segments)
        uc.mem_map(0, (limit + 0xfff) & ~0xfff, UC_PROT_ALL)
        for seg in segments:
            if seg.data():
                uc.mem_write(int(seg.header.p_vaddr), seg.data())
    uc.mem_map(0x7100000, 0x4000, UC_PROT_ALL)
    uc.reg_write(UC_ARM64_REG_SP, INITIAL_SP)
    uc.reg_write(UC_ARM64_REG_X0, IN_X0)
    uc.reg_write(UC_ARM64_REG_X1, IN_X1)
    uc.emu_start(0xC816C, 0xC82C8, count=1000)
    frame = uc.reg_read(UC_ARM64_REG_SP)
    assert frame == INITIAL_SP - 0x340
    return uc, frame


def read64(uc, addr):
    return int.from_bytes(uc.mem_read(addr, 8), 'little')


def write64(uc, addr, value):
    uc.mem_write(addr, value.to_bytes(8, 'little'))


cases = []
for changed_slot, x0_slot, x1_slot in (
    ('dispatch_copies', 0x310, 0x318),
    ('restored_gprs', 0x1D8, 0x1C0),
):
    uc, frame = make_emulator()
    before = {
        '0x310': hex(read64(uc, frame + 0x310)),
        '0x318': hex(read64(uc, frame + 0x318)),
        '0x1d8': hex(read64(uc, frame + 0x1D8)),
        '0x1c0': hex(read64(uc, frame + 0x1C0)),
    }
    assert before['0x310'] == before['0x1d8'] == hex(IN_X0)
    assert before['0x318'] == before['0x1c0'] == hex(IN_X1)
    write64(uc, frame + x0_slot, CHANGED_X0)
    write64(uc, frame + x1_slot, CHANGED_X1)
    uc.emu_start(0xC800C, 0xC8130, count=1000)
    actual = (uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1))
    expected = (IN_X0, IN_X1) if changed_slot == 'dispatch_copies' else (CHANGED_X0, CHANGED_X1)
    assert actual == expected, (changed_slot, actual, expected)
    cases.append({
        'changed_slot_group': changed_slot,
        'before': before,
        'changed_offsets': [hex(x0_slot), hex(x1_slot)],
        'restored_x0': hex(actual[0]),
        'restored_x1': hex(actual[1]),
        'expected_x0': hex(expected[0]),
        'expected_x1': hex(expected[1]),
    })

OUT.write_text(json.dumps({
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded offline save/restore of original ELF; no Android runtime or protected handler',
    'save_span': ['0xc816c', '0xc82c8'],
    'restore_span': ['0xc800c', '0xc8130'],
    'cases': cases,
}, indent=2)+'\n')
print([(case['changed_slot_group'], case['restored_x0'], case['restored_x1']) for case in cases])
