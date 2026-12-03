"""Differentially probe the modeled EAC GetInterface options envelope."""

import hashlib
import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
cases = []
for low in range(7):
    cases.append((f'low32_{low}', {0: (6 << 32) | low}, None))
for high in range(9):
    cases.append((f'high32_{high}', {0: (high << 32) | 2}, None))
for size in (0, 1, 16, 128, 239, 240, 241, 256, 512):
    cases.append((f'size_{size}', {8: size}, None))
cases += [
    ('six_empty_strings', {}, [''] * 6),
    ('six_varied_strings', {}, ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta']),
    ('null_callback', {0x10: 0}, None),
]

rows = []
for name, overrides, strings in cases:
    registers = {}
    transitions = []
    info = {}
    _, _, pc, _, error = run(
        0, from_entry=True, entry_addr=0x35DE0,
        interface_options=True, interface_overrides=overrides,
        interface_strings=strings, simulate_libc=True,
        syscall_responses={113: 0}, stop=0x7400000,
        registers=registers, stateful_transitions=transitions,
        max_transitions=60, stop_info=info, max_instructions=1000000,
    )
    output = bytes.fromhex(registers['interface_output_hex'])[:0xF0]
    qwords = [int.from_bytes(output[offset:offset+8], 'little') for offset in range(0, 0xF0, 8)]
    row = {
        'case': name,
        'overrides': {hex(offset): hex(value) for offset, value in overrides.items()},
        'strings': strings,
        'stop_pc': hex(pc), 'error': error, 'stop_info': info,
        'return_x0': hex(registers['x0']),
        'output_first_qword': hex(qwords[0]),
        'nonzero_function_pointers': sum(value != 0 for value in qwords[1:]),
        'function_table_sha256': hashlib.sha256(output[8:]).hexdigest(),
        'protected_transitions': len(transitions),
    }
    assert row['stop_pc'] == '0x7400000' and error is None, row
    rows.append(row)

baseline = next(row for row in rows if row['case'] == 'high32_6')
for row in rows:
    if row['return_x0'] == '0x0':
        assert row['nonzero_function_pointers'] == 28
        assert row['function_table_sha256'] == baseline['function_table_sha256']
    else:
        assert row['nonzero_function_pointers'] == 0

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'one altered synthetic options field per case, offline only; not a runtime ABI guarantee beyond tested values',
    'entry': '0x35de0',
    'baseline': {'version_pair': '0x600000002', 'size': '0xf0', 'six_strings': 'synthetic labels'},
    'cases': rows,
}
(ROOT / 'reports/libeac-eos-getinterface-abi-matrix.json').write_text(json.dumps(result, indent=2)+'\n')
print([(row['case'], row['return_x0'], row['output_first_qword']) for row in rows])
