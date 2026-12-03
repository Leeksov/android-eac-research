"""Bounded synthetic EOS_AntiCheatClient_GetInterface output table trace.

The options envelope follows EOS SDK call-site layout at 0x9A3B48, but its
callback and six strings are artificial. No Android/EOS session is emulated.
"""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
rows = []
for seed in range(3):
    registers = {}
    libc = []
    syscalls = []
    transitions = []
    edges = []
    output_writes = []
    info = {}
    _, _, pc, mapped, error = run(
        seed, from_entry=True, entry_addr=0x35DE0,
        interface_options=True, simulate_libc=True,
        syscall_responses={113: 0}, syscall_calls=syscalls,
        libc_calls=libc, stop=0x7400000, registers=registers,
        stateful_transitions=transitions, max_transitions=60,
        stop_info=info, edges=edges, interface_output_writes=output_writes,
        max_instructions=1000000,
    )
    data = bytes.fromhex(registers['interface_output_hex']) if 'interface_output_hex' in registers else b''
    qwords = [{'offset': hex(offset), 'value': hex(int.from_bytes(data[offset:offset+8], 'little'))}
              for offset in range(0, 0xF0, 8)]
    copies = [write for write in output_writes if write['kind'] == 'modeled_memcpy']
    assert len(copies) == 1 and bytes.fromhex(copies[0]['source_hex']) == data[:0xF0]
    row = {
        'seed': seed,
        'stop_pc': hex(pc), 'error': error, 'stop_info': info,
        'return_x0': hex(registers.get('x0', 0)),
        'output_qwords': qwords,
        'nonzero_function_pointer_count': sum(int(item['value'], 16) != 0 for item in qwords[1:]),
        'synthetic_callback_entered': any(target == 0x7300800 for _, target in edges),
        'output_write_events': output_writes,
        'protected_transitions': len(transitions),
        'libc_call_counts': dict(Counter(item[0] for item in libc)),
        'syscalls': [{'number': number, 'arg0': hex(a0)} for number, a0, _, _, _ in syscalls],
        'mapped_pages': len(mapped),
    }
    assert row['stop_pc'] == '0x7400000' and error is None and row['return_x0'] == '0x0', row
    rows.append(row)

assert all(row['output_qwords'] == rows[0]['output_qwords'] for row in rows)
result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded offline GetInterface call with synthetic EOS SDK options, callback, six strings, libc and time; not runtime reachability',
    'entry': '0x35de0',
    'options_layout': {
        'offset_0': '0x600000002', 'offset_8': '0xf0',
        'offset_0x10': 'synthetic callback at 0x7300800',
        'offset_0x18': 'six synthetic string pointers at 0x7201000',
    },
    'output_buffer': '0x7204000',
    'runs': rows,
}
(ROOT / 'reports/libeac-eos-getinterface-synthetic-table.json').write_text(json.dumps(result, indent=2)+'\n')
print([(row['seed'], row['protected_transitions'], row['nonzero_function_pointer_count'], row['synthetic_callback_entered']) for row in rows])
