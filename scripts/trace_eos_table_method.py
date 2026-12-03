"""Probe table slot +0x10 after a synthetic successful GetInterface call."""

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
CASES = {
    'null_argument': 0,
    'options_pointer': 0x7200000,
    'output_table_pointer': 0x7204000,
}
rows = []
for name, argument in CASES.items():
    for seed in range(3):
        registers = {}
        transitions = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0x35DE0,
            interface_options=True, simulate_libc=True,
            syscall_responses={113: 0}, stop=0x7400000,
            registers=registers, stateful_transitions=transitions,
            max_transitions=80, stop_info=info, max_instructions=1000000,
            post_return_call=(0x4B57C, argument),
        )
        row = {
            'case': name, 'seed': seed,
            'post_call_x0_argument': hex(argument),
            'interface_return_x0': hex(registers['initial_interface_return_x0']),
            'post_call_return_x0': hex(registers['x0']),
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'interface_transitions': 29,
            'post_call_transitions': transitions[29:],
            'mapped_pages': len(mapped),
        }
        assert row['interface_return_x0'] == '0x0' and row['stop_pc'] == '0x7400000' and error is None
        rows.append(row)

assert all(row['post_call_return_x0'] == ('0xa' if row['case'] == 'null_argument' else '0x2ee1') for row in rows)
result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded offline call of returned table +0x10 at 0x4B57C after synthetic interface creation; arguments are artificial, EOS runtime invocation unproven',
    'entry': '0x35de0',
    'table_method_offset': '0x10',
    'table_method_address': '0x4b57c',
    'cases': rows,
}
(ROOT / 'reports/libeac-eos-table-method-10-synthetic-probe.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['post_call_return_x0'] for r in rows if r['case']==name]) for name in CASES])
