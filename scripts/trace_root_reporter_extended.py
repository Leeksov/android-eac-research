"""Bounded offline root-reporter callback paths with explicit syscall models."""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = {
    'selinux_open_denied_files_missing': {56: -13, 79: -2},
    'selinux_open_and_write_success_files_missing': {56: 3, 64: 13, 57: 0, 79: -2, 63: 0, 113: 0},
}
SYSCALL_NAMES = {56: 'openat', 57: 'close', 63: 'read', 64: 'write', 79: 'fstatat', 113: 'clock_gettime'}
rows = []
for scenario, responses in SCENARIOS.items():
    for seed in range(3):
        registers = {}
        syscalls = []
        libc = []
        properties = []
        transitions = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0xD39DC,
            entry_x0=0x7200000, simulate_libc=True,
            syscall_responses=responses, syscall_calls=syscalls,
            libc_calls=libc, property_calls=properties,
            stop=0x7400000, registers=registers,
            stateful_transitions=transitions, max_transitions=200,
            stop_info=info, max_instructions=1000000,
        )
        calls = [{'number': number, 'name': SYSCALL_NAMES.get(number, '<unknown>'),
                  'arg0': hex(a0), 'arg1': hex(a1), 'arg2': hex(a2),
                  'arg1_text': text if number in (56, 64, 79) else None}
                 for number, a0, a1, a2, text in syscalls]
        row = {
            'scenario': scenario, 'seed': seed,
            'syscall_responses': {str(number): response for number, response in responses.items()},
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0': hex(registers['x0']) if 'x0' in registers else None,
            'protected_transitions': len(transitions),
            'syscalls': calls,
            'property_calls': properties,
            'libc_call_counts': dict(Counter(call[0] for call in libc)),
            'mapped_pages': len(mapped),
        }
        assert row['stop_pc'] == '0x7400000' and error is None and row['return_x0'] == '0x0', row
        rows.append(row)

assert all([call['name'] for call in row['property_calls']] == ['ro.dalvik.vm.native.bridge', 'ro.debuggable'] for row in rows)
result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded synthetic callback from root reporter with artificial syscall/property/libc results; no Android runtime execution or verdict',
    'entry': '0xd39dc',
    'scenarios': rows,
}
(ROOT / 'reports/libeac-root-reporter-extended-synthetic-traces.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['protected_transitions'] for r in rows if r['scenario']==name]) for name in SCENARIOS])
