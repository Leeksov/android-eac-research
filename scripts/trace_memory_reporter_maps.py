"""Bounded synthetic /proc/self/maps inputs for the memory reporter callback."""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
SYSTEM = b'00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n'
SAMPLE = b'7f000000-7f001000 r-xp 00000000 00:00 0 /data/local/tmp/libsample.so\n'
CASES = {
    'open_denied': ({56: -13}, None),
    'empty_maps': ({56: 3, 57: 0}, b''),
    'one_system_mapping': ({56: 3, 57: 0, 113: 0}, SYSTEM),
    'two_sample_mappings': ({56: 3, 57: 0, 113: 0}, SYSTEM + SAMPLE),
}
rows = []
for name, (responses, data) in CASES.items():
    for seed in range(3):
        registers = {}
        transitions = []
        calls = []
        libc = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0x3BDA8,
            entry_x0=0x7200000, simulate_libc=True,
            syscall_responses=responses, syscall_calls=calls,
            read_data_by_fd={3: data} if data is not None else None,
            libc_calls=libc, stop=0x7400000,
            registers=registers, stateful_transitions=transitions,
            max_transitions=200, stop_info=info,
            max_instructions=1000000,
        )
        row = {
            'case': name, 'seed': seed,
            'input_maps_utf8': data.decode() if data is not None else None,
            'syscall_responses': {str(number): response for number, response in responses.items()},
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0': hex(registers['x0']) if 'x0' in registers else None,
            'protected_transitions': len(transitions),
            'syscalls': [{'number': number, 'arg0': hex(a0), 'arg1_text': text if number == 56 else None}
                         for number, a0, _, _, text in calls],
            'libc_call_counts': dict(Counter(call[0] for call in libc)),
            'mapped_pages': len(mapped),
        }
        assert row['stop_pc'] == '0x7400000' and error is None and row['return_x0'] == '0x0', row
        rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded offline memory-reporter callback with artificial /proc/self/maps contents, libc and syscall results; no runtime integrity verdict',
    'entry': '0x3bda8', 'cases': rows,
}
(ROOT / 'reports/libeac-memory-reporter-maps-synthetic-traces.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['protected_transitions'] for r in rows if r['case']==name]) for name in CASES])
