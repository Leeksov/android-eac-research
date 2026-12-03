"""Bounded integrity reporter path with no dl_iterate_phdr callback records."""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
CASES = {
    'smaps_open_denied': {56: -13},
    'smaps_empty_file': {56: 3, 63: 0, 57: 0},
}
rows = []
for name, responses in CASES.items():
    for seed in range(3):
        registers = {}
        transitions = []
        calls = []
        libc = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0x3FB00,
            entry_x0=0x7200000, simulate_libc=True,
            syscall_responses=responses, syscall_calls=calls,
            libc_calls=libc, stop=0x7400000,
            registers=registers, stateful_transitions=transitions,
            max_transitions=100, stop_info=info,
            max_instructions=1000000,
        )
        row = {
            'case': name, 'seed': seed,
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0': hex(registers['x0']) if 'x0' in registers else None,
            'protected_transitions': len(transitions),
            'syscalls': [{'number': number, 'arg1_text': text if number == 56 else None}
                         for number, _, _, _, text in calls],
            'libc_call_counts': dict(Counter(item[0] for item in libc)),
            'mapped_pages': len(mapped),
        }
        assert row['stop_pc'] == '0x7400000' and error is None and row['return_x0'] == '0x0'
        assert row['libc_call_counts'].get('dl_iterate_phdr') == 1
        rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded integrity callback with empty synthetic dl_iterate_phdr enumeration and artificial smaps responses; no runtime integrity verdict',
    'entry': '0x3fb00', 'cases': rows,
}
(ROOT / 'reports/libeac-integrity-reporter-empty-phdr-synthetic-traces.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['protected_transitions'] for r in rows if r['case']==name]) for name in CASES])
