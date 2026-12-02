"""Differential offline root callback trace for two Android properties."""

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
CASES = {
    'properties_empty': {},
    'debuggable_1': {'ro.debuggable': '1'},
    'native_bridge_houdini': {'ro.dalvik.vm.native.bridge': 'libhoudini.so'},
    'native_bridge_zygisk': {'ro.dalvik.vm.native.bridge': 'libzygisk.so'},
    'both_zygisk_and_debuggable': {'ro.dalvik.vm.native.bridge': 'libzygisk.so', 'ro.debuggable': '1'},
}
RESPONSES = {56: -13, 79: -2, 113: 0}
rows = []
for case, values in CASES.items():
    for seed in range(3):
        registers = {}
        calls = []
        properties = []
        libc = []
        transitions = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0xD39DC,
            entry_x0=0x7200000, simulate_libc=True,
            syscall_responses=RESPONSES, syscall_calls=calls,
            property_values=values, property_calls=properties,
            libc_calls=libc, stop=0x7400000, registers=registers,
            stateful_transitions=transitions, max_transitions=200,
            stop_info=info, max_instructions=1000000,
        )
        row = {
            'case': case, 'seed': seed,
            'property_values': values,
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0': hex(registers['x0']) if 'x0' in registers else None,
            'protected_transitions': len(transitions),
            'property_calls': properties,
            'strstr_calls': sum(call[0] == 'strstr' for call in libc),
            'syscall_paths': [{'number': number, 'text': text} for number, _, _, _, text in calls if number in (56, 79)],
            'mapped_pages': len(mapped),
        }
        assert row['stop_pc'] == '0x7400000' and error is None and row['return_x0'] == '0x0', row
        rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded synthetic root-reporter callback; property contents and syscall results are artificial; branch differences do not prove a verdict',
    'entry': '0xd39dc',
    'syscall_responses': {str(key): value for key, value in RESPONSES.items()},
    'cases': rows,
}
(ROOT / 'outputs/libeac-root-property-differential.json').write_text(json.dumps(result, indent=2)+'\n')
print([(case, [row['protected_transitions'] for row in rows if row['case'] == case]) for case in CASES])
