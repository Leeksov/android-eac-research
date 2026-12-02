"""Bounded synthetic JNI_OnLoad failure-branch matrix.

Each case changes one artificial JNI response. This is branch evidence under
the offline model, not an Android-runtime result.
"""

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
BASE = {
    6: 0x7204000, 113: 0x7204100, 33: 0x7204200,
    115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400,
    21: 0x7204500, 17: 0,
}
CASES = {
    'FindClass_null': {6: 0},
    'GetStaticMethodID_null': {113: 0},
    'GetMethodID_null': {33: 0},
    'CallStaticObjectMethodV_null': {115: 0},
    'ExceptionCheck_true': {228: 1},
    'CallObjectMethodV_null': {35: 0},
    'NewGlobalRef_null': {21: 0},
}

rows = []
for name, override in CASES.items():
    for seed in range(3):
        calls = []
        transitions = []
        registers = {}
        stop_info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
            jni_responses=BASE | override, jni_calls=calls,
            syscall_responses={113: 0}, stop=0x7400000,
            stateful_transitions=transitions, max_transitions=125,
            stop_info=stop_info, registers=registers,
            max_instructions=1000000,
        )
        row = {
            'case': name, 'seed': seed,
            'changed_jni_response': {str(index): hex(value) for index, value in override.items()},
            'stop_pc': hex(pc), 'error': error, 'stop_info': stop_info,
            'return_x0': hex(registers['x0']) if 'x0' in registers else None,
            'jni_indices': [call[0] for call in calls],
            'transition_count': len(transitions),
            'mapped_pages': len(mapped),
        }
        assert row['error'] is None and row['stop_pc'] == '0x7400000', row
        assert row['return_x0'] == '0xffffffff', row
        rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'one altered artificial JNI response per case, three offline seeds; not actual Android failures or server policy',
    'entry': '0xd65bc',
    'return_sentinel': '0x7400000',
    'cases': rows,
}
(ROOT / 'outputs/libeac-jni-onload-synthetic-failure-matrix.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['transition_count'] for r in rows if r['case'] == name]) for name in CASES])
