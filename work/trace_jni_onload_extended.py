"""Bounded synthetic JNI_OnLoad trace with explicit external models.

Every Java object/method ID, thread value, timestamp, entropy byte, allocator
result and pthread return is artificial. The output is a path hypothesis,
never evidence that these calls execute on a real Android device.
"""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
JNI_RESPONSES = {
    6: 0x7204000,    # FindClass -> synthetic ActivityThread jclass
    113: 0x7204100,  # GetStaticMethodID -> synthetic method ID
    33: 0x7204200,   # GetMethodID -> synthetic method ID
    115: 0x7204300,  # CallStaticObjectMethodV -> synthetic ActivityThread object
    23: 0,          # DeleteLocalRef
    228: 0,         # ExceptionCheck: no exception
    35: 0x7204400,  # CallObjectMethodV -> synthetic Application object
    21: 0x7204500,  # NewGlobalRef -> synthetic global reference
}
JNI_NAMES = {
    6: 'FindClass', 113: 'GetStaticMethodID', 33: 'GetMethodID',
    115: 'CallStaticObjectMethodV', 23: 'DeleteLocalRef',
    228: 'ExceptionCheck', 35: 'CallObjectMethodV', 21: 'NewGlobalRef',
}

rows = []
for seed in range(3):
    jni_calls = []
    libc_calls = []
    syscalls = []
    transitions = []
    stop_info = {}
    _, _, pc, mapped, error = run(
        seed, from_entry=True, simulate_getenv=True, simulate_libc=True,
        jni_responses=JNI_RESPONSES, jni_call_details=jni_calls,
        libc_calls=libc_calls, syscall_responses={113: 0},
        syscall_calls=syscalls, stop=0x7400000,
        stateful_transitions=transitions, max_transitions=125,
        stop_info=stop_info, max_instructions=1000000,
    )
    for call in jni_calls:
        call['method'] = JNI_NAMES.get(call['index'], '<unmapped>')
    loop_indices = [i for i, t in enumerate(transitions)
                    if t['handler'] == '0x1dea88'
                    and t['input_state'] == '0x803648207fd9eced'
                    and t['next_state'] == '0x803648207fd9eced'
                    and t['target'] == '0xd0b68']
    rows.append({
        'seed': seed,
        'stop_pc': hex(pc),
        'error': error,
        'stop_info': stop_info,
        'mapped_pages': len(mapped),
        'jni_calls': jni_calls,
        'libc_call_counts': dict(Counter(call[0] for call in libc_calls)),
        'syscalls': [{'number': number, 'arg0': hex(a0), 'arg1': hex(a1), 'arg2': hex(a2)}
                     for number, a0, a1, a2, _ in syscalls],
        'transitions_recorded': len(transitions),
        'loop_first_transition_index': loop_indices[0] if loop_indices else None,
        'loop_repeats_recorded': len(loop_indices),
        'transitions_before_and_at_loop': transitions[max(0, loop_indices[0]-4):loop_indices[0]+3] if loop_indices else transitions[-7:],
    })

assert all(row['error'] is None and row['stop_info'].get('reason') == 'transition_limit' for row in rows)
assert all([call['index'] for call in row['jni_calls']] == [6, 113, 33, 115, 23, 228, 35, 23, 228, 21, 23] for row in rows)
result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded offline JNI_OnLoad path under synthetic Java, libc, clock, entropy, allocator and pthread responses; not Android runtime reachability',
    'entry': '0xd65bc',
    'external_models': {
        'GetEnv': 'success, JNIEnv*=0x7202000',
        'jni_responses': {str(index): hex(value) for index, value in JNI_RESPONSES.items()},
        'syscall_clock_gettime': '0, fixed timespec',
        'syscall_gettid': '1234',
        'urandom': 'deterministic bytes from seeded Python RNG',
        'pthread': 'uncontended success',
    },
    'runs': rows,
}
(ROOT / 'outputs/libeac-jni-onload-extended-synthetic-trace.json').write_text(json.dumps(result, indent=2)+'\n')
print([(row['seed'], row['transitions_recorded'], row['loop_first_transition_index'], row['loop_repeats_recorded']) for row in rows])
