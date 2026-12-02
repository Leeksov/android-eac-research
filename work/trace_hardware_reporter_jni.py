"""Bounded hardware reporter JNI/property path with artificial device data."""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
JNI_RESPONSES = {
    6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300,
    113: 0x7204400, 167: 0x7204500, 115: 0x7204600,
    169: 0x7204800, 170: 0, 228: 0,
    31: 0x7204900, 94: 0x7204A00, 101: 1700000000000,
}
rows = []
for seed in range(3):
    jni = []
    properties = []
    formats = []
    libc = []
    transitions = []
    info = {}
    _, _, pc, mapped, error = run(
        seed, from_entry=True, entry_addr=0x37E5C,
        entry_x0=0x7204000, simulate_getenv=True,
        simulate_libc=True, initial_u64_overrides={0xC4948: 0x7200000},
        initial_bytes_overrides={0x7204800: b'0123456789abcdef\0'},
        jni_responses=JNI_RESPONSES, jni_call_details=jni,
        property_calls=properties, format_calls=formats,
        libc_calls=libc, stop=0x7400000,
        stateful_transitions=transitions, max_transitions=245,
        stop_info=info, max_instructions=2000000,
    )
    row = {
        'seed': seed, 'stop_pc': hex(pc), 'error': error, 'stop_info': info,
        'protected_transitions': len(transitions),
        'jni_calls': jni,
        'property_calls': properties,
        'format_calls': formats,
        'libc_call_counts': dict(Counter(item[0] for item in libc)),
        'mapped_pages': len(mapped),
    }
    assert error is None and info.get('reason') == 'transition_limit'
    assert any(call['index'] == 167 and call['strings'].get('x1') == 'android_id' for call in jni)
    assert any(call['index'] == 94 and call['strings'].get('x2') == 'firstInstallTime' for call in jni)
    assert any(call['index'] == 101 for call in jni)
    rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded hardware reporter callback with artificial JavaVM, JNIEnv, Android ID, package info, properties, libc/time; no real hardware identifier or verdict',
    'entry': '0x37e5c',
    'synthetic_java_vm_global': '0xC4948 -> 0x7200000',
    'synthetic_android_id': '0123456789abcdef',
    'synthetic_first_install_time': 1700000000000,
    'runs': rows,
}
(ROOT / 'outputs/libeac-hardware-reporter-jni-synthetic-traces.json').write_text(json.dumps(result, indent=2)+'\n')
print([(row['seed'], row['protected_transitions'], len(row['jni_calls']), len(row['property_calls'])) for row in rows])
