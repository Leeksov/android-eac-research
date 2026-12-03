"""Bounded sandbox-reporter JNI path with synthetic JavaVM and path values."""

import json
from collections import Counter
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
JNI_RESPONSES = {6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300,
                 31: 0x7204400, 170: 0, 228: 0, 94: 0x7204500, 95: 0x7204600}
PATHS = [
    '/data/user/0/com.epicgames.fortnite/files',
    '/data/user/0/com.epicgames.fortnite',
    '/data/app/~~sample/com.epicgames.fortnite/base.apk',
    '/data/app/~~sample/com.epicgames.fortnite/lib/arm64',
]
rows = []
for seed in range(3):
    jni = []
    libc = []
    transitions = []
    info = {}
    _, _, pc, mapped, error = run(
        seed, from_entry=True, entry_addr=0x3D334,
        entry_x0=0x7204000, simulate_getenv=True,
        simulate_libc=True, initial_u64_overrides={0xC4948: 0x7200000},
        initial_bytes_overrides={0x7204800 + i*0x100: path.encode()+b'\0' for i, path in enumerate(PATHS)},
        jni_responses=JNI_RESPONSES,
        jni_response_sequences={169: [0x7204800, 0x7204900, 0x7204A00, 0x7204B00]},
        jni_call_details=jni, libc_calls=libc,
        stop=0x7400000, stateful_transitions=transitions,
        max_transitions=80, stop_info=info,
        max_instructions=1000000,
    )
    loop_indices = [i for i, t in enumerate(transitions)
                    if t['handler'] == '0x1e68bc'
                    and t['input_state'] == '0xdc6c2544b5d6cc1b'
                    and t['next_state'] == '0xdc6c2544b5d6cc1b'
                    and t['target'] == '0xd0e4c']
    row = {
        'seed': seed, 'stop_pc': hex(pc), 'error': error, 'stop_info': info,
        'protected_transitions': len(transitions),
        'jni_calls': jni,
        'libc_call_counts': dict(Counter(item[0] for item in libc)),
        'loop_first_transition_index': loop_indices[0] if loop_indices else None,
        'loop_repeats_recorded': len(loop_indices),
        'mapped_pages': len(mapped),
    }
    assert error is None and info.get('reason') == 'transition_limit'
    assert len(jni) == 32 and row['loop_first_transition_index'] == 57
    rows.append(row)

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded sandbox callback under artificial JavaVM, JNIEnv, objects, strings and libc; no Android runtime execution or verdict',
    'entry': '0x3d334',
    'synthetic_java_vm_global': '0xC4948 -> 0x7200000',
    'synthetic_utf_strings': PATHS,
    'runs': rows,
}
(ROOT / 'reports/libeac-sandbox-reporter-jni-synthetic-traces.json').write_text(json.dumps(result, indent=2)+'\n')
print([(row['seed'], row['protected_transitions'], len(row['jni_calls']), row['loop_first_transition_index']) for row in rows])
