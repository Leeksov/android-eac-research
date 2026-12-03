"""Probe mode-field handling in interface table method +0x10.

The post-call argument reuses the synthetic GetInterface options allocation;
its layout is not a validated EOS BeginSession request. Mode writes are local
evidence only, and the run stops before an invalid virtual call.
"""

import json
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
cases = [
    ('null_argument', 0, None, None),
    ('field_0', 0x7200000, 0, None),
    ('field_1', 0x7200000, 1, 0x6C628),
    ('field_2', 0x7200000, 2, 0x6C628),
    ('field_3', 0x7200000, 3, None),
]
rows = []
for name, argument, field, boundary in cases:
    for seed in range(3):
        registers = {}
        events = []
        transitions = []
        info = {}
        _, _, pc, mapped, error = run(
            seed, from_entry=True, entry_addr=0x35DE0,
            interface_options=True, simulate_libc=True,
            syscall_responses={113: 0}, stop=0x7400000,
            post_return_call=(0x4B57C, argument),
            post_return_u32_overrides={0x7200010: field} if field is not None else None,
            post_return_stop=boundary,
            post_return_memory_events=events,
            stateful_transitions=transitions, max_transitions=80,
            stop_info=info, registers=registers,
            max_instructions=1000000,
        )
        mode_writes = [event for event in events if event['kind'] == 'write' and event['address'] == '0xc2ab0']
        row = {
            'case': name, 'seed': seed,
            'post_call_x0': hex(argument),
            'post_call_field_0x10': hex(field) if field is not None else None,
            'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0_or_boundary_x0': hex(registers['x0']),
            'boundary_x8': hex(registers['x8']) if boundary is not None else None,
            'mode_writes': mode_writes,
            'post_call_transitions': transitions[29:],
            'mapped_pages': len(mapped),
        }
        if field in (1, 2):
            assert row['stop_pc'] == '0x6c628' and error is None
            assert len(mode_writes) == 1 and mode_writes[0]['value'] == hex(field)
        else:
            assert row['stop_pc'] == '0x7400000' and error is None and not mode_writes
        rows.append(row)

strict_rows = []
for field in (1, 2):
    for seed in range(3):
        invalid = []
        events = []
        _, _, pc, _, error = run(
            seed, from_entry=True, entry_addr=0x35DE0,
            interface_options=True, simulate_libc=True,
            syscall_responses={113: 0}, stop=0x7400000,
            post_return_call=(0x4B57C, 0x7200000),
            post_return_u32_overrides={0x7200010: field},
            post_return_strict_memory=True,
            invalid_memory_events=invalid, post_return_memory_events=events,
            max_instructions=1000000,
        )
        writes = [event for event in events if event['kind'] == 'write' and event['address'] == '0xc2ab0']
        assert hex(pc) == '0x6c5e8' and len(invalid) == 1 and len(writes) == 1
        strict_rows.append({'field': field, 'seed': seed, 'stop_pc': hex(pc), 'error': error,
                            'first_invalid_memory': invalid[0], 'mode_write': writes[0]})

result = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'bounded post-GetInterface call with artificial argument memory; tested field values only, no valid EOS session ABI or runtime behavior established',
    'method_table_offset': '0x10', 'method_address': '0x4b57c',
    'field_read_site': '0x110424', 'global_mode_write_site': '0x110a8c',
    'unresolved_virtual_call_site': '0x6c628',
    'cases': rows,
    'strict_memory_runs': strict_rows,
}
(ROOT / 'reports/libeac-eos-session-mode-synthetic-matrix.json').write_text(json.dumps(result, indent=2)+'\n')
print([(name, [r['stop_pc'] for r in rows if r['case']==name]) for name, *_ in cases])
