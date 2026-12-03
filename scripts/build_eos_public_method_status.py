"""Merge proved raw fallbacks and local EOS SDK behavior for all public APIs."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'
concrete = json.loads((OUT / 'libeac-eos-concrete-adapter-map.json').read_text())
raw = json.loads((OUT / 'libeac-eos-raw-adapter-map.json').read_text())
remaining = json.loads((OUT / 'libeac-eos-remaining-public-methods.json').read_text())
raw_by_name = {row['public_api']: row for row in raw['public_methods_with_confirmed_bridge_call']}
other_by_name = {row['public_api']: row for row in remaining['methods']}
assert not set(raw_by_name) & set(other_by_name)
rows = []
for wrapper in concrete['wrappers']:
    name = wrapper['name']
    if name in raw_by_name:
        record = raw_by_name[name]
        category = record['raw_slot_use']
        detail = f"raw {record['raw_libeac_table_offset_on_fallback']} -> {record['raw_libeac_function_on_fallback']} via {record['bridge_address']}"
    else:
        record = other_by_name[name]
        category = record['category']
        detail = record['raw_libeac_mapping']
    rows.append({'public_api': name, 'wrapper_address': wrapper['export_address'],
                 'implementation_address': wrapper['implementation_address'],
                 'category': category, 'detail': detail})
assert len(rows) == 27 and {row['public_api'] for row in rows} == set(raw_by_name) | set(other_by_name)
result = {
    'eos_sdk_sha256': concrete['eos_sdk_sha256'],
    'scope': 'public wrapper and inspected implementation map; raw fallback conditional on null inner object; other nested delivery paths and runtime reachability remain open',
    'method_count': 27, 'methods': rows,
}
(OUT / 'libeac-eos-public-method-status.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# EOS anti-cheat client public method status', '', 'All 27 exports are mapped to their concrete EOS SDK implementation. Ten have a conditional direct raw `libeac` call, one checks raw-slot presence, and sixteen are classified by visible local work. No row proves runtime invocation or server policy.', '', '| Public method | EOS implementation | Current relationship to libeac |', '| --- | --- | --- |']
for row in rows:
    lines.append(f"| `{row['public_api']}` | `{row['implementation_address']}` | {row['category']}: {row['detail']} |")
(OUT / 'libeac-eos-public-method-status.md').write_text('\n'.join(lines)+'\n')
print('mapped',len(rows),'public methods')
