"""Classify public EOS anti-cheat methods without a proven direct raw call."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'
all_methods = json.loads((OUT / 'libeac-eos-concrete-adapter-map.json').read_text())['wrappers']
mapped = {row['public_api'] for row in json.loads((OUT / 'libeac-eos-raw-adapter-map.json').read_text())['public_methods_with_confirmed_bridge_call']}
notifications = json.loads((OUT / 'libeac-eos-notification-registries.json').read_text())['groups']
by_name = {row['name']: row for row in all_methods}
rows = []
for group in notifications:
    for role in ('add', 'remove'):
        name = group[f'{role}_api']
        rows.append({'public_api': name, 'implementation': group[f'{role}_implementation'],
                     'category': 'EOS-local notification registry',
                     'evidence': group['local_container'],
                     'raw_libeac_mapping': 'no direct call in inspected implementation; later delivery unresolved'})

OTHER = {
    'PollStatus': ('EOS-local status/event processing', 'sub_99D0F4', 'raw poll-like bridge +0x8 may be used elsewhere; direct relation unresolved'),
    'GetPersistentSetting': ('fixed status for API version 1', 'sub_99B6B0', 'direct implementation returns 16 on version-1 branch'),
    'SetPersistentSetting': ('fixed status for API version 1', 'sub_99B6B0', 'direct implementation returns 16 on version-1 branch'),
    'RegisterPeer': ('peer-subsystem setup and bookkeeping', 'a1 + 752', 'nested helper effects and raw slot relation unresolved'),
    'UnregisterPeer': ('peer-subsystem lookup/removal', 'sub_9DD60C', 'uses service+0x300 peer subsystem and +0x48 registry offset'),
    'ReceiveMessageFromPeer': ('peer-subsystem message handling', 'sub_9A0784', 'helper validates peer/message state; raw slot relation unresolved'),
}
for short, (category, expected, note) in OTHER.items():
    name = 'EOS_AntiCheatClient_' + short
    implementation = by_name[name]['implementation_address']
    source = (ROOT / by_name[name]['implementation_pseudocode_file']).read_text()
    assert expected in source, name
    rows.append({'public_api': name, 'implementation': implementation,
                 'category': category, 'evidence': expected,
                 'raw_libeac_mapping': note})

assert len(rows) == 16
assert {row['public_api'] for row in rows} == set(by_name) - mapped
result = {
    'eos_sdk_sha256': 'fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0',
    'scope': 'direct EOS SDK implementation classification only; nested helpers, callback delivery, and runtime raw-table dispatch may remain open',
    'methods': rows,
}
(OUT / 'libeac-eos-remaining-public-methods.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# Remaining EOS anti-cheat client methods', '', 'These 16 public methods have no proved direct raw-table fallback in their inspected implementation. This inventory records visible EOS SDK work; nested helper and callback-delivery paths remain to be reversed.', '', '| Public method | EOS implementation | Visible local work |', '| --- | --- | --- |']
for row in rows:
    lines.append(f"| `{row['public_api']}` | `{row['implementation']}` | {row['category']}; `{row['evidence']}` |")
(OUT / 'libeac-eos-remaining-public-methods.md').write_text('\n'.join(lines)+'\n')
print('classified',len(rows),'remaining public methods')
