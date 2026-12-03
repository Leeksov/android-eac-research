"""Index EOS SDK local anti-cheat notification registries from IDA sources."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
concrete = json.loads((ROOT / 'reports/libeac-eos-concrete-adapter-map.json').read_text())
by_name = {row['name']: row for row in concrete['wrappers']}

GROUPS = [
    ('MessageToServer', 'service+0x1C0', 'a1 + 448', 'result + 448', 'sub_9D6460', 'sub_996F1C'),
    ('MessageToPeer', '*(service+0x300)+0x18', 'v10 + 24', 'v2 + 24', 'sub_9DB664', 'sub_9A9044'),
    ('PeerActionRequired', '*(service+0x300)+0x28', 'v10 + 40', 'v2 + 40', 'sub_9DB9C8', 'sub_9A917C'),
    ('PeerAuthStatusChanged', '*(service+0x300)+0x38', 'v10 + 56', 'v2 + 56', 'sub_9DBD30', 'sub_9A92B4'),
    ('ClientIntegrityViolated', 'service+0x1E0', 'a1 + 480', 'result + 480', 'sub_9D67C0', 'sub_998890'),
]
rows = []
for short, container, add_text, remove_text, add_helper, remove_helper in GROUPS:
    add_name = 'EOS_AntiCheatClient_AddNotify' + short
    remove_name = 'EOS_AntiCheatClient_RemoveNotify' + short
    add = by_name[add_name]
    remove = by_name[remove_name]
    add_source = (ROOT / add['implementation_pseudocode_file']).read_text()
    remove_source = (ROOT / remove['implementation_pseudocode_file']).read_text()
    assert add_text in add_source and add_helper in add_source, add_name
    assert remove_text in remove_source and remove_helper in remove_source, remove_name
    rows.append({
        'notification': short,
        'local_container': container,
        'add_api': add_name,
        'add_implementation': add['implementation_address'],
        'add_container_helper': add_helper,
        'remove_api': remove_name,
        'remove_implementation': remove['implementation_address'],
        'remove_container_helper': remove_helper,
        'scope': 'local EOS SDK callback registration/removal code; later delivery path to libeac remains unresolved',
    })

assert len(rows) == 5
result = {
    'eos_sdk_sha256': concrete['eos_sdk_sha256'],
    'scope': 'IDA pseudocode of ten public AddNotify/RemoveNotify implementations, identifying local callback containers; no claim that callbacks never reach libeac',
    'groups': rows,
}
(ROOT / 'reports/libeac-eos-notification-registries.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# EOS anti-cheat notification registries', '', 'The ten public AddNotify/RemoveNotify implementations below manipulate EOS SDK local containers. This identifies registration storage, not later callback delivery or raw `libeac` calls.', '', '| Notification | Add implementation | Remove implementation | Local container |', '| --- | --- | --- | --- |']
for row in rows:
    lines.append(f"| `{row['notification']}` | `{row['add_implementation']}` | `{row['remove_implementation']}` | `{row['local_container']}` |")
(ROOT / 'reports/libeac-eos-notification-registries.md').write_text('\n'.join(lines)+'\n')
print('notification groups',len(rows),'public methods',2*len(rows))
