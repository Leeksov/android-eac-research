"""Index IDA-exported public EOS_AntiCheatClient wrappers and vtable slots."""

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'scripts/ida_decompile_eos_public'
rows = []
for path in SRC.glob('*.c'):
    source = path.read_text()
    match = re.search(r'\b(EOS_AntiCheatClient_[A-Za-z0-9_]+)\s*\(', source)
    if not match:
        continue
    offsets = {int(value) for value in re.findall(r'\+\s*(\d+)LL\)\)', source)}
    assert len(offsets) == 1, (path, offsets)
    rows.append({
        'name': match.group(1),
        'export_address': path.name.split('_')[0],
        'object_vtable_offset': hex(offsets.pop()),
        'ida_pseudocode_file': str(path.relative_to(ROOT)),
    })
rows.sort(key=lambda row: int(row['object_vtable_offset'], 16))
assert len(rows) == 27
assert [int(row['object_vtable_offset'], 16) for row in rows] == list(range(184, 393, 8))

result = {
    'eos_sdk_sha256': 'fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0',
    'scope': 'public EOS SDK wrapper -> anti-cheat handle vtable offset; implementation-object vtable and mapping to libeac table remain unresolved',
    'wrapper_count': len(rows),
    'wrappers': rows,
}
(ROOT / 'reports/libeac-eos-public-wrapper-map.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# EOS anti-cheat client wrapper offsets', '', 'IDA-decompiled public `EOS_AntiCheatClient_*` exports dispatch through an implementation object vtable. This maps wrapper names to offsets, not yet to `libeac` table slots.', '', '| Public wrapper | Export | Vtable offset |', '| --- | --- | --- |']
for row in rows:
    lines.append(f"| `{row['name']}` | `{row['export_address']}` | `{row['object_vtable_offset']}` |")
(ROOT / 'reports/libeac-eos-public-wrapper-map.md').write_text('\n'.join(lines)+'\n')
print('mapped',len(rows),'wrappers')
