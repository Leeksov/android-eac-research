"""Join the synthetic GetInterface output table with IDA-verified functions."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'
trace = json.loads((OUT / 'libeac-eos-getinterface-synthetic-table.json').read_text())
rows = trace['runs'][0]['output_qwords']
assert len(rows) == 30
assert all(run['output_qwords'] == rows for run in trace['runs'])

labels = {
    0x4B3B8: 'iterates pending records and invokes registered callbacks when global mode is 1/2',
    0x4B57C: 'protected mode-setup path via 0xCD708/0x60248/0x1324AC; tested arg+0x10 values 1/2 write global mode 1/2',
    0x4B684: 'when global mode is 1/2, runs cleanup, resets mode/callback globals, returns 0; otherwise returns 12001',
    0x4B6DC: 'validates three arguments; delegates with a local record',
    0x4B760: 'returns constant 16',
    0x4B768: 'validates buffer arguments and mode; delegates to sub_4CDF0',
    0x4B7D4: 'queries a mode-dependent integer result',
    0x4B810: 'validates arguments; delegates to sub_62C48 and maps result codes',
    0x4B980: 'validates arguments; delegates to sub_62E44 and maps result codes',
    0x4BAF0: 'returns constant 16',
    0x4BAF8: 'returns constant 16',
    0x4BB00: 'returns constant 16',
    0x4BB08: 'returns constant 16',
    0x4BB10: 'returns constant 16',
    0x4BB40: 'returns constant 16',
    0x4BB48: 'returns constant 16',
    0x4BB50: 'writes -1 to an output integer on valid args, then returns 0',
    0x4BB70: 'checks whether one bit is set in an input field; returns 16 or 10',
}
name_overrides = {0x4B57C: 'sub_4B57C', 0x4B684: 'sub_4B684'}
inventory = []
for row in rows:
    offset = int(row['offset'], 16)
    value = int(row['value'], 16)
    if offset == 0:
        category, summary, name = 'version', 'requested interface version (6 in baseline)', None
    elif value == 0:
        category, summary, name = 'null', 'null table entry', None
    elif 0x4BB18 <= value <= 0x4BB3C:
        category, summary, name = 'no_op', 'single RET instruction', f'nullsub_{33 + (value-0x4BB18)//4}'
    else:
        summary = labels[value]
        category = ('protected_gateway' if value == 0x4B57C else
                    'fixed_status' if summary == 'returns constant 16' else
                    'native_method')
        name = name_overrides.get(value, f'sub_{value:X}')
    inventory.append({
        'offset': row['offset'], 'value': row['value'],
        'ida_name': name, 'category': category, 'static_behavior': summary,
        'pseudocode_file': f'scripts/ida_decompile_interface/{hex(value)}_{hex(value)}.c' if value and offset else None,
    })

assert len(inventory) == 30
assert sum(row['category'] == 'no_op' for row in inventory) == 10
assert sum(row['category'] == 'null' for row in inventory) == 1
assert sum(row['category'] == 'protected_gateway' for row in inventory) == 1
result = {
    'sample_sha256': trace['sample_sha256'],
    'scope': 'table produced by bounded synthetic EOS options; IDA code classification, not a mapping to public EOS API names',
    'table_size_bytes': '0xf0',
    'entries': inventory,
}
(OUT / 'libeac-eos-interface-inventory.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# `libeac` interface table inventory', '', 'Baseline synthetic GetInterface options return a 240-byte table. This lists each slot and its IDA-verified local behavior; public EOS API mapping and runtime reachability remain open.', '', '| Offset | Value | IDA name | Static behavior |', '| --- | --- | --- | --- |']
for row in inventory:
    lines.append(f"| `{row['offset']}` | `{row['value']}` | `{row['ida_name'] or '—'}` | {row['static_behavior']} |")
(OUT / 'libeac-eos-interface-inventory.md').write_text('\n'.join(lines)+'\n')
print('slots',len(inventory),'nonzero pointers',sum(int(row['value'],16)!=0 for row in inventory[1:]))
