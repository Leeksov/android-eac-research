"""Map concrete EOS service bridges to raw libeac table slots."""

import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'
concrete = json.loads((OUT / 'libeac-eos-concrete-adapter-map.json').read_text())
raw = json.loads((OUT / 'libeac-eos-interface-inventory.json').read_text())
raw_by_offset = {int(row['offset'], 16): row for row in raw['entries']}
wrapper_by_name = {row['name']: row for row in concrete['wrappers']}

with (ROOT / 'scripts/native/libEOSSDK.so').open('rb') as stream:
    elf = ELFFile(stream)
    relative = {}
    for section in elf.iter_sections():
        if section.header.sh_type == 'SHT_RELA':
            for relocation in section.iter_relocations():
                if relocation['r_info_type'] == 1027:
                    relative[relocation['r_offset']] = relocation['r_addend']

VTABLE = 0x23468F8
FALLBACKS = {440: 504, 448: 512, 456: 520, 464: 528, 472: 536,
             480: 544, 488: 552, 496: 560, 504: 568, 512: 576,
             520: 584, 528: 592, 536: 704, 544: 712, 552: 720, 560: 728}
bridges = []
for vtable_offset, field_offset in FALLBACKS.items():
    implementation = relative[VTABLE + vtable_offset]
    source = ROOT / f'scripts/ida_decompile_eos_adapter/{hex(implementation)}_{hex(implementation)}.c'
    assert source.exists(), source
    pseudocode = source.read_text()
    assert f'a1 + {field_offset}' in pseudocode, (hex(implementation), field_offset)
    raw_offset = field_offset - 496
    target = raw_by_offset[raw_offset]
    kind = 'presence_check_then_queue' if vtable_offset == 544 else 'direct_fallback_call'
    bridges.append({
        'service_vtable_offset': hex(vtable_offset),
        'bridge_address': hex(implementation),
        'service_fallback_field_offset': hex(field_offset),
        'raw_libeac_table_offset': hex(raw_offset),
        'raw_libeac_function_address': target['value'],
        'kind': kind,
        'branch_condition': 'when service+0x2e0 inner object pointer is null',
        'ida_pseudocode_file': str(source.relative_to(ROOT)),
    })

PUBLIC = {
    'BeginSession': 448, 'EndSession': 456,
    'AddExternalIntegrityCatalog': 472,
    'ReceiveMessageFromServer': 480,
    'GetProtectMessageOutputLength': 488,
    'ProtectMessage': 496, 'UnprotectMessage': 504,
    'GetSystemConfig': 536, 'Reserved02': 544,
    'GetModuleBuildId': 552, 'GetSystemRequirementStatus': 560,
}
bridge_by_offset = {int(row['service_vtable_offset'], 16): row for row in bridges}
public = []
for short_name, offset in PUBLIC.items():
    name = 'EOS_AntiCheatClient_' + short_name
    wrapper = wrapper_by_name[name]
    implementation_source = (ROOT / wrapper['implementation_pseudocode_file']).read_text()
    assert f'+ {offset}LL' in implementation_source, name
    public.append({
        'public_api': name,
        'eos_concrete_implementation': wrapper['implementation_address'],
        'service_bridge_vtable_offset': hex(offset),
        'bridge_address': bridge_by_offset[offset]['bridge_address'],
        'raw_libeac_table_offset_on_fallback': bridge_by_offset[offset]['raw_libeac_table_offset'],
        'raw_libeac_function_on_fallback': bridge_by_offset[offset]['raw_libeac_function_address'],
        'raw_slot_use': bridge_by_offset[offset]['kind'],
        'condition': 'concrete implementation calls service bridge; raw slot is used only if service+0x2e0 is null',
    })

assert len(bridges) == 16 and len(public) == 11
assert sum(row['raw_slot_use'] == 'direct_fallback_call' for row in public) == 10
assert bridge_by_offset[448]['raw_libeac_table_offset'] == '0x10'
assert bridge_by_offset[456]['raw_libeac_table_offset'] == '0x18'
result = {
    'eos_sdk_sha256': concrete['eos_sdk_sha256'],
    'libeac_sha256': raw['sample_sha256'],
    'scope': 'IDA-backed EOS service bridge map: ten direct raw calls and one raw-slot presence check among mapped public APIs; inner-object branch and other public methods remain unresolved',
    'service_vtable': hex(VTABLE),
    'raw_table_storage_offset_in_service': '0x1f0',
    'inner_object_pointer_offset_in_service': '0x2e0',
    'bridges': bridges,
    'public_methods_with_confirmed_bridge_call': public,
}
(OUT / 'libeac-eos-raw-adapter-map.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# EOS service to raw libeac table', '', 'The service stores the 240-byte table at offset `+0x1F0`. Ten mapped public methods call a raw slot when the inner object pointer at `+0x2E0` is null. `Reserved02` only checks whether its raw slot is present and queues work; it does not call that slot directly. Other paths dispatch through the inner object.', '', '| Public EOS method | EOS implementation | Bridge | Raw table slot | Raw libeac address | Use |', '| --- | --- | --- | --- | --- | --- |']
for row in public:
    lines.append(f"| `{row['public_api']}` | `{row['eos_concrete_implementation']}` | `{row['bridge_address']}` | `{row['raw_libeac_table_offset_on_fallback']}` | `{row['raw_libeac_function_on_fallback']}` | `{row['raw_slot_use']}` |")
lines += ['', '## All identified bridge raw-slot references', '', '| Service vtable offset | Bridge | Raw table offset | Raw function | Use |', '| --- | --- | --- | --- | --- |']
for row in bridges:
    lines.append(f"| `{row['service_vtable_offset']}` | `{row['bridge_address']}` | `{row['raw_libeac_table_offset']}` | `{row['raw_libeac_function_address']}` | `{row['kind']}` |")
(OUT / 'libeac-eos-raw-adapter-map.md').write_text('\n'.join(lines)+'\n')
print('bridges',len(bridges),'public methods mapped conditionally',len(public))
