"""Join public EOS anti-cheat wrappers with their concrete service vtable."""

import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
wrappers = json.loads((ROOT / 'reports/libeac-eos-public-wrapper-map.json').read_text())['wrappers']
VTABLE = 0x23468F8
with (ROOT / 'scripts/native/libEOSSDK.so').open('rb') as stream:
    elf = ELFFile(stream)
    relative = {}
    for section in elf.iter_sections():
        if section.header.sh_type == 'SHT_RELA':
            for relocation in section.iter_relocations():
                if relocation['r_info_type'] == 1027:
                    relative[relocation['r_offset']] = relocation['r_addend']

rows = []
for wrapper in wrappers:
    offset = int(wrapper['object_vtable_offset'], 16)
    address = relative[VTABLE + offset]
    implementation = hex(address)
    source = ROOT / f'scripts/ida_decompile_eos_impl/{implementation}_{implementation}.c'
    assert source.exists(), source
    rows.append({**wrapper,
                 'service_vtable_entry': hex(VTABLE + offset),
                 'implementation_address': implementation,
                 'implementation_pseudocode_file': str(source.relative_to(ROOT))})

assert len(rows) == 27
assert relative[VTABLE + 432] == 0x9A331C
assert relative[VTABLE + 440] == 0x9A3EAC
assert relative[VTABLE + 448] == 0x9A3F78
assert relative[VTABLE + 456] == 0x9A3FA0
assert next(row['implementation_address'] for row in rows if row['name'].endswith('_BeginSession')) == '0x9989f0'
assert next(row['implementation_address'] for row in rows if row['name'].endswith('_EndSession')) == '0x99c790'

result = {
    'eos_sdk_sha256': 'fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0',
    'scope': 'public wrapper -> factory-created service implementation via IDA-verified vtable; raw table mapping is proven separately only for listed paths',
    'service_vtable': hex(VTABLE),
    'raw_libeac_table_loader_vtable_offset': '0x1b0',
    'raw_libeac_table_loader_address': '0x9a331c',
    'raw_libeac_table_storage_offset_in_service': '0x1f0',
    'wrappers': rows,
}
(ROOT / 'reports/libeac-eos-concrete-adapter-map.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# EOS anti-cheat client concrete implementations', '', 'The platform factory stores a service object with vtable `0x23468F8` in the anti-cheat handle slot. Public wrappers dispatch through this vtable. The last column identifies the implementation entry, not yet its raw `libeac` slot.', '', '| Public wrapper | Vtable offset | EOS SDK implementation |', '| --- | --- | --- |']
for row in rows:
    lines.append(f"| `{row['name']}` | `{row['object_vtable_offset']}` | `{row['implementation_address']}` |")
(ROOT / 'reports/libeac-eos-concrete-adapter-map.md').write_text('\n'.join(lines)+'\n')
print('mapped',len(rows),'concrete EOS SDK methods')
