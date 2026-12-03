"""Two-pass synthetic probe: record every write into the payload buffer later
handed to the report-record constructor 0x50FD4 (root and memory reporter
cases), to separate plaintext construction from the transform applied before
queueing. Artificial inputs; no runtime evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, struct
from collections import defaultdict
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import devirt_probe
from unicorn import Uc as _RealUc
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_PC, UC_ARM64_REG_X30
ROOT = Path(_REPO + '')
ST = {}
def patched(*a, **k):
    uc = _RealUc(*a, **k)
    def on_block(_uc, address, size, _u):
        if address == 0x50FD4 and 'ctor' not in ST:
            ST['ctor'] = (_uc.reg_read(UC_ARM64_REG_X3), _uc.reg_read(UC_ARM64_REG_X4))
            ST['final'] = bytes(_uc.mem_read(ST['ctor'][0], ST['ctor'][1]))
    def on_write(_uc, access, address, size, value, _u):
        w = ST.get('watch')
        if w and address < w[0] + w[1] and address + size > w[0] and 'ctor' not in ST:
            ST['writes'].append((_uc.reg_read(UC_ARM64_REG_PC), address - w[0], size, value & ((1 << (8 * size)) - 1)))
    uc.hook_add(UC_HOOK_BLOCK, on_block); uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    return uc
devirt_probe.Uc = patched
SYSTEM = b'00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n'
SAMPLE = b'7f000000-7f001000 r-xp 00000000 00:00 0 /data/local/tmp/libsample.so\n'
CASES = {
 'root_selinux_write_ok': dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: 3, 64: 13, 57: 0, 79: -2, 63: 0, 113: 0}, max_transitions=200),
 'root_zygisk_bridge': dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: -13, 79: -2, 113: 0}, property_values={'ro.dalvik.vm.native.bridge': 'libzygisk.so'}, max_transitions=300),
 'memory_two_maps_lines': dict(entry_addr=0x3BDA8, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: SYSTEM + SAMPLE}, max_transitions=200),
}
out = {}
for name, kw in CASES.items():
    ST.clear(); devirt_probe.run(0, from_entry=True, stop=0x7400000, max_instructions=3000000, stateful_transitions=[], **kw)
    if 'ctor' not in ST:
        out[name] = None; continue
    addr, ln = ST['ctor']; final = ST['final']
    ST.clear(); ST['watch'] = (addr, ln); ST['writes'] = []
    devirt_probe.run(0, from_entry=True, stop=0x7400000, max_instructions=3000000, stateful_transitions=[], **kw)
    # first value written per byte and the writer PCs
    first = bytearray(ln); seen = [False] * ln; pcs = defaultdict(int); per_byte_writes = [0] * ln
    for pc, off, size, val in ST['writes']:
        pcs[hex(pc)] += 1
        for i in range(size):
            j = off + i
            if 0 <= j < ln:
                per_byte_writes[j] += 1
                if not seen[j]:
                    first[j] = (val >> (8 * i)) & 0xff; seen[j] = True
    out[name] = {'buffer': hex(addr), 'length': ln, 'final_hex': final.hex(), 'first_written_hex': bytes(first).hex(),
                 'bytes_never_written_before_ctor': sum(1 for s in seen if not s), 'writes_per_byte': per_byte_writes,
                 'writer_pcs': dict(sorted(pcs.items(), key=lambda kv: -kv[1])[:20]), 'write_count': len(ST['writes'])}
    print(name, ln, len(ST['writes']), dict(list(out[name]['writer_pcs'].items())[:8]))
    print('  first ', bytes(first).hex()); print('  final ', final.hex()); print('  wpb', per_byte_writes)
(ROOT / 'outputs/libeac-reporters-payload-writes.json').write_text(json.dumps({'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191', 'scope': 'synthetic; seed 0; writes into payload buffer before report ctor 0x50FD4', 'cases': out}, indent=1) + '\n')
