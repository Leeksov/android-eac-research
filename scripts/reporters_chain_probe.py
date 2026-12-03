"""Chained synthetic probe: run a reporter callback, then (same emulator,
same globals/heap) call a second readable entry point to observe whether the
pending-report vector 0xC2A30 is consumed. Second-stage objects are zero-filled
artificial memory; any result is local-path evidence only."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, struct
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import devirt_probe
from unicorn import Uc as _RealUc, UC_PROT_ALL
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.arm64_const import *
from funcs import load as load_funcs
ROOT = Path(_REPO + '')
FSTARTS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00}
OBJ = 0x7A00000  # artificial second-stage object (zero-filled 64 KiB)
ST = {}
def patched(*a, **k):
    uc = _RealUc(*a, **k)
    uc.mem_map(0x7400000, 0x1000, UC_PROT_ALL); uc.mem_write(0x7400000, b'\x1f\x20\x03\xd5' * 4)
    uc.mem_map(OBJ, 0x10000, UC_PROT_ALL)
    if ST.get('obj_init'):
        for off, val in ST['obj_init'].items(): uc.mem_write(OBJ + off, struct.pack('<Q', val))
    def on_code(_uc, address, size, _u):
        if address == 0x7400000:
            if ST['stage'] == 0:
                ST['stage'] = 1; ST['queue_after_stage0'] = qlen(_uc)
                _uc.reg_write(UC_ARM64_REG_X0, OBJ); _uc.reg_write(UC_ARM64_REG_X1, ST.get('x1', 0))
                _uc.reg_write(UC_ARM64_REG_X30, 0x7400000); _uc.reg_write(UC_ARM64_REG_PC, ST['second'])
            else:
                ST['stage'] = 2; _uc.reg_write(UC_ARM64_REG_PC, 0x7400008)
    def on_block(_uc, address, size, _u):
        if ST['stage'] == 1 and address in FSTARTS:
            ST['entries'][hex(address)] += 1
            if address == 0x512f0 or address == 0x5140c:
                pass
    def on_mem(_uc, access, address, size, value, _u):
        if ST['stage'] == 1 and OBJ <= address < OBJ + 0x10000:
            ST['obj_access'][(('w' if access == 17 else 'r'), hex(address - OBJ), size)] += 1
        if ST['stage'] == 1 and 0xC2A30 <= address < 0xC2A48:
            ST['queue_access'].append(('w' if access == 17 else 'r', hex(_uc.reg_read(UC_ARM64_REG_PC)), hex(address), size))
    uc.hook_add(UC_HOOK_CODE, on_code, begin=0x7400000, end=0x7400010)
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem)
    ST['uc'] = uc
    return uc
devirt_probe.Uc = patched
def qlen(u):
    b, e = struct.unpack('<QQ', bytes(u.mem_read(0xC2A30, 16))); return (e - b) // 64 if b else 0
ROOTCASE = dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: -13, 79: -2, 113: 0}, property_values={'ro.dalvik.vm.native.bridge': 'libzygisk.so'})
SECONDS = {'hydra_prepare_task_0x4dff8': 0x4DFF8, 'hydra_timeout_flush_0x4ccf8': 0x4CCF8}
rows = []
for label, second in SECONDS.items():
    ST.clear(); ST.update(stage=0, second=second, entries=Counter(), obj_access=Counter(), queue_access=[])
    tr, info, inv = [], {}, []
    _, _, pc, mapped, err = devirt_probe.run(0, from_entry=True, stop=0x7400008, max_instructions=6000000, stateful_transitions=tr,
                                             max_transitions=3000, stop_info=info, invalid_memory_events=inv, **ROOTCASE)
    row = {'second_stage': label, 'stage_reached': ST['stage'], 'stop_pc': hex(pc), 'error': err, 'stop_info': info,
           'protected_transitions_total': len(tr), 'queue_len_after_reporter': ST.get('queue_after_stage0'),
           'queue_len_end': qlen(ST['uc']), 'readable_entries_stage1': dict(ST['entries']),
           'object_offsets_touched': sorted({k[1] for k in ST['obj_access']})[:80],
           'queue_accesses_stage1': ST['queue_access'][:30], 'invalid_memory_events': inv[:10]}
    rows.append(row)
    print(label, row['stage_reached'], row['stop_pc'], err, info, 'q', row['queue_len_after_reporter'], '->', row['queue_len_end'])
    print('   entries', dict(ST['entries'])); print('   obj', row['object_offsets_touched'][:40]); print('   qacc', row['queue_accesses_stage1'][:8]); print('   inv', inv[:3])
(ROOT / 'reports/libeac-reporters-chain-probe.json').write_text(json.dumps({'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
  'scope': 'synthetic chained run: root reporter (artificial zygisk bridge property) then second readable entry with zero-filled artificial object at 0x7A00000', 'runs': rows}, indent=1) + '\n')
