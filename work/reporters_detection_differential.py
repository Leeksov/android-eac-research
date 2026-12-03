"""Synthetic differential: which artificial inputs make the root / memory /
integrity reporter callbacks push a record into the pending-report vector at
0xC2A30, and how the queued payload changes with the input. Seed 0 and 1.
Artificial syscall/property/file contents only; no Android runtime evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import devirt_probe
from unicorn import Uc as _RealUc
from unicorn.unicorn_const import UC_HOOK_BLOCK
from unicorn.arm64_const import UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X4
ROOT = Path(_REPO + '')
ST = {}
def patched(*a, **k):
    uc = _RealUc(*a, **k); ST['uc'] = uc
    def on_block(_uc, address, size, _u):
        if address == 0x50FD4:
            ST['ctors'].append((hex(_uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff), _uc.reg_read(UC_ARM64_REG_X2) & 0xffff, _uc.reg_read(UC_ARM64_REG_X4)))
        elif address == 0x6E340:
            ST['prng_calls'] += 1
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    return uc
devirt_probe.Uc = patched
def queue():
    u = ST['uc']; b, e = struct.unpack('<QQ', bytes(u.mem_read(0xC2A30, 16))); out = []
    if b and 0 < e - b <= 4096:
        for el in range(b, e, 64):
            raw = bytes(u.mem_read(el, 64)); t, sub = struct.unpack_from('<IH', raw); pb, pe = struct.unpack_from('<QQ', raw, 8)
            out.append({'type': hex(t), 'sub': sub, 'payload_len': pe - pb, 'payload_hex': bytes(u.mem_read(pb, pe - pb)).hex(), 'tail32_hex': raw[32:].hex()})
    return out
def maps(*lines): return b''.join(l.encode() + b'\n' for l in lines)
SYS = '00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so'
SMP = '7f000000-7f001000 r-xp 00000000 00:00 0 /data/local/tmp/libsample.so'
ROOTR = {56: -13, 79: -2, 113: 0}
CASES = {
 'root_baseline_nothing_found': ('root', dict(syscall_responses=ROOTR)),
 'root_debuggable_1': ('root', dict(syscall_responses=ROOTR, property_values={'ro.debuggable': '1'})),
 'root_bridge_houdini': ('root', dict(syscall_responses=ROOTR, property_values={'ro.dalvik.vm.native.bridge': 'libhoudini.so'})),
 'root_bridge_zygisk': ('root', dict(syscall_responses=ROOTR, property_values={'ro.dalvik.vm.native.bridge': 'libzygisk.so'})),
 'root_selinux_ctx_write_ok': ('root', dict(syscall_responses={56: 3, 64: 13, 57: 0, 79: -2, 63: 0, 113: 0})),
 'root_su_path_exists': ('root', dict(syscall_responses={56: -13, 79: 0, 113: 0})),
 'memory_empty': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: b''})),
 'memory_one_system_line': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SYS)})),
 'memory_system_plus_sample': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SYS, SMP)})),
 'memory_system_plus_sample_renamed': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SYS, SMP.replace('libsample', 'libsamplf'))})),
 'memory_system_plus_sample_rwxp': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SYS, SMP.replace('r-xp', 'rwxp'))})),
 'memory_system_plus_sample_rw-p': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SYS, SMP.replace('r-xp', 'rw-p'))})),
 'memory_sample_only': ('memory', dict(syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: maps(SMP)})),
 'integrity_empty_smaps': ('integrity', dict(syscall_responses={56: 3, 63: 0, 57: 0, 113: 0})),
}
ENTRY = {'root': 0xD39DC, 'memory': 0x3BDA8, 'integrity': 0x3FB00}
rows = []
for name, (kind, kw) in CASES.items():
    for seed in (0, 1):
        ST.clear(); ST['ctors'] = []; ST['prng_calls'] = 0
        tr, info, regs, sc = [], {}, {}, []
        _, _, pc, _, err = devirt_probe.run(seed, from_entry=True, entry_addr=ENTRY[kind], entry_x0=0x7200000, simulate_libc=True, stop=0x7400000,
                                            max_instructions=4000000, stateful_transitions=tr, max_transitions=600, stop_info=info, registers=regs,
                                            syscall_calls=sc, **kw)
        q = queue()
        rows.append({'case': name, 'reporter': kind, 'seed': seed, 'stop_pc': hex(pc), 'error': err, 'stop_info': info,
                     'protected_transitions': len(tr), 'syscalls': [(n, t if n in (56, 79) else None) for n, _, _, _, t in sc],
                     'report_ctor_calls': ST['ctors'], 'prng_0x6e340_calls': ST['prng_calls'], 'queued_records': q})
        print(f"{name:40s} s{seed} pc={hex(pc)} {info.get('reason')} tr={len(tr)} ctors={ST['ctors']} prng={ST['prng_calls']} q={[ (r['type'], r['payload_len'], r['payload_hex'][:48]) for r in q]}")
(ROOT / 'outputs/libeac-reporters-detection-differential.json').write_text(json.dumps({'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
  'scope': 'synthetic offline reporter callbacks with artificial inputs; records pushed to pending-report vector 0xC2A30; no runtime evidence', 'runs': rows}, indent=1) + '\n')
