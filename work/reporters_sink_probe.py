"""Reporter pipeline sink probe (offline, synthetic).

Re-runs the bounded reporter callback scenarios of the existing
trace_*_reporter*.py scripts and additionally records:
  * entries into readable .text functions (eh_frame FDE starts) reached
    from the protected region, i.e. which plain C++ helpers the virtualized
    callbacks call (candidate record/aggregation sinks);
  * writes to libeac .data/.bss (0xC2928..0xC7770) and reads of selected
    singletons (cEAC instance 0xC29E0, reporter registry 0xC29F0, JavaVM 0xC4948);
  * writes into the synthetic heap (malloc results) - size only.
All external results are artificial. Nothing here is Android runtime evidence.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, bisect
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import devirt_probe
from unicorn import Uc as _RealUc
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.arm64_const import UC_ARM64_REG_X30, UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4
from funcs import load as load_funcs

ROOT = Path(_REPO + '')
FUNCS = [f for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00]
FSTARTS = {f[0] for f in FUNCS}
DATA_LO, DATA_HI = 0xC2928, 0xC2928 + 0x4E48
WATCH_READS = {0xC29E0: 'cEAC_instance(0x36128)', 0xC29F0: 'reporter_registry_vector', 0xC4948: 'g_EacJavaVM',
               0xC2AB0: 'session_mode', 0xC2A80: 'msg_cb_mode1', 0xC2AA0: 'msg_cb_mode2', 0xC2AA8: 'aux_cb_mode2', 0xC2AB8: 'cb_client_data'}
CUR = {}

def _patched_uc(*a, **k):
    uc = _RealUc(*a, **k)
    log = CUR['log']
    def on_block(_uc, address, size, _u):
        if address in FSTARTS:
            lr = _uc.reg_read(UC_ARM64_REG_X30)
            log['readable_entries'].append((address, lr, _uc.reg_read(UC_ARM64_REG_X0), _uc.reg_read(UC_ARM64_REG_X1), _uc.reg_read(UC_ARM64_REG_X2)))
    def on_write(_uc, access, address, size, value, _u):
        if DATA_LO <= address < DATA_HI:
            log['global_writes'].append((_uc.reg_read(UC_ARM64_REG_PC), address, size, value & ((1 << (8*size)) - 1)))
        elif 0x7500000 <= address < 0x7900000:
            log['heap_write_bytes'] += size
    def on_read(_uc, access, address, size, value, _u):
        for w in WATCH_READS:
            if w <= address < w + 8:
                log['watched_reads'][WATCH_READS[w]] += 1
    def on_report_ctor(_uc, address, size, _u):
        if address == 0x50FD4:
            x3 = _uc.reg_read(UC_ARM64_REG_X3); x4 = _uc.reg_read(UC_ARM64_REG_X4)
            try: data = bytes(_uc.mem_read(x3, min(x4, 4096))).hex()
            except Exception: data = None
            log['report_ctor'].append({'type': hex(_uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff), 'sub': hex(_uc.reg_read(UC_ARM64_REG_X2) & 0xffff), 'len': x4, 'payload_hex': data, 'return_address': hex(_uc.reg_read(UC_ARM64_REG_X30))})
        CUR['uc'] = _uc
    uc.hook_add(UC_HOOK_BLOCK, on_report_ctor)
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ, on_read)
    return uc
devirt_probe.Uc = _patched_uc

SYSTEM = b'00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n'
SAMPLE = b'7f000000-7f001000 r-xp 00000000 00:00 0 /data/local/tmp/libsample.so\n'
SB_PATHS = ['/data/user/0/com.epicgames.fortnite/files', '/data/user/0/com.epicgames.fortnite',
            '/data/app/~~sample/com.epicgames.fortnite/base.apk', '/data/app/~~sample/com.epicgames.fortnite/lib/arm64']
CASES = {
    'root_selinux_denied': dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: -13, 79: -2}, max_transitions=200),
    'root_selinux_write_ok': dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: 3, 64: 13, 57: 0, 79: -2, 63: 0, 113: 0}, max_transitions=200),
    'root_zygisk_bridge': dict(entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: -13, 79: -2, 113: 0}, property_values={'ro.dalvik.vm.native.bridge': 'libzygisk.so'}, max_transitions=300),
    'memory_two_maps_lines': dict(entry_addr=0x3BDA8, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: 3, 57: 0, 113: 0}, read_data_by_fd={3: SYSTEM + SAMPLE}, max_transitions=200),
    'integrity_empty_smaps': dict(entry_addr=0x3FB00, entry_x0=0x7200000, simulate_libc=True, syscall_responses={56: 3, 63: 0, 57: 0}, max_transitions=100),
    'sandbox_jni': dict(entry_addr=0x3D334, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
                        initial_u64_overrides={0xC4948: 0x7200000},
                        initial_bytes_overrides={0x7204800 + i*0x100: p.encode()+b'\0' for i, p in enumerate(SB_PATHS)},
                        jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 31: 0x7204400, 170: 0, 228: 0, 94: 0x7204500, 95: 0x7204600},
                        jni_response_sequences={169: [0x7204800, 0x7204900, 0x7204A00, 0x7204B00]}, max_transitions=80),
    'hardware_jni': dict(entry_addr=0x37E5C, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
                         initial_u64_overrides={0xC4948: 0x7200000}, initial_bytes_overrides={0x7204800: b'0123456789abcdef\0'},
                         jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 113: 0x7204400, 167: 0x7204500, 115: 0x7204600,
                                        169: 0x7204800, 170: 0, 228: 0, 31: 0x7204900, 94: 0x7204A00, 101: 1700000000000}, max_transitions=245),
}

def fname(a):
    return hex(a)

rows = []
for name, kw in CASES.items():
    for seed in range(2):
        log = {'readable_entries': [], 'global_writes': [], 'heap_write_bytes': 0, 'watched_reads': Counter(), 'report_ctor': []}
        CUR['log'] = log
        libc, transitions, info, regs = [], [], {}, {}
        _, _, pc, mapped, error = devirt_probe.run(seed, from_entry=True, stop=0x7400000, libc_calls=libc, registers=regs,
                                                   stateful_transitions=transitions, stop_info=info,
                                                   max_instructions=3000000, **kw)
        entries = log['readable_entries']
        queue = []
        u = CUR.get('uc')
        if u is not None:
            import struct
            b, e = struct.unpack('<QQ', bytes(u.mem_read(0xC2A30, 16)))
            if b and e and 0 < e - b <= 64 * 64:
                for el in range(b, e, 64):
                    raw = bytes(u.mem_read(el, 64))
                    t, sub = struct.unpack_from('<IH', raw, 0); pb, pe = struct.unpack_from('<QQ', raw, 8)
                    payload = bytes(u.mem_read(pb, pe - pb)).hex() if pb and 0 <= pe - pb <= 65536 else None
                    queue.append({'type': hex(t), 'sub': hex(sub), 'payload_len': (pe - pb) if pb else 0, 'payload_hex': payload, 'tail32_hex': raw[0x20:0x40].hex()})
        # keep only entries whose return address is outside the entry function itself
        by_fn = defaultdict(lambda: {'count': 0, 'return_addresses': set(), 'first_args': None})
        for addr, lr, x0, x1, x2 in entries:
            r = by_fn[addr]; r['count'] += 1; r['return_addresses'].add(lr)
            if r['first_args'] is None: r['first_args'] = [hex(x0), hex(x1), hex(x2)]
        gw = Counter((hex(a), s) for _, a, s, _ in log['global_writes'])
        rows.append({
            'case': name, 'seed': seed, 'entry': hex(kw['entry_addr']), 'stop_pc': hex(pc), 'error': error, 'stop_info': info,
            'return_x0': hex(regs['x0']) if 'x0' in regs else None,
            'protected_transitions': len(transitions),
            'libc_call_counts': dict(Counter(c[0] for c in libc)),
            'readable_function_entries': {hex(k): {'count': v['count'], 'return_addresses': sorted(hex(x) for x in v['return_addresses'])[:8], 'first_args': v['first_args']}
                                          for k, v in sorted(by_fn.items())},
            'global_writes': [{'address': a, 'size': s, 'count': c} for (a, s), c in sorted(gw.items())],
            'global_write_samples': [{'pc': hex(p), 'address': hex(a), 'size': s, 'value': hex(v)} for p, a, s, v in log['global_writes'][:40]],
            'watched_global_reads': dict(log['watched_reads']),
            'heap_write_bytes': log['heap_write_bytes'],
            'report_ctor_calls': log['report_ctor'],
            'pending_report_queue_0xC2A30_after_run': queue,
        })
        print('   queue', queue, 'ctor', [(c['type'], c['sub'], c['len']) for c in log['report_ctor']])
        print(name, seed, hex(pc), error, info.get('reason'), len(transitions), 'readable fns:', len(by_fn), 'gwrites:', len(log['global_writes']), dict(log['watched_reads']))

out = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'scope': 'synthetic offline re-runs of bounded reporter callbacks with extra hooks for readable-helper calls and global/heap writes; artificial syscall/JNI/libc responses; no Android runtime evidence',
    'readable_function_definition': 'eh_frame FDE start inside .text [0x35550,0xB4A00) entered as a basic block',
    'runs': rows,
}
(ROOT / 'outputs/libeac-reporters-sink-probe.json').write_text(json.dumps(out, indent=1) + '\n')
