"""Hardware-ID reporter callback (0x37E5C) with the artificial JNI model of
trace_hardware_reporter_jni.py but a larger transition budget, to see whether
it reaches the report-record constructor 0x50FD4 / pending vector 0xC2A30.
Also re-runs the sandbox callback (0x3D334) with a larger budget.
Synthetic only."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, struct
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import devirt_probe
from unicorn import Uc as _RealUc
from unicorn.unicorn_const import UC_HOOK_BLOCK
from unicorn.arm64_const import *
from funcs import load as load_funcs
ROOT = Path(_REPO + '')
FSTARTS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00}
ST = {}
def patched(*a, **k):
    uc = _RealUc(*a, **k); ST['uc'] = uc
    def ob(_uc, address, size, _u):
        if address in FSTARTS: ST['entries'][hex(address)] += 1
        if address == 0x50FD4:
            x3, x4 = _uc.reg_read(UC_ARM64_REG_X3), _uc.reg_read(UC_ARM64_REG_X4)
            ST['ctor'].append((hex(_uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff), _uc.reg_read(UC_ARM64_REG_X2) & 0xffff, x4))
    uc.hook_add(UC_HOOK_BLOCK, ob); return uc
devirt_probe.Uc = patched
def queue():
    u = ST['uc']; b, e = struct.unpack('<QQ', bytes(u.mem_read(0xC2A30, 16))); out = []
    if b and 0 < e - b <= 4096:
        for el in range(b, e, 64):
            raw = bytes(u.mem_read(el, 64)); t, sub = struct.unpack_from('<IH', raw); pb, pe = struct.unpack_from('<QQ', raw, 8)
            out.append({'type': hex(t), 'sub': sub, 'payload_len': pe - pb, 'payload_hex': bytes(u.mem_read(pb, pe - pb)).hex(), 'tail32_hex': raw[32:].hex()})
    return out
SB_PATHS = ['/data/user/0/com.epicgames.fortnite/files', '/data/user/0/com.epicgames.fortnite',
            '/data/app/~~sample/com.epicgames.fortnite/base.apk', '/data/app/~~sample/com.epicgames.fortnite/lib/arm64']
CASES = {
 'hardware_jni_long': dict(entry_addr=0x37E5C, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
     initial_u64_overrides={0xC4948: 0x7200000}, initial_bytes_overrides={0x7204800: b'0123456789abcdef\0'},
     jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 113: 0x7204400, 167: 0x7204500, 115: 0x7204600,
                    169: 0x7204800, 170: 0, 228: 0, 31: 0x7204900, 94: 0x7204A00, 101: 1700000000000},
     property_values={'ro.build.date': 'Mon Jan 1 00:00:00 UTC 2024', 'ro.product.manufacturer': 'SyntheticCo', 'ro.product.model': 'SYN-1',
                      'ro.product.board': 'synboard', 'ro.soc.model': 'SYNSOC', 'ro.hardware': 'synhw'}, syscall_responses={113: 0}),
 'sandbox_jni_long': dict(entry_addr=0x3D334, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
     initial_u64_overrides={0xC4948: 0x7200000},
     initial_bytes_overrides={0x7204800 + i*0x100: p.encode()+b'\0' for i, p in enumerate(SB_PATHS)},
     jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 31: 0x7204400, 170: 0, 228: 0, 94: 0x7204500, 95: 0x7204600, 169: 0x7204800},
     syscall_responses={113: 0}),
}
rows = []
for name, kw in CASES.items():
    ST.clear(); ST.update(entries=Counter(), ctor=[])
    tr, info, jni, libc, props = [], {}, [], [], []
    _, _, pc, _, err = devirt_probe.run(0, from_entry=True, stop=0x7400000, stateful_transitions=tr, max_transitions=4000, stop_info=info,
                                        max_instructions=20000000, jni_call_details=jni, libc_calls=libc, property_calls=props, **kw)
    handlers = Counter(t['handler'] for t in tr)
    row = {'case': name, 'stop_pc': hex(pc), 'error': err, 'stop_info': info, 'protected_transitions': len(tr), 'jni_call_count': len(jni),
           'jni_indices': [c['index'] for c in jni][:80], 'property_calls': [p['name'] for p in props], 'libc_call_counts': dict(Counter(c[0] for c in libc)),
           'readable_entries': dict(ST['entries']), 'report_ctor_calls': ST['ctor'], 'queued_records': queue(),
           'most_repeated_handlers': handlers.most_common(5)}
    rows.append(row)
    print(name, hex(pc), err, info, len(tr), 'jni', len(jni), 'ctor', ST['ctor'], 'top', handlers.most_common(3))
(ROOT / 'reports/libeac-reporters-hardware-sandbox-long.json').write_text(json.dumps({'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
  'scope': 'synthetic hardware/sandbox callbacks with artificial JNI/property model and 4000-transition budget', 'runs': rows}, indent=1) + '\n')
