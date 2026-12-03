"""strings stream: recover on-the-fly decrypted strings across reachable synthetic paths
(JNI_OnLoad + 5 reporter callbacks) and locate the encrypted .rodata ciphertext blobs.

Plaintext is taken from devirt_probe's cstring decoding at the sinks it models: JNI name args
(FindClass/GetMethodID/...), __system_property_get keys, syscall path args, and format strings.
Those are the exact bytes the obfuscated VM handlers decoded into memory before use.

Ciphertext blobs are the .rodata byte addresses actually read during the run, minus the shared
substitution/table zone [0x12400,0x12900) and ELF-metadata reads, compressed to contiguous ranges.

Evidence: synthetic machine replay (unicorn); artificial JNI/libc/syscall/property model; NOT Android."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, time
sys.path.insert(0, _REPO + '/scripts')
import devirt_probe as DP
from unicorn import Uc as _Uc
from unicorn.unicorn_const import UC_HOOK_MEM_READ

W = _REPO + '/scripts/'
READSET = set()
def make_uc():
    def _factory(*a, **k):
        self = _Uc(*a, **k)
        def on_read(u, access, addr, size, value, _):
            if 0x200 <= addr < 0x31548:
                for i in range(size):
                    if 0x200 <= addr+i < 0x31548: READSET.add(addr+i)
        self.hook_add(UC_HOOK_MEM_READ, on_read, None, 0x200, 0x31548)
        return self
    return _factory
def ranges(addrs):
    out = []
    for a in sorted(addrs):
        if out and a == out[-1][1]: out[-1][1] = a+1
        else: out.append([a, a+1])
    return out

SB_PATHS = ['/data/user/0/com.epicgames.fortnite/files', '/data/user/0/com.epicgames.fortnite',
            '/data/app/~~sample/com.epicgames.fortnite/base.apk', '/data/app/~~sample/com.epicgames.fortnite/lib/arm64']
JNI_ONLOAD = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
CASES = {
 'jni_onload': dict(from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI_ONLOAD,
                    syscall_responses={113: 0}, stop=0x7400000, max_transitions=3000, max_instructions=2_000_000_000),
 'root': dict(from_entry=True, entry_addr=0xD39DC, entry_x0=0x7200000, simulate_libc=True, stop=0x7400000,
              syscall_responses={56: 3, 64: 13, 57: 0, 79: 0, 63: 0, 113: 0},
              property_values={'ro.debuggable': '1', 'ro.dalvik.vm.native.bridge': 'libzygisk.so'},
              max_transitions=2000, max_instructions=20_000_000),
 'memory': dict(from_entry=True, entry_addr=0x3BDA8, entry_x0=0x7200000, simulate_libc=True, stop=0x7400000,
                syscall_responses={56: 3, 57: 0, 113: 0},
                read_data_by_fd={3: b'00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n'},
                max_transitions=2000, max_instructions=20_000_000),
 'integrity': dict(from_entry=True, entry_addr=0x3FB00, entry_x0=0x7200000, simulate_libc=True, stop=0x7400000,
                   syscall_responses={56: 3, 63: 0, 57: 0, 113: 0}, max_transitions=2000, max_instructions=20_000_000),
 'hardware': dict(from_entry=True, entry_addr=0x37E5C, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
     initial_u64_overrides={0xC4948: 0x7200000}, initial_bytes_overrides={0x7204800: b'0123456789abcdef\0'},
     jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 113: 0x7204400, 167: 0x7204500, 115: 0x7204600,
                    169: 0x7204800, 170: 0, 228: 0, 31: 0x7204900, 94: 0x7204A00, 101: 1700000000000},
     property_values={'ro.build.date': 'x', 'ro.product.manufacturer': 'x', 'ro.product.model': 'x',
                      'ro.product.board': 'x', 'ro.soc.model': 'x', 'ro.hardware': 'x'}, syscall_responses={113: 0},
     stop=0x7400000, max_transitions=4000, max_instructions=20_000_000),
 'sandbox': dict(from_entry=True, entry_addr=0x3D334, entry_x0=0x7204000, simulate_getenv=True, simulate_libc=True,
     initial_u64_overrides={0xC4948: 0x7200000},
     initial_bytes_overrides={0x7204800 + i*0x100: p.encode()+b'\0' for i, p in enumerate(SB_PATHS)},
     jni_responses={6: 0x7204100, 33: 0x7204200, 23: 0, 35: 0x7204300, 31: 0x7204400, 170: 0, 228: 0, 94: 0x7204500, 95: 0x7204600, 169: 0x7204800},
     syscall_responses={113: 0}, stop=0x7400000, max_transitions=4000, max_instructions=20_000_000),
}
def ok(s): return bool(s) and all(32 <= ord(c) < 127 for c in s)

if __name__ == '__main__':
    only = sys.argv[1] if len(sys.argv) > 1 else None
    per_case = {}; all_strings = {}
    for name, kw in CASES.items():
        if only and name != only: continue
        READSET.clear(); DP.Uc = make_uc()
        props, syscalls, jni, fmts = [], [], [], []
        t0 = time.time(); info = {}
        try:
            _, _, pc, _, err = DP.run(0, stop_info=info, property_calls=props, syscall_calls=syscalls,
                                      jni_call_details=jni, format_calls=fmts, **kw)
        except Exception as e:
            pc, err = 0, f'EXC {e}'
        ordered = []  # decode/use order, deduped
        def add(s):
            if ok(s) and s not in ordered: ordered.append(s)
        for p in props: add(p.get('name', ''))
        for s in syscalls: add(s[4])
        for c in jni:
            for v in c.get('strings', {}).values(): add(v)
        for f in fmts: add(f.get('format', ''))
        R = ranges(READSET)
        ciph = [[a, b] for a, b in R if not (0x12400 <= a < 0x12900) and (a < 0x1500 or a >= 0x1a00) and b-a >= 3 and not (0x1a38 <= a < 0x1a50)]
        for s in ordered: all_strings.setdefault(s, set()).add(name)
        per_case[name] = dict(seconds=round(time.time()-t0, 1), stop_pc=hex(pc), error=str(err),
                              ciphertext_blobs=[{'base': hex(a), 'end': hex(b), 'len': b-a} for a, b in ciph],
                              decoded_strings=ordered)
        print(f'[{name}] {per_case[name]["seconds"]}s stop={hex(pc)} err={str(err)[:28]} blobs={[[hex(a),b-a] for a,b in ciph]} n={len(ordered)}')
        for s in ordered: print('    ', repr(s))
    out = {'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
           'evidence': 'synthetic machine replay (unicorn); artificial JNI/libc/syscall/property model; NOT Android device',
           'decode_scheme': ('per-position keystream substitution baked into VM handler immediates plus shared .rodata '
                             'sbox/const tables (0x12460-0x12900); each decoder reads one ciphertext byte (LDRB) at a fixed '
                             '.rodata addr, MBA-transforms it, stores the plaintext char (STRB). No global closed-form '
                             '(fixed-XOR/LCG/linear/chain) fits; same ciphertext byte decodes differently per position.'),
           'strings': {s: sorted(c) for s, c in sorted(all_strings.items())},
           'per_case': per_case}
    tag = ('_' + only) if only else ''
    json.dump(out, open(W + f'strings_decode_capture{tag}.json', 'w'), indent=1)
    print('TOTAL unique decoded strings:', len(all_strings))
