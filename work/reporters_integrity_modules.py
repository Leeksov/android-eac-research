"""Integrity reporter (callback 0x3FB00) with a NON-empty synthetic module list.

dl_iterate_phdr is modeled to invoke the reporter's callback 0x40034 once per
artificial module (libeac.so itself: dlpi_addr=0, phdrs from the ELF image
mapped by the harness), and every syscall is answered by an explicit model:
openat by path, read/pread64 on artificial files, /proc/self/mem and
process_vm_readv served from the emulator's own memory (= unmodified file
bytes, so no real loader relocation/patching is represented).
Records: syscalls, readable helpers entered (incl. ELF-vs-memory compare
0x4313C and discrepancy append 0x44130), memcmp calls, and any record pushed
to the pending-report vector 0xC2A30. Optional one-byte patches of the
emulated "live" image test whether a discrepancy is observed.
Synthetic only; not Android runtime evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, struct
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).parent / 'reporters_lib'))
import types
# Load devirt_probe with one extension point: unknown sscanf formats are offered
# to SSCANF_EXT instead of stopping (the original file is not modified).
_src = (Path(__file__).parent / 'devirt_probe.py').read_text()
_old = '''                if fmt != b"%*s %7s %*s %*s %*s %n":
                    _uc.emu_stop()
                    return'''
assert _old in _src
_src = _src.replace(_old, '''                if fmt != b"%*s %7s %*s %*s %*s %n":
                    if SSCANF_EXT is None or not SSCANF_EXT(_uc, a0, a1, a2, fmt):
                        _uc.emu_stop()
                        return
                    _uc.reg_write(UC_ARM64_REG_PC, _uc.reg_read(UC_ARM64_REG_X30))
                    return''')
devirt_probe = types.ModuleType('devirt_probe_ext'); devirt_probe.__file__ = str(Path(__file__).parent / 'devirt_probe.py')
devirt_probe.SSCANF_EXT = None
exec(compile(_src, 'devirt_probe_ext', 'exec'), devirt_probe.__dict__)
import re as _re
def _sscanf_ext(_uc, a0, a1, a2, fmt):
    line = bytes(_uc.mem_read(a0, 512)).split(b'\0', 1)[0]
    ST.setdefault('sscanf', []).append((fmt.decode(), line[:100].decode('latin1')))
    if fmt == b'%llu':
        m = _re.match(rb'\s*(\d+)', line)
        if not m: _uc.reg_write(UC_ARM64_REG_X0, 0); return True
        _uc.mem_write(a2, struct.pack('<Q', int(m.group(1)))); _uc.reg_write(UC_ARM64_REG_X0, 1); return True
    if fmt == b'%lx-%lx %7s %lx %x:%x %lu':
        m = _re.match(rb'([0-9a-f]+)-([0-9a-f]+) (\S{1,7}) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) (\d+)', line)
        if not m: _uc.reg_write(UC_ARM64_REG_X0, 0); return True
        ptrs = [a2] + [_uc.reg_read(getattr(arm64_const_mod, f'UC_ARM64_REG_X{i}')) for i in range(3, 8)]
        sp = _uc.reg_read(UC_ARM64_REG_SP); ptrs.append(struct.unpack('<Q', bytes(_uc.mem_read(sp, 8)))[0])
        _uc.mem_write(ptrs[0], struct.pack('<Q', int(m.group(1), 16))); _uc.mem_write(ptrs[1], struct.pack('<Q', int(m.group(2), 16)))
        _uc.mem_write(ptrs[2], m.group(3) + b'\0'); _uc.mem_write(ptrs[3], struct.pack('<Q', int(m.group(4), 16)))
        _uc.mem_write(ptrs[4], struct.pack('<I', int(m.group(5), 16))); _uc.mem_write(ptrs[5], struct.pack('<I', int(m.group(6), 16)))
        _uc.mem_write(ptrs[6], struct.pack('<Q', int(m.group(7))))
        _uc.reg_write(UC_ARM64_REG_X0, 7); return True
    return False
devirt_probe.SSCANF_EXT = _sscanf_ext
from unicorn import Uc as _RealUc, UC_PROT_ALL
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_CODE
from unicorn.arm64_const import *
from funcs import load as load_funcs
import unicorn.arm64_const as arm64_const_mod
ROOT = Path(_REPO + '')
LIBBYTES = devirt_probe.LIB.read_bytes()
FSTARTS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00}
EXTRA_SVC = {0x44b40, 0x44bc0, 0x44c38, 0x44c84, 0x44f98, 0x44fb4, 0x45014, 0x45154, 0x45238, 0x45370, 0x453dc, 0x45514, 0x458d0, 0x458f0, 0x4592c, 0x459d8, 0x45a40, 0x45a5c, 0x45a88, 0x45aa8, 0x45bd4, 0x45d20, 0x46254}  # every inline SVC in readable 0x44000-0x46300  # inline pread64 / process_vm_readv / openat(/proc/self/mem) / getpid
TRAMP = 0x7B00000
MODPATH = b'/data/app/~~synthetic/com.epicgames.fortnite/lib/arm64/libeac.so'
NAMES = {56: 'openat', 57: 'close', 63: 'read', 67: 'pread64', 79: 'newfstatat', 80: 'fstat', 113: 'clock_gettime', 172: 'getpid', 270: 'process_vm_readv', 62: 'lseek', 222: 'mmap', 215: 'munmap'}
ST = {}
def smaps_text():
    # one synthetic smaps entry per PT_LOAD of the artificial libeac module
    out = b''
    for v, m, o, fs, fl in [(0x0, 0x31548, 0, 0x31548, 4), (0x35550, 0x82ab0, 0x31550, 0x82ab0, 5), (0xc8000, 0x23c000, 0xb8000, 0x23c000, 5)]:
        lo = v & ~0xfff; hi = (v + m + 0xfff) & ~0xfff
        perm = b'r-xp' if fl & 1 else b'r--p'
        out += b'%08x-%08x %s %08x fd:00 1234 %s\n' % (lo, hi, perm, o & ~0xfff, MODPATH)
        dirty, anon = ST.get('smaps_rx_text_dirty', (0, 0)) if v == 0x35550 else (0, 0)
        out += b'Size: %d kB\nRss: %d kB\nPrivate_Dirty: %d kB\nAnonymous: %d kB\n' % ((hi - lo) >> 10, (hi - lo) >> 10, dirty, anon)
    return out
def patched(*a, **k):
    uc = _RealUc(*a, **k)
    uc.mem_map(TRAMP, 0x1000, UC_PROT_ALL); uc.mem_write(TRAMP, b'\x1f\x20\x03\xd5' * 16)
    uc.mem_map(0x7C00000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x7080000, 0x80000, UC_PROT_ALL)  # extra stack room below the harness stack (0x41AF4 uses a large frame)
    def on_code(_uc, address, size, _u):
        if address == 0xB4B30:  # dl_iterate_phdr(callback, data)
            ST['dl_calls'] += 1
            ST['dl_saved'] = (_uc.reg_read(UC_ARM64_REG_X30), _uc.reg_read(UC_ARM64_REG_X0), _uc.reg_read(UC_ARM64_REG_X1))
            _uc.reg_write(UC_ARM64_REG_X30, TRAMP)  # devirt's stub returns to X30
        elif address == TRAMP:
            lr, cb, data = ST['dl_saved']
            info = 0x7C00000
            name = 0x7C00100; _uc.mem_write(name, MODPATH + b'\0')
            phoff, = struct.unpack_from('<Q', LIBBYTES, 0x20); phnum, = struct.unpack_from('<H', LIBBYTES, 0x38)
            _uc.mem_write(info, struct.pack('<QQQH', 0, name, phoff, phnum))
            ST['cb_target'] = hex(cb)
            _uc.reg_write(UC_ARM64_REG_X0, info); _uc.reg_write(UC_ARM64_REG_X1, 0x40); _uc.reg_write(UC_ARM64_REG_X2, data)
            _uc.reg_write(UC_ARM64_REG_X30, TRAMP + 8); _uc.reg_write(UC_ARM64_REG_PC, cb)
        elif address == TRAMP + 8:
            lr, cb, data = ST['dl_saved']
            ST['cb_return'] = _uc.reg_read(UC_ARM64_REG_X0)
            _uc.reg_write(UC_ARM64_REG_X0, 0); _uc.reg_write(UC_ARM64_REG_PC, lr)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=0xB4B30, end=0xB4B30)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=TRAMP, end=TRAMP + 8)
    def on_svc(_uc, address, size, _u):
        if address not in devirt_probe.SVC_ADDRS and address not in EXTRA_SVC:
            return
        n = _uc.reg_read(UC_ARM64_REG_X8); a = [_uc.reg_read(getattr(arm64_const_mod, f'UC_ARM64_REG_X{i}')) for i in range(6)]
        rec = {'pc': hex(address), 'nr': n, 'name': NAMES.get(n, '?'), 'args': [hex(x) for x in a[:4]]}
        ret = None
        if n == 56:
            try: path = bytes(_uc.mem_read(a[1], 256)).split(b'\0')[0]
            except Exception: path = b'?'
            rec['path'] = path.decode('latin1')
            fd = ST['paths'].get(path)
            if fd is None:
                if path in (b'/proc/self/smaps', b'/proc/self/mem') or path == MODPATH:
                    fd = ST['next_fd']; ST['next_fd'] += 1; ST['paths'][path] = fd
                    ST['fds'][fd] = {'path': path, 'off': 0}
                else:
                    fd = -2
            ret = fd
        elif n == 63:
            f = ST['fds'].get(a[0]); data = smaps_text() if f and f['path'] == b'/proc/self/smaps' else (LIBBYTES if f and f['path'] == MODPATH else b'')
            chunk = data[f['off']:f['off'] + a[2]] if f else b''
            if chunk: _uc.mem_write(a[1], chunk)
            if f: f['off'] += len(chunk)
            ret = len(chunk); rec['len'] = len(chunk)
        elif n == 67:
            f = ST['fds'].get(a[0])
            if f and f['path'] == MODPATH:
                chunk = LIBBYTES[a[3]:a[3] + a[2]]
            elif f and f['path'] == b'/proc/self/mem':
                try: chunk = bytes(_uc.mem_read(a[3], a[2]))
                except Exception: chunk = b''
                ST['live_reads'].append((hex(a[3]), a[2]))
            else:
                chunk = b''
            if chunk: _uc.mem_write(a[1], chunk)
            ret = len(chunk) if chunk else -14; rec['len'] = len(chunk); rec['path'] = f['path'].decode() if f else None
        elif n == 270:
            liov, = struct.unpack('<Q', bytes(_uc.mem_read(a[1], 8))); llen, = struct.unpack('<Q', bytes(_uc.mem_read(a[1] + 8, 8)))
            riov, = struct.unpack('<Q', bytes(_uc.mem_read(a[3], 8))); rlen, = struct.unpack('<Q', bytes(_uc.mem_read(a[3] + 8, 8)))
            ln = min(llen, rlen)
            try: _uc.mem_write(liov, bytes(_uc.mem_read(riov, ln))); ret = ln
            except Exception: ret = -14
            ST['live_reads'].append((hex(riov), ln))
        elif n in (57,): ret = 0
        elif n == 172: ret = 4321
        elif n == 113:
            _uc.mem_write(a[1], struct.pack('<QQ', 1700000000 if a[0] == 0 else 12345, 123456789)); ret = 0
        elif n in (79, 80):
            stp = a[2] if n == 79 else a[1]
            st = bytearray(128); struct.pack_into('<q', st, 48, len(LIBBYTES)); struct.pack_into('<I', st, 16, 0o100644)
            _uc.mem_write(stp, bytes(st)); ret = 0
        ST['syscalls'].append(rec)
        if ret is None:
            ST['unmodeled'] = rec; _uc.emu_stop(); return
        _uc.reg_write(UC_ARM64_REG_X0, ret & ((1 << 64) - 1)); _uc.reg_write(UC_ARM64_REG_PC, address + 4)
    uc.hook_add(UC_HOOK_CODE, on_svc)
    def on_block(_uc, address, size, _u):
        ST.setdefault('last', []).append((hex(address), hex(_uc.reg_read(UC_ARM64_REG_X8)), hex(_uc.reg_read(UC_ARM64_REG_X30))))
        if len(ST['last']) > 40: del ST['last'][:20]
        if address in FSTARTS:
            ST['entries'][hex(address)] += 1
            if address == 0x44130:
                ST['discrepancy_appends'].append({'x0': hex(_uc.reg_read(UC_ARM64_REG_X0)), 'x1': hex(_uc.reg_read(UC_ARM64_REG_X1)), 'x2': hex(_uc.reg_read(UC_ARM64_REG_X2)), 'lr': hex(_uc.reg_read(UC_ARM64_REG_X30))})
            if address == 0x50FD4:
                ST['report_ctor'].append((hex(_uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff), _uc.reg_read(UC_ARM64_REG_X2) & 0xffff, _uc.reg_read(UC_ARM64_REG_X4)))
        if address == 0xB4B20:
            ST['memcmp'].append((hex(_uc.reg_read(UC_ARM64_REG_X0)), hex(_uc.reg_read(UC_ARM64_REG_X1)), _uc.reg_read(UC_ARM64_REG_X2), hex(_uc.reg_read(UC_ARM64_REG_X30))))
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    EXTRA_LIBC = {0xB4B70: 'strnlen', 0xB4AE0: 'strcmp', 0xB4BB0: 'strncmp', 0xB4B90: '__memchr_chk', 0xB4D10: 'close', 0xB5150: 'getpid', 0xB4BA0: 'dlsym', 0xB4C10: '__errno', 0xB4B50: 'dlopen', 0xB4B60: 'dlclose'}
    def cstr(_uc, p, n=4096):
        out = b''
        while len(out) < n:
            c = bytes(_uc.mem_read(p + len(out), 1))
            if c == b'\0': break
            out += c
        return out
    def on_extra(_uc, address, size, _u):
        name = EXTRA_LIBC.get(address)
        if name is None: return
        a0, a1, a2 = (_uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        ST['extra_libc'][name] += 1
        if name == 'strnlen':
            r = 0
            while r < min(a1, 1 << 16) and bytes(_uc.mem_read(a0 + r, 1)) != b'\0': r += 1
        elif name == 'strcmp': x, y = cstr(_uc, a0), cstr(_uc, a1); r = (x > y) - (x < y)
        elif name == 'strncmp': x, y = cstr(_uc, a0)[:a2], cstr(_uc, a1)[:a2]; r = (x > y) - (x < y)
        elif name == '__memchr_chk':
            pos = bytes(_uc.mem_read(a0, a2)).find(bytes([a1 & 0xff])); r = a0 + pos if pos >= 0 else 0
        elif name == 'close': r = 0
        elif name == 'getpid': r = 4321
        elif name == 'dlsym': ST['dlsym'].append(cstr(_uc, a1).decode('latin1')); r = 0
        elif name == '__errno': r = 0x7C00F00
        elif name == 'dlopen': ST['dlopen'].append((cstr(_uc, a0).decode('latin1') if a0 else None, a1)); r = 0x7C00800 if ST.get('dlopen_ok') else 0
        elif name == 'dlclose': r = 0
        _uc.reg_write(UC_ARM64_REG_X0, r & ((1 << 64) - 1)); _uc.reg_write(UC_ARM64_REG_PC, _uc.reg_read(UC_ARM64_REG_X30))
    uc.hook_add(UC_HOOK_CODE, on_extra, begin=0xB4A00, end=0xB5200)
    if ST.get('patch') is not None:
        ST['patch_hook'] = True
    ST['uc'] = uc
    return uc
devirt_probe.Uc = patched
def queue():
    u = ST['uc']; b, e = struct.unpack('<QQ', bytes(u.mem_read(0xC2A30, 16))); out = []
    if b and 0 < e - b <= 4096:
        for el in range(b, e, 64):
            raw = bytes(u.mem_read(el, 64)); t, sub = struct.unpack_from('<IH', raw); pb, pe = struct.unpack_from('<QQ', raw, 8)
            out.append({'type': hex(t), 'sub': sub, 'payload_len': pe - pb, 'payload_hex': bytes(u.mem_read(pb, min(pe - pb, 4096))).hex()})
    return out
CASES = {'clean_smaps_unmodified_image': (None, (0, 0)),
         'clean_smaps_live_text_byte_0x80000_xor1': (0x80000, (0, 0)),
         'text_mapping_private_dirty_4kB': (None, (4, 0)),
         'text_mapping_anonymous_4kB': (None, (0, 4)),
         'text_mapping_dirty_and_anon_4kB_live_byte_0x80000_xor1': (0x80000, (4, 4))}
rows = []
maxtr = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
DLOPEN_OK = len(sys.argv) > 2 and sys.argv[2] == 'dlopen_ok'
for name, (patch, dirty) in CASES.items():
    ST.clear(); ST.update(smaps_rx_text_dirty=dirty, dl_calls=0, syscalls=[], paths={}, fds={}, next_fd=3, entries=Counter(), discrepancy_appends=[], memcmp=[], live_reads=[], report_ctor=[], patch=patch, extra_libc=Counter(), dlsym=[], dlopen=[], dlopen_ok=DLOPEN_OK)
    over = {}
    if patch is not None:
        over = {patch: bytes([LIBBYTES[patch - 0xb8000 + 0xb8000] ^ 1]) if False else None}
    init_bytes = None
    if patch is not None:
        # patch the emulated in-memory image only (file reads still return the original bytes)
        seg_off = patch - 0x35550 + 0x31550 if 0x35550 <= patch < 0xb8000 else None
        init_bytes = {patch: bytes([LIBBYTES[seg_off] ^ 1])}
    tr, info, regs, inv = [], {}, {}, []
    _, _, pc, mapped, err = devirt_probe.run(0, from_entry=True, entry_addr=0x3FB00, entry_x0=0x7200000, simulate_libc=True, stop=0x7400000,
                                             registers=regs, stateful_transitions=tr, max_transitions=maxtr, stop_info=info,
                                             max_instructions=20000000, initial_bytes_overrides=init_bytes, initial_u64_overrides={0xB9768: 0xB4A60}, invalid_memory_events=inv)
    row = {'case': name, 'smaps_text_mapping_private_dirty_anonymous_kB': dirty, 'live_patch_address': hex(patch) if patch else None, 'stop_pc': hex(pc), 'error': err, 'stop_info': info, 'unmodeled_syscall': ST.get('unmodeled'),
           'protected_transitions': len(tr), 'dl_iterate_phdr_calls': ST['dl_calls'], 'phdr_callback': ST.get('cb_target'), 'phdr_callback_return': ST.get('cb_return'),
           'syscalls': ST['syscalls'][:60], 'syscall_count': len(ST['syscalls']), 'live_memory_reads': ST['live_reads'][:40], 'live_memory_read_count': len(ST['live_reads']),
           'readable_entries': dict(ST['entries']), 'memcmp_calls': ST['memcmp'][:40], 'memcmp_count': len(ST['memcmp']),
           'discrepancy_appends_0x44130': ST['discrepancy_appends'][:20], 'report_ctor_calls': ST['report_ctor'], 'queued_records': queue(),
           'invalid_memory_events': inv[:8], 'extra_libc_calls': dict(ST['extra_libc']), 'dlsym_names': ST['dlsym'], 'dlopen_calls': ST['dlopen'], 'dlopen_model': 'handle' if DLOPEN_OK else 'NULL', 'sscanf_calls': ST.get('sscanf', [])[:20]}
    rows.append(row)
    print(name, hex(pc), err, info, 'unmodeled', ST.get('unmodeled'), 'tr', len(tr), 'cb', ST.get('cb_target'), 'sys', len(ST['syscalls']), 'live', len(ST['live_reads']), 'memcmp', len(ST['memcmp']), 'disc', len(ST['discrepancy_appends']), 'ctor', ST['report_ctor'])
    print('   syscalls', [(s['name'], s.get('path'), s.get('len')) for s in ST['syscalls'][:14]])
    print('   last', ST.get('last', [])[-6:]); print('   extra', dict(ST['extra_libc']), ST['dlsym'], ST['dlopen']); print('   entries', sorted(ST['entries'].items())[:60])
(ROOT / 'outputs/libeac-reporters-integrity-modules.json').write_text(json.dumps({'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
   'scope': 'synthetic integrity-reporter run with one artificial module (libeac itself) and modeled file / smaps / live-memory syscalls; no Android runtime evidence',
   'module_path': MODPATH.decode(), 'runs': rows}, indent=1) + '\n')
