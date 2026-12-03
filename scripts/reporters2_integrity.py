"""Item 5: integrity reporter (callback 0x3FB00 -> protected sub_3d754) in the relocated post-BeginSession
model. Adds artificial models for pread64 / fstat / lseek / process_vm_readv and serves libeac.so itself
(on-disk bytes) as the module file, /proc/self/smaps from a template, /proc/self/mem from live memory.
Hooks the two protected call sites that target the ELF-vs-live comparator 0x4313C (gateway 0xD66EC after
return thunk 0x2EF260 / handler 0x1F74E8, and handler 0x12A9D8) and the preceding call gateway 0xD5B08.
Synthetic only."""
import sys, json, struct, collections
from reporters2_session import *
import model_probe as mp

LIBBYTES = (ROOT / 'reports/libeac.so').read_bytes()
MODPATH = '/data/app/synthetic/lib/arm64/libeac.so'
def smaps(dirty=0, anon=0, extra=b'', swap=0, realistic=True):
    out = b''
    for v, m_, o, fl in [(0x0, 0x31548, 0, 4), (0x35550, 0x82ab0, 0x31550, 5), (0xc8000, 0x23c000, 0xb8000, 5)]:
        lo = v & ~0xfff; hi = (v + m_ + 0xfff) & ~0xfff
        perm = b'r-xp' if fl & 1 else b'r--p'
        out += b'%08x-%08x %s %08x fd:00 1234 %s\n' % (lo, hi, perm, o & ~0xfff, MODPATH.encode())
        d, a = (dirty, anon) if v == 0x35550 else (0, 0)
        sz = (hi - lo) >> 10
        if realistic:
            out += (b'Size: %d kB\nKernelPageSize: 4 kB\nMMUPageSize: 4 kB\nRss: %d kB\nPss: %d kB\nShared_Clean: 0 kB\nShared_Dirty: 0 kB\n'
                    b'Private_Clean: %d kB\nPrivate_Dirty: %d kB\nReferenced: %d kB\nAnonymous: %d kB\nLazyFree: 0 kB\nAnonHugePages: 0 kB\n'
                    b'ShmemPmdMapped: 0 kB\nFilePmdMapped: 0 kB\nShared_Hugetlb: 0 kB\nPrivate_Hugetlb: 0 kB\nSwap: %d kB\nSwapPss: %d kB\nLocked: 0 kB\n'
                    b'THPeligible:    0\nVmFlags: rd ex mr mw me \n') % (sz, sz, sz, sz - d, d, sz, a, swap if v == 0x35550 else 0, swap if v == 0x35550 else 0)
        else:
            out += b'Size: %d kB\nRss: %d kB\nPrivate_Dirty: %d kB\nAnonymous: %d kB\n' % (sz, sz, d, a)
    return out + extra

_prev = mp.Model._on_intr
def _intr2(self, uc, intno, u):
    nr = self.r(8)
    if intno == 2 and nr in (67, 80, 62, 270, 79):
        a = [self.r(i) for i in range(6)]
        rec = {'nr': nr, 'args': [hex(x) for x in a], 'pc': hex(uc.reg_read(arm.UC_ARM64_REG_PC) - 4), 'transition': len(self.st['transitions']), 'note': 'reporters2 integrity model'}
        f = self.st['fds'].get(a[0])
        if nr == 67:
            if f is None: ret = -9
            elif f['path'] == '/proc/self/mem':
                try: chunk = bytes(uc.mem_read(a[3], a[2])); self.st.setdefault('live_reads', []).append((hex(a[3]), a[2]))
                except Exception: chunk = b''
                if chunk: uc.mem_write(a[1], chunk)
                ret = len(chunk) if chunk else -14
            else:
                chunk = f['data'][a[3]:a[3] + a[2]]
                if chunk: uc.mem_write(a[1], chunk)
                ret = len(chunk)
            rec['path'] = f and f['path']
        elif nr == 80:
            if f is None: ret = -9
            else:
                st = bytearray(128); struct.pack_into('<Q', st, 48, len(f['data'])); struct.pack_into('<I', st, 16, 0o100644)
                uc.mem_write(a[1], bytes(st)); ret = 0; rec['path'] = f['path']
        elif nr == 79:
            path = (self.cstr(a[1]) or b'').decode('latin1'); rec['path'] = path
            data = self._file_bytes(path)
            if data is None: ret = -2
            else:
                st = bytearray(128); struct.pack_into('<Q', st, 48, len(data)); struct.pack_into('<I', st, 16, 0o100644)
                uc.mem_write(a[2], bytes(st)); ret = 0
        elif nr == 62:
            if f is None: ret = -9
            else:
                f['pos'] = a[1] if a[2] == 0 else (f['pos'] + a[1] if a[2] == 1 else len(f['data']) + a[1]); ret = f['pos']
        elif nr == 270:
            liov = struct.unpack('<QQ', bytes(uc.mem_read(a[1], 16))); riov = struct.unpack('<QQ', bytes(uc.mem_read(a[3], 16)))
            try: chunk = bytes(uc.mem_read(riov[0], min(liov[1], riov[1]))); uc.mem_write(liov[0], chunk); ret = len(chunk)
            except Exception: ret = -14
            self.st.setdefault('live_reads', []).append((hex(riov[0]), riov[1]))
        rec['ret'] = hex(ret & 0xffffffffffffffff); self.st['syscalls'].append(rec); self.w(0, ret)
        return
    _prev(self, uc, intno, u)
mp.Model._on_intr = _intr2

import re as _re
_prev_sscanf = mp.Model.s_sscanf
def _sscanf2(self, a, rec):
    fmt = self.cstr(a[1]); line = self.cstr(a[0]) or b''
    self.st.setdefault('sscanf', []).append((fmt.decode('latin1'), line[:100].decode('latin1')))
    if fmt == b'%llu':
        mm = _re.match(rb'\s*(\d+)', line)
        if not mm: return 0
        self.uc.mem_write(a[2], struct.pack('<Q', int(mm.group(1)))); return 1
    if fmt == b'%lx-%lx %7s %lx %x:%x %lu':
        mm = _re.match(rb'([0-9a-f]+)-([0-9a-f]+) (\S{1,7}) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) (\d+)', line)
        if not mm: return 0
        sp = self.uc.reg_read(arm.UC_ARM64_REG_SP)
        ptrs = [self.r(2), self.r(3), self.r(4), self.r(5), self.r(6), self.r(7), u64(rd(self, sp, 8))]
        self.uc.mem_write(ptrs[0], struct.pack('<Q', int(mm.group(1), 16))); self.uc.mem_write(ptrs[1], struct.pack('<Q', int(mm.group(2), 16)))
        self.uc.mem_write(ptrs[2], mm.group(3) + b'\0'); self.uc.mem_write(ptrs[3], struct.pack('<Q', int(mm.group(4), 16)))
        self.uc.mem_write(ptrs[4], struct.pack('<I', int(mm.group(5), 16))); self.uc.mem_write(ptrs[5], struct.pack('<I', int(mm.group(6), 16)))
        self.uc.mem_write(ptrs[6], struct.pack('<Q', int(mm.group(7))))
        return 7
    return _prev_sscanf(self, a, rec)
mp.Model.s_sscanf = _sscanf2

GATES = {0xD5B08: 'call_before_cmp(0xD5B08)', 0xD66EC: 'call_cmp_4313c(0xD66EC)'}

def run(case, snap=ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', patch=None, smaps_kw=None, max_tr=600000, dlsym_match=False, got_patch=None):
    files = {MODPATH: LIBBYTES, '/proc/self/smaps': smaps(**(smaps_kw or {})), '/proc/self/mem': b''}
    m = Model.load(snap, jni_unknown='default', files=files)
    if dlsym_match:
        def _dlsym(a, rec, m=m):
            n = (m.cstr(a[1]) or b'').decode('latin-1'); rec['str'] = n
            return m.stub_of.get(n, 0)
        m.s_dlsym = _dlsym
    if got_patch is not None:
        m.uc.mem_write(got_patch, p64(0x7A0FF00))
    m.st['extra_syscalls'] = dict(EXTRA_SYSCALLS); [m.st['extra_syscalls'].pop(k, None) for k in (79,)]
    if patch is not None:
        b = rd(m, patch, 1); m.uc.mem_write(patch, bytes([b[0] ^ 1]))
    ev = []
    for a, n in GATES.items():
        hook_pc(m, a, lambda m, n=n: ev.append(dict(kind='gate', name=n, callee=hex(u64(rd(m, m.r(20) + 0x310, 8))), at=cur_fn(m))))
    for a, n in {0x4313C: 'cmp_4313c', 0x44130: 'append_44130', 0x41AF4: 'elf_reader_41af4', 0x50FD4: 'Report_ctor', 0x519A4: 'report_push', 0x45A00: 'open_file_45a00', 0x45AD0: 'open_smaps_45ad0', 0x44AD4: 'read_self_mem', 0x40034: 'phdr_cb_40034'}.items():
        hook_pc(m, a, lambda m, n=n: ev.append(dict(kind='call', name=n, x=[hex(v) for v in regs(m, 4)], lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m))))
    t0 = len(m.st['transitions']); s0 = len(m.st['syscalls']); l0 = len(m.st['libc'])
    r = m.call(0x3FB00, (0x7502EA8,), max_transitions=t0 + max_tr)
    tr = m.st['transitions'][t0:]
    hs = collections.Counter((hex(h), hex(i) if i is not None else None) for h, i, n, t in tr)
    return dict(case=case, stop=r, transitions=len(tr), events=ev, syscalls=m.st['syscalls'][s0:][:80],
                libc=[dict(name=c['name'], caller=c.get('caller'), str=c.get('str'), ret=c.get('ret')) for c in m.st['libc'][l0:] if c['name'] not in ('pthread_mutex_lock', 'pthread_mutex_unlock')][:120],
                visited_0x1f74e8=[k for k in hs if k[0] == '0x1f74e8'], visited_0x12a9d8=[k for k in hs if k[0] == '0x12a9d8'],
                handler_states=len(hs), live_reads=m.st.get('live_reads', [])[:20], queue_len=None), m

if __name__ == '__main__':
    out, m = run('clean')
    print(out['stop'], out['transitions'])
    for e in out['events']: print(' ', e)
    for s in out['syscalls'][:40]: print('  sc', s.get('nr'), s.get('path'), s.get('ret'), s.get('note'))
    print(out['visited_0x1f74e8'], out['visited_0x12a9d8'])
    print([ (l['name'], l['str']) for l in out['libc'][:60]])
