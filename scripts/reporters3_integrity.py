"""Integrity reporter: reach the comparator by (a) smaps with Swap: lines and
(b) modeling process_vm_readv (syscall 270) as a self-read from emulator memory.
Then capture the record and localize discrepancy fields (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, struct, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import reporters3_fields as R
import model2_probe as mp2
from model2_probe import Model2
from model_probe import u64
from unicorn import arm64_const as arm

ROOT = R.ROOT

# --- model process_vm_readv (270) and pread on /proc/self/mem as self reads ---
_orig_intr = Model2._on_intr
def _intr(self, uc, intno, u):
    if intno == 2 and self.r(8) == 270:  # process_vm_readv(pid, liov, lcnt, riov, rcnt, flags)
        liov, lcnt, riov, rcnt = self.r(1), self.r(2), self.r(3), self.r(4)
        total = 0
        li, ri = 0, 0
        lbase, llen = 0, 0
        rbase, rlen = 0, 0
        # simple 1:1 iov copy
        for i in range(min(lcnt, rcnt)):
            lb, ll = struct.unpack('<QQ', bytes(uc.mem_read(liov + 16 * i, 16)))
            rb, rl = struct.unpack('<QQ', bytes(uc.mem_read(riov + 16 * i, 16)))
            n = min(ll, rl)
            flip = getattr(self, '_r3_flip', None)
            try:
                data = bytes(uc.mem_read(rb, n))
            except Exception:
                data = b'\0' * n
            if flip and rb <= flip[0] < rb + n:
                data = bytearray(data); data[flip[0] - rb] ^= flip[1]; data = bytes(data)
            uc.mem_write(lb, data)
            total += n
        self.st['syscalls'].append(dict(nr=270, note='process_vm_readv self-read [r3]', ret=hex(total),
                                         transition=len(self.st['transitions'])))
        self.w(0, total)
        return
    _orig_intr(self, uc, intno, u)
Model2._on_intr = _intr


def smaps_swap():
    rows = mp2._maps().decode().splitlines()
    out = []
    for line in rows:
        out.append(line)
        out += ['Size:                  4 kB', 'Rss:                   4 kB', 'Anonymous:             0 kB',
                'Shared_Clean:          0 kB', 'Private_Dirty:         0 kB', 'Swap:                  0 kB',
                'VmFlags: rd ex mr mw me']
    return ('\n'.join(out) + '\n').encode()


def run_integrity(flip=None, extra_files=None, max_tr=1500000):
    m = Model2.load(R.SNAP, block_ring=0); m.setup2()
    m.cfg['files']['/proc/self/smaps'] = smaps_swap()
    m.cfg['files']['/proc/self/mem'] = b''  # present so openat succeeds; pread handled below
    if extra_files: m.cfg['files'].update(extra_files)
    if flip: m._r3_flip = flip
    b, e = struct.unpack('<QQ', bytes(m.uc.mem_read(0xC29F0, 16))); fn = this = None; p = b
    while p < e:
        obj = u64(bytes(m.uc.mem_read(p, 8)))
        if obj and struct.unpack('<I', bytes(m.uc.mem_read(obj + 0xC, 4)))[0] == 0x4A:
            fn, this = 0x3FB00, obj
        p += 16
    r0 = len(m.st['reports'])
    r = m.call(fn, (this,), phase='integrity', max_transitions=len(m.st['transitions']) + max_tr)
    reps = m.st['reports'][r0:]
    sysc = [(x['nr'], x.get('path'), x.get('note'), x.get('ret')) for x in m.st['syscalls'] if x.get('nr') in (56, 67, 270, 62, 78) or x.get('note')]
    return dict(stop=r, rec=reps[-1] if reps else None, nsys=len(sysc), sys_tail=sysc[-12:])


if __name__ == '__main__':
    print('--- integrity, clean (file==live) ---')
    o = run_integrity()
    print(' stop', o['stop'])
    print(' record:', (o['rec'] or {}).get('type'), (o['rec'] or {}).get('len'))
    if o['rec']: print(' pre_ctor:', o['rec']['input_hex'][:160])
    print(' sys_tail:', o['sys_tail'])
    print('--- integrity, 1 live byte flipped at 0x80000 ---')
    o2 = run_integrity(flip=(0x80000, 0xFF))
    print(' stop', o2['stop'])
    print(' record:', (o2['rec'] or {}).get('type'), (o2['rec'] or {}).get('len'))
    if o['rec'] and o2['rec']:
        from reporters3_fields import diff_offsets
        print(' clean vs flipped len:', o['rec']['len'], o2['rec']['len'])
