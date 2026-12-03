"""Item 2: byte-level write history of report payloads (synthetic).
After synthetic BeginSession (mode 1), run one reporter callback on the real heap object and record
every write into heap/stack. At the Report ctor 0x50FD4(this, type, sub, data, len) the history of the
data buffer is reconstructed, and every buffer that is later read by the transform 0x51240 (protected
0xCEC1C) is logged. Also logs PRNG 0x6E340 outputs and the 32-byte trailer source.
Usage: python3 reporters2_payload_trace.py <reporter> [variant]"""
import json, sys, struct, collections
sys.argv += [] 
from reporters2_poll_probe import REP, PROPS, MAPS, records, qlen
from reporters2_session import *
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ

VARIANTS = {
  'root_zygisk': dict(props={'ro.dalvik.vm.native.bridge': 'libzygisk.so'}, files={}),
  'root_zygisk2': dict(props={'ro.dalvik.vm.native.bridge': 'libzygisk.sp'}, files={}),
  'memory_one': dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'}),
  'memory_one_b': dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sampleX.so\n'}),
  'memory_one_c': dict(props={}, files={'/proc/self/maps': b'5f0000000-5f0002000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'}),
  'hardware': dict(props={}, files={}),
}

def trace(reporter, variant, mode=1, snap=None, keep=False):
    v = VARIANTS[variant]
    m = Model.load(snap or ROOT / ('scripts/reporters2_snapshot_after_begin_session_mode%d.pkl' % mode), jni_unknown='default',
                   property_values=v['props'], files=v['files'])
    writes = []   # (seq, addr, size, value, pc)
    reads = []
    st = {'phase': 'collect', 'ctor': [], 'prng': [], 'libc_start': len(m.st['libc'])}
    def on_w(uc, ac, ad, sz, val, u):
        if 0x7100000 <= ad < 0x7900000:
            writes.append((len(writes), ad, sz, val & ((1 << (8 * sz)) - 1), uc.reg_read(arm.UC_ARM64_REG_PC), st['phase']))
    def on_r(uc, ac, ad, sz, val, u):
        if st['phase'] == 'transform' and 0x7100000 <= ad < 0x7900000:
            reads.append((ad, sz, uc.reg_read(arm.UC_ARM64_REG_PC)))
        if st['phase'] == 'transform' and 0x7500098 <= ad < 0x7500098 + 0x1D80:
            st.setdefault('hydra_reads', collections.Counter())[hex(ad - 0x7500098)] += 1
    m.uc.hook_add(UC_HOOK_MEM_WRITE, on_w)
    m.uc.hook_add(UC_HOOK_MEM_READ, on_r)
    def at_ctor(m):
        x = regs(m, 5)
        st['ctor'].append(dict(this=x[0], type=x[1], sub=x[2], data=x[3], len=x[4], seq=len(writes), data_bytes=rd(m, x[3], x[4]).hex(), lr=m.uc.reg_read(arm.UC_ARM64_REG_X30)))
    hook_pc(m, 0x50FD4, at_ctor)
    def at_tr(m):
        st['phase'] = 'transform'; st['tr_args'] = [hex(v) for v in regs(m, 6)]; st['tr_seq'] = len(writes)
    def at_tr_ret(m):
        if st['phase'] == 'transform':
            st['phase'] = 'after'; st['tr_end_seq'] = len(writes)
    hook_pc(m, 0x51240, at_tr)
    # return of 0x51240 inside the ctor: find the BL in 0x50FD4 and hook the next instruction
    for a in range(0x50FD4, 0x51100, 4):
        if u64(rd(m, a, 4) + b'\0' * 4) >> 26 == 0x25 and ((a + ((int.from_bytes(rd(m, a, 4), 'little') & 0x3FFFFFF) << 2)) & 0xFFFFFFF) == 0x51240:
            hook_pc(m, a + 4, at_tr_ret); st['tr_call_site'] = hex(a)
    def at_prng(m):
        st['prng'].append(dict(lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), x=[hex(v) for v in regs(m, 3)], seq=len(writes)))
    hook_pc(m, 0x6E340, at_prng)
    fn, this = REP[reporter]
    t0 = len(m.st['transitions'])
    r = m.call(fn, (this,), phase='reporter', max_transitions=t0 + 400000)
    recs = records(m)
    out = dict(reporter=reporter, variant=variant, stop=r, transitions=len(m.st['transitions']) - t0, records=recs[-1:] if recs else [],
               ctor=[], prng=st['prng'], transform_args=st.get('tr_args'), tr_call_site=st.get('tr_call_site'),
               hydra_reads_in_transform=dict(st.get('hydra_reads', {})),
               libc=[dict(name=c['name'], caller=c.get('caller'), args=c.get('args', [])[:4], ret=c.get('ret')) for c in m.st['libc'][st['libc_start']:]])
    for c in st['ctor']:
        d, n = c['data'], c['len']
        hist = collections.defaultdict(list)
        for seq, ad, sz, val, pc, ph in writes:
            if ad + sz > d and ad < d + n:
                for k in range(sz):
                    if d <= ad + k < d + n:
                        hist[ad + k - d].append(((val >> (8 * k)) & 0xFF, hex(pc), ph, seq))
        first = bytes(hist[i][0][0] if hist[i] else 0 for i in range(n))
        npass = [len(hist[i]) for i in range(n)]
        pcs = collections.Counter(h[1] for i in range(n) for h in hist[i])
        # where did the buffer come from: earliest write seq into it
        c2 = dict(type=hex(c['type']), sub=c['sub'], len=n, data_addr=hex(d), lr=hex(c['lr']), data_at_ctor=c['data_bytes'],
                  first_written=first.hex(), writes_per_byte=npass, writer_pcs=pcs.most_common(20))
        # transform: queued payload after
        c2['transform_reads_by_pc'] = collections.Counter(hex(p) for a, s, p in reads).most_common(30)
        c2['transform_read_ranges'] = sorted({hex(a & ~0xF) for a, s, p in reads})[:200]
        out['ctor'].append(c2)
    if keep:
        out['_writes'] = writes; out['_m'] = m
    return out

if __name__ == '__main__':
    rep, var = sys.argv[1], sys.argv[2]
    o = trace(rep, var)
    for c in o['ctor']:
        print(c['type'], c['sub'], c['len'], c['lr']); print(' at ctor ', c['data_at_ctor']); print(' first   ', c['first_written'])
        print(' writes/byte', c['writes_per_byte']); print(' pcs', c['writer_pcs'][:10]); print(' tr reads', c['transform_reads_by_pc'][:10])
    print('prng', o['prng']); print('records', o['records']); print('hydra reads', o['hydra_reads_in_transform'])
    (ROOT / ('reports/libeac-reporters2-payload-trace-%s.json' % var)).write_text(json.dumps(dict(sample_sha256=SHA, evidence='synthetic', **o), indent=1, default=str) + '\n')
