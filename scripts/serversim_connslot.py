"""serversim stream, step 6: find the pointer slot whose NULL-ness makes type 12/15/20 hit
NoConnectionReset.  Trace all memory reads during the type-12 drain (after sub_4E7E4 entry), focusing
on 8-byte reads that return 0 shortly before the analytics/reset call, and report their addresses as
offsets from hydra / the v6 object / the transport queue.  Then force the most likely slot to a
non-null object and re-feed type 12 to see whether it proceeds (and whether the key path opens).
All inputs ARTIFICIAL; forcing is a documented synthetic shortcut."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from serversim_probe import Probe, SC
from reporters2_inbound import *
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_BLOCK
from funcs import load as load_funcs

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}
NOW = 12345 * 10**9 + 123456789
VT6_OBJ = HYDRA + 0x9D8


def label(addr):
    if HYDRA <= addr < HYDRA + 0x1E00:
        return 'hydra+0x%x' % (addr - HYDRA)
    if Q <= addr < Q + 0x400:
        return 'queue+0x%x' % (addr - Q)
    if VT6_OBJ <= addr < VT6_OBJ + 0x400:
        return 'v6+0x%x' % (addr - VT6_OBJ)
    return None


def mkprobe():
    p = Probe()
    m = p.m
    p.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); p.drain(); p.poll()
    m.uc.mem_write(HYDRA + 0x10, p64(VT6_OBJ))
    m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
    m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))
    return p, m


def trace_reads(mtype=12):
    p, m = mkprobe()
    reads = []
    t0 = [None]
    hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions'])))
    analytics_tr = [None]
    hook_pc(m, 0x4D2AC, lambda m: analytics_tr.__setitem__(0, len(m.st['transitions'])))

    def onr(uc, ac, ad, sz, val, u):
        if t0[0] is None:
            return
        lb = label(ad)
        if lb and sz >= 4:
            reads.append((len(m.st['transitions']), lb, sz, uc.reg_read(arm.UC_ARM64_REG_PC),
                          u64(rd(m, ad, 8)) if sz == 8 else struct.unpack('<I', rd(m, ad, 4))[0]))
    h = m.uc.hook_add(UC_HOOK_MEM_READ, onr)
    body = struct.pack('<II', 0, mtype) + bytes(292)
    p.receive(pkt(0x3, SC, 1, msg(body))); p.drain()
    m.uc.hook_del(h)
    # reads of hydra/queue/v6 slots, with the analytics transition for reference
    pointer_zero = [(tr, lb, hex(pc), hex(v)) for (tr, lb, sz, pc, v) in reads if sz == 8 and v == 0]
    del p
    return dict(analytics_tr=analytics_tr[0], total_reads=len(reads),
                read_offsets=sorted(set(lb for _, lb, _, _, _ in reads)),
                pointer_zero_reads=pointer_zero[:40],
                last_reads_before_analytics=[(tr, lb, sz, hex(pc), hex(v)) for (tr, lb, sz, pc, v) in reads
                                             if analytics_tr[0] and tr <= analytics_tr[0]][-25:])


def force_slot_and_feed(offset, obj_target):
    """Force hydra+offset (8 bytes) to obj_target, then feed type 12, report whether it still resets."""
    p, m = mkprobe()
    m.uc.mem_write(HYDRA + offset, p64(obj_target))
    nev = len(p.ev); ne = len(p.key_events)
    cov = collections.Counter(); t0 = [None]
    hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions'])))
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: cov.update([a]) if (t0[0] is not None and a in FS) else None)
    body = struct.pack('<II', 0, 12) + bytes(292)
    p.receive(pkt(0x3, SC, 1, msg(body))); p.drain()
    r = dict(forced='hydra+0x%x=%#x' % (offset, obj_target),
             analytics=[e.get('str') for e in p.ev[nev:] if e['kind'].startswith('analytics') and e.get('str')],
             key=[e['fn'] for e in p.key_events[ne:]], ctx=p.protector_state()['ctx_nonzero'],
             nfuncs=len(cov))
    del p
    return r


if __name__ == '__main__':
    res = dict(sample_sha256=SHA, evidence='synthetic; forced hydra+0x10=v6; not real-server')
    res['type12_reads'] = trace_reads(12)
    print('analytics_tr', res['type12_reads']['analytics_tr'], 'offsets read:', res['type12_reads']['read_offsets'])
    print('pointer-zero reads:');
    for x in res['type12_reads']['pointer_zero_reads']: print('  ', x)
    print('last reads before analytics:')
    for x in res['type12_reads']['last_reads_before_analytics']: print('  ', x)
    (ROOT / 'reports/libeac-serversim-connslot.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-connslot.json')
