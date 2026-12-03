"""Items 1/2/3: after synthetic BeginSession, run reporter callbacks on the real heap objects, then the
raw poll (table +0x8) and observe flush, hydra protocol serialization and the mode-1/2 callback payload.
Synthetic. Usage: python3 reporters2_poll_probe.py <mode> <reporters comma list|none> <polls>"""
import json, sys, struct
from reporters2_session import *
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

REP = {'root': (0x3AD80, 0x7502E18), 'memory': (0x3BDA8, 0x7502E48), 'sandbox': (0x3D334, 0x7502E78),
       'hardware': (0x37E5C, 0x7502DE8), 'integrity': (0x3FB00, 0x7502EA8)}
PROPS = {'ro.dalvik.vm.native.bridge': 'libzygisk.so'}
MAPS = (b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'
        b'7000000000-7000001000 r-xp 00000000 fd:01 99 /system/lib64/libc.so\n')
HYDRA = 0x7500098

def qlen(m):
    b, e = struct.unpack('<QQ', rd(m, 0xC2A30, 16)); return (e - b) // 64 if b else 0

def records(m):
    b, e = struct.unpack('<QQ', rd(m, 0xC2A30, 16)); out = []
    for p in range(b, e, 64):
        t = rd(m, p, 64); pb, pe = u64(t, 8), u64(t, 16)
        out.append(dict(type=hex(struct.unpack_from('<I', t, 0)[0]), sub=struct.unpack_from('<H', t, 4)[0], len=pe - pb,
                        payload=rd(m, pb, pe - pb).hex(), trailer=t[0x20:0x40].hex()))
    return out

def main(mode=1, reps=('root',), polls=3, snap=None, extra_hooks=None, max_tr=400000):
    s = Session(snap or ROOT / ('scripts/reporters2_snapshot_after_begin_session_mode%d.pkl' % mode),
                jni_unknown='default', property_values=PROPS, files={'/proc/self/maps': MAPS})
    m = s.m
    s.table = [u64(rd(m, 0x7C01000, 240), i) for i in range(0, 240, 8)]
    ev = []
    def mark(n):
        return lambda m: ev.append(dict(kind='call', name=n, x=[hex(v) for v in regs(m, 4)], lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m)))
    for a, n in {0x4C928: 'GetOutgoingMessage', 0x4CCF8: 'flush_4ccf8', 0x4DFF8: 'prepare_4dff8', 0x4CCE0: 'oneshot_4cce0',
                 0x5BEC8: 'outq_pop', 0x5BB90: 'outq_ctor', 0x4FC74: 'report_vec_copy', 0x519A4: 'report_push', 0x50FD4: 'Report_ctor',
                 0x6B988: 'Enqueue', 0x4E2CC: 'mode2_vec_4e2cc', 0x4313C: 'integrity_cmp', 0x44130: 'integrity_append'}.items():
        hook_pc(m, a, mark(n))
    if extra_hooks: extra_hooks(s, ev)
    DEF = 0x7500090 + 0x1D68
    m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, lambda uc, ac, ad, sz, v, u: ev.append(dict(kind='deferred_vec', rw='w' if ac == 17 else 'r', pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m))), begin=DEF, end=DEF + 0x18)
    res = dict(mode=mode, reporters={}, polls=[])
    for name in reps:
        fn, this = REP[name]
        t0 = len(m.st['transitions'])
        r = m.call(fn, (this,), phase='reporter_' + name, max_transitions=t0 + max_tr)
        res['reporters'][name] = dict(stop=r, transitions=len(m.st['transitions']) - t0, queue_len=qlen(m))
        print(name, r, 'q', qlen(m), flush=True)
    res['queue_records_before_poll'] = records(m)
    for i in range(polls):
        n0 = len(s.cb_calls); t0 = len(m.st['transitions'])
        r = s.call_slot(0x8, (), max_transitions=max_tr)
        res['polls'].append(dict(stop=r, transitions=len(m.st['transitions']) - t0, callbacks=s.cb_calls[n0:], queue_len=qlen(m),
                                 hydra_state=struct.unpack('<II', rd(m, HYDRA + 8, 8)), hydra_13cc=struct.unpack('<I', rd(m, HYDRA + 0x13CC, 4))[0]))
        print('poll', i, r, 'cb', len(s.cb_calls) - n0, 'q', qlen(m), flush=True)
    res['events'] = ev
    res['libc_tail'] = [dict(name=c['name'], caller=c.get('caller'), args=c.get('args', [])[:4], ret=c.get('ret'), out=c.get('out')) for c in m.st['libc'][-80:]]
    res['invalid'] = m.st['invalid'][-10:]
    return s, res

if __name__ == '__main__':
    mode = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    reps = [] if len(sys.argv) < 3 or sys.argv[2] == 'none' else sys.argv[2].split(',')
    polls = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    s, res = main(mode, reps, polls)
    for e in res['events'][:200]: print(' ', e)
    for p in res['polls']:
        for c in p['callbacks']: print('CB', json.dumps(c)[:600])
    out = ROOT / ('reports/libeac-reporters2-poll-mode%d-%s.json' % (mode, '-'.join(reps) or 'none'))
    out.write_text(json.dumps(dict(sample_sha256=SHA, evidence='synthetic', result=res), indent=1, default=str) + '\n')
