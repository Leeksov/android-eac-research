"""Items 1/4: run GetInterface + BeginSession (modes 1, 2) on the post-JNI_OnLoad snapshot and record
writers of the callback globals 0xC2A80..0xC2AC0, mode 0xC2AB0, and use of the deferred task vector
(cEAC+0x1D68) / cBackgroundWorker::Enqueue. Synthetic. Output outputs/libeac-reporters2-begin-session.json"""
import json, sys, struct
from reporters2_session import *

def run(mode):
    s = Session(jni_unknown='default')
    m = s.m
    ev = []
    def on_w(uc, access, addr, size, value, u):
        if 0xC2A78 <= addr < 0xC2AC8:
            ev.append(dict(kind='global_write', addr=hex(addr), size=size, value=hex(value & ((1 << 64) - 1)), pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m)))
    m.uc.hook_add(UC_HOOK_MEM_WRITE, on_w, begin=0xC2A78, end=0xC2AC8)
    DEF = 0x7500090 + 0x1D68
    def on_r(uc, access, addr, size, value, u):
        ev.append(dict(kind='deferred_vec_access', rw='w' if access == 17 else 'r', addr=hex(addr), pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m)))
    m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_r, begin=DEF, end=DEF + 0x20)
    def on_enq(m):
        x = regs(m, 5)
        ev.append(dict(kind='enqueue', worker=hex(x[0]), task_fn=hex(u64(rd(m, x[1] + 8, 8))), task_this=hex(u64(rd(m, x[1] + 0x40, 8))),
                       flag=x[2], delay_ms=x[3], period_ms=x[4], lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m)))
    hook_pc(m, 0x6B988, on_enq)
    for a, n in {0x52028: 'task_dispatcher_52028', 0x36D60: 'listener_vector', 0x52810: 'broadcast_slot3', 0x4BE28: 'hydra_ctor'}.items():
        hook_pc(m, a, lambda m, n=n: ev.append(dict(kind='call', name=n, x=[hex(v) for v in regs(m, 4)], lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m))))
    t0 = len(m.st['transitions'])
    r1 = s.get_interface()
    t1 = len(m.st['transitions'])
    r2 = s.begin_session(mode)
    t2 = len(m.st['transitions'])
    g = {hex(a): hex(u64(rd(m, a, 8))) for a in range(0xC2A78, 0xC2AC8, 8)}
    libc_tail = [dict(name=c['name'], caller=c.get('caller'), args=c.get('args', [])[:4], ret=c.get('ret')) for c in m.st['libc'][-60:]]
    return s, dict(mode=mode, get_interface=r1, table=[hex(x) for x in s.table], begin_session=r2, transitions=[t1 - t0, t2 - t1],
                   events=ev, callbacks=s.cb_calls, globals_after=g, jni=m.st['jni'][-20:], syscalls=m.st['syscalls'][-20:], libc_tail=libc_tail,
                   invalid=m.st['invalid'][-10:], threads=m.st['threads'])

if __name__ == '__main__':
    out = {}
    for mode in (1, 2):
        s, row = run(mode)
        out['mode_%d' % mode] = row
        print('mode', mode, row['get_interface'], row['begin_session'], row['transitions'])
        for e in row['events']: print('  ', e)
        print('  globals', row['globals_after'])
        print('  cb', row['callbacks'][:5])
        if mode == 1:
            s.m.save(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl')
        else:
            s.m.save(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode2.pkl')
    (ROOT / 'reports/libeac-reporters2-begin-session.json').write_text(json.dumps(dict(sample_sha256=SHA,
        evidence='synthetic: post-JNI_OnLoad model snapshot, GetInterface + table+0x10 with EOS-derived option layouts, artificial values',
        runs=out), indent=1, default=str) + '\n')
