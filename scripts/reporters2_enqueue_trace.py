"""Item 1: who builds and enqueues reporter tasks during the synthetic JNI_OnLoad tail.
Restores work/model_snapshot_after_checksums.pkl (synthetic) and replays to return with
observation-only hooks on the task builders, the vector, cBackgroundWorker::Enqueue and the
node constructor. Output: outputs/libeac-reporters2-enqueue-trace.json"""
import json, struct
from reporters2_common import *

m = Model.load(SNAP_CHK)
ev = []
def rec(kind, **kw):
    d = dict(kind=kind, lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m)); d.update(kw); ev.append(d)

SCHED = {0x37898: 'HardwareId.slot2', 0x38870: 'Root.slot2', 0x3B0E8: 'Memory.slot2', 0x3C124: 'Sandbox.slot2', 0x3D554: 'Integrity.slot2'}
for a, n in SCHED.items():
    hook_pc(m, a, lambda m, n=n: rec('scheduler', name=n, this=hex(m.r(0)), vec=hex(m.r(1)),
                                    vec_hdr=[hex(x) for x in struct.unpack('<3Q', rd(m, m.r(1), 24))]))
def on_enq(m):
    x = regs(m, 5)
    task = x[1]
    rec('enqueue_6B988', worker=hex(x[0]), task=hex(task), flag=x[2], delay_ms=x[3], period_ms=x[4],
        task_fn=hex(u64(rd(m, task + 8, 8))), task_this=hex(u64(rd(m, task + 0x40, 8))),
        task_tail_hex=rd(m, task + 0x40, 0x50).hex())
hook_pc(m, 0x6B988, on_enq)
for a, n in {0x6B978: 'Enqueue_wrap(1,0,0)', 0x6BC14: 'Enqueue_wrap(1,a3,0)', 0x6BC24: 'Enqueue_wrap(0,a3,a4)'}.items():
    hook_pc(m, a, lambda m, n=n: rec('enqueue_wrapper', name=n, x=[hex(v) for v in regs(m, 5)]))
for a, n in {0x38194: 'task_copy', 0x52488: 'vec_reserve', 0x529F8: 'vec_grow', 0x36D60: 'listener_vector',
             0x52810: 'broadcast_slot3', 0x6BD60: 'node_ctor', 0x6C768: 'multiset_insert', 0x37E74: 'hw_emplace', 0x3AD98: 'root_emplace'}.items():
    hook_pc(m, a, lambda m, n=n: rec('call', name=n, x=[hex(v) for v in regs(m, 8)]))

r = m.resume(max_transitions=2_000_000)
print(r)
# after return: dump the task vector(s) seen
vecs = sorted({e['vec'] for e in ev if e['kind'] == 'scheduler'})
dumps = {}
for v in vecs:
    b, e, cap = struct.unpack('<3Q', rd(m, int(v, 16), 24))
    rows = []
    for p in range(b, e, 0x90):
        t = rd(m, p, 0x90)
        rows.append(dict(addr=hex(p), fn=hex(u64(t, 8)), this=hex(u64(t, 0x40)), flag=t[0x48], u4c=struct.unpack_from('<I', t, 0x4c)[0],
                         u50=struct.unpack_from('<I', t, 0x50)[0], q58=hex(u64(t, 0x58)), u60=struct.unpack_from('<I', t, 0x60)[0],
                         q68=hex(u64(t, 0x68)), u70=struct.unpack_from('<I', t, 0x70)[0],
                         param80=struct.unpack_from('<I', t, 0x80)[0], param84=struct.unpack_from('<I', t, 0x84)[0], param88=struct.unpack_from('<I', t, 0x88)[0]))
    dumps[v] = dict(begin=hex(b), end=hex(e), cap=hex(cap), elements=rows)
for e in ev: print(e['kind'], e.get('name', ''), e['lr'], e['at'], {k: e[k] for k in e if k in ('flag', 'delay_ms', 'period_ms', 'task_fn', 'task_this', 'this', 'vec', 'x')})
print(json.dumps(dumps, indent=1))
(ROOT / 'reports/libeac-reporters2-enqueue-trace.json').write_text(json.dumps(dict(
    sample_sha256=SHA, evidence='synthetic: model_probe replay restored from checksum snapshot, observation hooks only',
    stop=r, events=ev, task_vectors_at_return=dumps), indent=1) + '\n')
