"""Item 3 (FORCED-STATE synthetic): after the synthetic transport handshake, fill the report queue with
real reporter runs, then set hydra fields that normally come from server-driven protected code:
  +0x13CC = 2 (traffic state 'steady'), +0x10 = &v5 (hydra+0x18) or &v6 (hydra+0x9D8) protocol object,
  +0x13F0 = now (recent inbound), +0x13E8 = now-121 s,
and call the readable flush 0x4CCF8 directly and through poll (GetOutgoingMessage). Records which
protocol vtable methods run, what is pushed to the outbound queue (hydra+0x14A0) and the 24-byte-header
transport packets handed to the mode-1 callback. Forced fields make this weaker than plain synthetic."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from reporters2_inbound import *
from reporters2_poll_probe import REP
from reporters2_rc4plus import crypt
from unicorn.unicorn_const import UC_HOOK_BLOCK
from funcs import load as load_funcs
FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xb4a00}
VT5, VT6 = 0xB9A98, 0xB9B68

def run(proto='v5', reps=('hardware', 'root', 'memory'), via='poll'):
    ib = Inbound(ROOT / 'scripts/reporters2_snapshot_after_handshake_mode1.pkl',
                 property_values={'ro.dalvik.vm.native.bridge': 'libzygisk.so'},
                 files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'})
    m = ib.m
    # one artificial server data packet (flags first|last, msg type 0) marks the transport established (queue+0x98)
    ib.receive(pkt(0x3, 0x1122334455667788, 0, msg(bytes(32)))); ib.drain(); ib.poll()
    est = rd(m, Q + 0x98, 1)[0]
    for r in reps:
        fn, this = REP[r]; m.call(fn, (this,), max_transitions=len(m.st['transitions']) + 400000)
    recs = records(m)
    pobj = HYDRA + (0x18 if proto == 'v5' else 0x9D8)
    now = 12345 * 10**9 + 123456789
    m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
    m.uc.mem_write(HYDRA + 0x10, p64(pobj))
    m.uc.mem_write(HYDRA + 0x13F0, p64(now))
    m.uc.mem_write(HYDRA + 0x13E8, p64(now - 121 * 10**9))
    vt = {}
    for base, nm in ((VT5, 'v5'), (VT6, 'v6')):
        for i in range(40):
            a = u64(rd(m, base + 8 * i, 8))
            if 0x35550 <= a < 0xb4a00: vt.setdefault(a, []).append('%s.slot%d(+0x%x)' % (nm, i, 8 * i))
    calls = []
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: calls.append((hex(a), vt.get(a), len(m.st['transitions']), hex(uc.reg_read(arm.UC_ARM64_REG_X30)))) if a in FS else None)
    pushes = []
    hook_pc(m, 0x5BB90, lambda m: None)
    t0 = len(m.st['transitions']); n0 = len(ib.ev)
    if via == 'flush':
        r = m.call(0x4CCF8, (HYDRA,), max_transitions=t0 + 400000)
        polls = []
        for i in range(4):
            ib.drain(); rr, cbs = ib.poll(); polls.append(cbs)
    else:
        polls = []
        r = None
        for i in range(6):
            rr, cbs = ib.poll(); polls.append(cbs); ib.drain()
            r = rr
    pk = [c['record'] for p in polls for c in p if 'record' in c]
    return dict(proto=proto, via=via, transport_established_flag=est, stop=r, records_before=recs, queue_after=qlen(m),
                protocol_methods=[c for c in calls if c[1]][:60], readable_calls=collections.Counter(c[0] for c in calls).most_common(40),
                packets=pk, events=[e for e in ib.ev[n0:] if e['kind'] not in ('Enqueue',)][:40], hydra_writes=ib.log_w[-20:]), m

if __name__ == '__main__':
    out = {}
    for proto in ('v5', 'v6'):
        for via in ('flush', 'poll'):
            o, m = run(proto, via=via)
            out['%s_%s' % (proto, via)] = o
            print(proto, via, o['stop'], 'q', len(o['records_before']), '->', o['queue_after'], 'packets', [(p['size'], p['data_hex'][:64]) for p in o['packets']][:8])
            print('   proto methods', [(c[0], c[1]) for c in o['protocol_methods']][:12])
            print('   events', [e['kind'] for e in o['events']][:20])
    (ROOT / 'reports/libeac-reporters2-flush-forced.json').write_text(json.dumps(dict(sample_sha256=SHA, evidence='synthetic + forced hydra fields (see docstring)', runs=out), indent=1, default=str) + '\n')
