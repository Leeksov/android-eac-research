"""serversim stream, step 3: try to bring up the v5/v6 protocol connection (hydra+0x10) from the
client side after the synthetic transport handshake, so that server protocol messages are processed
instead of hitting NoConnectionReset.  Explores the hydra worker / prepare / GetOutgoingMessage path
under several forced traffic-state nudges and reports whether hydra+0x10 becomes non-null and what the
client emits.  All inputs ARTIFICIAL."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from serversim_probe import Probe, SC
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}
NOW = 12345 * 10**9 + 123456789


def scenario(name, nudge, polls=12, feed_after=None):
    p = Probe()
    m = p.m
    out = dict(name=name, proto_before=p.hydra_proto())
    # establish transport: one server data packet (type 0), then ack
    p.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); p.drain(); p.poll()
    out['established_98'] = rd(m, Q + 0x98, 1)[0]
    nudge(m)
    out['hydra_13cc_after_nudge'] = struct.unpack('<I', rd(m, HYDRA + 0x13CC, 4))[0]
    emitted = []
    seq = 1
    for i in range(polls):
        # refresh "recent inbound" timer so the 120s flush window can open
        m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))
        n0 = len(p.s.cb_calls)
        p.poll()
        for c in p.s.cb_calls[n0:]:
            r = c.get('record')
            if r:
                emitted.append((r['size'], r['data_hex']))
        p.drain()
        if feed_after:
            p.receive(pkt(0x3, SC, seq, msg(feed_after))); seq += 1; p.drain()
    out['proto_after'] = p.hydra_proto()
    out['protector_ctx'] = p.protector_state()['ctx_nonzero']
    out['key_events'] = [e['fn'] for e in p.key_events]
    out['proto_writes'] = p.proto_writes[:8]
    out['emitted_sizes'] = [s for s, _ in emitted]
    out['emitted_nonctrl'] = [(s, h) for s, h in emitted if s != 24][:8]
    del p
    return out


def nud_none(m): pass
def nud_13cc1(m): m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 1))
def nud_13cc2(m): m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
def nud_timers(m):
    m.uc.mem_write(HYDRA + 0x13E8, p64(NOW - 121 * 10**9))
    m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))


if __name__ == '__main__':
    res = {}
    for nm, fn in [('baseline', nud_none), ('burst_13cc1', nud_13cc1), ('steady_13cc2', nud_13cc2), ('timers', nud_timers)]:
        r = scenario(nm, fn)
        res[nm] = r
        print(nm, 'proto', r['proto_before'], '->', r['proto_after'], 'emit', r['emitted_sizes'], 'key', r['key_events'][-3:], flush=True)
    (ROOT / 'reports/libeac-serversim-connect.json').write_text(json.dumps(
        dict(sample_sha256=SHA, evidence='synthetic: forced hydra traffic-state nudges after synthetic handshake; not real-server', scenarios=res), indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-connect.json')
