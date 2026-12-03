"""serversim stream, step 2: per-message readable-function coverage tracer.

For a forged server DATA message of a given {type, body}, drain the inbound worker and record which
readable function starts are entered after sub_4E7E4, whether the key-exchange / crypto / key-install
primitives are reached, and how many protected VM transitions run.  Used to locate the message that
drives the DH key exchange and the 0x4BBB4 session-key install.  All inputs are ARTIFICIAL.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_CODE

SC = 0x1122334455667788
FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}

# readable primitives of interest (names are hypotheses from earlier notes / strings)
NAMED = {0x4BBB4: 'key_setter_4bbb4', 0x62AA0: 'key_ctx_ctor_62aa0', 0x51C88: 'key_expand_51c88',
         0x53310: 'aesgcm_a_53310', 0x53638: 'aesgcm_b_53638', 0x62914: 'protector_ctor_62914',
         0x4C120: 'transport_reset_4c120', 0x4C294: 'key_clear_4c294', 0x96500: 'once_96500',
         0x4D2AC: 'analytics_4d2ac', 0x5C2CC: 'tx_5c2cc', 0x5C4B8: 'tx_5c4b8'}


def trace_one(mtype, body_tail=b'', word0=0, body_len=None, seq=0, flags=0x3, established=False,
              snap=ROOT / 'scripts/reporters2_snapshot_after_handshake_mode1.pkl'):
    ib = Inbound(snap)
    m = ib.m
    if established:
        # mark transport established (queue+0x98) with a type-0 data packet first (seq 0); real msg uses seq+1
        ib.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); ib.drain()
        seq = max(seq, 1)
    body = struct.pack('<II', word0, mtype) + body_tail
    if body_len and len(body) < body_len:
        body += bytes(body_len - len(body))
    cov = collections.Counter()
    first = {}
    t0 = [None]
    hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions'])))

    def on_block(uc, a, sz, u):
        if t0[0] is not None and a in FS:
            cov[a] += 1
            if a not in first:
                first[a] = len(m.st['transitions'])
    h = m.uc.hook_add(UC_HOOK_BLOCK, on_block)
    key0 = len(ib.key_events) if hasattr(ib, 'key_events') else 0
    nev = len(ib.ev)
    ib.receive(pkt(flags, SC, seq, msg(body)))
    ib.drain()
    m.uc.hook_del(h)
    tr = len(m.st['transitions']) - (t0[0] or len(m.st['transitions']))
    named_hit = {NAMED[a]: cov[a] for a in NAMED if cov[a]}
    analytics = [e.get('str') for e in ib.ev[nev:] if e['kind'].startswith('analytics') and e.get('str')]
    return dict(mtype=mtype, word0=word0, body_len=len(body), transitions=tr,
                named_hits=named_hit, n_funcs=len(cov),
                proto_after=hex(u64(rd(m, HYDRA + 0x10, 8))),
                protector_ctx=ib.protector_state()['ctx_nonzero'] if hasattr(ib, 'protector_state') else None,
                analytics=analytics,
                top_funcs=[hex(a) for a, _ in cov.most_common(30)])


# Probe subclass adds protector_state/key_events; reuse from serversim_probe
from serversim_probe import Probe


def trace_one_p(mtype, body_tail=b'', word0=0, body_len=None, seq=0, flags=0x3, established=True):
    """Same as trace_one but on the instrumented Probe (key_events + protector_state)."""
    p = Probe()
    m = p.m
    if established:
        p.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); p.drain()
    body = struct.pack('<II', word0, mtype) + body_tail
    if body_len and len(body) < body_len:
        body += bytes(body_len - len(body))
    cov = collections.Counter(); first = {}
    t0 = [None]
    hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions'])))
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, sz, u: (cov.update([a]), first.setdefault(a, len(m.st['transitions']))) if (t0[0] is not None and a in FS) else None)
    ne = len(p.key_events); nev = len(p.ev)
    p.receive(pkt(flags, SC, seq, msg(body))); p.drain()
    return p, dict(mtype=mtype, word0=word0, body_len=len(body),
                   transitions=len(m.st['transitions']) - (t0[0] or len(m.st['transitions'])),
                   named_hits={NAMED[a]: cov[a] for a in NAMED if cov[a]},
                   key_events=[e['fn'] for e in p.key_events[ne:]],
                   proto_after=p.hydra_proto(), protector_ctx=p.protector_state()['ctx_nonzero'],
                   analytics=[e.get('str') for e in p.ev[nev:] if e['kind'].startswith('analytics') and e.get('str')],
                   top_funcs=[hex(a) for a, _ in cov.most_common(30)])


if __name__ == '__main__':
    # Scan each type with a 300-byte body (room for a 256-byte DH public value), established transport.
    res = {}
    for t in list(range(0, 26)):
        r = trace_one(t, body_len=300)
        res[t] = r
        print('type %2d tr=%4d funcs=%3d named=%s an=%s proto=%s' % (
            t, r['transitions'], r['n_funcs'], r['named_hits'], r['analytics'], r['proto_after']), flush=True)
    out = dict(sample_sha256=SHA, evidence='synthetic: forged 300-byte server DATA messages; not real-server',
               scan=res)
    (ROOT / 'reports/libeac-serversim-trace.json').write_text(json.dumps(out, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-trace.json')
