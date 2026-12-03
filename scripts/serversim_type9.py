"""serversim stream, step 5: drill the protocol messages that process without reset once hydra+0x10 is
forced (types 9 and 10).  Questions: (a) which readable functions and body offsets type 9/10 consume,
(b) whether feeding type 9 first CREATES the deeper per-connection object so that 12/15/20 stop hitting
NoConnectionReset, (c) whether any body shape reaches the 0x4BBB4 key install / crypto.
All inputs ARTIFICIAL; forcing hydra+0x10 is a documented synthetic shortcut."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from serversim_probe import Probe, SC
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_MEM_READ

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}
NOW = 12345 * 10**9 + 123456789
VT6_OBJ, VT5_OBJ = HYDRA + 0x9D8, HYDRA + 0x18
NAMED = {0x4BBB4: 'key_setter_4bbb4', 0x62AA0: 'key_ctx_62aa0', 0x51C88: 'key_expand',
         0x53310: 'aesgcm_a', 0x53638: 'aesgcm_b', 0x4D2AC: 'analytics', 0x49504: 'byte_getter_49504'}


def mkprobe(force='v6'):
    p = Probe()
    m = p.m
    p.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); p.drain(); p.poll()
    m.uc.mem_write(HYDRA + 0x10, p64(VT6_OBJ if force == 'v6' else VT5_OBJ))
    m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
    m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))
    return p, m


def feed(p, mtype, body_tail=b'', word0=0, body_len=300, seq=1, trace_funcs=False):
    m = p.m
    body = struct.pack('<II', word0, mtype) + body_tail
    if len(body) < body_len:
        body += bytes(body_len - len(body))
    cov = collections.Counter(); first = {}; t0 = [None]
    hk = []
    hk.append(hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions']))) if trace_funcs else None)
    if trace_funcs:
        hk.append(m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: (cov.update([a]), first.setdefault(a, len(m.st['transitions']))) if (t0[0] is not None and a in FS) else None))
    ne = len(p.key_events); nev = len(p.ev)
    p.receive(pkt(0x3, SC, seq, msg(body))); p.drain()
    for h in hk:
        if h is not None: m.uc.hook_del(h)
    return dict(mtype=mtype, word0=word0, transitions=len(m.st['transitions']) - (t0[0] or len(m.st['transitions'])) if trace_funcs else None,
                funcs=[hex(a) for a in cov] if trace_funcs else None,
                named={NAMED[a]: cov[a] for a in NAMED if cov[a]} if trace_funcs else None,
                key_events=[e['fn'] for e in p.key_events[ne:]],
                analytics=[e.get('str') for e in p.ev[nev:] if e['kind'].startswith('analytics') and e.get('str')],
                protector_ctx=p.protector_state()['ctx_nonzero'], proto=p.hydra_proto())


def main():
    out = dict(sample_sha256=SHA, evidence='synthetic: forced hydra+0x10 (v6) after synthetic handshake; not real-server')

    # (a) type 9 / 10 coverage with a distinctive body (incrementing) to see which funcs run
    det = {}
    for t in (9, 10):
        p, m = mkprobe('v6')
        r = feed(p, t, body_tail=bytes(range(1, 101)) * 3, body_len=300, trace_funcs=True)
        det['type%d' % t] = r
        del p
    out['type9_10_detail'] = det

    # (b) does type 9 (or 10) create the connection so 12/15/20 stop resetting?
    seq_tests = {}
    for first_t in (9, 10):
        for word0 in (0, 1, 2):
            p, m = mkprobe('v6')
            r1 = feed(p, first_t, word0=word0, seq=1)
            r2 = feed(p, 12, seq=2)   # try a connection-dependent type afterwards
            seq_tests['first%d_w%d_then12' % (first_t, word0)] = dict(
                first=r1['analytics'], then12_analytics=r2['analytics'], key=r1['key_events'] + r2['key_events'],
                ctx=r2['protector_ctx'])
            del p
    out['sequence_tests'] = seq_tests

    # (c) type 9 body-field sweep: vary word0 and a few early body dwords, look for key/crypto/connection
    sweep = {}
    p0, _ = mkprobe('v6')
    for word0 in (0, 1, 2, 3, 0x100, 0xFFFFFFFF):
        p, m = mkprobe('v6')
        r = feed(p, 9, word0=word0, seq=1, trace_funcs=True)
        sweep['w0_%x' % word0] = dict(named=r['named'], key=r['key_events'], an=r['analytics'], tr=r['transitions'], funcs=r['funcs'])
        del p
    out['type9_word0_sweep'] = sweep
    return out


if __name__ == '__main__':
    res = main()
    print('type9/10 detail:', json.dumps(res['type9_10_detail'], indent=1)[:1500])
    print('sequence tests:', json.dumps(res['sequence_tests'], indent=1))
    print('word0 sweep:', json.dumps(res['type9_word0_sweep'], indent=1)[:1500])
    (ROOT / 'reports/libeac-serversim-type9.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-type9.json')
