"""serversim stream, step 4: with the transport marked established (and optionally hydra+0x10 forced to
the v5/v6 protocol object), feed server protocol messages and look for the key-exchange / 0x4BBB4
session-key install path and any crypto primitives.  All inputs ARTIFICIAL; forcing hydra+0x10 is a
documented synthetic shortcut."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from serversim_probe import Probe, SC
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}
NOW = 12345 * 10**9 + 123456789
VT5_OBJ, VT6_OBJ = HYDRA + 0x18, HYDRA + 0x9D8
NAMED = {0x4BBB4: 'key_setter_4bbb4', 0x62AA0: 'key_ctx_62aa0', 0x51C88: 'key_expand_51c88',
         0x53310: 'aesgcm_a', 0x53638: 'aesgcm_b', 0x4D2AC: 'analytics'}


def run(mtype, force_proto=None, body_tail=b'', body_len=300, word0=0):
    p = Probe()
    m = p.m
    # establish transport (seq 0), then the protocol message at seq 1
    p.receive(pkt(0x3, SC, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); p.drain(); p.poll()
    if force_proto == 'v5':
        m.uc.mem_write(HYDRA + 0x10, p64(VT5_OBJ))
    elif force_proto == 'v6':
        m.uc.mem_write(HYDRA + 0x10, p64(VT6_OBJ))
    m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
    m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))
    body = struct.pack('<II', word0, mtype) + body_tail
    if len(body) < body_len:
        body += bytes(body_len - len(body))
    cov = collections.Counter(); t0 = [None]
    hook_pc(m, 0x4E7E4, lambda m: t0.__setitem__(0, len(m.st['transitions'])))
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: cov.update([a]) if (t0[0] is not None and a in FS) else None)
    ne = len(p.key_events); nev = len(p.ev)
    p.receive(pkt(0x3, SC, 1, msg(body))); p.drain()
    r = dict(mtype=mtype, force=force_proto, transitions=len(m.st['transitions']) - (t0[0] or len(m.st['transitions'])),
             nfuncs=len(cov), named={NAMED[a]: cov[a] for a in NAMED if cov[a]},
             key_events=[e['fn'] for e in p.key_events[ne:]], proto_after=p.hydra_proto(),
             protector_ctx=p.protector_state()['ctx_nonzero'],
             analytics=[e.get('str') for e in p.ev[nev:] if e['kind'].startswith('analytics') and e.get('str')])
    del p
    return r


if __name__ == '__main__':
    res = {}
    types = [0, 1, 2, 9, 10, 11, 12, 13, 15, 20]
    for cfg in (None, 'v6', 'v5'):
        for t in types:
            r = run(t, force_proto=cfg)
            res['%s_t%d' % (cfg, t)] = r
            print('cfg=%-4s t=%2d tr=%4d funcs=%3d named=%s an=%s proto=%s ctx=%s' % (
                str(cfg), t, r['transitions'], r['nfuncs'], r['named'], r['analytics'], r['proto_after'], r['protector_ctx']), flush=True)
    (ROOT / 'reports/libeac-serversim-keyexchange.json').write_text(json.dumps(
        dict(sample_sha256=SHA, evidence='synthetic: transport established + optional forced hydra+0x10; not real-server', runs=res), indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-keyexchange.json')
