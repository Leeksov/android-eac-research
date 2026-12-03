"""serversim stream, step 8 (item 3 continued): the outbound serializer reads a 16-byte field at
v6-object +0x1d0 (byte-by-byte) plus state at +0xb0/+0xf0/+0x130/+0x170.  With it zero the protocol
encryption produces nothing and the envelopes are freed (no transport packet), matching model2 C.
Here we populate those v6/v5-object fields with a SYNTHETIC key/state and re-flush, hooking a broad set
of readable functions and all heap memset-wipes, to see whether encryption completes and a transport
packet is produced.  Everything forced is logged; no key bytes are printed; not real-server evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from serversim_serialize import Serializer, _WIPED, NOW, VT6_OBJ, VT5_OBJ
from reporters2_inbound import *
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}


def run(proto='v6', populate=('key',)):
    s = Serializer(proto)
    m = s.m
    obj = s.establish_and_force()
    recs = s.run_reporters()
    note = []
    if 'key' in populate:
        m.uc.mem_write(obj + 0x1D0, bytes(range(0x10, 0x20)))   # synthetic 16-byte protocol key
        note.append('obj+0x1d0=synthetic16')
    if 'key2' in populate:
        m.uc.mem_write(obj + 0x1E0, bytes(range(0x20, 0x30)))   # synthetic 16-byte nonce/iv
        note.append('obj+0x1e0=synthetic16')
    if 'state' in populate:
        for off in (0xB0, 0xF0, 0x130, 0x170):
            m.uc.mem_write(obj + off, p64(1))
        note.append('obj+{b0,f0,130,170}=1')
    cov = collections.Counter()
    m.uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, sz, u: cov.update([a]) if a in FS else None)
    nwiped = len(_WIPED); ng = len(s.gcm_calls)
    r = m.call(0x4CCF8, (HYDRA,), max_transitions=len(m.st['transitions']) + 500000)
    polls = []
    for _ in range(4):
        s.drain(); rr, cbs = s.poll(); polls.append(cbs)
    txpk = [c['record'] for p in polls for c in p if c.get('record')]
    # new readable funcs touched during this flush vs the baseline set we know is "no-key"
    out = dict(proto=proto, populate=note, flush_stop=r,
               wiped=[dict(caller=w['caller'], len=w['len'], hex=w['hex']) for w in _WIPED[nwiped:]][:20],
               gcm_calls=s.gcm_calls[ng:], transport_packets=txpk,
               nfuncs=len(cov), funcs_sample=[hex(a) for a, _ in cov.most_common(40)])
    del s
    return out


if __name__ == '__main__':
    res = dict(sample_sha256=SHA, evidence='synthetic + FORCED v6/v5 protocol key/state fields; not real-server')
    for proto in ('v6', 'v5'):
        for pop in (('key',), ('key', 'key2'), ('key', 'key2', 'state')):
            tag = '%s_%s' % (proto, '+'.join(pop))
            try:
                r = run(proto, pop)
            except Exception as e:
                r = dict(error=repr(e))
            res[tag] = r
            print(tag, 'wiped', len(r.get('wiped', [])), 'gcm', len(r.get('gcm_calls', [])),
                  'txpk', [(p['size'], p['data_hex'][:48]) for p in r.get('transport_packets', [])][:6],
                  'stop', str(r.get('flush_stop'))[:80], flush=True)
    (ROOT / 'reports/libeac-serversim-serialize2.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-serialize2.json')
