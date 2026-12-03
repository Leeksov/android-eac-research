"""serversim stream, step 7 (item 3): capture the v5/v6 report serialization framing.

The inbound v2 connection container (hydra+0x1620/+0x1628) stays empty offline, so the protocol
connection cannot be brought up naturally.  The OUTBOUND flush/serialize path however uses hydra+0x10
(the active protocol) directly, independent of the inbound container.  So we FORCE the minimum protocol
state (hydra+0x10 = v5/v6 object, +0x13CC = 2 steady, fresh 120 s timers), queue real reporter records,
run the flush, and capture:
  * the per-record pre-transport envelope (memset-wiped heap buffers, as in model2 C),
  * which v5/v6-object fields the serializer reads (to locate key/nonce/counter),
  * calls into the AES-GCM primitives 0x53310/0x53638 (record/message cipher) and 0x4BBB4 key setter,
  * bytes handed to the mode-1 MessageToServer callback (transport packets) and the outbound queue.

Then it optionally populates the protocol key fields the serializer reads with a SYNTHETIC key and
re-flushes to see whether a transport packet is produced.  Every forced field is logged.  No key bytes
are printed.  Nothing here is Android/real-server evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct, collections
sys.path.insert(0, _REPO + '/scripts/reporters_lib')
from reporters2_inbound import *
from serversim_probe import Probe
from reporters2_poll_probe import REP
from funcs import load as load_funcs
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_MEM_READ
import model_probe as _mp

FS = {f[0] for f in load_funcs() if 0x35550 <= f[0] < 0xB4A00}
NOW = 12345 * 10**9 + 123456789
VT6_OBJ, VT5_OBJ = HYDRA + 0x9D8, HYDRA + 0x18
PROPS = {'ro.dalvik.vm.native.bridge': 'libzygisk.so'}
MAPS = b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n7000000000-7000001000 r-xp 00000000 fd:01 99 /system/lib64/libc.so\n'

# capture memset-wiped heap buffers (the pre-transport envelopes) by wrapping Model.s_memset once.
_WIPED = []
_orig_memset = _mp.Model.s_memset
def _memset_cap(self, a, rec):
    try:
        if (a[1] & 0xFF) == 0 and 0x10 <= a[2] <= 0x2000 and _mp.HEAP <= a[0] < _mp.HEAP_END:
            data = bytes(self.uc.mem_read(a[0], a[2]))
            if data.strip(b'\0') and len(_WIPED) < 400:
                _WIPED.append(dict(ptr=hex(a[0]), len=a[2], caller=rec.get('caller'), hex=data.hex(),
                                   transition=len(self.st['transitions'])))
    except Exception:
        pass
    return _orig_memset(self, a, rec)
_mp.Model.s_memset = _memset_cap


class Serializer(Probe):
    def __init__(self, proto='v6', **over):
        super().__init__(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl',
                         property_values=PROPS, files={'/proc/self/maps': MAPS}, **over)
        self.proto = proto
        self.gcm_calls = []
        self.v6_reads = collections.Counter()
        m = self.m
        for a, nm in ((0x53310, 'aesgcm_53310'), (0x53638, 'aesgcm_53638')):
            hook_pc(m, a, lambda m, nm=nm: self.gcm_calls.append(dict(fn=nm, x=[hex(m.r(i)) for i in range(8)],
                                                                      lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)),
                                                                      transition=len(m.st['transitions']))))

    def establish_and_force(self):
        m = self.m
        # minimal transport handshake from the mode-1 begin-session snapshot
        self.receive(pkt(0x8, 0x1122334455667788, 0)); self.poll()          # server connect
        self.receive(pkt(0x20, 0x1122334455667788, self.nonce())); self.poll()  # server accept
        self.receive(pkt(0x3, 0x1122334455667788, 0, msg(struct.pack('<II', 0, 0) + bytes(24)))); self.drain(); self.poll()
        self.est98 = rd(m, Q + 0x98, 1)[0]
        obj = VT6_OBJ if self.proto == 'v6' else VT5_OBJ
        m.uc.mem_write(HYDRA + 0x10, p64(obj))
        m.uc.mem_write(HYDRA + 0x13CC, struct.pack('<I', 2))
        m.uc.mem_write(HYDRA + 0x13F0, p64(NOW))
        m.uc.mem_write(HYDRA + 0x13E8, p64(NOW - 121 * 10**9))
        return obj

    def run_reporters(self, reps=('hardware', 'root', 'memory', 'sandbox')):
        m = self.m
        for name in reps:
            fn, this = REP[name]
            m.call(fn, (this,), max_transitions=len(m.st['transitions']) + 400000)
        return records(m)

    def flush_capture(self, obj):
        m = self.m
        # trace reads of the v5/v6 object during flush (locate key/nonce/counter fields)
        def onr(uc, ac, ad, sz, val, u):
            if obj <= ad < obj + 0x400:
                self.v6_reads[ad - obj] += 1
        hr = m.uc.hook_add(UC_HOOK_MEM_READ, onr, begin=obj, end=obj + 0x400)
        nwiped = len(_WIPED); ncb = len(self.s.cb_calls); ng = len(self.gcm_calls)
        r = m.call(0x4CCF8, (HYDRA,), max_transitions=len(m.st['transitions']) + 500000)
        polls = []
        for _ in range(4):
            self.drain(); rr, cbs = self.poll(); polls.append(cbs)
        m.uc.hook_del(hr)
        txpk = [c['record'] for p in polls for c in p if c.get('record')]
        return dict(flush_stop=r, wiped=_WIPED[nwiped:], gcm=self.gcm_calls[ng:],
                    transport_packets=txpk, outq_len=self._outq_len(),
                    v6_read_offsets=sorted(hex(o) for o in self.v6_reads))

    def _outq_len(self):
        b, e = struct.unpack('<QQ', rd(self.m, Q, 16)) if False else (0, 0)
        return None


def run(proto='v6', inject_key=False):
    s = Serializer(proto)
    obj = s.establish_and_force()
    recs = s.run_reporters()
    out = dict(proto=proto, established_98=s.est98, queued_records=[(r['type'], r['sub'], r['len']) for r in recs],
               protector_ctx_before=s.protector_state()['ctx_nonzero'])
    if inject_key:
        # SYNTHETIC key injection: install a forged 32-byte session key via the readable setter 0x4BBB4.
        kp = 0x7C05000
        s.m.uc.mem_write(kp, bytes(range(0x20)))          # artificial key material (not real)
        s.m.call(0x4BBB4, (kp, 0x20), max_transitions=len(s.m.st['transitions']) + 50000)
        out['protector_ctx_after_inject'] = s.protector_state()['ctx_nonzero']
    cap = s.flush_capture(obj)
    out.update(cap)
    del s
    return out


if __name__ == '__main__':
    res = dict(sample_sha256=SHA,
               evidence='synthetic + FORCED hydra+0x10/+0x13CC/timers (and optional forged key); outbound serialize path; not real-server')
    for proto in ('v6', 'v5'):
        for ik in (False, True):
            tag = '%s_%s' % (proto, 'injkey' if ik else 'nokey')
            try:
                r = run(proto, inject_key=ik)
            except Exception as e:
                r = dict(error=repr(e))
            res[tag] = r
            print(tag, 'est', r.get('established_98'), 'recs', len(r.get('queued_records', [])),
                  'wiped', len(r.get('wiped', [])), 'gcm', len(r.get('gcm', [])),
                  'txpk', [(p['size'], p['data_hex'][:48]) for p in r.get('transport_packets', [])][:6],
                  'ctx', r.get('protector_ctx_after_inject'), flush=True)
            print('   v6_reads', r.get('v6_read_offsets'), flush=True)
    (ROOT / 'reports/libeac-serversim-serialize.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-serialize.json')
