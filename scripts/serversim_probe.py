"""serversim stream, step 1: instrumented inbound-message probe on top of the synthetic
post-handshake(mode 1) model.  Drives forged server transport packets (24-byte header + CRC-32C)
through raw slot +0x30, collects outbound via +0x08, and watches the key-install path
(0x4BBB4 / 0x62AA0), the protocol-select pointer (hydra+0x10), the reset path (0x4C120/0x4C294),
the message dispatcher (0x4D79C) and sub_4E7E4.

Everything fed in is ARTIFICIAL.  No key bytes are printed; only control flow + offsets.
"""
import json, struct, sys, collections
from reporters2_inbound import *            # Inbound, pkt, msg, Q, HYDRA, ROOT, SHA, rd, u64, p64, cur_fn, regs, hook_pc, arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

SC = 0x1122334455667788                      # artificial server connection id used across the handshake

KEY_SETTER = 0x4BBB4   # cEAC->0x4961C() protector: install session key (key_ptr, len)  [eos2 note]
KEY_EXPAND = 0x62AA0   # key context ctor reached from 0x4BBB4
RESET_FN   = 0x4C120   # transport reset; clears key at 0x4C294
PROTECTOR  = 0xC2AC0   # lazily built global protector; session-key context at +0x40
DISPATCH   = 0x4D79C   # protected inbound message task (reads body[4..8] as type)
SUB4E7E4   = 0x4E7E4   # protected inbound fn that reaches the key setter


class Probe(Inbound):
    def __init__(self, snap=ROOT / 'scripts/reporters2_snapshot_after_handshake_mode1.pkl', **over):
        super().__init__(snap, **over)
        m = self.m
        self.key_events = []
        self.proto_writes = []
        self.dispatch_hits = []
        # key install / expand / reset entries (record only pointers + sizes, never key bytes)
        def on_key(name):
            def f(m):
                self.key_events.append(dict(fn=name, x0=hex(m.r(0)), x1=hex(m.r(1)), x2=hex(m.r(2)),
                                            lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)),
                                            at=cur_fn(m), transition=len(m.st['transitions'])))
            return f
        for a, n in {KEY_SETTER: 'key_setter_4bbb4', KEY_EXPAND: 'key_expand_62aa0',
                     RESET_FN: 'reset_4c120', 0x4C294: 'key_clear_4c294', SUB4E7E4: 'sub_4e7e4'}.items():
            hook_pc(m, a, on_key(n))
        # protocol-select pointer hydra+0x10
        def pw(uc, ac, ad, sz, val, u):
            self.proto_writes.append(dict(off=hex(ad - HYDRA), size=sz, value=hex(val & ((1 << (8 * sz)) - 1)),
                                          pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m),
                                          transition=len(m.st['transitions'])))
        m.uc.hook_add(UC_HOOK_MEM_WRITE, pw, begin=HYDRA + 0x10, end=HYDRA + 0x17)
        hook_pc(m, DISPATCH, lambda m: self.dispatch_hits.append(dict(x=[hex(v) for v in regs(m, 4)],
                                                                       transition=len(m.st['transitions']))))

    def protector_state(self):
        """Read protector global + its session-key-context slot pointer (no key bytes)."""
        base = u64(rd(self.m, PROTECTOR, 8))
        ctx = u64(rd(self.m, base + 0x40, 8)) if base else 0
        return dict(protector=hex(base), session_key_ctx_at_plus40=hex(ctx), ctx_nonzero=bool(ctx))

    def hydra_proto(self):
        return hex(u64(rd(self.m, HYDRA + 0x10, 8)))

    def feed_msg(self, word0, mtype, extra=b'', seq=0, flags=0x3, conn=SC):
        """Forge a transport DATA packet carrying one message {word0, mtype, extra} and drain workers."""
        body = struct.pack('<II', word0, mtype) + extra
        self.receive(pkt(flags, conn, seq, msg(body)))
        self.drain()


def summarize_snapshot():
    """Report the state of the handshake snapshot and scan message types for the key-install path."""
    out = dict(sample_sha256=SHA,
               evidence='synthetic: forged server packets on the post-handshake(mode1) model; not Android/real-server',
               notes='message = [u32 total_len][u32 word1][u32 crc32c] then body=[u32 word0][u32 type][extra]; '
                     'type read by protected 0x4D79C at body+4')
    base = Probe()
    out['handshake_snapshot_state'] = dict(
        hydra_mode_plus_c=struct.unpack('<I', rd(base.m, HYDRA + 0xC, 4))[0],
        hydra_state_plus_8=struct.unpack('<I', rd(base.m, HYDRA + 8, 4))[0],
        hydra_traffic_13cc=struct.unpack('<I', rd(base.m, HYDRA + 0x13CC, 4))[0],
        hydra_proto_plus_10=base.hydra_proto(),
        queue_conn_plus_28=hex(base.conn()),
        queue_nonce_plus_30=hex(base.nonce()),
        queue_established_plus_98=rd(base.m, Q + 0x98, 1)[0],
        protector=base.protector_state())

    scan = {}
    types = list(range(0, 40)) + [0x100, 0x1000, 0xFFFFFFFF]
    for t in types:
        p = Probe()
        n0 = len(p.key_events); d0 = len(p.dispatch_hits); pw0 = len(p.proto_writes)
        p.feed_msg(0, t, bytes(24))
        scan[t] = dict(
            key_events=[e['fn'] for e in p.key_events[n0:]],
            proto_writes=p.proto_writes[pw0:],
            dispatch_hit=len(p.dispatch_hits) > d0,
            analytics=[e.get('str') for e in p.ev if e['kind'].startswith('analytics') and e.get('str')],
            protector_ctx=p.protector_state()['ctx_nonzero'],
            proto_after=p.hydra_proto())
        del p
    out['message_type_scan'] = {str(k): v for k, v in scan.items()}
    interesting = {k: v for k, v in scan.items() if v['key_events'] or v['proto_writes'] or v['protector_ctx']}
    out['interesting'] = {str(k): v for k, v in interesting.items()}
    return out


if __name__ == '__main__':
    res = summarize_snapshot()
    print('handshake state:', json.dumps(res['handshake_snapshot_state'], indent=1))
    print('interesting types:', json.dumps(res['interesting'], indent=1))
    (ROOT / 'reports/libeac-serversim-msgscan.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
    print('wrote outputs/libeac-serversim-msgscan.json')
