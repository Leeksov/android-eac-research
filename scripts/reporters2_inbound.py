"""Items 1/3: synthetic transport handshake + inbound message probe.
Transport packet framing (static, readable 0x5C7A4/0x5C4B8/0x5C2CC/0x5CAD4):
  +0 u16 version (=2) | +2 u16 flags | +4 u64 connection id | +12 u64 sequence | +20 u32 CRC-32C
  (field zeroed, init 0) | +24 fragment.  Flags: 1 first, 2 last, 4 ack, 8 connect request,
  0x10 ack-of-control, 0x20 connect accept (seq must equal client nonce queue+0x30), 0x40 close.
Message framing (static, 0x4CDF0): u32 total_len | u32 word1 | u32 CRC-32C (field zeroed) | body(>=8).
All server data here is ARTIFICIAL; nothing is a real server message."""
import json, sys, struct
from reporters2_session import *
from reporters2_crc import crc
from reporters2_poll_probe import records, qlen

HYDRA = 0x7500098
Q = HYDRA + 0x14A0

def pkt(flags, conn, seq, frag=b'', ver=2):
    h = bytearray(struct.pack('<HHQQI', ver, flags, conn, seq, 0)) + frag
    struct.pack_into('<I', h, 20, crc(bytes(h)))
    return bytes(h)

def msg(body, word1=0):
    b = bytearray(struct.pack('<III', 12 + len(body), word1, 0)) + body
    struct.pack_into('<I', b, 8, crc(bytes(b)))
    return bytes(b)

class Inbound:
    def __init__(self, snap=ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', **over):
        self.s = Session(snap, jni_unknown='default', **over)
        self.m = self.s.m
        self.s.table = [u64(rd(self.m, 0x7C01000, 240), i) for i in range(0, 240, 8)]
        self.buf = 0x7C04000
        self.ev = []
        self.log_w = []
        m = self.m
        def w(uc, ac, ad, sz, val, u):
            off = ad - HYDRA
            if off in (0x8, 0xC, 0x10, 0x13CC, 0x13E0, 0x13E8, 0x13F0, 0x1438) or (0x14A0 + 0x18 <= off < 0x14A0 + 0x40):
                self.log_w.append(dict(off=hex(off), size=sz, value=hex(val & ((1 << (8 * sz)) - 1)), pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m)))
        m.uc.hook_add(UC_HOOK_MEM_WRITE, w, begin=HYDRA, end=HYDRA + 0x1D80)
        for a, n in {0x4D2AC: 'analytics_error_4d2ac', 0x4D79C: 'inbound_msg_task_4d79c', 0x6B988: 'Enqueue', 0x4CCF8: 'flush_4ccf8',
                     0x4DFF8: 'prepare_4dff8', 0x50FD4: 'Report_ctor', 0x519A4: 'report_push', 0x4E2CC: 'mode2_4e2cc', 0x4313C: 'integrity_cmp_4313c'}.items():
            hook_pc(m, a, lambda m, n=n: self.ev.append(dict(kind=n, x=[hex(v) for v in regs(m, 4)], lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)), at=cur_fn(m),
                                                                str=(m.cstr(m.r(1)) or b'').decode('latin1') if n == 'analytics_error_4d2ac' else None)))
        DEF = 0x7500090 + 0x1D68
        m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, lambda uc, ac, ad, sz, v, u: self.ev.append(dict(kind='deferred_vec', rw='w' if ac == 17 else 'r', pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)), at=cur_fn(m))), begin=DEF, end=DEF + 0x18)

    def nonce(self):
        return u64(rd(self.m, Q + 0x30, 8))

    def conn(self):
        return u64(rd(self.m, Q + 0x28, 8))

    def receive(self, data, max_tr=300000):
        m = self.m
        m.uc.mem_write(self.buf, data)
        m.uc.mem_write(self.buf - 0x100, struct.pack('<IIQ', 1, len(data), self.buf))
        return self.s.call_slot(0x30, (self.buf - 0x100,), max_transitions=max_tr)

    def poll(self, max_tr=300000):
        n0 = len(self.s.cb_calls)
        r = self.s.call_slot(0x8, (), max_transitions=max_tr)
        return r, self.s.cb_calls[n0:]

    def drain(self, log=None):
        out = []
        for w in (0x75016D0, 0x7501B08, 0x7501C80):
            r, t = drain_worker(self.m, w, log=log)
            out.append((hex(w), r.get('reason'), t))
        return out
