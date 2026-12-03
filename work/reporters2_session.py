"""Synthetic EOS-like session driver on top of the post-JNI_OnLoad snapshot.

Layouts follow libEOSSDK.so pseudocode (static): GetInterface options (0x9A3B48 caller),
BeginSession public options {u32 ApiVersion=3, ProductUserId* @+8, u32 Mode @+0x10} and the raw
options built by eos_ac_impl_BeginSession 0x9989F0:
  +0x00 u64 3 | +0x08 mode-1 cb (EOS sub_9B3554) | +0x10..+0x27 0 | +0x28 ClientData (service)
  +0x30 char* local user id (UTF-8) | +0x38 i32 len | +0x3C 0 | +0x40/+0x48 mode-2 cbs (only mode 2)
  +0x50 u64 CLOCK_MONOTONIC us
EOS bridge 0x9A3F78 calls raw +0x10 as (public_options, raw_options).
All values are artificial; callbacks are recording stubs. Not Android runtime evidence."""
import struct
from reporters2_common import *
from unicorn import UC_PROT_ALL

S = 0x7C00000          # synthetic EOS-side region
CB = S + 0xF000        # callback stubs (RET), each 0x10 apart
CLIENTDATA = S + 0xE000
USER_ID = b'0002a1b2c3d4e5f60718293a4b5c6d7e'

class Session:
    def __init__(self, snap=SNAP_JNI, **over):
        self.m = m = Model.load(snap, **over)
        if not any(b <= S <= e for b, e, _ in m.uc.mem_regions()):
            m.uc.mem_map(S, 0x10000, UC_PROT_ALL)
        m.uc.mem_write(CB, b'\xc0\x03\x5f\xd6' * 0x400)
        self.cb_calls = []
        self.cb_names = {CB + 0x00: 'getinterface_cb', CB + 0x10: 'mode1_message_cb', CB + 0x20: 'mode2_cb_a', CB + 0x30: 'mode2_cb_b'}
        def on_cb(uc, a, s, u):
            x = regs(m, 4)
            rec = dict(cb=self.cb_names.get(a, hex(a)), x=[hex(v) for v in x], at=cur_fn(m), lr=hex(m.uc.reg_read(arm.UC_ARM64_REG_X30)))
            if a in (CB + 0x10, CB + 0x20, CB + 0x30) and x[0]:
                try:
                    cd, ptr, ln = struct.unpack('<QQI', rd(m, x[0], 20))
                    rec['record'] = dict(client_data=hex(cd), data_ptr=hex(ptr), size=ln, data_hex=rd(m, ptr, min(ln, 0x2000)).hex() if ptr and ln < 0x100000 else None)
                except Exception as e:
                    rec['record_err'] = str(e)
            self.cb_calls.append(rec)
        m.uc.hook_add(UC_HOOK_CODE, on_cb, begin=CB, end=CB + 0x3FF)
        self.table = None

    def get_interface(self):
        m = self.m
        o = S + 0x100
        m.uc.mem_write(o, struct.pack('<QQQQ', 0x600000002, 240, CB, S + 0x200))
        for i in range(6):
            m.uc.mem_write(S + 0x200 + 8 * i, p64(S + 0x300 + 0x40 * i))
            m.uc.mem_write(S + 0x300 + 0x40 * i, b'synthetic-%d\0' % i)
        out = S + 0x1000
        r = m.call(0x35DE0, (o, out), phase='GetInterface', max_transitions=len(m.st['transitions']) + 5000)
        self.table = [u64(rd(m, out, 240), i) for i in range(0, 240, 8)]
        return r

    def begin_session(self, mode, max_transitions=200000, ts=12345 * 1000000 + 123456):
        m = self.m
        pub, raw = S + 0x2000, S + 0x2100
        m.uc.mem_write(S + 0x2800, USER_ID + b'\0')
        m.uc.mem_write(S + 0x2900, b'\0' * 0x40)  # artificial ProductUserId handle
        m.uc.mem_write(pub, struct.pack('<IIQI', 3, 0, S + 0x2900, mode))
        m2 = (CB + 0x20, CB + 0x30) if mode == 2 else (0, 0)
        m.uc.mem_write(raw, struct.pack('<QQQQQQQiiQQQ', 3, CB + 0x10, 0, 0, 0, CLIENTDATA, S + 0x2800, len(USER_ID), 0, m2[0], m2[1], ts))
        return m.call(self.table[2], (pub, raw), phase='BeginSession', max_transitions=len(m.st['transitions']) + max_transitions)

    def call_slot(self, slot, args=(), max_transitions=200000):
        return self.m.call(self.table[slot // 8], args, phase='slot_%x' % slot, max_transitions=len(self.m.st['transitions']) + max_transitions)


# --- synthetic clock offset (seconds) applied to libc clock_gettime and raw SVC 113 -------------
import model_probe as _mp
_orig_cg = _mp.Model.s_clock_gettime
_orig_intr = _mp.Model._on_intr
def _cg(self, a, rec):
    r = _orig_cg(self, a, rec)
    off = self.st.get('clock_offset_s', 0)
    if off:
        sec = u64(rd(self, a[1], 8)); self.uc.mem_write(a[1], p64(sec + off))
    return r
EXTRA_SYSCALLS = {79: -2, 48: -2, 78: -2, 64: -13, 62: -29, 67: -9, 66: -9, 261: -1}  # fstatat/faccessat/readlinkat ENOENT, write EACCES ...
def _intr(self, uc, intno, u):
    nr = self.r(8); buf = self.r(1)
    extra = self.st.get('extra_syscalls', EXTRA_SYSCALLS)
    if intno == 2 and nr in extra and nr not in (56, 63, 57, 113, 172, 178, 93, 94):
        ret = extra[nr]
        self.st['syscalls'].append({'nr': nr, 'args': [hex(self.r(i)) for i in range(6)], 'pc': hex(uc.reg_read(arm.UC_ARM64_REG_PC) - 4),
                                    'transition': len(self.st['transitions']), 'ret': hex(ret & 0xFFFFFFFFFFFFFFFF), 'note': 'reporters2 extra syscall model'})
        self.w(0, ret)
        return
    _orig_intr(self, uc, intno, u)
    off = self.st.get('clock_offset_s', 0)
    if intno == 2 and nr == 113 and off:
        sec = u64(rd(self, buf, 8)); self.uc.mem_write(buf, p64(sec + off))
_mp.Model.s_clock_gettime = _cg
_mp.Model._on_intr = _intr


def drain_worker(m, worker, max_tasks=10, max_transitions=600000, log=None):
    """Run cBackgroundWorker loop 0x6BF10 on `worker` until no task is due (or max_tasks).
    The loop's own task pop (0x6C2E4) and re-enqueue (0x6C0AC) logic run unmodified; only the
    exit is forced (0x6B800 'stop requested' answered 1) once the pop reports nothing due."""
    st = {'idle': False, 'tasks': []}
    def after_pop(m):
        if not (m.r(0) & 1):
            st['idle'] = True
    def loop_top(m):
        if st['idle'] or len(st['tasks']) >= max_tasks:
            m.w(0, 1); m.uc.reg_write(arm.UC_ARM64_REG_PC, 0x6BF80)
    def on_call(m):
        sp = m.uc.reg_read(arm.UC_ARM64_REG_SP)
        node = rd(m, sp + 0x10, 0x78)
        st['tasks'].append(dict(fn=hex(u64(node, 8)), this=hex(u64(node, 0x30) or u64(node, 0x40)), flag=node[0x48], delay=struct.unpack_from('<I', node, 0x4C)[0],
                                period=struct.unpack_from('<I', node, 0x50)[0], id=hex(struct.unpack_from('<I', node, 0x70)[0]), due=hex(u64(node, 0x68)),
                                transition=len(m.st['transitions'])))
        if log is not None: log.append(dict(kind='worker_task', worker=hex(worker), **st['tasks'][-1]))
    hs = [m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: after_pop(m), begin=0x6BFF8, end=0x6BFF8),
          m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: loop_top(m), begin=0x6BF7C, end=0x6BF7C),
          m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: on_call(m), begin=0x6C064, end=0x6C064)]
    r = m.call(0x6BF10, (worker,), phase='worker_%x' % worker, max_transitions=len(m.st['transitions']) + max_transitions)
    for h in hs: m.uc.hook_del(h)
    return r, st['tasks']
