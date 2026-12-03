"""eos2: synthetic checks of the libeac raw-table methods the EOS SDK forwards to
(ReceiveMessageFromServer +0x30, GetProtectMessageOutputLength +0x38, ProtectMessage +0x40,
UnprotectMessage +0x48), plus the EOS-side MessageToServer invoker (libEOSSDK sub_9D6654).

Option layouts are the public EOS ones; the SDK forwards the caller's options pointer unchanged
(static: libEOSSDK 0x99EFF8/0x99F2E0/0x99F340/0x99F400 tail-call the bridges with X1..X3 intact):
  ReceiveMessageFromServerOptions   {i32 ApiVersion=1; u32 DataLengthBytes; const void* Data}
  GetProtectMessageOutputLengthOpts {i32 ApiVersion=1; u32 DataLengthBytes}
  Protect/UnprotectMessageOptions   {i32 ApiVersion=1; u32 DataLengthBytes; const void* Data; u32 OutBufferSizeBytes}
All inputs are artificial; libeac code is unmodified; nothing is Android runtime evidence.
Writes outputs/libeac-eos2-synthetic.json."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from reporters2_inbound import Inbound, pkt
from reporters2_session import Session, S
from reporters2_common import ROOT, SHA, rd, SNAP_JNI

BUF = 0x7C05000   # options / data / out buffers inside the synthetic EOS region (S..S+0x10000)

def wr(m, a, b):
    m.uc.mem_write(a, b)

def rc(r):
    return int(r['x0'], 16) & 0xFFFFFFFF if r.get('reason') == 'returned' else r

def ntr(m):
    return len(m.st['transitions'])

class Rig:
    def __init__(self, sess):
        self.s, self.m = sess, sess.m

    def call(self, slot, args):
        t0 = ntr(self.m)
        r = self.s.call_slot(slot, args, max_transitions=300000)
        return rc(r), ntr(self.m) - t0

    def out_len(self, n, out_ptr=True):
        m = self.m
        wr(m, BUF, struct.pack('<II', 1, n)); wr(m, BUF + 0x40, b'\xee' * 4)
        code, tr = self.call(0x38, (BUF, BUF + 0x40 if out_ptr else 0))
        return dict(code=code, out=struct.unpack('<I', rd(m, BUF + 0x40, 4))[0] if out_ptr else None, protected_transitions=tr)

    def protect(self, slot, data, out_size, out_buf=True, out_len_ptr=True):
        m = self.m
        dp, op, lp = BUF + 0x100, BUF + 0x1000, BUF + 0x80
        wr(m, dp, data); wr(m, op, b'\xcc' * (out_size + 64)); wr(m, lp, b'\xdd' * 4)
        wr(m, BUF, struct.pack('<IIQI', 1, len(data), dp, out_size))
        code, tr = self.call(slot, (BUF, op if out_buf else 0, lp if out_len_ptr else 0))
        n = struct.unpack('<I', rd(m, lp, 4))[0]
        out = rd(m, op, n) if code == 0 and n < 0x2000 else b''
        return dict(code=code, bytes_written=n, protected_transitions=tr), out

    def receive(self, data, api=1, ptr=True, length=None):
        m = self.m
        dp = BUF + 0x100
        wr(m, dp, data)
        wr(m, BUF, struct.pack('<IIQ', api, len(data) if length is None else length, dp if ptr else 0))
        n0 = len(self.s.cb_calls)
        code, tr = self.call(0x30, (BUF,))
        return dict(code=code, protected_transitions=tr, callback_calls_during_receive=len(self.s.cb_calls) - n0)

def trailer(out, n):
    t = out[n:n + 22]
    return dict(hex=t.hex(), u32_counter=struct.unpack_from('<I', t, 0)[0], byte4_format=t[4], byte5_session_key_flag=t[5], tag16=t[6:22].hex()) if len(t) == 22 else None

res = dict(sample_sha256=SHA, eos_sdk_sha256='fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0',
           evidence='synthetic: unmodified libeac code in the relocated Unicorn model; artificial options, data and server packets')

# ---- A: post-BeginSession(mode 1) --------------------------------------------------------------
ib = Inbound()
A = Rig(ib.s)
a = {}
a['GetProtectMessageOutputLength_len100'] = A.out_len(100)
a['GetProtectMessageOutputLength_len1'] = A.out_len(1)
a['GetProtectMessageOutputLength_null_out'] = A.out_len(100, out_ptr=False)
plain = bytes(range(100))
r, ct = A.protect(0x40, plain, 122)
a['Protect_len100_out122'] = dict(r, ciphertext_differs_from_plaintext=ct[:100] != plain, trailer=trailer(ct, 100))
r2, ct2 = A.protect(0x40, plain, 122)
a['Protect_again_same_input'] = dict(r2, same_output_as_first=ct2 == ct, trailer=trailer(ct2, 100))
a['Protect_out_too_small_121'], _ = A.protect(0x40, plain, 121)
a['Protect_null_out_buffer'], _ = A.protect(0x40, plain, 122, out_buf=False)
r, pt = A.protect(0x48, ct, 100)
a['Unprotect_roundtrip'] = dict(r, plaintext_recovered=pt == plain)
bad = bytearray(ct); bad[-1] ^= 1
a['Unprotect_tag_bit_flipped'], _ = A.protect(0x48, bytes(bad), 100)
bad = bytearray(ct); bad[0] ^= 1
a['Unprotect_ciphertext_bit_flipped'], _ = A.protect(0x48, bytes(bad), 100)
bad = bytearray(ct); bad[100 + 5] = 1
a['Unprotect_session_key_flag_set_without_key'], _ = A.protect(0x48, bytes(bad), 100)
bad = bytearray(ct); bad[100 + 4] = 2
a['Unprotect_format_byte_2'], _ = A.protect(0x48, bytes(bad), 100)
a['Unprotect_shorter_than_trailer_21'], _ = A.protect(0x48, ct[:21], 100)
a['Unprotect_out_too_small_99'], _ = A.protect(0x48, ct, 99)
SC = 0x1122334455667788
connect = pkt(0x8, SC, 0)
a['Receive_null_data'] = A.receive(connect, ptr=False)
a['Receive_zero_length'] = A.receive(connect, length=0)
a['Receive_apiversion_99_valid_packet'] = A.receive(connect, api=99)
_, cbs = ib.poll()
a['poll_after_receive'] = [c.get('record') for c in cbs]
a['Receive_bad_crc_packet'] = A.receive(connect[:20] + b'\0\0\0\0')
_, cbs = ib.poll()
a['poll_after_bad_crc'] = [c.get('record') for c in cbs]
res['mode1_after_begin_session'] = a

# ---- B: no session (mode 0) ------------------------------------------------------------------------
s0 = Session(SNAP_JNI, jni_unknown='default')
gi = s0.get_interface()
B = Rig(s0)
b = dict(get_interface=gi)
b['GetProtectMessageOutputLength_len100'] = B.out_len(100)
b['Protect_len100'], _ = B.protect(0x40, plain, 122)
b['Unprotect_mode1_ciphertext'], _ = B.protect(0x48, ct, 100)
b['Receive_valid_packet'] = B.receive(connect)
res['mode0_no_session'] = b

# ---- C: mode 2 (peer-to-peer) -----------------------------------------------------------------------
s2 = Session(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode2.pkl', jni_unknown='default')
s2.table = [int.from_bytes(rd(s2.m, 0x7C01000 + i, 8), 'little') for i in range(0, 240, 8)]
C = Rig(s2)
c = {}
c['GetProtectMessageOutputLength_len100'] = C.out_len(100)
c['Protect_len100'], _ = C.protect(0x40, plain, 122)
c['Receive_valid_packet'] = C.receive(connect)
res['mode2_after_begin_session'] = c

# ---- D: EOS-side invoker sub_9D6654 run on the real libEOSSDK bytes ----------------------------------
from eos2_sdk_invoker import run_invoker
res['eos_sdk_invoker_9D6654'] = run_invoker(client_data=0x1111222233334444, msg=bytes.fromhex(a['poll_after_receive'][0]['data_hex']) if a['poll_after_receive'] and a['poll_after_receive'][0] else b'\x02\x00\x13\x00' + bytes(20))

out = ROOT / 'reports/libeac-eos2-synthetic.json'
out.write_text(json.dumps(res, indent=1, default=str) + '\n')
print(json.dumps(res, indent=1, default=str)[:6000])
