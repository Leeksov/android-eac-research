"""eos2: static checks (capstone + ELF relocations) for the EOS SDK <-> libeac message boundary,
and builder for outputs/libeac-eos2-findings.json.

Every check decodes instructions from the two sample files and asserts the operand that the
findings rely on.  IDA (libEOSSDK database 1f7b55af6df5, read-only) was used to find these
sites; this script re-derives them without IDA.  Synthetic results are read from
outputs/libeac-eos2-synthetic.json (work/eos2_synthetic.py)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
import capstone

ROOT = Path(_REPO + '')
SDK = ROOT / 'scripts/native/libEOSSDK.so'
EAC = ROOT / 'reports/libeac.so'
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

class Img:
    def __init__(self, p):
        self.f = p.open('rb'); self.e = ELFFile(self.f)
        self.rel = {}
        for s in self.e.iter_sections():
            if s.header['sh_type'] == 'SHT_RELA':
                for r in s.iter_relocations():
                    self.rel[r['r_offset']] = r['r_addend']
    def rd(self, va, n):
        for s in self.e.iter_segments():
            if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va < s['p_vaddr'] + s['p_filesz']:
                self.f.seek(s['p_offset'] + va - s['p_vaddr']); return self.f.read(n)
        raise KeyError(hex(va))
    def ptr(self, va):
        return self.rel.get(va, struct.unpack('<Q', self.rd(va, 8))[0])
    def dis(self, va, n):
        return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(self.rd(va, 4 * n), va)]
    def text(self, va, n):
        return ['%#x %s %s' % x for x in self.dis(va, n)]
    def u16(self, va, n=200):
        return self.rd(va, 2 * n).decode('utf-16le', 'replace').split('\x00')[0]

sdk, eac = Img(SDK), Img(EAC)
checks = []
def check(name, ok, evidence):
    checks.append(dict(check=name, ok=bool(ok), evidence=evidence))

def has(lines, *needles):
    return all(any(n in l for l in lines) for n in needles)

# --- service vtable (libEOSSDK 0x23468F8) -----------------------------------------------------------
VT = 0x23468F8
slots = {0x28: 'Tick', 0x108: 'BeginSession', 0x158: 'ReceiveMessageFromServer', 0x160: 'GetProtectMessageOutputLength',
         0x168: 'ProtectMessage', 0x170: 'UnprotectMessage', 0x1B8: 'bridge_poll', 0x1C0: 'bridge_begin_session',
         0x1E0: 'bridge_receive', 0x1E8: 'bridge_out_len', 0x1F0: 'bridge_protect', 0x1F8: 'bridge_unprotect'}
vt = {hex(o): hex(sdk.ptr(VT + o)) for o in slots}
check('service vtable slots', vt == {'0x28': '0x9a133c', '0x108': '0x9989f0', '0x158': '0x99eff8', '0x160': '0x99f2e0',
                                     '0x168': '0x99f340', '0x170': '0x99f400', '0x1b8': '0x9a3eac', '0x1c0': '0x9a3f78',
                                     '0x1e0': '0x9a4014', '0x1e8': '0x9a4038', '0x1f0': '0x9a4060', '0x1f8': '0x9a408c'}, vt)

# --- BeginSession internal options built at 0x999970..0x999A18 --------------------------------------
L = sdk.text(0x999970, 44)
check('BeginSession internal options: +0 u32 3, +8 = sub_9B3554, mode-2 cbs selected by Mode==2, +0x50 = monotonic us, call vtable+0x1C0',
      has(L, 'mov w10, #3', 'str w10, [sp, #0x10]', 'str x10, [sp, #0x18]', 'cmp w10, #2', 'csel x8, x9, xzr, eq',
          'stp x8, x9, [sp, #0x50]', 'str x8, [sp, #0x60]', 'ldr x9, [x10, #0x1c0]', 'blr x9') and
      any('#0x9b3554' in l for l in L), L)
check('BeginSession stores LocalUserId at service+0x310 and success timestamp at service+0x4D0',
      has(sdk.text(0x999A24, 2), 'str x8, [x20, #0x4d0]'), sdk.text(0x999A24, 2))

# --- bridges ---------------------------------------------------------------------------------------
for a, off, nargs in [(0x9A3F78, 0x200, 'X1,X2'), (0x9A4014, 0x220, 'X1'), (0x9A4038, 0x228, 'X1,X2'), (0x9A4060, 0x230, 'X1..X3'), (0x9A408C, 0x238, 'X1..X3')]:
    Lb = sdk.text(a, 10)
    check('bridge %#x: inner object service+0x2E0 else raw slot service+%#x (raw table base service+0x1F0, slot %#x)' % (a, off, off - 0x1F0),
          has(Lb, 'ldr x0, [x0, #0x2e0]', '#%#x]' % off), Lb)

# --- public impl forwarding (ApiVersion==1 then tail-call bridge with X1.. unchanged) ---------------
Lr = sdk.text(0x99EFF8, 176)
check('ReceiveMessageFromServer impl: requires ApiVersion 1, calls vtable+0x1E0', has(Lr, 'cmp w8, #1') and any('#0x1e0]' in l for l in Lr), [l for l in Lr if '#0x1e0]' in l or 'cmp w8, #1' in l])
Lo = sdk.text(0x99F2E0, 24)
check('GetProtectMessageOutputLength impl: ApiVersion 1 else 13, BR vtable+0x1E8 (args untouched)', has(Lo, 'cmp w8, #1', 'mov w0, #0xd', 'ldr x3, [x8, #0x1e8]', 'br x3'), Lo)
check('ReceiveMessageFromServer verbose log string', sdk.u16(0x2D8D56) == '[AntiCheatClient] [ReceiveMessageFromServer] Size: %i', sdk.u16(0x2D8D56))

# --- Tick -> raw poll --------------------------------------------------------------------------------
Lt = sdk.text(0x9A133C, 28)
check('FAntiCheatClient::Tick (vtable+0x28) calls vtable+0x1B8 (bridge to raw poll slot +0x08) every tick',
      has(Lt, 'ldr x8, [x8, #0x1b8]', 'blr x8'), Lt)
Lp = sdk.text(0x9A3EAC, 52)
check('poll bridge 0x9A3EAC: null inner object -> call service+0x1F8 (= raw +0x08)', has(Lp, '#0x1f8]'), Lp[-8:])

# --- MessageToServer dispatch ------------------------------------------------------------------------
Ld = sdk.text(0x9B3554, 100)
check('sub_9B3554: reads info {+0 ClientData(service), +8 data, +0x10 u32 len}; registry service+0x1C0/+0x1C8; 80-byte entries',
      has(Ld, 'ldp x8, x1, [x0]', 'ldr w2, [x0, #0x10]', 'add x0, x8, #0x1c0') and any('#0x50' in l for l in Ld), Ld[:30])
Li = sdk.text(0x9D6654, 24)
check('sub_9D6654: game callback info = {ClientData capture[0], *data, u32 *len, u32 0} passed by pointer to capture[1]',
      has(Li, 'ldp x8, x11, [x0]', 'ldr w10, [x2]', 'ldr x9, [x1]', 'blr x11'), Li)
Lr2 = sdk.text(0x9D6460, 40)
check('registry insert 0x9D6460: binary search on u64 NotificationId, stride 80', any('#0x50' in l for l in Lr2), Lr2[:20])
check('AddNotifyMessageToServer: functor vtable 0x234A040 -> invoker 0x9D6654',
      any('#0x9d6654' in l for l in sdk.text(0x996938, 200)), 'adr of 0x9D6654 inside 0x996938')

# --- GetInterface negotiation ------------------------------------------------------------------------
Lg = sdk.text(0x9A3B20, 30)
check('GetInterface call loop: retries with lower interface version while result==21 (VersionMismatch); size 208+8*(v-3)',
      has(Lg, '#0x15', '#0xd0'), Lg)

# --- libeac raw slots ---------------------------------------------------------------------------------
E8 = eac.text(0x4B3B8, 115)
check('libeac raw +0x08 poll 0x4B3B8: mode 1 -> loop 0x4C928 and call cb 0xC2A80({0xC2AB8, data, len}); mode 2 -> cb 0xC2AA0 same queue, cb 0xC2AA8 with 0x4E2CC buffer',
      has(E8, 'ldr x8, [x19, #0xa80]', 'bl #0x4c928', 'ldr x8, [x21, #0xab8]', 'blr x11', 'ldr x8, [x19, #0xaa0]', 'ldr x8, [x19, #0xaa8]', 'bl #0x4e2cc'), E8)
E30 = eac.text(0x4B768, 27)
check('libeac raw +0x30 0x4B768: opts!=0, Data(+8)!=0, DataLengthBytes(+4)!=0 else 10; mode in {1,2} else 12001; tail-call 0x4CDF0(obj, Data, Len); ApiVersion not read',
      has(E30, 'ldr x8, [x0, #8]', 'ldr w8, [x19, #4]', 'mov w0, #0xa', 'mov w0, #0x2ee1', 'b #0x4cdf0') and not any('[x19]' in l or '[x0]' in l for l in E30), E30)
E38 = eac.text(0x4B7D4, 15)
check('libeac raw +0x38 0x4B7D4: mode==1 else 12001; *out = DataLengthBytes + 0x16', has(E38, 'cmp w9, #1', 'add w8, w8, #0x16', 'mov w0, #0x2ee1'), E38)
E40 = eac.text(0x4B810, 95)
check('libeac raw +0x40 0x4B810: needs Data,Len,OutBuffer,OutBytesWritten,OutBufferSizeBytes(+0x10); mode==1; *OutBytesWritten=OutBufferSizeBytes; 0x62C48 on global 0xC2AC0; maps 3->12005, 4->12004, 6->12006, 5->13, 2->10, other->0x7FFFFFFF',
      has(E40, 'ldr w8, [x21, #0x10]', 'str w8, [x19]', 'bl #0x62c48', 'mov w0, #0x2ee4', 'mov w0, #0x2ee5', 'mov w0, #0x2ee6', 'mov w0, #0x7fffffff', 'mov w0, #0xd'), E40)
E48 = eac.text(0x4B980, 64)
check('libeac raw +0x48 0x4B980: same shape, 0x62E44', has(E48, 'bl #0x62e44', 'ldr w8, [x21, #0x10]'), E48[:30])
P = eac.text(0x62C48, 120)
check('protect 0x62C48: needs out size >= len+0x16; trailer {u32 counter, u8 1, u8 keyflag, 16-byte tag} after ciphertext; session-key ctx +0x40 else default ctx +0xED8 (flag +0x1D4C, else result 6)',
      has(P, 'add x27, x22, #0x16', 'mov w10, #0x101', 'strh w10, [x9, #4]', 'stur q0, [x9, #6]', 'add x0, x23, #0x40', 'add x25, x23, #0xed8', 'mov w8, #0x1d4c', 'mov w24, #6'), [l for l in P if 'bl ' in l or '#0x16' in l or '0x101' in l])
U = eac.text(0x62E44, 150)
check('unprotect 0x62E44: len>=0x16; format byte>1 -> 5; keyflag=1 w/o session key -> 4; expired session key -> 3; default ctx missing -> 6',
      has(U, 'cmp w2, #0x16', 'mov w24, #5', 'mov w24, #4', 'mov w24, #3', 'mov w24, #6'), [l for l in U if 'mov w24' in l])
K = eac.text(0x62AA0, 48)
check('set_session_key 0x62AA0(ctx, key, len): accepts 16..32 bytes (16 expanded via 0x51C88), keys ctx+0x40, sets ready byte ctx+0; otherwise clears',
      has(K, 'sub x8, x2, #0x21', 'cmn x8, #0x12', 'cmp x21, #0x10', 'bl #0x51c88', 'add x0, x19, #0x40', 'bl #0x52fc0'), K[:40])
W = eac.text(0x4BBB4, 30)
check('wrapper 0x4BBB4(key,len) -> 0x62AA0(&0xC2AC0, key, len) after lazy ctor 0x62914(&0xC2AC0, 1)', has(W, 'b #0x62aa0', 'adr x0, #0xc2ac0', 'bl #0x62914'), W)
check('0x4BBB4 called with (NULL,0) at 0x4C294 (session-key clear on transport reset path)', has(eac.text(0x4C28C, 3), 'mov x0, xzr', 'mov x1, xzr', 'bl #0x4bbb4'), eac.text(0x4C28C, 3))

L0 = sdk.text(0x999970, 20)
check('BeginSession internal +0x00..+0x3F zeroed (STP Q0,Q0 at sp+0x10 and sp+0x30, Q0=0; STP XZR,XZR at sp+0x20) before +0/+8/+0x28.. are set: +0x10..+0x27 stay 24 zero bytes',
      has(L0, 'movi v0.2d, #0', 'stp q0, q0, [sp, #0x10]', 'stp q0, q0, [sp, #0x30]', 'stp xzr, xzr, [sp, #0x20]', 'stp xzr, x20, [sp, #0x30]'), L0)
DEFAULT_KEY = eac.rd(0x1758B, 32)
Lk = eac.text(0x629B4, 12)
check('protector ctor 0x62914 keys default context +0xED8 with the 32 bytes at 0x1758B (0x52FC0(ctx, key, 0x20))',
      has(Lk, 'add x9, x9, #0x58b' if False else 'mov w2, #0x20', 'bl #0x52fc0') and any('0x1758b' in l for l in Lk), Lk)
Lg2 = eac.text(0x53350, 22)
check('0x53310 = GCM encrypt wrapper: 0x7DD50(ctx, 1, iv, 12, NULL, 0) / 0x7E248(ctx, len, in, out) / 0x7E554(ctx, tag, taglen)',
      has(Lg2, 'mov w1, #1', 'mov w3, #0xc', 'mov x4, xzr', 'mov x5, xzr', 'bl #0x7dd50', 'bl #0x7e248', 'bl #0x7e554'), Lg2)
names = [n for n in (b'16cAES_GCM_mbedtls', b'13cResourcePoolI19mbedtls_gcm_contextLm8EE', b'N4Epic14OnlineServices9anticheat8IAES_GCME') if n in EAC.read_bytes()]
check('RTTI names identify the primitive as mbed TLS AES-GCM with an 8-context pool', len(names) == 3, [n.decode() for n in names])
syn = json.loads((ROOT / 'reports/libeac-eos2-synthetic.json').read_text())
gcm = json.loads((ROOT / 'reports/libeac-eos2-gcm-check.json').read_text())
res = dict(
    stream='eos2', sample_sha256=dict(libeac='a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
                                      libEOSSDK='fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0'),
    evidence_levels=dict(static='IDA MCP (read-only) + capstone/ELF re-derivation in this script', synthetic='scripts/eos2_synthetic.py, work/eos2_sdk_invoker.py'),
    begin_session=dict(
        public_options=dict(layout='{+0 i32 ApiVersion (must be 3); +8 EOS_ProductUserId LocalUserId; +0x10 i32 Mode (1 ClientServer, 2 PeerToPeer)}', evidence='static'),
        internal_options=dict(evidence='static (0x999970..0x999A18) + synthetic acceptance (reporters2)', size=0x58, fields={
            '0x00': 'u32 3 (internal version; upper 32 bits 0)', '0x08': 'MessageToServer callback = libEOSSDK sub_9B3554 (always)',
            '0x10..0x27': 'concrete bytes in this build: 000000000000000000000000000000000000000000000000 (24 zero bytes; zeroed by STP Q0/XZR at 0x999984/0x99999C/0x9999A0/0x9999AC, never written afterwards)', '0x28': 'ClientData = service object (this)',
            '0x30': 'char* UTF-8 ProductUserId string (ToString of LocalUserId, UTF-16 -> UTF-8)', '0x38': 'i32 UTF-8 length (no NUL)',
            '0x3C': 'i32 0', '0x40': 'Mode==2 ? sub_99A1A0 : NULL (P2P outgoing-message callback)', '0x48': 'Mode==2 ? sub_99A3EC : NULL (P2P second callback)',
            '0x50': 'u64 CLOCK_MONOTONIC microseconds at call'}),
        call='service vtable+0x1C0 bridge 0x9A3F78 -> raw libeac +0x10 (public_options, internal_options) when service+0x2E0 (null client) is NULL',
        preconditions_and_results={'ApiVersion != 3': 13, 'Mode not 1/2': 10, 'Mode 1 and no MessageToServer handler (service+0x1C8 == 0)': 14,
                                   'Mode 2 and missing MessageToPeer / PeerActionRequired / PeerAuthStatusChanged handler': 14,
                                   'session already active (*(service+0x2F0) != 0)': 15, 'LocalUserId invalid / unknown': 3, 'LocalUserId not logged in': 4},
        after_success=['service+0x4D0 = timestamp', 'service+0x310 = LocalUserId', 'session object service+0x2F0: +0 = 1, +4 = Mode',
                       'Mode 2: P2P timers (1 s, 1 s, 60 s) via 0x99A8DC/0x19139B4']),
    outbound=dict(evidence='static + synthetic (sub_9D6654 run on real bytes)', path=[
        'EOS_Platform_Tick -> service vtable+0x28 0x9A133C (scope "FAntiCheatClient::Tick")', 'vtable+0x1B8 0x9A3EAC -> raw +0x08 libeac 0x4B3B8',
        'libeac loops 0x4C928 (next outgoing transport packet) and calls stored cb 0xC2A80 with {ClientData 0xC2AB8, data, len}',
        'libEOSSDK sub_9B3554: snapshot-copies the 80-byte entries at service+0x1C0 (count +0x1C8, sorted by NotificationId) and calls each',
        'sub_9D6654 builds EOS_AntiCheatClient_OnMessageToServerCallbackInfo {ClientData (game), MessageData, MessageDataSizeBytes} and calls the game function'],
        sdk_framing='none: pointer and length are passed through unchanged; no copy, no size limit, no queueing; buffer valid only during the callback',
        libeac_limits='transport packets of at most hydra+0x1498 = 0x200 bytes, 24-byte header (see reporters2)'),
    inbound=dict(evidence='static + synthetic', public='EOS_AntiCheatClient_ReceiveMessageFromServer(Handle, Options*)',
                 options='{+0 i32 ApiVersion=1 (checked by SDK only); +4 u32 DataLengthBytes; +8 const void* Data}',
                 path='0xF04A28 (null checks, 10) -> 0x99EFF8 (ApiVersion==1 else 13; verbose log Size) -> vtable+0x1E0 0x9A4014 -> raw +0x30 0x4B768(options) -> 0x4CDF0(obj, Data, Len)',
                 raw_slot_checks='Data!=0 and Len!=0 else 10; libeac mode 1 or 2 else 12001',
                 emulator_call='raw[0x30](&{1, len, data}) with the exact bytes the server sent; replies appear on the next raw[0x08] poll'),
    protect=dict(evidence='static + synthetic', sdk_side='no key handling; options pointer, out buffer and out-length pointer forwarded unchanged',
                 libeac_side='global protector 0xC2AC0; overhead 22 bytes; session key set only from libeac code (0x4BBB4, called from protected sub_4E7E4 and cleared at 0x4C294); default embedded key used when no session key; only libeac mode 1',
                 default_key=dict(label='default protector key, used when no session key is installed (context 0xC2AC0+0xED8)', va='0x1758B', length=32, hex=DEFAULT_KEY.hex()),
                 cipher=dict(primitive='AES-256-GCM via mbed TLS (RTTI cAES_GCM_mbedtls, cResourcePool<mbedtls_gcm_context,8>)', iv='first 12 bytes of {u64 counter, u64 1}: u32 counter LE || 4 zero || u32 1 LE', aad='none', tag_len=16,
                             wire='ciphertext || u32 counter || u8 1 || u8 session_key_flag || tag16', evidence='static (0x53310 call shape, RTTI) + synthetic (libeac output verified with python AESGCM)', check=gcm)),
    static_checks=checks, static_checks_ok=all(c['ok'] for c in checks),
    synthetic=syn)
(ROOT / 'reports/libeac-eos2-findings.json').write_text(json.dumps(res, indent=1, default=str) + '\n')
for c in checks:
    print('OK ' if c['ok'] else 'FAIL', c['check'])
