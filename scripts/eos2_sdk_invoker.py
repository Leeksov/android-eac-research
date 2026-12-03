"""eos2: run libEOSSDK's MessageToServer notification invoker sub_9D6654 on the real bytes.

sub_9D6654(capture, const void **data, const uint32_t *len) is the callable stored by
EOS_AntiCheatClient_AddNotifyMessageToServer (0x996938: capture = {ClientData, NotificationFn},
functor vtable 0x234A040). sub_9B3554 (the callback EOS hands to libeac as BeginSession internal
options +0x08) invokes it once per registered entry with the libeac-supplied pointer and length.
This script maps the PT_LOAD segments of libEOSSDK.so (IDA base 0, no relocations needed for this
leaf), supplies an artificial capture, message and a RET stub as the game's NotificationFn, and
reports the struct the game callback receives.  Synthetic; not runtime evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_ALL
from unicorn import arm64_const as A

SDK = Path(_REPO + '/scripts/native/libEOSSDK.so')
INVOKER = 0x9D6654
STK, TLS, DAT, STUB, STOP = 0x70000000, 0x71000000, 0x72000000, 0x73000000, 0x73000100

def run_invoker(client_data=0x1111222233334444, msg=b'\x00' * 24):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with SDK.open('rb') as f:
        e = ELFFile(f)
        for s in e.iter_segments():
            if s['p_type'] != 'PT_LOAD':
                continue
            lo = s['p_vaddr'] & ~0xFFF
            hi = (s['p_vaddr'] + s['p_memsz'] + 0xFFF) & ~0xFFF
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
            f.seek(s['p_offset']); uc.mem_write(s['p_vaddr'], f.read(s['p_filesz']))
    for base in (STK, TLS, DAT, STUB):
        uc.mem_map(base, 0x10000, UC_PROT_ALL)
    uc.mem_write(STUB, b'\xc0\x03\x5f\xd6')          # game NotificationFn: RET
    uc.mem_write(STOP, b'\xc0\x03\x5f\xd6')
    uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, TLS)
    uc.mem_write(TLS + 0x28, struct.pack('<Q', 0x5AFE5AFE5AFE5AFE))   # stack-guard value
    cap, pdata, plen, msgbuf = DAT, DAT + 0x100, DAT + 0x108, DAT + 0x1000
    uc.mem_write(cap, struct.pack('<QQ', client_data, STUB))
    uc.mem_write(msgbuf, msg)
    uc.mem_write(pdata, struct.pack('<Q', msgbuf))
    uc.mem_write(plen, struct.pack('<I', len(msg)))
    seen = {}
    def on_stub(u, addr, size, _):
        x0 = u.reg_read(A.UC_ARM64_REG_X0)
        raw = bytes(u.mem_read(x0, 0x18))
        cd, dp, ln, pad = struct.unpack('<QQII', raw)
        seen.update(info_ptr=hex(x0), info_raw=raw.hex(), ClientData=hex(cd), MessageData=hex(dp), MessageDataSizeBytes=ln,
                    pad_0x14=pad, data_is_caller_buffer=dp == msgbuf,
                    data_hex=bytes(u.mem_read(dp, ln)).hex() if dp and ln <= 0x1000 else None)
    uc.hook_add(UC_HOOK_CODE, on_stub, begin=STUB, end=STUB)
    uc.reg_write(A.UC_ARM64_REG_SP, STK + 0x8000)
    uc.reg_write(A.UC_ARM64_REG_X0, cap); uc.reg_write(A.UC_ARM64_REG_X1, pdata); uc.reg_write(A.UC_ARM64_REG_X2, plen)
    uc.reg_write(A.UC_ARM64_REG_X30, STOP)
    err = None
    try:
        uc.emu_start(INVOKER, STOP, count=10000)
    except Exception as ex:
        err = str(ex)
    return dict(evidence='synthetic: real libEOSSDK bytes for sub_9D6654, artificial capture/message, RET stub as game callback',
                input=dict(capture_client_data=hex(client_data), message_len=len(msg), message_buffer=hex(msgbuf)),
                game_callback_received=seen or None, error=err,
                layout='EOS_AntiCheatClient_OnMessageToServerCallbackInfo {+0 void* ClientData; +8 const void* MessageData; +0x10 u32 MessageDataSizeBytes}')

if __name__ == '__main__':
    import json
    print(json.dumps(run_invoker(), indent=1))
