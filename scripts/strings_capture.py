"""strings stream: capture the on-the-fly string decryption of synthetic JNI_OnLoad.
Fix vs v1: read actual memory in the read hook (unicorn's `value` is unreliable for reads),
and capture writes of ANY size (expanded to bytes). For each plaintext byte written into the
small scratch buffers (JNI UTF arg buffers) record writing PC, destination offset, plaintext
byte, and the most recent .rodata read (addr+actual byte) that preceded it.
Evidence: synthetic machine replay (unicorn), artificial JNI/libc/syscall model; NOT Android."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, time
from collections import defaultdict
sys.path.insert(0, _REPO + '/scripts')
import devirt_probe as DP
from unicorn import Uc as _Uc
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_PC

W = _REPO + '/scripts/'
BUF_LO, BUF_HI = 0x7102000, 0x7103000
RODATA_LO, RODATA_HI = 0x10000, 0x31548

WRITES = []
# rolling window of recent rodata reads (addr, byte) for attribution
RECENT = []
RODATA_READS = []  # (pc, addr, byte)

def Uc(*a, **k):
    self = _Uc(*a, **k)
    def on_read(u, access, addr, size, value, _):
        if RODATA_LO <= addr < RODATA_HI:
            pc = u.reg_read(UC_ARM64_REG_PC)
            try:
                raw = u.mem_read(addr, size)
            except Exception:
                return
            b0 = raw[0]
            RECENT.append((addr, b0))
            if len(RECENT) > 8: RECENT.pop(0)
            RODATA_READS.append((hex(pc), hex(addr), b0, size))
    def on_write(u, access, addr, size, value, _):
        if BUF_LO <= addr < BUF_HI:
            pc = u.reg_read(UC_ARM64_REG_PC)
            vb = (value & ((1 << (8*size)) - 1)).to_bytes(size, 'little')
            for i, bv in enumerate(vb):
                WRITES.append(dict(pc=hex(pc), dst=hex(addr+i), val=bv, size=size,
                                   recent=[(hex(a), b) for a, b in RECENT[-4:]]))
    self.hook_add(UC_HOOK_MEM_READ, on_read, None, RODATA_LO, RODATA_HI)
    self.hook_add(UC_HOOK_MEM_WRITE, on_write, None, BUF_LO, BUF_HI)
    return self
DP.Uc = Uc

JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
if __name__ == '__main__':
    LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    t0 = time.time(); jni = []; stop_info = {}
    _, _, pc, _, error = DP.run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
                                syscall_responses={113: 0}, stop=0x7400000, max_transitions=LIMIT,
                                stop_info=stop_info, max_instructions=2_000_000_000, jni_calls=jni)
    out = dict(seconds=round(time.time()-t0,1), stop_pc=hex(pc), error=error, transitions=LIMIT,
               n_writes=len(WRITES), n_rodata_reads=len(RODATA_READS),
               jni_calls=[dict(index=i, x1=hex(b), text=s) for i,a,b,s,r in jni],
               writes=WRITES, rodata_reads=RODATA_READS)
    json.dump(out, open(W+'strings_capture.json','w'))
    print('done', out['seconds'], 'stop', out['stop_pc'], error, 'writes', len(WRITES), 'rd', len(RODATA_READS))
