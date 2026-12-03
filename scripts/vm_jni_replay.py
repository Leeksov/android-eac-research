"""vm stream: unpatched synthetic JNI_OnLoad replay (same model as trace_jni_natural_1dea88_exit.py) with
extra instrumentation:
  * gateway events (protected-function entry, native call via X16, call via X8, SVC, return-to-caller, tail jump,
    stack adjust 0xC833C/0xCAA70, in-context intrinsics) interleaved with handler transitions;
  * every data read whose address falls inside the ELF image, aggregated per PC (to test for bytecode/table fetch).
Evidence: synthetic machine replay (unicorn), artificial JNI/libc/syscall model; NOT Android runtime."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys, time
from collections import defaultdict
sys.path.insert(0, _REPO + '/scripts')
import devirt_probe as DP
from unicorn import Uc as _Uc
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_MEM_READ
from unicorn.arm64_const import *
import vm_index as V

W = _REPO + '/scripts/'
GK = {int(r['site'], 16): r for r in json.load(open(W + 'vm_gateway_kinds.json'))['sites']}
ENT = json.load(open(W + 'vm_entries_raw.json'))
CONT = {}  # block start -> (kind, site)
for s, g in GK.items():
    c = s + 8
    if g['core'] == 'save_context':
        CONT[c] = ('entry_save' if not g['is_post_call_resave'] else 'post_call_resave', s)
    else:
        CONT[c] = (g['kind'], s)
ENTRY_SAVE = {int(e['save_site'], 16) + 8: e['stubs'][0]['stub'] for e in ENT}
INTRINSIC_HEADS = {}
for a in range(0xC8000, 0xD9000, 4):
    i0 = V.insn_at(a)
    if i0 is None: continue
    t = f'{i0.mnemonic} {i0.op_str}'
    if t == 'ldr x30, [sp, #0x310]' or (t.startswith('ldr x0, [sp, #0x2') and (V.insn_at(a + 4) and V.insn_at(a + 4).op_str == 'x30, [sp, #0x310]')):
        seq = []
        for k in range(7):
            x = V.insn_at(a + 4 * k); seq.append(f'{x.mnemonic} {x.op_str}' if x else '?')
            if x and x.mnemonic == 'br': break
        INTRINSIC_HEADS[a] = '; '.join(seq)
STACK_ADJ = {0xC833C: (0x310, 0x318), 0xCAA70: (0x320, 0x328)}
SEG = [(0x0, 0x31548, 'ro'), (0x35550, 0xB4A00, 'text'), (0xB4A00, 0xB5160, 'plt'), (0xB9160, 0xBE188, 'data.rel.ro'),
       (0xBE188, 0xBE570, 'init/dyn/got'), (0xBE570, 0xBE928, 'got.plt'), (0xC2928, 0xC29D8, 'data'), (0xC29E0, 0xC7770, 'bss'), (0xC8000, 0x304000, 'prot')]
def seg(a):
    for lo, hi, n in SEG:
        if lo <= a < hi: return n
    return 'img_other'

EVENTS = []; READS = defaultdict(lambda: dict(n=0, lo=None, hi=None, segs=set(), addrs=set()))
TRANS = []

def Uc(*a, **k):
        self = _Uc(*a, **k)
        def ctxq(u, off):
            return int.from_bytes(u.mem_read(u.reg_read(UC_ARM64_REG_SP) + off, 8), 'little')
        def on_block(u, addr, size, _):
            ti = len(TRANS)
            if addr in CONT:
                kind, site = CONT[addr]
                ev = dict(t=ti, kind=kind, site=hex(site))
                if kind == 'entry_save': ev['stub'] = ENTRY_SAVE.get(addr)
                if kind in ('call_state_target', 'tailjump_state_target'): ev['callee'] = hex(u.reg_read(UC_ARM64_REG_X16))
                if kind in ('call_x8', 'syscall_x8'): ev['x8'] = hex(u.reg_read(UC_ARM64_REG_X8))
                if kind in ('call_state_target', 'tailjump_state_target', 'call_x8', 'syscall_x8', 'return_to_native_caller'):
                    ev['x0_3'] = [hex(u.reg_read(r)) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
                    ev['x30'] = hex(u.reg_read(UC_ARM64_REG_X30))
                    ev['sp_after'] = hex(u.reg_read(UC_ARM64_REG_SP) + 0x340)
                if kind in ('post_call_resave', 'entry_save'): ev['x0_saved'] = hex(ctxq(u, 0x1d8)); ev['x1_saved'] = hex(ctxq(u, 0x1c0))
                EVENTS.append(ev)
            elif addr in STACK_ADJ:
                a, b = STACK_ADJ[addr]
                d = ctxq(u, a); d = d - (1 << 64) if d >> 63 else d
                EVENTS.append(dict(t=ti, kind='stack_adjust', gateway=hex(addr), delta=d, continuation=hex(ctxq(u, b)), ctx=hex(u.reg_read(UC_ARM64_REG_SP))))
            elif addr in INTRINSIC_HEADS:
                EVENTS.append(dict(t=ti, kind='intrinsic', gateway=hex(addr), op=INTRINSIC_HEADS[addr], continuation=hex(ctxq(u, 0x310))))
        def on_read(u, access, addr, size, value, _):
            pc = u.reg_read(UC_ARM64_REG_PC)
            r = READS[pc]; r['n'] += 1; r['segs'].add(seg(addr))
            r['lo'] = addr if r['lo'] is None else min(r['lo'], addr); r['hi'] = addr if r['hi'] is None else max(r['hi'], addr)
            if len(r['addrs']) < 64: r['addrs'].add(addr)
        self.hook_add(UC_HOOK_BLOCK, on_block, None, 0xC8000, 0xD9000)
        self.hook_add(UC_HOOK_MEM_READ, on_read, None, 0x0, 0x304000)
        return self
DP.Uc = Uc

JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
if __name__ == '__main__':
    LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 else 40000
    t0 = time.time(); syscalls, stop_info, libc, jni = [], {}, [], []
    _, _, pc, _, error = DP.run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
                                syscall_responses={113: 0}, syscall_calls=syscalls, stop=0x7400000, stateful_transitions=TRANS,
                                max_transitions=LIMIT, stop_info=stop_info, max_instructions=2_000_000_000, libc_calls=libc, jni_calls=jni)
    reads = {hex(pc): dict(n=r['n'], lo=hex(r['lo']), hi=hex(r['hi']), segs=sorted(r['segs']), distinct=len(r['addrs']), sample=[hex(x) for x in sorted(r['addrs'])[:8]]) for pc, r in READS.items()}
    out = dict(sample_sha256='a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191', evidence=__doc__, seed=0, transition_limit=LIMIT,
               seconds=round(time.time() - t0, 1), stop_pc=hex(pc), error=error, stop_info=stop_info,
               transitions=TRANS, events=EVENTS, image_reads_by_pc=reads,
               libc_calls=[dict(name=n, a0=hex(a), a1=hex(b), a2=hex(c)) for n, a, b, c in libc],
               jni_calls=[dict(index=i, x0=hex(a), x1=hex(b), text=s, ret=hex(r)) for i, a, b, s, r in jni],
               syscalls=[dict(nr=s[0], a0=hex(s[1]), a1=hex(s[2]), a2=hex(s[3]), note=s[4]) for s in syscalls])
    json.dump(out, open(W + 'vm_jni_replay_trace.json', 'w'))
    print('done', out['seconds'], out['stop_pc'], error, len(TRANS), len(EVENTS), len(reads))
