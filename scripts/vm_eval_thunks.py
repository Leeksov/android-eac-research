"""vm stream: machine-replay (unicorn) of the 88 save-continuations not matched by the literal-thunk recogniser.
Runs from the continuation to its first BR/RET with X20=ctx (ctx+8=-0xB62), records ctx writes and BR target.
Evidence: machine replay on exact ELF bytes, inputs fixed (image delta) and other ctx bytes zero."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *
sys.path.insert(0, _REPO + '/scripts')
import vm_index as V
from vm_dis import SEGS, DATA, insn_at
W = _REPO + '/scripts/'
CTX = 0x7000000

def mk():
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); uc.mem_map(0, 0x305000, UC_PROT_ALL)
    for v, o, fs, ms, fl in SEGS: uc.mem_write(v, DATA[o:o+fs])
    uc.mem_map(CTX - 0x10000, 0x20000, UC_PROT_ALL); return uc

def eval_thunk(x, ctx_init=None, max_insn=4000):
    uc = mk(); uc.mem_write(CTX, b'\0' * 0x400)
    uc.mem_write(CTX + 8, ((-0xB62) & (2**64 - 1)).to_bytes(8, 'little'))
    for o, v in (ctx_init or {}).items(): uc.mem_write(CTX + o, v.to_bytes(8, 'little'))
    uc.reg_write(UC_ARM64_REG_X20, CTX); uc.reg_write(UC_ARM64_REG_SP, CTX)
    writes = {}; res = {}
    def on_w(u, a, addr, size, val, _):
        if CTX <= addr < CTX + 0x400: writes[addr - CTX] = (size, val & (2**(8*size)-1))
    def on_c(u, addr, size, _):
        i = insn_at(addr)
        if i is None: res['stop'] = ('undecoded', addr); u.emu_stop(); return
        if i.mnemonic in ('br', 'ret', 'blr', 'svc') or (i.mnemonic == 'b' and int(i.op_str.lstrip('#'), 16) in (V.SAVE, V.RESTORE, V.RESTORE_CALL)):
            reg = i.op_str if i.mnemonic in ('br', 'blr') else None
            tgt = u.reg_read(getattr(arm := __import__('unicorn.arm64_const', fromlist=['x']), 'UC_ARM64_REG_' + reg.upper())) if reg else None
            res['stop'] = (f'{i.mnemonic} {i.op_str}', addr, tgt); u.emu_stop()
    uc.hook_add(UC_HOOK_MEM_WRITE, on_w); uc.hook_add(UC_HOOK_CODE, on_c)
    try: uc.emu_start(x, 0, count=max_insn)
    except Exception as e: res['error'] = str(e)
    return res, writes

def main():
    gk = json.load(open(W + 'vm_gateway_kinds.json'))['sites']
    other = sorted({int(r['continue_to'], 16) for r in gk if r.get('continue_kind') == 'other'} |
                   {int(r['return_continuation'], 16) for r in gk if r.get('return_continuation_kind') == 'other'})
    out = []
    for x in other:
        res, w = eval_thunk(x)
        st = res.get('stop'); tgt = st[2] if st and len(st) > 2 else None
        rec = dict(start=hex(x), stop=st[0] if st else None, stop_pc=hex(st[1]) if st else None, br_target=hex(tgt) if tgt is not None else None,
                   ctx_writes={hex(k): hex(v[1]) for k, v in sorted(w.items())}, error=res.get('error'))
        if tgt is not None:
            b = V.b_target(tgt); rec['br_target_first_branch'] = hex(b) if b else None
            rec['br_target_is_handler'] = b in V.handlers() if b else False
        out.append(rec)
    return out

if __name__ == '__main__':
    out = main()
    from collections import Counter
    print(Counter(r['stop'] for r in out))
    for r in out[:30]: print(r['start'], r['stop'], r['br_target'], r.get('br_target_first_branch'), r.get('br_target_is_handler'), r['ctx_writes'])
    json.dump(out, open(W + 'vm_unrecognised_thunks.json', 'w'), indent=1)
