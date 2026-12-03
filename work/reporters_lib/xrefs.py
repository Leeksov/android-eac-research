"""Linear-sweep xref index for readable .text [0x35550,0xB4A00) (static)."""
import pickle, os, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elfimg import Image
CACHE = os.path.join(os.path.dirname(__file__), 'xrefs.pkl')
def build(lo=0x35550, hi=0xb4a00):
    I = Image(); md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    calls = {}; data = {}; adrp = {}
    code = bytes(I.mem[lo:hi])
    a = lo
    while a < hi:
        got = False
        for ins in md.disasm(code[a-lo:], a):
            got = True
            m, op = ins.mnemonic, ins.op_str
            if m in ('bl', 'b') and op.startswith('#'):
                calls.setdefault(int(op[1:], 16), []).append((ins.address, m))
            elif m == 'adr':
                data.setdefault(int(op.split('#')[1], 16), []).append(ins.address)
            elif m == 'adrp':
                reg = op.split(',')[0]; adrp[reg] = (int(op.split('#')[1], 16), ins.address)
            elif m in ('add', 'ldr', 'str', 'ldrb', 'strb', 'ldrh', 'strh', 'ldp', 'stp', 'ldrsw', 'ldur', 'stur') and '#' in op:
                parts = [p.strip() for p in op.replace('[', '').replace(']', '').replace('!', '').split(',')]
                base = parts[1] if m == 'add' else (parts[2] if m in ('ldp', 'stp') else parts[1])
                if base in adrp and ins.address - adrp[base][1] < 64:
                    try:
                        imm = int(parts[-1].split('#')[1], 16)
                        data.setdefault(adrp[base][0] + imm, []).append(ins.address)
                    except Exception:
                        pass
            a = ins.address + 4
        if not got or a < hi:
            a += 4
    return calls, data
def load():
    if os.path.exists(CACHE):
        return pickle.load(open(CACHE, 'rb'))
    r = build(); pickle.dump(r, open(CACHE, 'wb')); return r
if __name__ == '__main__':
    calls, data = load()
    for t in sys.argv[1:]:
        t = int(t, 16)
        print(hex(t), 'calls:', [(hex(a), m) for a, m in calls.get(t, [])][:40], 'data:', [hex(a) for a in data.get(t, [])][:40])
