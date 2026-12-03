"""proofs-B diagnostic: find which instruction writes ctx+0x310 in a Unicorn run of one handler."""
import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import devirt_probe
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

handler, state, terminal = (int(x, 16) for x in sys.argv[1:4])
orig_add = devirt_probe.Uc.hook_add
hits = []
def patched(self, kind, cb, *a, **k):
    return orig_add(self, kind, cb, *a, **k)
uc_holder = {}
orig_init = devirt_probe.Uc.__init__
def init(self, *a, **k):
    orig_init(self, *a, **k)
    def on_w(uc, access, address, size, value, user):
        if address < devirt_probe.CTX + 0x318 and address + size > devirt_probe.CTX + 0x310:
            hits.append((uc.reg_read(devirt_probe.UC_ARM64_REG_PC), address - devirt_probe.CTX, size, value))
    orig_add(self, UC_HOOK_MEM_WRITE, on_w)
devirt_probe.Uc.__init__ = init
regs = {}
print(devirt_probe.run(0, block_start=handler, context_state=state, stop=terminal, registers=regs)[2:])
data = Path(devirt_probe.LIB).read_bytes()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for pc, off, size, value in hits:
    print(hex(pc), hex(off), size, hex(value))
    for insn in md.disasm(data[pc - 16:pc + 8], pc - 16):
        print("   ", hex(insn.address), insn.mnemonic, insn.op_str)
