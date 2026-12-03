"""checksum2: provenance of the checksum seeds / multipliers in the synthetic natural JNI_OnLoad replay.
Records (a) every read of .rodata [0x12600,0x12A00) with PC, (b) every store whose value is one of the
known seeds / K constants (or their 32-bit halves), with PC and address. Evidence: synthetic.
Output: work/checksum2_provenance.json"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from checksum_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
WATCH = {0xC7A70E11B1D5A9F7: 'K_hash1', 0x0B670DE75B11D669: 'K_hash2',
         0x6BE067FFEDE22C5F: 'T1_K0', 0xE92FCB9F091DAA65: 'T1_K1', 0xA04A269122424079: 'T1_K2', 0xBCB3117B2C415DA1: 'T1_K3',
         0x0F3B5AD1A158B369: 'T2_K0', 0x42E525C58FEF6C69: 'T2_K1', 0x9BFA743A22BC35CF: 'T2_K2', 0x05EF864524F2C4A9: 'T2_K3',
         0x9B83C5576CF55287: 'REF1_K', 0x79298C6F09973729: 'REF2_K',
         0x69D05A721035876C: 'seed1_0', 0x4722772A6BF19AC9: 'seed1_1', 0xBD2EB90707E57EEF: 'seed1_2', 0xCE36B956164E2A2B: 'seed1_3',
         0xD9B58CAED613B5B2: 'seed2_0', 0x26DD358A8A9B465A: 'seed2_1', 0xED4F9AA2563F3EDF: 'seed2_2', 0x2D031AC51F452C73: 'seed2_3'}
reads, writes = [], []
SEEN = set()
state = {"armed": False, "n": 0}


def regs(u):
    return {"x20": hex(u.reg_read(arm.UC_ARM64_REG_X20)), "lr": hex(u.reg_read(arm.UC_ARM64_REG_LR))}


def on_read(u, acc, a, size, v, _):
    if len(reads) < 400:
        pc = u.reg_read(arm.UC_ARM64_REG_PC)
        reads.append({"pc": hex(pc), "addr": hex(a), "size": size,
                      "value": hex(int.from_bytes(u.mem_read(a, size), 'little')), **regs(u)})


def on_write(u, acc, a, size, v, _):
    if size == 8:
        v &= (1 << 64) - 1
        key = (v, u.reg_read(arm.UC_ARM64_REG_PC), a)
        if v in WATCH and key not in SEEN and len(writes) < 5000:
            SEEN.add(key)
            writes.append({"pc": hex(u.reg_read(arm.UC_ARM64_REG_PC)), "addr": hex(a), "value": hex(v), "name": WATCH[v], **regs(u)})


def arm_hooks(u, a, s, _):
    if not state["armed"]:
        state["armed"] = True
        u.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x12600, end=0x129FF)
        u.hook_add(UC_HOOK_MEM_WRITE, on_write)


def stop(u, a, s, _):
    state["n"] += 1
    if state["n"] >= 2: u.emu_stop()   # second 0x2F9554 entry = after pass-2 dispatch (natural)


trans = []
run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
    syscall_responses={113: 0}, stop=0x7400000, stateful_transitions=trans, max_transitions=33700,
    max_instructions=4_000_000_000, extra_hooks=[(0xD65BC, 0xD65BC, arm_hooks), (0x2F9554, 0x2F9554, stop)])
out = {"evidence": "synthetic natural JNI_OnLoad replay (artificial JNI/libc model)", "armed": state["armed"],
       "rodata_reads_0x12600_0x12A00": reads, "watched_writes": writes}
(ROOT / "scripts/checksum2_provenance.json").write_text(json.dumps(out, indent=1) + "\n")
print("reads", len(reads), "writes", len(writes))
