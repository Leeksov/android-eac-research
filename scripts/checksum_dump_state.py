"""Synthetic natural JNI_OnLoad replay that dumps the complete Unicorn machine state
(all mapped regions + registers) at the first entry of 0x1DEA88 and of 0x295090,
so the checksum loops and their consumers can be replayed standalone.
Evidence: synthetic (artificial JNI/libc/clock model). Output: work/checksum_state_<hex>.pkl.zlib
"""
import pickle, sys, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from checksum_probe import run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
TARGETS = [int(a, 16) for a in (sys.argv[1:] or ["0x1dea88", "0x295090"])]
done = set()


def dump(u, address, size, _):
    if address in done: return
    done.add(address)
    regs = {}
    for n in [f"X{i}" for i in range(29)] + ["X29", "X30", "SP", "NZCV", "PC"]:
        regs[n] = u.reg_read(getattr(arm, "UC_ARM64_REG_" + n))
    for i in range(32):
        regs[f"Q{i}"] = u.reg_read(getattr(arm, f"UC_ARM64_REG_Q{i}"))
    regions = [(b, e, p, bytes(u.mem_read(b, e - b + 1))) for b, e, p in u.mem_regions()]
    out = ROOT / f"scripts/checksum_state_{address:x}.pkl.zlib"
    out.write_bytes(zlib.compress(pickle.dumps({"regs": regs, "regions": regions}), 6))
    print("dumped", hex(address), out, flush=True)
    if len(done) == len(TARGETS):
        u.emu_stop()


hooks = [(a, a, dump) for a in TARGETS]
trans = []
run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
    syscall_responses={113: 0}, stop=0x7400000, stateful_transitions=trans, max_transitions=33700,
    max_instructions=4_000_000_000, extra_hooks=hooks)
print("transitions", len(trans), "dumped", [hex(a) for a in done])
