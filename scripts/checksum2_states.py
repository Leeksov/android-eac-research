"""checksum2: dump full machine states at each visit of the checksum consumers.
Starts from the dumped synthetic states (checksum_state_1dea88/295090), unmodified code.
Evidence level of anything derived: machine replay from a synthetic starting state.
Output: work/checksum2_states_{pass1,pass2}.pkl.zlib = list of (label, pc, visit#, state)
"""
import pickle, sys, time, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn.unicorn_const import UC_HOOK_CODE
from checksum_replay import machine, snapshot

ROOT = Path(__file__).resolve().parents[1]
PASSES = {
    "pass1": (0x1DEA88, [0x266344, 0x36BD8, 0x124120, 0x15E750, 0x16059C], 0x16059C),
    "pass2": (0x295090, [0x1F9094, 0x27771C, 0x36C9C, 0x2F9554], 0x2F9554),
}


def run(name):
    start, pcs, final = PASSES[name]
    uc, pc, cp = machine(start)
    got = []; cnt = {}
    def hook(u, a, s, _):
        cnt[a] = cnt.get(a, 0) + 1
        got.append((hex(a), a, cnt[a], snapshot(u)))
        print(name, hex(a), cnt[a], flush=True)
        if a == final: u.emu_stop()
    for a in pcs:
        uc.hook_add(UC_HOOK_CODE, hook, begin=a, end=a)
    t = time.time()
    uc.emu_start(pc, 1 << 48, count=3_000_000_000)
    print(name, "faults", uc.faults, "secs", time.time() - t)
    (ROOT / f"scripts/checksum2_states_{name}.pkl.zlib").write_bytes(zlib.compress(pickle.dumps(got), 6))


if __name__ == "__main__":
    for n in sys.argv[1:] or PASSES:
        run(n)
