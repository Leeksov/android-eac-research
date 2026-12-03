"""checksum2: which .rodata qwords feed the seeds / multipliers written by the setup handlers.
machine replay of a single handler visit from a captured synthetic frame (unmodified code), with one
.rodata qword patched at a time; reports which ctx slots change. Evidence: machine (synthetic frame)."""
import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from checksum_lib import Machine
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE

ROOT = Path(__file__).resolve().parents[1]
CAP = json.loads((ROOT / 'scripts/checksum_capture_natural.json').read_text())
SLOTS = (0x80, 0x110, 0x118, 0x1F0, 0x200, 0x238, 0x240, 0x248, 0x250, 0x2B0, 0x360, 0x368, 0x370, 0x378, 0x380, 0x388, 0x390, 0x398)


def visit(handler, state_hex, patch=None, stops=()):
    row = next(r for r in CAP['snapshots'][hex(handler)] if r['state'] == state_hex)
    f = bytes.fromhex(row['frame_hex']); cp = int(row['context_pointer'], 16)
    m = Machine(patch); uc = m.uc
    uc.mem_write(cp, f); uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, cp - 0x400)
    st = {}
    def stop(u, a, s, _):
        if st.get('go'): u.emu_stop()
        st['go'] = 1
    uc.hook_add(UC_HOOK_CODE, stop, begin=handler, end=handler)
    for a in stops: uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: u.emu_stop(), begin=a, end=a)
    try: uc.emu_start(handler, 0xD4D50, count=400000)
    except Exception as e: return None, str(e)
    before = {o: int.from_bytes(f[o:o + 8], 'little') for o in SLOTS if o + 8 <= len(f)}
    after = {o: int.from_bytes(uc.mem_read(cp + o, 8), 'little') for o in SLOTS}
    return before, after


def main():
    out = {'evidence': 'machine replay of one handler visit from a captured synthetic frame'}
    for handler, st, rd in ((0x27DB90, '0x6f54b19b71fb1acd', (0x12670, 0x12678, 0x127C0, 0x127C8, 0x12980)),
                            (0x27771C, '0x92ae169001522577', (0x127D0, 0x127D8, 0x12650, 0x12658, 0x129E0, 0x129E8, 0x129F0))):
        before, base = visit(handler, st)
        res = {'frame_before': {hex(k): hex(v) for k, v in before.items()}, 'after': {hex(k): hex(v) for k, v in base.items()}, 'patched': {}}
        for a in rd:
            _, af = visit(handler, st, patch={a: b'\x5a' * 8})
            res['patched'][hex(a)] = sorted(hex(o) for o in SLOTS if af[o] != base[o])
        # are the multipliers state-independent? randomise each frame qword in turn
        import random
        rng = random.Random(1); row = next(r for r in CAP['snapshots'][hex(handler)] if r['state'] == st)
        f = bytes.fromhex(row['frame_hex']); cp = int(row['context_pointer'], 16)
        kslots = (0x80, 0x1F0, 0x248, 0x250, 0x2B0)
        sens = {}
        for o in range(0, len(f), 8):
            g = bytearray(f); g[o:o + 8] = rng.getrandbits(64).to_bytes(8, 'little')
            m = Machine(); uc = m.uc
            uc.mem_write(cp, bytes(g)); uc.reg_write(arm.UC_ARM64_REG_X20, cp); uc.reg_write(arm.UC_ARM64_REG_SP, cp - 0x400)
            stt = {}
            def stop(u, a, s, _, stt=stt):
                if stt.get('go'): u.emu_stop()
                stt['go'] = 1
            uc.hook_add(UC_HOOK_CODE, stop, begin=handler, end=handler)
            try:
                uc.emu_start(handler, 0xD4D50, count=400000)
                v = [int.from_bytes(uc.mem_read(cp + k, 8), 'little') for k in kslots]
                if v != [base[k] for k in kslots]: sens[hex(o)] = 'multiplier changed'
            except Exception:
                sens[hex(o)] = 'emulation error (address/state slot)'
        res['multiplier_sensitivity_to_frame_qwords'] = sens
        out[hex(handler)] = res
        print(hex(handler), json.dumps(res, indent=1))
    (ROOT / 'scripts/checksum2_kprov_result.json').write_text(json.dumps(out, indent=1) + '\n')


if __name__ == '__main__':
    main()
