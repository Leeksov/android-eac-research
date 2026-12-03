"""Diagnose the PC-0 stop of the original devirt_probe JNI_OnLoad replay.

Runs devirt_probe.run unchanged (same arguments as
trace_jni_natural_1dea88_exit.py 40000) but wraps the Unicorn class so that a
few extra read-only observation hooks are attached: registers/memory at the
virtual call 0x52834..0x52848, the caller of 0x52810, and a block log of the
last transitions.  devirt_probe.py itself is not modified.  Synthetic only.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import devirt_probe  # noqa: E402
from unicorn import Uc  # noqa: E402
from unicorn import arm64_const as arm  # noqa: E402
from unicorn.unicorn_const import UC_HOOK_CODE  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
obs = {"vcall": [], "fn_52810_entry": [], "plt_hits": []}


def rd(uc, a, n=8):
    try:
        return int.from_bytes(uc.mem_read(a, n), "little")
    except Exception:
        return None


def ObservedUc(*a, **k):
    self = Uc(*a, **k)
    if True:

        def at(uc, address, size, _):
            x = {f"x{i}": hex(uc.reg_read(getattr(arm, f"UC_ARM64_REG_X{i}"))) for i in (0, 8, 19, 20, 21, 30)}
            x["pc"] = hex(address)
            x["sp"] = hex(uc.reg_read(arm.UC_ARM64_REG_SP))
            if address == 0x52848:
                obj = uc.reg_read(arm.UC_ARM64_REG_X0)
                vt = rd(uc, obj)
                x["object"] = hex(obj)
                x["vtable_ptr"] = hex(vt) if vt is not None else None
                x["vtable_slot_0x18"] = hex(rd(uc, vt + 0x18)) if vt is not None else None
            if len(obs["vcall"]) < 64:
                obs["vcall"].append(x)

        def entry(uc, address, size, _):
            if len(obs["fn_52810_entry"]) < 16:
                obs["fn_52810_entry"].append({"lr": hex(uc.reg_read(arm.UC_ARM64_REG_X30)), "w1": hex(uc.reg_read(arm.UC_ARM64_REG_X1) & 0xFFFFFFFF)})

        self.hook_add(UC_HOOK_CODE, at, begin=0x52828, end=0x52848)
        self.hook_add(UC_HOOK_CODE, entry, begin=0x52810, end=0x52810)

        def plt(uc, address, size, _):
            if (address - 0xB4A20) % 16 == 0 and len(obs["plt_hits"]) < 100000:
                obs["plt_hits"].append((hex(address), hex(uc.reg_read(arm.UC_ARM64_REG_X30))))
        self.hook_add(UC_HOOK_CODE, plt, begin=0xB4A20, end=0xB515F)
    return self


devirt_probe.Uc = ObservedUc
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
transitions, blocks, libc = [], [], []
stop_info = {}
_, _, pc, mapped, error = devirt_probe.run(
    0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
    syscall_responses={113: 0}, stop=0x7400000, stateful_transitions=transitions,
    max_transitions=40000, stop_info=stop_info, max_instructions=2_000_000_000,
    libc_calls=libc, block_log_window=(33600, 40000, blocks))
# imports whose PLT entry was executed but which devirt_probe does not hook
names = {}
from elftools.elf.elffile import ELFFile  # noqa: E402
with devirt_probe.LIB.open("rb") as f:
    elf = ELFFile(f)
    rp = elf.get_section_by_name(".rela.plt")
    sym = elf.get_section(rp.header.sh_link)
    for r in rp.iter_relocations():
        names[0xB4A20 + 16 * ((r["r_offset"] - 0xBE588) // 8)] = sym.get_symbol(r["r_info_sym"]).name
hooked = set()
for k in ("libc_names",):
    pass
plt_counts = {}
for a, lr in obs["plt_hits"]:
    key = names.get(int(a, 16), a)
    plt_counts[key] = plt_counts.get(key, 0) + 1
result = {
    "scope": "original devirt_probe model, unchanged arguments; extra observation hooks only; synthetic",
    "stop_pc": hex(pc), "error": error, "stop_info": stop_info, "transitions": len(transitions),
    "last_transitions": transitions[-6:],
    "last_blocks": [(i, hex(a)) for i, a in blocks[-60:]],
    "virtual_call_observations": obs["vcall"][-12:],
    "fn_52810_entries": obs["fn_52810_entry"],
    "plt_entries_executed": plt_counts,
    "libc_calls_tail": [(n, hex(a0), hex(a1), hex(a2)) for n, a0, a1, a2 in libc[-20:]],
    "automapped": [(acc, hex(p)) for acc, p in mapped],
}
out = ROOT / "reports/libeac-model-devirt-pc0-diagnosis.json"
out.write_text(json.dumps(result, indent=1) + "\n")
print(json.dumps({k: result[k] for k in ("stop_pc", "error", "transitions", "virtual_call_observations", "fn_52810_entries")}, indent=1))
