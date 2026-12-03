"""Resolve the per-site AArch64 syscall number of each restore-context SVC
gateway (core 0xC800C) by synthetic emulation.

Method (synthetic, no Android runtime evidence):
  * Reuse devirt_probe.run to enter a reporter callback from its entry point,
    exactly as reporters_detection_differential.py does.
  * Monkeypatch devirt_probe.Uc (same technique the existing differential
    script uses) to add a UC_HOOK_CODE over the 43 gateway SVC addresses plus
    the 33 inline SVC addresses.  At each SVC the hook records (pc, X8, X0..X5)
    BEFORE devirt_probe's own syscall hook services the call, so we observe the
    virtual X8 (= syscall number restored from ctx+0x2D0) at every site.
  * Drive root / memory / integrity reporters with "everything present and
    succeeds" inputs so every sequential probe branch is taken and every
    distinct wrapper call-site executes at least once.

Each gateway SVC site maps 1:1 to one syscall number (one original protected
syscall instruction), so a single observation resolves a site.  Output merges
these observations with the ones already present in existing model2 traces.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "reporters_lib"))
import devirt_probe  # noqa: E402
from unicorn import Uc as _RealUc  # noqa: E402
from unicorn.unicorn_const import UC_HOOK_CODE  # noqa: E402
from unicorn import arm64_const as arm  # noqa: E402

ROOT = Path(_REPO + "")

# 43 gateway SVC sites + 33 inline SVC sites (from the static scan).
GW = json.loads((ROOT / "reports/libeac-gateways.json").read_text())
GATEWAY_SVC = {int(r["continuation"], 16) + 8 for r in GW["candidates"]
               if r["kind"] == "restore_context" and r["continuation_third"].startswith("svc ")}
ALL_SVC = set(devirt_probe.SVC_ADDRS) | GATEWAY_SVC

OBS = {}  # pc(int) -> dict(number, sample args)


def _logger_uc(*a, **k):
    uc = _RealUc(*a, **k)

    def on_any_svc(_uc, address, size, _u):
        if address not in ALL_SVC:
            return
        nr = _uc.reg_read(arm.UC_ARM64_REG_X8)
        args = [_uc.reg_read(getattr(arm, f"UC_ARM64_REG_X{i}")) for i in range(6)]
        a1txt = None
        try:
            a1txt = bytes(_uc.mem_read(args[1], 128)).split(b"\0", 1)[0].decode("utf-8", "replace")
        except Exception:
            pass
        rec = OBS.setdefault(address, {"number": nr, "args_samples": [], "arg1_text_samples": []})
        if len(rec["args_samples"]) < 3:
            rec["args_samples"].append([hex(x) for x in args])
            if a1txt and all(32 <= ord(c) < 127 for c in a1txt):
                if a1txt not in rec["arg1_text_samples"]:
                    rec["arg1_text_samples"].append(a1txt)
    uc.hook_add(UC_HOOK_CODE, on_any_svc)
    return uc


devirt_probe.Uc = _logger_uc


def maps(*lines):
    return b"".join(l.encode() + b"\n" for l in lines)


SYS = "00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so"
SMP = "7f000000-7f001000 rwxp 00000000 00:00 0 /data/local/tmp/libsample.so"

# syscall_responses: openat(56)->fd 3, write(64)->bytes, fstatat(79)->0 (exists),
# read(63) served from read_data_by_fd, close(57)->0, clock_gettime(113)->0,
# getpid(172)->4242, lseek(62)->0, and a broad set so unexpected numbers succeed.
BROAD = {n: 0 for n in range(400)}
BROAD.update({56: 3, 64: 64, 79: 0, 57: 0, 63: 0, 113: 0, 172: 4242, 80: 0, 67: 0})

# A generic file blob that most sequential parsers tolerate (maps-like line for
# the memory reporter; harmless text for others).  Served for every fd.
GENERIC = maps(SYS, SMP) + b"\0" * 64

def R(over=None):
    d = dict(BROAD)
    if over:
        d.update(over)
    return d


MAGISK_CTX = b"u:r:magisk:s0\0"
CASES = {
    # root callback 0x3AD80 -> protected 0xD39DC (per reporters pipeline).
    "root_all_present_success": (0xD39DC, dict(
        syscall_responses=R(),
        read_data_by_fd={fd: GENERIC for fd in range(3, 40)},
        property_values={"ro.debuggable": "1", "ro.dalvik.vm.native.bridge": "libzygisk.so"},
    )),
    "root_selinux_write_ok_readback_magisk": (0xD39DC, dict(
        syscall_responses=R({56: 3, 64: 13, 63: len(MAGISK_CTX), 57: 0, 79: -2, 113: 0}),
        read_data_by_fd={fd: MAGISK_CTX for fd in range(3, 40)},
    )),
    "root_selinux_write_fail": (0xD39DC, dict(
        syscall_responses=R({56: 3, 64: -13, 63: 0, 57: 0, 79: -2, 113: 0}),
        read_data_by_fd={fd: b"" for fd in range(3, 40)},
    )),
    "root_nothing_found": (0xD39DC, dict(
        syscall_responses=R({56: -2, 64: -13, 63: 0, 57: 0, 79: -2, 113: 0}),
        read_data_by_fd={fd: b"" for fd in range(3, 40)},
    )),
    "root_su_exists_only": (0xD39DC, dict(
        syscall_responses=R({56: -2, 64: -13, 63: 0, 57: 0, 79: 0, 113: 0}),
        read_data_by_fd={fd: b"" for fd in range(3, 40)},
    )),
    "root_mountinfo_magisk": (0xD39DC, dict(
        syscall_responses=R({56: 3, 64: -13, 63: 0, 57: 0, 79: -2, 113: 0}),
        read_data_by_fd={fd: maps("0 0 0:0 / /system rw - ext4 /dev/magisk/block") for fd in range(3, 40)},
        property_values={"ro.dalvik.vm.native.bridge": "libhoudini.so"},
    )),
    # memory callback 0x3BDA8: exec-mapping present (pushes a record -> PRNG path).
    "memory_exec_mappings": (0x3BDA8, dict(
        syscall_responses=R({56: 3, 57: 0, 63: 0, 113: 0}),
        read_data_by_fd={fd: maps(SYS, SMP) for fd in range(3, 40)},
    )),
    "memory_empty": (0x3BDA8, dict(
        syscall_responses=R({56: 3, 57: 0, 63: 0, 113: 0}),
        read_data_by_fd={fd: b"" for fd in range(3, 40)},
    )),
    # integrity callback 0x3FB00 (mostly inline helpers, included for completeness).

    "sandbox_cb": (0x3D334, dict(syscall_responses=R(), read_data_by_fd={fd: b"\0"*256 for fd in range(3,40)},
        property_values={}, simulate_getenv=True, jni_responses={i:0 for i in range(256)})),
    "hardware_cb": (0x37E5C, dict(syscall_responses=R(), read_data_by_fd={fd: b"\0"*256 for fd in range(3,40)},
        simulate_getenv=True, jni_responses={i:0 for i in range(256)})),
    "integrity_default": (0x3FB00, dict(
        syscall_responses=R({56: 3, 63: 0, 57: 0, 113: 0}),
        read_data_by_fd={fd: b"\0" * 256 for fd in range(3, 40)},
    )),
}


def main():
    per_case = {}
    for name, (entry, kw) in CASES.items():
        before = set(OBS)
        for seed in (0, 1):
            tr, info, regs, sc = [], {}, {}, []
            try:
                devirt_probe.run(seed, from_entry=True, entry_addr=entry, entry_x0=0x7200000,
                                 simulate_libc=True, stop=0x7400000, max_instructions=6_000_000,
                                 stateful_transitions=tr, max_transitions=4000, stop_info=info,
                                 registers=regs, syscall_calls=sc, **kw)
            except Exception as exc:
                info["exception"] = str(exc)
        per_case[name] = {"entry": hex(entry), "stop_info": info,
                          "new_gateway_sites": sorted(hex(a) for a in (set(OBS) & GATEWAY_SVC) - before)}
        print(name, "stop=", info.get("reason"), info.get("exception"),
              "new gw:", per_case[name]["new_gateway_sites"])
    out = {"observations": {hex(a): OBS[a] for a in sorted(OBS)},
           "gateway_sites_total": len(GATEWAY_SVC),
           "gateway_sites_resolved_here": sorted(hex(a) for a in set(OBS) & GATEWAY_SVC),
           "per_case": per_case}
    (ROOT / "scripts/syscalls_gateway_probe.json").write_text(json.dumps(out, indent=1))
    res = set(OBS) & GATEWAY_SVC
    print(f"\nresolved {len(res)}/{len(GATEWAY_SVC)} gateways this run")
    print("unresolved:", sorted(hex(a) for a in GATEWAY_SVC - res))


if __name__ == "__main__":
    main()
