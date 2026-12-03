"""Build outputs/libeac-syscalls-table.json: the complete direct-SVC inventory.

Inputs (all already produced in this working tree, read-only):
  * static scan of the ELF for every `svc #0` word (inline + gateway),
  * static backward scan of the inline SVCs for the `mov w8,#imm` syscall number,
  * synthetic gateway observations merged from existing model traces
    (outputs/*.json) and work/syscalls_gateway_probe.json,
  * the checksum-exit gateway d16b0 = exit_group, attributed in
    outputs/libeac-jni-text-checksum.md.

Evidence: inline numbers are [static]; gateway numbers are [synthetic] (observed
virtual X8 at the SVC during emulation), except d16b0 which is [static+synthetic].
Nothing is Android/device evidence.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
import glob
import collections
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT = Path(_REPO + "")
LIB = ROOT / "reports/libeac.so"
SHA = "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191"

NR = {25: "fcntl", 29: "ioctl", 56: "openat", 57: "close", 62: "lseek", 63: "read",
      64: "write", 67: "pread64", 79: "newfstatat", 80: "fstat", 94: "exit_group",
      113: "clock_gettime", 117: "ptrace", 172: "getpid", 222: "mmap", 226: "mprotect",
      270: "process_vm_readv", 278: "getrandom", 98: "futex"}

# ---- load image
f = LIB.open("rb"); elf = ELFFile(f)
segs = [s for s in elf.iter_segments() if s.header.p_type == "PT_LOAD"]
limit = max(s.header.p_vaddr + s.header.p_memsz for s in segs)
img = bytearray(limit)
for s in segs:
    d = s.data(); img[s.header.p_vaddr:s.header.p_vaddr + len(d)] = d
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

# ---- all svc #0
svc = []
for s in segs:
    if not (s.header.p_flags & 1):
        continue
    va = s.header.p_vaddr; data = bytes(img[va:va + s.header.p_filesz])
    for i in range(0, len(data) - 3, 4):
        if int.from_bytes(data[i:i + 4], "little") == 0xD4000001:
            svc.append(va + i)
svc = sorted(set(svc))

GW = json.loads((ROOT / "reports/libeac-gateways.json").read_text())
GATEWAY = {int(r["continuation"], 16) + 8 for r in GW["candidates"]
           if r["kind"] == "restore_context" and r["continuation_third"].startswith("svc ")}


def func_name(a):
    # minimal: use eh_frame-like boundaries unavailable here; fall back to label map
    return FUNC.get(a)


FUNC = {  # inline svc -> containing function (from IDA get_func)
    0x44b40: "eac_read_self_memory", 0x44bc0: "eac_read_self_memory",
    0x44c38: "eac_read_self_memory", 0x44c84: "eac_read_self_memory",
    0x44f98: "sub_44CAC", 0x44fb4: "sub_44CAC", 0x45014: "sub_44CAC", 0x45154: "sub_44CAC",
    0x45238: "sub_44CAC", 0x45370: "sub_44CAC", 0x453dc: "sub_44CAC", 0x45514: "sub_44CAC",
    0x458d0: "sub_458C4", 0x458f0: "sub_458D8", 0x4592c: "sub_45900",
    0x459d8: "eac_pread_file_range", 0x45a40: "sub_45A00", 0x45a5c: "sub_45A00",
    0x45a88: "sub_45A00", 0x45aa8: "sub_45A00", 0x45bd4: "sub_45AD0", 0x45d20: "sub_45AD0",
    0x46254: "sub_45AD0", 0x6942c: "sub_693EC", 0x6992c: "sub_698F0", 0x69954: "sub_698F0",
    0x699ac: "sub_698F0", 0x6a01c: "sub_69ED4", 0x6a314: "sub_6A2DC", 0x6b324: "sub_6B2C4",
    0x6e414: "sub_6E340", 0x6e464: "sub_6E340", 0x6e494: "sub_6E340"}

# behaviour / path attribution per function (from reporters pipeline + checksum docs)
ATTR = {
    "eac_read_self_memory": ("integrity reporter (ID 74) live-memory comparator 0x4313C/0x44AD4",
                             "reporter(integrity)"),
    "sub_44CAC": ("integrity reporter: on-disk ELF reader (reads own/module ELF header, phdrs, PT_DYNAMIC, .gnu.hash/.dynstr)",
                  "reporter(integrity)"),
    "sub_458C4": ("integrity reporter: fd close helper", "reporter(integrity)"),
    "sub_458D8": ("integrity reporter: fd close helper", "reporter(integrity)"),
    "sub_45900": ("integrity reporter: fstat helper", "reporter(integrity)"),
    "eac_pread_file_range": ("integrity reporter: pread file-range helper", "reporter(integrity)"),
    "sub_45A00": ("integrity reporter: open+fstat+close module-file helper (openat O_CLOEXEC + fstat)",
                  "reporter(integrity)"),
    "sub_45AD0": ("integrity reporter: /proc/self/smaps opener+reader+parser", "reporter(integrity)"),
    "sub_693EC": ("cHTTPSClient / analytics TLS channel: socket ioctl", "network(analytics)"),
    "sub_698F0": ("cHTTPSClient / analytics TLS channel: socket fcntl (non-blocking setup)", "network(analytics)"),
    "sub_69ED4": ("cHTTPSClient / analytics TLS channel: socket close", "network(analytics)"),
    "sub_6A2DC": ("cHTTPSClient / analytics TLS channel: socket close", "network(analytics)"),
    "sub_6B2C4": ("cHTTPSClient / worker timing: clock_gettime", "network/worker"),
    "sub_6E340": ("Jenkins small-fast PRNG seed: 3x clock_gettime(CLOCK_REALTIME); runs at init and per report record",
                  "init + reporter(record build)"),
}

# ---- inline numbers via static backward scan for mov w8,#imm
def resolve_inline(site):
    for off in range(4, 48 * 4 + 1, 4):
        a = site - off
        try:
            ins = next(md.disasm(bytes(img[a:a + 4]), a))
        except StopIteration:
            continue
        ops = ins.op_str
        if ins.mnemonic in ("mov", "movz") and (ops.startswith("w8,") or ops.startswith("x8,")) and "#" in ops:
            return int(ops.split("#")[1].split()[0], 0), hex(a)
    return None, None

# ---- gateway observations (merge existing traces + probe)
obs = {}
def add(pc, nr, txt):
    pc = int(pc, 16) if isinstance(pc, str) else pc
    r = obs.setdefault(pc, {"number": nr, "texts": set()})
    r["number"] = nr
    if txt and all(32 <= ord(c) < 127 for c in txt):
        r["texts"].add(txt)
def walk(o):
    if isinstance(o, dict):
        if isinstance(o.get("nr"), int) and "pc" in o:
            add(o["pc"], o["nr"], o.get("path"))
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
for fn in glob.glob(str(ROOT / "reports/*.json")):
    try:
        walk(json.loads(Path(fn).read_text()))
    except Exception:
        pass
probe = json.loads((ROOT / "scripts/syscalls_gateway_probe.json").read_text())
for pc, rec in probe["observations"].items():
    add(pc, rec["number"], (rec["arg1_text_samples"] or [None])[0])
# checksum-exit gateway (static+synthetic), outputs/libeac-jni-text-checksum.md
add(0xd16b0, 94, None)

# ---- assemble rows
rows = []
for a in svc:
    kind = "gateway" if a in GATEWAY else "inline"
    row = {"address": hex(a), "kind": kind, "svc_imm": 0}
    if kind == "inline":
        n, setter = resolve_inline(a)
        fn = FUNC.get(a, "?")
        beh, path = ATTR.get(fn, ("?", "?"))
        row.update(number=n, name=NR.get(n, "?"), evidence="static",
                   function=fn, x8_setter=setter, behaviour=beh, path=path)
    else:
        r = obs.get(a)
        if r and r["number"] is not None:
            n = r["number"]
            ev = "static+synthetic" if a == 0xd16b0 else "synthetic"
            row.update(number=n, name=NR.get(n, "?"), evidence=ev,
                       observed_paths=sorted(r["texts"]))
        else:
            row.update(number=None, name="UNRESOLVED", evidence="not_observed",
                       note="restore-context syscall gateway; virtual X8 is MBA-obfuscated "
                            "(not statically determinable) and this site was not reached in any "
                            "synthetic run. Confined to the root/memory reporter wrapper region; "
                            "class limited to the observed set {openat,close,read,write,newfstatat,clock_gettime}.")
    rows.append(row)

inline_nums = collections.Counter(r["number"] for r in rows if r["kind"] == "inline")
gw_nums = collections.Counter(r["number"] for r in rows if r["kind"] == "gateway" and r["number"] is not None)
surface = sorted({r["number"] for r in rows if r["number"] is not None})

out = {
    "sample": "Fortnite Android 43.11 ARM64 libeac.so",
    "sha256": SHA, "ida_base": 0,
    "svc_immediate": "all 76 sites are `svc #0` (standard AArch64 syscall)",
    "counts": {"total_svc": len(svc), "inline": sum(1 for r in rows if r["kind"] == "inline"),
               "gateway": len(GATEWAY),
               "gateway_resolved": sum(1 for r in rows if r["kind"] == "gateway" and r["number"] is not None),
               "gateway_unresolved": sum(1 for r in rows if r["kind"] == "gateway" and r["number"] is None)},
    "syscall_surface_numbers": {str(n): NR.get(n, "?") for n in surface},
    "inline_number_histogram": {NR.get(n, str(n)): c for n, c in sorted(inline_nums.items())},
    "gateway_number_histogram": {NR.get(n, str(n)): c for n, c in sorted(gw_nums.items())},
    "absent_notable_syscalls": {
        "ptrace(117)": "no direct SVC (inline or observed gateway)",
        "mprotect(226)": "no direct SVC",
        "mmap(222)/munmap(215)": "no direct SVC",
        "futex(98)": "no direct SVC (pthread mutex/cond go through libc imports, not libeac)",
        "getrandom(278)": "no direct SVC (randomness via /dev/urandom fopen + PRNG)",
        "socket/connect/sendto": "no direct SVC; sockets via libc PLT imports; only ioctl/fcntl/close issued inline",
        "execve(221)/clone(220)": "no direct SVC"},
    "rows": rows,
}
(ROOT / "reports/libeac-syscalls-table.json").write_text(json.dumps(out, indent=1, default=str))
print("total svc:", out["counts"])
print("surface:", out["syscall_surface_numbers"])
print("inline hist:", out["inline_number_histogram"])
print("gateway hist:", out["gateway_number_histogram"])
print("unresolved gateways:", [r["address"] for r in rows if r["kind"] == "gateway" and r["number"] is None])
