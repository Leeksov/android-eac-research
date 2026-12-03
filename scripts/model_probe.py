"""Extended synthetic emulation model for libeac.so (Fortnite Android 43.11 ARM64).

Derived from devirt_probe.py.  Differences (all artificial, all logged):

* R_AARCH64_RELATIVE relocations are applied (base 0, value = addend).  The raw
  ELF holds zeroes in .data.rel.ro/.got/.data/.init_array; devirt_probe left
  them unapplied, so every C++ vtable slot read as zero.
* Every import (JUMP_SLOT / GLOB_DAT / ABS64) is routed to a per-symbol stub
  in a synthetic region.  The .plt code itself is executed unmodified and
  branches through .got.plt into the stub.
* Raw SVC instructions are caught generically through UC_HOOK_INTR.
* Stubs can call back into guest code (dl_iterate_phdr callback, pthread_once
  init routine) through a trampoline.
* pthread_create, __cxa_atexit, __register_atfork, pthread_key_create
  destructors and similar registrations are recorded, not executed.
* The whole machine (Unicorn context, all mapped memory, Python model state)
  can be pickled and restored.

Nothing produced by this model is Android runtime evidence.
"""

from __future__ import annotations

import collections
import fnmatch as _fnmatch
import json
import pickle
import random
import re
import struct
import time
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn import arm64_const as arm
from unicorn.unicorn_const import (UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INTR,
                                   UC_HOOK_MEM_INVALID)

ROOT = Path(str(Path(__file__).resolve().parents[1]) + "")
LIB = ROOT / "reports/libeac.so"
PAGE = 0x1000
MASK = (1 << 64) - 1

CTX = 0x7000000          # random 0x340-byte frame, as in devirt_probe (unused from entry)
STACK = 0x7100000        # devirt_probe stack pages; SP starts at STACK+0x3000
STACK_EXTRA = 0x7040000  # extra pre-mapped stack below STACK (model addition)
JVM = 0x7200000          # JavaVM*, invoke table at 0x7201000, JNIEnv at 0x7202000
JNI_STUBS = 0x7300000    # GetEnv at +0, JNIEnv function i at +0x100+4i
STOP_RET = 0x7400000     # return address given to top-level calls
HEAP = 0x7500000
HEAP_END = 0x7900000
URANDOM_HANDLE = 0x78FF000  # same synthetic FILE* value as devirt_probe
STUBS = 0x7A00000        # import stubs, 0x10 bytes each
TRAMP = 0x7A0F000        # guest-call return trampoline
DATA = 0x7A10000         # synthetic libc data (TLS, __sF, utsname, tm, FILE objects ...)
TLS = DATA + 0x0000
SF = DATA + 0x2000
STATIC = DATA + 0x3000
FILES = DATA + 0x4000
PHDR_INFO = DATA + 0x8000

JNI_NAMES = json.loads((ROOT / "scripts/model_jni_names.json").read_text())["names"]


def _load_inventory():
    inv = json.loads((ROOT / "reports/libeac-handler-inventory.json").read_text())
    starts = {int(r["start"], 16) for r in inv["candidates"]}
    terms = {
        int(r.get("sampling_terminal") or r["first_terminal"], 16): (
            int(r["start"], 16),
            r.get("sampling_branch_register") or r["terminal_instruction"].split(" ", 1)[1],
        )
        for r in inv["candidates"]
    }
    assert len(starts) == len(terms) == 451
    return starts, terms


HANDLER_STARTS, HANDLER_TERMINALS = _load_inventory()

ERRNO = {"EPERM": 1, "ENOENT": 2, "EBADF": 9, "EAGAIN": 11, "ENOMEM": 12, "EACCES": 13, "EINVAL": 22, "ENOSYS": 38,
         "ETIMEDOUT": 110, "ENETUNREACH": 101}


class ModelStop(Exception):
    pass


def u64(b, o=0):
    return int.from_bytes(b[o:o + 8], "little")


def p64(v):
    return (v & MASK).to_bytes(8, "little")


class Model:
    """Synthetic machine.  All Python-side state lives in self.st (picklable)."""

    def __init__(self, seed: int = 0, jni_responses: dict[int, int] | None = None,
                 property_values: dict[str, str] | None = None, files: dict[str, bytes] | None = None,
                 dl_modules: str = "self", dlsym_policy: str = "null", jni_unknown: str = "stop",
                 cond_wait_policy: str = "return0", block_ring: int = 0):
        self.cfg = dict(seed=seed, jni_responses=dict(jni_responses or {}), property_values=dict(property_values or {}),
                        files=dict(files or {}), dl_modules=dl_modules, dlsym_policy=dlsym_policy,
                        jni_unknown=jni_unknown, cond_wait_policy=cond_wait_policy)
        self.block_ring_size = block_ring
        self.st = dict(
            heap_next=HEAP, alloc_sizes={}, freed=0, rng_state=None,
            transitions=[], jni=[], libc=[], syscalls=[], threads=[], callbacks=[], invalid=[], automapped=[],
            guest_frames=[], fds={}, next_fd=100, files_open={}, next_file=FILES, keys={}, next_key=1,
            once_done={}, strings_seen=[], stop_reason=None, phase=None, insn_budget_used=0,
            last_entry=None, jni_global_next=0x7204600, tls_errno=TLS + 0x100, events=[],
        )
        self.uc = None
        self.blocks = collections.deque(maxlen=block_ring or 1)
        self.max_transitions = None
        self.watch_hooks = {}
        self.resume_skip = None
        self.stop_predicate = None

    # ------------------------------------------------------------------ build
    def build(self):
        uc = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.rng = random.Random(self.cfg["seed"])
        self.symbols = {}   # stub address -> name
        self.stub_of = {}   # name -> stub address
        with LIB.open("rb") as stream:
            elf = ELFFile(stream)
            segs = [s for s in elf.iter_segments() if s.header.p_type == "PT_LOAD"]
            limit = max(int(s.header.p_vaddr) + int(s.header.p_memsz) for s in segs)
            uc.mem_map(0, (limit + PAGE - 1) & ~(PAGE - 1), UC_PROT_ALL)
            for s in segs:
                d = s.data()
                if d:
                    uc.mem_write(int(s.header.p_vaddr), d)
            self.phdrs_raw = [(s.header.p_type, s.header.p_offset, s.header.p_vaddr, s.header.p_filesz, s.header.p_memsz, s.header.p_flags)
                              for s in elf.iter_segments()]
            self.phoff = elf.header.e_phoff
            self.phnum = elf.header.e_phnum
            uc.mem_map(STUBS, 0x10000, UC_PROT_ALL)
            uc.mem_map(DATA, 0x10000, UC_PROT_ALL)
            relocs = collections.Counter()
            for section in elf.iter_sections():
                if section.header.sh_type != "SHT_RELA":
                    continue
                symtab = elf.get_section(section.header.sh_link)
                for r in section.iter_relocations():
                    t = r["r_info_type"]
                    off = int(r["r_offset"])
                    if t == 1027:  # RELATIVE: B + A with B = 0
                        uc.mem_write(off, p64(r["r_addend"]))
                        relocs["RELATIVE"] += 1
                        continue
                    name = symtab.get_symbol(r["r_info_sym"]).name
                    if name == "__sF":
                        target = SF
                    else:
                        target = self._stub(name)
                    if t in (257, 1025, 1026):  # ABS64, GLOB_DAT, JUMP_SLOT
                        uc.mem_write(off, p64(target + (r["r_addend"] if t == 257 else 0)))
                        relocs[{257: "ABS64", 1025: "GLOB_DAT", 1026: "JUMP_SLOT"}[t]] += 1
                    else:
                        relocs[f"unhandled_{t}"] += 1
            self.reloc_counts = dict(relocs)
        uc.mem_write(STUBS, b"\xc0\x03\x5f\xd6" * (0x10000 // 4))  # RET everywhere
        uc.mem_map(CTX, PAGE * 2, UC_PROT_ALL)
        uc.mem_map(STACK_EXTRA, STACK - STACK_EXTRA, UC_PROT_ALL)
        uc.mem_map(STACK, PAGE * 4, UC_PROT_ALL)
        uc.mem_map(HEAP, HEAP_END - HEAP, UC_PROT_ALL)
        uc.mem_write(CTX, self.rng.randbytes(0x340))  # same RNG consumption as devirt_probe
        # JavaVM / JNIEnv (identical layout to devirt_probe simulate_getenv)
        uc.mem_map(JVM, PAGE * 5, UC_PROT_ALL)
        uc.mem_map(JNI_STUBS, PAGE, UC_PROT_ALL)
        uc.mem_write(JVM, p64(JVM + 0x1000))
        uc.mem_write(JVM + 0x1000 + 6 * 8, p64(JNI_STUBS))
        uc.mem_write(JVM + 0x2000, p64(JVM + 0x3000))
        for i in range(256):
            uc.mem_write(JVM + 0x3000 + i * 8, p64(JNI_STUBS + 0x100 + i * 4))
        uc.mem_write(JNI_STUBS, b"\xc0\x03\x5f\xd6" * 1024)
        # TLS: bionic layout, slot 5 (+0x28) = stack guard
        uc.mem_write(TLS, b"\0" * 0x200)
        uc.mem_write(TLS + 0x28, p64(0x5A5A5A5A12345678))
        uc.reg_write(arm.UC_ARM64_REG_TPIDR_EL0, TLS)
        # __sF: three synthetic FILE objects of 0x98 bytes (contents irrelevant)
        uc.mem_write(SF, b"\0" * 0x98 * 3)
        uc.reg_write(arm.UC_ARM64_REG_SP, STACK + PAGE * 3)
        # CPACR/FP enable is default in unicorn
        self.st["rng_state"] = self.rng.getstate()
        self._install_hooks()
        return self

    def _stub(self, name):
        if name in self.stub_of:
            return self.stub_of[name]
        addr = STUBS + 0x10 * len(self.stub_of)
        assert addr < TRAMP
        self.stub_of[name] = addr
        self.symbols[addr] = name
        return addr

    # ------------------------------------------------------------- snapshot
    def save(self, path):
        uc = self.uc
        regions = []
        for begin, end, perms in uc.mem_regions():
            regions.append((begin, end, perms, bytes(uc.mem_read(begin, end - begin + 1))))
        self.st["rng_state"] = self.rng.getstate()
        blob = dict(cfg=self.cfg, st=self.st, ctx=pickle.dumps(uc.context_save()), regions=regions,
                    symbols=self.symbols, stub_of=self.stub_of, reloc_counts=self.reloc_counts,
                    phdrs_raw=self.phdrs_raw, phoff=self.phoff, phnum=self.phnum,
                    tpidr=uc.reg_read(arm.UC_ARM64_REG_TPIDR_EL0))
        with open(path, "wb") as f:
            pickle.dump(blob, f, protocol=pickle.HIGHEST_PROTOCOL)

    @classmethod
    def load(cls, path, block_ring: int = 0, **overrides):
        with open(path, "rb") as f:
            blob = pickle.load(f)
        cfg = dict(blob["cfg"])
        cfg.update(overrides)
        m = cls(**cfg, block_ring=block_ring)
        m.st = blob["st"]
        m.uc = uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for begin, end, perms, data in blob["regions"]:
            uc.mem_map(begin, end - begin + 1, perms)
            uc.mem_write(begin, data)
        uc.context_restore(pickle.loads(blob["ctx"]))
        uc.reg_write(arm.UC_ARM64_REG_TPIDR_EL0, blob["tpidr"])
        m.symbols, m.stub_of = blob["symbols"], blob["stub_of"]
        m.reloc_counts, m.phdrs_raw, m.phoff, m.phnum = blob["reloc_counts"], blob["phdrs_raw"], blob["phoff"], blob["phnum"]
        m.rng = random.Random()
        m.rng.setstate(m.st["rng_state"])
        m._install_hooks()
        return m

    # ---------------------------------------------------------------- hooks
    def _install_hooks(self):
        uc = self.uc
        uc.hook_add(UC_HOOK_MEM_INVALID, self._on_invalid)
        uc.hook_add(UC_HOOK_INTR, self._on_intr)
        uc.hook_add(UC_HOOK_CODE, self._on_stub, begin=STUBS, end=TRAMP - 1)
        uc.hook_add(UC_HOOK_CODE, self._on_tramp, begin=TRAMP, end=TRAMP + 3)
        uc.hook_add(UC_HOOK_CODE, self._on_jni, begin=JNI_STUBS, end=JNI_STUBS + PAGE - 1)
        for a in HANDLER_STARTS:
            uc.hook_add(UC_HOOK_CODE, self._on_handler_start, begin=a, end=a)
        for a in HANDLER_TERMINALS:
            uc.hook_add(UC_HOOK_CODE, self._on_handler_terminal, begin=a, end=a)
        if self.block_ring_size:
            uc.hook_add(UC_HOOK_BLOCK, self._on_block)

    def enable_block_ring(self, size):
        if not self.block_ring_size:
            self.uc.hook_add(UC_HOOK_BLOCK, self._on_block)
        self.block_ring_size = size
        self.blocks = collections.deque(self.blocks, maxlen=size)

    def _on_block(self, uc, address, size, _):
        self.blocks.append((len(self.st["transitions"]), address))

    def stop(self, reason, **info):
        if self.st["stop_reason"] is None:
            self.st["stop_reason"] = dict(reason=reason, pc=hex(self.uc.reg_read(arm.UC_ARM64_REG_PC)),
                                          transitions=len(self.st["transitions"]), **info)
        self.uc.emu_stop()

    def _on_invalid(self, uc, access, address, size, value, _):
        pc = uc.reg_read(arm.UC_ARM64_REG_PC)
        ev = {"pc": hex(pc), "access": access, "address": hex(address), "size": size,
              "transition": len(self.st["transitions"])}
        self.st["invalid"].append(ev)
        page = address & ~(PAGE - 1)
        if len(self.st["automapped"]) >= 32 or page < 0x10000:
            self.stop("invalid_memory", **ev)
            return False
        try:
            uc.mem_map(page, PAGE, UC_PROT_ALL)
        except Exception:
            return False
        self.st["automapped"].append(hex(page))
        return True

    def _on_handler_start(self, uc, address, size, _):
        ctx = uc.reg_read(arm.UC_ARM64_REG_X20)
        try:
            state = u64(uc.mem_read(ctx + 0x310, 8))
        except Exception:
            state = -1
        self.st["last_entry"] = (address, state, ctx)

    def _on_handler_terminal(self, uc, address, size, _):
        if self.resume_skip == address:
            self.resume_skip = None
            return
        self.resume_skip = None
        handler, reg = HANDLER_TERMINALS[address]
        ctx = uc.reg_read(arm.UC_ARM64_REG_X20)
        try:
            nxt = u64(uc.mem_read(ctx + 0x310, 8))
        except Exception:
            nxt = None
        target = uc.reg_read(getattr(arm, f"UC_ARM64_REG_{reg.upper()}"))
        le = self.st["last_entry"]
        ins = le[1] if le and le[0] == handler and le[1] >= 0 else None
        self.st["transitions"].append((handler, ins, nxt, target))
        if self.max_transitions is not None and len(self.st["transitions"]) >= self.max_transitions:
            self.stop("transition_limit")
        elif self.stop_predicate is not None and self.stop_predicate(self.st["transitions"]):
            self.stop("transition_limit", predicate=True)

    # ----------------------------------------------------------- utilities
    def r(self, i):
        return self.uc.reg_read(getattr(arm, f"UC_ARM64_REG_X{i}"))

    def w(self, i, v):
        self.uc.reg_write(getattr(arm, f"UC_ARM64_REG_X{i}"), v & MASK)

    def cstr(self, addr, limit=4096):
        if not addr:
            return None
        out = bytearray()
        try:
            while len(out) < limit:
                chunk = bytes(self.uc.mem_read(addr + len(out), 64))
                z = chunk.find(b"\0")
                if z >= 0:
                    out += chunk[:z]
                    break
                out += chunk
        except Exception:
            pass
        return bytes(out)

    def wstr(self, addr, limit=4096):
        out = []
        while len(out) < limit:
            c = int.from_bytes(self.uc.mem_read(addr + 4 * len(out), 4), "little")
            if c == 0:
                break
            out.append(chr(c) if c < 0x110000 else "?")
        return "".join(out)

    def malloc(self, n, align=16):
        n = max(n, 1)
        if n > 0x2000000:
            return 0
        ptr = (self.st["heap_next"] + align - 1) & ~(align - 1)
        if ptr + n > HEAP_END:
            self.stop("heap_exhausted", size=n)
            return 0
        self.st["heap_next"] = ptr + max(16, n)
        self.st["alloc_sizes"][ptr] = n
        return ptr

    def set_errno(self, e):
        self.uc.mem_write(self.st["tls_errno"], e.to_bytes(4, "little"))

    def caller(self):
        return hex((self.uc.reg_read(arm.UC_ARM64_REG_X30) - 4) & MASK)

    def event(self, kind, **kw):
        self.st["events"].append(dict(kind=kind, transition=len(self.st["transitions"]), **kw))

    # ------------------------------------------------------- guest calls
    def call_guest(self, fn, args, cont, info):
        """From inside a stub: run fn(*args) and, on return, cont(retval)->x0."""
        lr = self.uc.reg_read(arm.UC_ARM64_REG_X30)
        self.st["guest_frames"].append({"lr": lr, "cont": cont, "info": info})
        for i, a in enumerate(args):
            self.w(i, a)
        self.uc.reg_write(arm.UC_ARM64_REG_X30, TRAMP)
        self.uc.reg_write(arm.UC_ARM64_REG_PC, fn)

    def _on_tramp(self, uc, address, size, _):
        if not self.st["guest_frames"]:
            self.stop("trampoline_without_frame")
            return
        frame = self.st["guest_frames"].pop()
        ret = self.r(0)
        cont = frame["cont"]
        value = getattr(self, f"_cont_{cont}")(ret, frame["info"]) if cont else ret
        if value is _CHAINED:
            return
        self.w(0, value)
        uc.reg_write(arm.UC_ARM64_REG_PC, frame["lr"])

    def _cont_dl_iterate_phdr(self, ret, info):
        self.event("guest_return", fn="dl_iterate_phdr_callback", ret=hex(ret))
        return ret

    def _cont_pthread_once(self, ret, info):
        self.event("guest_return", fn="pthread_once_init", ctrl=info)
        return 0

    # --------------------------------------------------------------- JNI
    def _on_jni(self, uc, address, size, _):
        if address == JNI_STUBS:  # JavaVM->GetEnv
            out_ptr = self.r(1)
            uc.mem_write(out_ptr, p64(JVM + 0x2000))
            self.st["jni"].append({"index": "vm6", "name": "JavaVM.GetEnv", "args": [hex(self.r(i)) for i in range(3)],
                                   "ret": "0x0", "caller": self.caller(), "transition": len(self.st["transitions"])})
            self.w(0, 0)
            return
        index = (address - JNI_STUBS - 0x100) // 4
        name = JNI_NAMES[index] if 0 <= index < len(JNI_NAMES) else f"jni_{index}"
        args = [self.r(i) for i in range(5)]
        strings = {}
        for i in (1, 2, 3):
            if JVM <= args[i] < JVM + 0x5000 or args[i] < 0x10000:
                continue
            try:
                s = self.cstr(args[i], 256)
                if s and all(32 <= c < 127 for c in s):
                    strings[f"x{i}"] = s.decode()
            except Exception:
                pass
        rec = {"index": index, "name": name, "args": [hex(a) for a in args], "strings": strings,
               "caller": self.caller(), "transition": len(self.st["transitions"])}
        responses = self.cfg["jni_responses"]
        if index in responses:
            ret = responses[index]
            rec["ret"] = hex(ret)
            rec["model"] = "configured"
        else:
            ret = self._jni_default(index, name, args)
            if ret is None:
                rec["model"] = "unmodeled"
                self.st["jni"].append(rec)
                self.stop("unmodeled_jni", index=index, name=name)
                return
            rec["ret"] = hex(ret)
            rec["model"] = "generic_default"
        self.st["jni"].append(rec)
        self.w(0, ret)

    def _jni_default(self, index, name, args):
        if self.cfg["jni_unknown"] == "stop":
            return None
        if name in ("ExceptionCheck", "ExceptionOccurred"):
            return 0
        if name in ("DeleteLocalRef", "DeleteGlobalRef", "ExceptionClear", "ExceptionDescribe") or name.startswith("CallVoid") or name.startswith("CallStaticVoid"):
            return 0
        if name in ("NewGlobalRef", "NewLocalRef", "FindClass", "GetObjectClass", "NewStringUTF", "GetMethodID",
                    "GetStaticMethodID", "GetFieldID", "GetStaticFieldID") or "Object" in name:
            self.st["jni_global_next"] += 0x10
            return self.st["jni_global_next"]
        if name == "GetVersion":
            return 0x10006
        return 0

    # ------------------------------------------------------------ syscalls
    def _on_intr(self, uc, intno, _):
        if intno != 2:
            self.stop("cpu_exception", intno=intno)
            return
        pc = uc.reg_read(arm.UC_ARM64_REG_PC) - 4
        nr = self.r(8)
        a = [self.r(i) for i in range(6)]
        rec = {"nr": nr, "args": [hex(x) for x in a], "pc": hex(pc), "transition": len(self.st["transitions"])}
        ret = None
        if nr == 113:  # clock_gettime
            sec = 1700000000 if a[0] == 0 else 12345
            uc.mem_write(a[1], sec.to_bytes(8, "little") + (123456789).to_bytes(8, "little"))
            ret = 0
        elif nr in (93, 94):
            rec["note"] = "exit" if nr == 93 else "exit_group"
            self.st["syscalls"].append(rec)
            self.stop("program_exit_syscall", nr=nr, status=hex(a[0]))
            return
        elif nr == 56:  # openat
            path = (self.cstr(a[1]) or b"").decode("utf-8", "replace")
            rec["path"] = path
            ret = self._open_fd(path)
        elif nr == 63:  # read
            ret = self._read_fd(a[0], a[1], a[2])
        elif nr == 57:  # close
            ret = 0 if self.st["fds"].pop(a[0], None) is not None else -ERRNO["EBADF"]
        elif nr == 172:
            ret = 4242
        elif nr == 178:
            ret = 1234
        else:
            rec["note"] = "unmodeled"
            self.st["syscalls"].append(rec)
            self.stop("unmodeled_syscall", nr=nr)
            return
        rec["ret"] = hex(ret & MASK)
        self.st["syscalls"].append(rec)
        self.w(0, ret)

    def _file_bytes(self, path):
        files = self.cfg["files"]
        if path in files:
            return files[path]
        return None

    def _open_fd(self, path):
        data = self._file_bytes(path)
        if path == "/dev/urandom":
            data = b""
        if data is None:
            return -ERRNO["ENOENT"]
        fd = self.st["next_fd"]
        self.st["next_fd"] += 1
        self.st["fds"][fd] = {"path": path, "data": data, "pos": 0}
        return fd

    def _read_fd(self, fd, buf, n):
        f = self.st["fds"].get(fd)
        if f is None:
            return -ERRNO["EBADF"]
        if f["path"] == "/dev/urandom":
            chunk = self.rng.randbytes(min(n, 0x100000))
        else:
            chunk = f["data"][f["pos"]:f["pos"] + min(n, 0x100000)]
            f["pos"] += len(chunk)
        if chunk:
            self.uc.mem_write(buf, chunk)
        return len(chunk)

    # ----------------------------------------------------------- printf
    def _fmt(self, fmt: bytes, nxt_int, nxt_dbl, wide=False):
        out = []
        i = 0
        s = fmt.decode("latin-1") if not wide else fmt
        while i < len(s):
            c = s[i]
            if c != "%":
                out.append(c)
                i += 1
                continue
            m = re.match(r"%([-+ #0']*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|j|z|t|L|q)?([diouxXcspnfFeEgGaAS%])", s[i:])
            if not m:
                raise ModelStop(f"printf format {s[i:i+8]!r}")
            flags, width, prec, length, conv = m.groups()
            i += m.end()
            if conv == "%":
                out.append("%")
                continue
            if width == "*":
                width = str(nxt_int() & 0xFFFFFFFF)
            if prec == "*":
                prec = str(nxt_int() & 0xFFFFFFFF)
            spec = "%" + flags.replace("'", "") + (width or "") + ("." + prec if prec is not None else "")
            if conv in "di":
                v = nxt_int()
                bits = {"hh": 8, "h": 16, None: 32}.get(length, 64)
                v &= (1 << bits) - 1
                if v >> (bits - 1):
                    v -= 1 << bits
                out.append((spec + "d") % v)
            elif conv in "ouxX":
                v = nxt_int()
                bits = {"hh": 8, "h": 16, None: 32}.get(length, 64)
                out.append((spec + conv) % (v & ((1 << bits) - 1)))
            elif conv == "c":
                out.append((spec + "c") % chr(nxt_int() & 0xFF))
            elif conv == "s" and length != "l":
                p = nxt_int()
                txt = "(null)" if p == 0 else (self.cstr(p) or b"").decode("latin-1")
                out.append((spec + "s") % txt)
            elif conv in "sS":
                p = nxt_int()
                out.append((spec + "s") % ("(null)" if p == 0 else self.wstr(p)))
            elif conv == "p":
                out.append("0x%x" % nxt_int())
            elif conv == "n":
                p = nxt_int()
                self.uc.mem_write(p, len("".join(out)).to_bytes(4, "little"))
            else:
                v = nxt_dbl()
                out.append((spec + conv.replace("a", "e").replace("A", "E")) % v)
        return "".join(out)

    def _variadic(self, first_gp):
        st = {"gp": first_gp, "fp": 0, "stack": self.uc.reg_read(arm.UC_ARM64_REG_SP)}

        def nxt_int():
            if st["gp"] < 8:
                v = self.r(st["gp"])
                st["gp"] += 1
                return v
            v = u64(self.uc.mem_read(st["stack"], 8))
            st["stack"] += 8
            return v

        def nxt_dbl():
            if st["fp"] < 8:
                v = self.uc.reg_read(getattr(arm, f"UC_ARM64_REG_D{st['fp']}"))
                st["fp"] += 1
            else:
                v = u64(self.uc.mem_read(st["stack"], 8))
                st["stack"] += 8
            return struct.unpack("<d", p64(v))[0]
        return nxt_int, nxt_dbl

    def _valist(self, va):
        raw = bytes(self.uc.mem_read(va, 32))
        st = {"stack": u64(raw, 0), "gr_top": u64(raw, 8), "vr_top": u64(raw, 16),
              "gr_offs": int.from_bytes(raw[24:28], "little", signed=True),
              "vr_offs": int.from_bytes(raw[28:32], "little", signed=True)}

        def nxt_int():
            if st["gr_offs"] < 0:
                addr = st["gr_top"] + st["gr_offs"]
                st["gr_offs"] += 8
            else:
                addr = st["stack"]
                st["stack"] += 8
            return u64(self.uc.mem_read(addr, 8))

        def nxt_dbl():
            if st["vr_offs"] < 0:
                addr = st["vr_top"] + st["vr_offs"]
                st["vr_offs"] += 16
            else:
                addr = st["stack"]
                st["stack"] += 8
            return struct.unpack("<d", bytes(self.uc.mem_read(addr, 8)))[0]
        return nxt_int, nxt_dbl

    def _write_bounded(self, buf, n, text: str):
        enc = text.encode("latin-1", "replace")
        if n:
            self.uc.mem_write(buf, enc[:n - 1] + b"\0")
        return len(enc)

    # ------------------------------------------------------------- stubs
    def _on_stub(self, uc, address, size, _):
        name = self.symbols.get(address)
        if name is None:
            self.stop("unknown_stub", address=hex(address))
            return
        a = [self.r(i) for i in range(6)]
        rec = {"name": name, "args": [hex(x) for x in a[:4]], "caller": self.caller(), "transition": len(self.st["transitions"])}
        handler = getattr(self, "s_" + name, None)
        try:
            if handler is None:
                raise ModelStop("unmodeled import")
            ret = handler(a, rec)
        except ModelStop as exc:
            rec["model"] = f"stop: {exc}"
            self.st["libc"].append(rec)
            self.stop("unmodeled_import", name=name, detail=str(exc))
            return
        self.st["libc"].append(rec)
        if ret is _CHAINED:  # stub redirected PC into guest code
            return
        if ret is not None:
            rec["ret"] = hex(ret & MASK)
            self.w(0, ret)
        uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_X30))

    # memory / string ---------------------------------------------------
    def s_memset(self, a, rec):
        if a[2] > 0x2000000:
            raise ModelStop("memset size")
        self.uc.mem_write(a[0], bytes([a[1] & 0xFF]) * a[2])
        return a[0]

    def s___memset_chk(self, a, rec):
        if a[2] > a[3]:
            raise ModelStop("__memset_chk overflow")
        return self.s_memset(a, rec)

    def s_memcpy(self, a, rec):
        if a[2] > 0x2000000:
            raise ModelStop("memcpy size")
        if a[2]:
            self.uc.mem_write(a[0], bytes(self.uc.mem_read(a[1], a[2])))
        return a[0]

    s_memmove = s_memcpy

    def s___memcpy_chk(self, a, rec):
        if a[2] > a[3]:
            raise ModelStop("__memcpy_chk overflow")
        return self.s_memcpy(a, rec)

    def s_memchr(self, a, rec):
        n = min(a[2], 0x2000000)
        pos = bytes(self.uc.mem_read(a[0], n)).find(bytes([a[1] & 0xFF])) if n else -1
        return a[0] + pos if pos >= 0 else 0

    def s___memchr_chk(self, a, rec):
        return self.s_memchr(a, rec)

    def s_memcmp(self, a, rec):
        if a[2] == 0:
            return 0
        x, y = bytes(self.uc.mem_read(a[0], a[2])), bytes(self.uc.mem_read(a[1], a[2]))
        return next((p - q for p, q in zip(x, y) if p != q), 0)

    def s_strlen(self, a, rec):
        s = self.cstr(a[0], 0x100000)
        rec["str"] = s[:80].decode("latin-1")
        return len(s)

    def s___strlen_chk(self, a, rec):
        n = self.s_strlen(a, rec)
        if n >= a[1]:
            raise ModelStop("__strlen_chk overflow")
        return n

    def s_strnlen(self, a, rec):
        return min(len(self.cstr(a[0], a[1]) or b""), a[1])

    def s_strcmp(self, a, rec):
        x, y = self.cstr(a[0]) or b"", self.cstr(a[1]) or b""
        rec["strs"] = [x[:60].decode("latin-1"), y[:60].decode("latin-1")]
        return (x > y) - (x < y)

    def s_strncmp(self, a, rec):
        x, y = (self.cstr(a[0]) or b"")[:a[2]], (self.cstr(a[1]) or b"")[:a[2]]
        rec["strs"] = [x[:60].decode("latin-1"), y[:60].decode("latin-1")]
        return (x > y) - (x < y)

    def s_strchr(self, a, rec):
        s = self.cstr(a[0])
        ch = a[1] & 0xFF
        if ch == 0:
            return a[0] + len(s)
        p = s.find(bytes([ch]))
        return a[0] + p if p >= 0 else 0

    def s___strrchr_chk(self, a, rec):
        s = self.cstr(a[0])
        ch = a[1] & 0xFF
        if ch == 0:
            return a[0] + len(s)
        p = s.rfind(bytes([ch]))
        return a[0] + p if p >= 0 else 0

    def s_strstr(self, a, rec):
        h, n = self.cstr(a[0]) or b"", self.cstr(a[1]) or b""
        rec["strs"] = [h[:60].decode("latin-1"), n[:60].decode("latin-1")]
        p = h.find(n)
        return a[0] + p if p >= 0 else 0

    def s_wcslen(self, a, rec):
        return len(self.wstr(a[0], 0x100000))

    def s_wmemchr(self, a, rec):
        for k in range(min(a[2], 0x400000)):
            if int.from_bytes(self.uc.mem_read(a[0] + 4 * k, 4), "little") == a[1] & 0xFFFFFFFF:
                return a[0] + 4 * k
        return 0

    def s_wmemcmp(self, a, rec):
        for k in range(min(a[2], 0x400000)):
            x = int.from_bytes(self.uc.mem_read(a[0] + 4 * k, 4), "little", signed=True)
            y = int.from_bytes(self.uc.mem_read(a[1] + 4 * k, 4), "little", signed=True)
            if x != y:
                return -1 if x < y else 1
        return 0

    def s_strerror_r(self, a, rec):
        self._write_bounded(a[1], a[2], f"synthetic-error-{a[0]}")
        return a[1]

    def s_fnmatch(self, a, rec):
        pat, s = (self.cstr(a[0]) or b"").decode("latin-1"), (self.cstr(a[1]) or b"").decode("latin-1")
        rec["strs"] = [pat, s[:80]]
        return 0 if _fnmatch.fnmatchcase(s, pat) else 1

    def s_sscanf(self, a, rec):
        fmt = self.cstr(a[1])
        rec["format"] = fmt.decode("latin-1")
        if fmt == b"%*s %7s %*s %*s %*s %n":
            line = self.cstr(a[0])
            m = re.match(rb"\s*\S+\s+(\S{1,7})\s+\S+\s+\S+\s+\S+", line)
            if m is None:
                return 0
            self.uc.mem_write(a[2], m.group(1) + b"\0")
            self.uc.mem_write(a[3], m.end().to_bytes(4, "little"))
            return 1
        raise ModelStop(f"sscanf format {fmt!r}")

    # allocation ------------------------------------------------------------
    def s_malloc(self, a, rec):
        return self.malloc(a[0])

    def s_calloc(self, a, rec):
        n = a[0] * a[1]
        p = self.malloc(n)
        if p:
            self.uc.mem_write(p, b"\0" * n)
        return p

    def s_realloc(self, a, rec):
        p = self.malloc(a[1])
        if a[0] and p:
            old = self.st["alloc_sizes"].get(a[0], 0)
            n = min(old, a[1])
            if n:
                self.uc.mem_write(p, bytes(self.uc.mem_read(a[0], n)))
        return p

    def s_posix_memalign(self, a, rec):
        p = self.malloc(a[2], max(a[1], 16))
        self.uc.mem_write(a[0], p64(p))
        return 0

    def s_free(self, a, rec):
        self.st["freed"] += 1
        return None

    # time ----------------------------------------------------------------
    def s_clock_gettime(self, a, rec):
        sec = 1700000000 if a[0] == 0 else 12345
        self.uc.mem_write(a[1], sec.to_bytes(8, "little") + (123456789).to_bytes(8, "little"))
        return 0

    def s_gettimeofday(self, a, rec):
        if a[0]:
            self.uc.mem_write(a[0], (1700000000).to_bytes(8, "little") + (123456).to_bytes(8, "little"))
        return 0

    def s_time(self, a, rec):
        if a[0]:
            self.uc.mem_write(a[0], (1700000000).to_bytes(8, "little"))
        return 1700000000

    def s_gmtime(self, a, rec):
        t = u64(self.uc.mem_read(a[0], 8))
        tm = time.gmtime(t & 0xFFFFFFFF)
        fields = [tm.tm_sec, tm.tm_min, tm.tm_hour, tm.tm_mday, tm.tm_mon - 1, tm.tm_year - 1900, (tm.tm_wday + 1) % 7, tm.tm_yday - 1, 0]
        buf = STATIC + 0x100
        self.uc.mem_write(buf, b"".join(f.to_bytes(4, "little", signed=True) for f in fields) + b"\0" * 20)
        return buf

    # process / environment --------------------------------------------------
    def s_getpid(self, a, rec):
        return 4242

    def s_getauxval(self, a, rec):
        # AT_HWCAP: Cortex-A72-like FP|ASIMD|EVTSTRM|AES|PMULL|SHA1|SHA2|CRC32|CPUID,
        # no LSE atomics (Unicorn's default CPU lacks CASA etc.), so the outline
        # atomics helpers take their LL/SC path.
        return {6: 4096, 16: 0x8FF, 26: 0, 25: STATIC + 0x800}.get(a[0], 0)

    def s_getenv(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        return 0

    def s___errno(self, a, rec):
        return self.st["tls_errno"]

    def s___system_property_get(self, a, rec):
        key = (self.cstr(a[0], 128) or b"").decode("ascii", "replace")
        value = self.cfg["property_values"].get(key, "").encode()
        self.uc.mem_write(a[1], value[:91] + b"\0")
        rec["str"] = key
        rec["value"] = value.decode()
        return len(value[:91])

    def s_uname(self, a, rec):
        parts = [b"Linux", b"localhost", b"4.19.0-synthetic", b"#1 SMP PREEMPT synthetic", b"aarch64", b"(none)"]
        self.uc.mem_write(a[0], b"".join(p.ljust(65, b"\0") for p in parts))
        return 0

    def s_syscall(self, a, rec):
        if a[0] == 178:
            return 1234
        if a[0] == 172:
            return 4242
        raise ModelStop(f"syscall({a[0]})")

    def s_abort(self, a, rec):
        raise ModelStop("abort() called by program")

    def s___stack_chk_fail(self, a, rec):
        raise ModelStop("__stack_chk_fail called by program")

    def s___assert2(self, a, rec):
        raise ModelStop(f"__assert2 {(self.cstr(a[0]) or b'').decode('latin-1')}:{a[1]} {(self.cstr(a[3]) or b'').decode('latin-1')}")

    def s_android_set_abort_message(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        return None

    # registrations (recorded, not executed) -------------------------------------
    def s___cxa_atexit(self, a, rec):
        self.st["callbacks"].append({"kind": "__cxa_atexit", "fn": hex(a[0]), "arg": hex(a[1]), "dso": hex(a[2]), "caller": rec["caller"], "transition": rec["transition"]})
        return 0

    def s___cxa_finalize(self, a, rec):
        return None

    def s___register_atfork(self, a, rec):
        self.st["callbacks"].append({"kind": "__register_atfork", "prepare": hex(a[0]), "parent": hex(a[1]), "child": hex(a[2]), "caller": rec["caller"], "transition": rec["transition"]})
        return 0

    def s_pthread_create(self, a, rec):
        tid = 0x7A1E000 + 0x100 * len(self.st["threads"])
        if a[0]:
            self.uc.mem_write(a[0], p64(tid))
        attr = bytes(self.uc.mem_read(a[1], 0x38)).hex() if a[1] else None
        self.st["threads"].append({"start_routine": hex(a[2]), "arg": hex(a[3]), "attr_hex": attr, "synthetic_tid": hex(tid),
                                   "caller": rec["caller"], "transition": rec["transition"]})
        return 0

    def s_pthread_key_create(self, a, rec):
        k = self.st["next_key"]
        self.st["next_key"] += 1
        self.st["keys"][k] = 0
        self.uc.mem_write(a[0], k.to_bytes(4, "little"))
        if a[1]:
            self.st["callbacks"].append({"kind": "pthread_key_destructor", "fn": hex(a[1]), "key": k, "caller": rec["caller"], "transition": rec["transition"]})
        return 0

    def s_pthread_key_delete(self, a, rec):
        self.st["keys"].pop(a[0] & 0xFFFFFFFF, None)
        return 0

    def s_pthread_getspecific(self, a, rec):
        return self.st["keys"].get(a[0] & 0xFFFFFFFF, 0)

    def s_pthread_setspecific(self, a, rec):
        self.st["keys"][a[0] & 0xFFFFFFFF] = a[1]
        return 0

    def s_pthread_once(self, a, rec):
        state = int.from_bytes(self.uc.mem_read(a[0], 4), "little")
        if state != 0 or self.st["once_done"].get(a[0]):
            return 0
        self.st["once_done"][a[0]] = True
        self.uc.mem_write(a[0], (2).to_bytes(4, "little"))
        rec["calls_guest"] = hex(a[1])
        self.st["callbacks"].append({"kind": "pthread_once_init(executed)", "fn": hex(a[1]), "caller": rec["caller"], "transition": rec["transition"]})
        self.call_guest(a[1], [], "pthread_once", hex(a[0]))
        return _CHAINED

    def s_pthread_self(self, a, rec):
        return 0x7A1D000

    def s_pthread_mutexattr_init(self, a, rec):
        self.uc.mem_write(a[0], b"\0" * 4)
        return 0

    def s_pthread_mutexattr_settype(self, a, rec):
        self.uc.mem_write(a[0], (a[1] & 0xFFFFFFFF).to_bytes(4, "little"))
        return 0

    def _ok(self, a, rec):
        return 0

    s_pthread_mutex_init = s_pthread_mutex_destroy = s_pthread_mutex_lock = s_pthread_mutex_unlock = _ok
    s_pthread_mutex_trylock = s_pthread_cond_init = s_pthread_cond_destroy = s_pthread_cond_broadcast = _ok
    s_pthread_join = s_pthread_rwlock_rdlock = s_pthread_rwlock_wrlock = s_pthread_rwlock_unlock = _ok
    s_sem_init = s_sem_destroy = s_sem_post = s_pthread_setschedparam = _ok

    def s_pthread_cond_timedwait(self, a, rec):
        rec["note"] = "single-threaded model: timeout"
        return ERRNO["ETIMEDOUT"]

    def s_pthread_cond_wait(self, a, rec):
        if self.cfg["cond_wait_policy"] == "stop":
            raise ModelStop("pthread_cond_wait would block")
        rec["note"] = "single-threaded model: spurious wakeup"
        return 0

    def s_sem_wait(self, a, rec):
        if self.cfg["cond_wait_policy"] == "stop":
            raise ModelStop("sem_wait would block")
        rec["note"] = "single-threaded model: returns immediately"
        return 0

    def s_sched_get_priority_max(self, a, rec):
        return 99 if a[0] in (1, 2) else 0

    # dynamic linking ----------------------------------------------------------
    def s_dlopen(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        return 0x7A1C000

    def s_dlsym(self, a, rec):
        rec["str"] = (self.cstr(a[1]) or b"").decode("latin-1")
        if self.cfg["dlsym_policy"] == "null":
            return 0
        raise ModelStop("dlsym")

    def s_dlclose(self, a, rec):
        return 0

    def s_dl_iterate_phdr(self, a, rec):
        if self.cfg["dl_modules"] == "none":
            return 0
        # one synthetic module: libeac.so itself at load bias 0
        name = STATIC + 0x400
        self.uc.mem_write(name, b"/data/app/synthetic/lib/arm64/libeac.so\0")
        info = PHDR_INFO
        self.uc.mem_write(info, p64(0) + p64(name) + p64(self.phoff) + self.phnum.to_bytes(2, "little") + b"\0" * 6
                          + p64(1) + p64(0) + p64(0) + p64(0))
        rec["calls_guest"] = hex(a[0])
        self.call_guest(a[0], [info, 64, a[1]], "dl_iterate_phdr", None)
        return _CHAINED

    # stdio ---------------------------------------------------------------------
    def s_fopen(self, a, rec):
        path = (self.cstr(a[0]) or b"").decode("latin-1")
        mode = (self.cstr(a[1]) or b"").decode("latin-1")
        rec["str"] = path
        rec["mode"] = mode
        if path == "/dev/urandom":
            h = URANDOM_HANDLE
            self.st["files_open"][h] = {"path": path, "data": None, "pos": 0}
            return h
        data = self._file_bytes(path)
        if data is None:
            self.set_errno(ERRNO["ENOENT"])
            return 0
        h = self.st["next_file"]
        self.st["next_file"] += 0x100
        self.st["files_open"][h] = {"path": path, "data": data, "pos": 0}
        return h

    def _file(self, h):
        f = self.st["files_open"].get(h)
        if f is None:
            raise ModelStop(f"unknown FILE* {h:#x}")
        return f

    def s_fread(self, a, rec):
        f = self._file(a[3])
        n = a[1] * a[2]
        if f["data"] is None:
            chunk = self.rng.randbytes(n)
        else:
            chunk = f["data"][f["pos"]:f["pos"] + n]
            f["pos"] += len(chunk)
        if chunk:
            self.uc.mem_write(a[0], chunk)
        return len(chunk) // a[1] if a[1] else 0

    def s_fgets(self, a, rec):
        f = self._file(a[2])
        if f["data"] is None:
            raise ModelStop("fgets on urandom")
        data = f["data"]
        if f["pos"] >= len(data) or a[1] <= 1:
            return 0
        end = data.find(b"\n", f["pos"])
        end = len(data) if end < 0 else end + 1
        end = min(end, f["pos"] + a[1] - 1)
        line = data[f["pos"]:end]
        f["pos"] = end
        self.uc.mem_write(a[0], line + b"\0")
        return a[0]

    def s_feof(self, a, rec):
        f = self._file(a[0])
        return int(f["data"] is not None and f["pos"] >= len(f["data"]))

    def s_fseek(self, a, rec):
        f = self._file(a[0])
        size = len(f["data"] or b"")
        base = {0: 0, 1: f["pos"], 2: size}[a[2]]
        f["pos"] = base + (a[1] if a[1] < 1 << 63 else a[1] - (1 << 64))
        return 0

    def s_ftell(self, a, rec):
        return self._file(a[0])["pos"]

    def s_rewind(self, a, rec):
        self._file(a[0])["pos"] = 0
        return None

    def s_fclose(self, a, rec):
        self.st["files_open"].pop(a[0], None)
        return 0

    def s_fflush(self, a, rec):
        return 0

    def s_fwrite(self, a, rec):
        n = a[1] * a[2]
        rec["data"] = bytes(self.uc.mem_read(a[0], min(n, 256))).decode("latin-1")
        return a[2]

    def s_fputc(self, a, rec):
        return a[0] & 0xFF

    def s_opendir(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        self.set_errno(ERRNO["ENOENT"])
        return 0

    def s_readdir(self, a, rec):
        return 0

    def s_closedir(self, a, rec):
        return 0

    def s_popen(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        return 0

    def s_pclose(self, a, rec):
        return -1

    def s_close(self, a, rec):
        return 0

    # formatted output --------------------------------------------------------
    def s_snprintf(self, a, rec):
        fmt = self.cstr(a[2])
        text = self._fmt(fmt, *self._variadic(3))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        return self._write_bounded(a[0], a[1], text)

    def s_vsnprintf(self, a, rec):
        fmt = self.cstr(a[2])
        text = self._fmt(fmt, *self._valist(a[3]))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        return self._write_bounded(a[0], a[1], text)

    def s___vsnprintf_chk(self, a, rec):
        # (buf, maxlen, flags, slen, fmt, va)
        fmt = self.cstr(a[4])
        text = self._fmt(fmt, *self._valist(a[5]))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        return self._write_bounded(a[0], a[1], text)

    def s_vasprintf(self, a, rec):
        fmt = self.cstr(a[1])
        text = self._fmt(fmt, *self._valist(a[2]))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        enc = text.encode("latin-1", "replace")
        p = self.malloc(len(enc) + 1)
        self.uc.mem_write(p, enc + b"\0")
        self.uc.mem_write(a[0], p64(p))
        return len(enc)

    def s_vswprintf(self, a, rec):
        fmt = self.wstr(a[2])
        text = self._fmt(fmt, *self._valist(a[3]), wide=True)
        rec["format"], rec["out"] = fmt, text[:200]
        enc = b"".join(ord(c).to_bytes(4, "little") for c in text)
        if a[1]:
            k = min(len(text), a[1] - 1)
            self.uc.mem_write(a[0], enc[:4 * k] + b"\0" * 4)
        return len(text) if len(text) < a[1] else -1

    def s_fprintf(self, a, rec):
        fmt = self.cstr(a[1])
        text = self._fmt(fmt, *self._variadic(2))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        return len(text)

    def s_vfprintf(self, a, rec):
        fmt = self.cstr(a[1])
        text = self._fmt(fmt, *self._valist(a[2]))
        rec["format"], rec["out"] = fmt.decode("latin-1"), text[:200]
        return len(text)

    def s_openlog(self, a, rec):
        return None

    s_closelog = s_openlog

    def s_syslog(self, a, rec):
        fmt = self.cstr(a[1])
        rec["format"], rec["out"] = fmt.decode("latin-1"), self._fmt(fmt, *self._variadic(2))[:200]
        return None

    # network: always fails in this model ----------------------------------------
    def _fail(self, a, rec):
        rec["note"] = "network/epoll unavailable in model"
        self.set_errno(ERRNO["ENETUNREACH"])
        return -1

    s_socket = s_connect = s_sendto = s_recvfrom = s_setsockopt = s_getsockopt = _fail
    s_epoll_create = s_epoll_ctl = s_epoll_wait = _fail

    def s_getaddrinfo(self, a, rec):
        rec["str"] = (self.cstr(a[0]) or b"").decode("latin-1")
        return -4  # EAI_FAIL

    def s_freeaddrinfo(self, a, rec):
        return None

    # ------------------------------------------------------------------ run
    def call(self, fn, args=(), max_instructions=2_000_000_000, phase=None, max_transitions=None, timeout_s=0):
        """Top-level call fn(*args) returning to STOP_RET."""
        uc = self.uc
        self.st["phase"] = phase
        for i, v in enumerate(args):
            self.w(i, v)
        uc.reg_write(arm.UC_ARM64_REG_X30, STOP_RET)
        return self.resume(fn, max_instructions, max_transitions, timeout_s)

    def resume(self, pc=None, max_instructions=2_000_000_000, max_transitions=None, timeout_s=0):
        uc = self.uc
        self.st["stop_reason"] = None
        self.max_transitions = max_transitions
        start = pc if pc is not None else uc.reg_read(arm.UC_ARM64_REG_PC)
        # a transition-limit stop leaves PC on the (unexecuted) terminal whose
        # hook already recorded the transition: do not record it twice
        self.resume_skip = start if pc is None and start in HANDLER_TERMINALS else None
        try:
            uc.emu_start(start, STOP_RET, timeout=int(timeout_s * 1_000_000), count=max_instructions)
        except Exception as exc:  # CPU exception, fetch fault etc.
            self.st["stop_reason"] = self.st["stop_reason"] or dict(reason="unicorn_error", error=str(exc),
                                                                    pc=hex(uc.reg_read(arm.UC_ARM64_REG_PC)),
                                                                    transitions=len(self.st["transitions"]))
            return self.st["stop_reason"]
        pc_now = uc.reg_read(arm.UC_ARM64_REG_PC)
        if self.st["stop_reason"] is None:
            if pc_now == STOP_RET:
                self.st["stop_reason"] = dict(reason="returned", x0=hex(self.r(0)), transitions=len(self.st["transitions"]))
            else:
                self.st["stop_reason"] = dict(reason="instruction_or_time_budget", pc=hex(pc_now), transitions=len(self.st["transitions"]))
        return self.st["stop_reason"]


_CHAINED = object()


# ------------------------------------------------------------- summaries
def compress_transitions(transitions):
    """Run-length encode consecutive identical (handler, target) transitions."""
    out = []
    for idx, (h, ins, nxt, tgt) in enumerate(transitions):
        if out and out[-1]["handler"] == hex(h) and out[-1]["target"] == hex(tgt):
            out[-1]["count"] += 1
            out[-1]["last_index"] = idx
            out[-1]["last_next_state"] = hex(nxt) if nxt is not None else None
            continue
        out.append({"first_index": idx, "last_index": idx, "count": 1, "handler": hex(h),
                    "input_state": hex(ins) if ins is not None else None,
                    "next_state": hex(nxt) if nxt is not None else None, "target": hex(tgt)})
    for row in out:
        if row["count"] == 1:
            row.pop("last_index")
            row.pop("last_next_state", None)
    return out


def compress_calls(calls, key="name"):
    out = []
    for c in calls:
        sig = (c.get(key), c.get("caller"))
        if out and out[-1]["_sig"] == sig and "str" not in c and "format" not in c:
            out[-1]["count"] += 1
            continue
        row = dict(c)
        row["_sig"] = sig
        row["count"] = 1
        out.append(row)
    for row in out:
        row.pop("_sig")
    return out


JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300, 23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
