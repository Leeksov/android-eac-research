"""model2: cooperative multi-thread + minimal-EOS extension of model_probe.Model.

Starts from work/model_snapshot_after_jni_onload.pkl (synthetic JNI_OnLoad
return).  Additions, all artificial and logged (see ASSUMPTIONS below):

* Cooperative scheduler.  Every pthread_create'd routine (the two recorded
  cBackgroundWorker threads plus any created later) gets its own Unicorn
  register context, a 1 MiB stack and its own TLS block.  Threads switch only
  at blocking points (pthread_cond_wait/timedwait, contended mutex, sem_wait,
  nanosleep, sched_yield) or after a large instruction slice (runaway guard).
* Model clock.  CLOCK_MONOTONIC starts at the snapshot value 12345.123456789 s,
  CLOCK_REALTIME at 1700000000.123456789 s; both advance together.  Each clock
  read adds 1 us.  When every thread is blocked, the clock jumps to the
  earliest timed-wait deadline (or the main script's next action).
* Real mutex/cond/sem semantics with ownership (recursive allowed), so that a
  thread blocked inside a critical section blocks others.
* Semantic fake JNI: handles for classes, methods, fields, objects, strings;
  per-thread attach state; JavaVM invoke slots 3/4/5/7 added.
* Generic syscall dispatcher (both raw SVC and libc syscall()) with a synthetic
  file system.
* EOS side emulated in Python: synthetic GetInterface options, raw-table
  BeginSession(+0x10) options/internal struct mirroring libEOSSDK 0x9989F0,
  MessageToServer callback stub (stand-in for EOS sub_9B3554) which records
  the delivered bytes and forwards them to a Python-side
  AddNotifyMessageToServer registry, and raw poll (+0x8) calls.

Nothing produced by this model is Android runtime evidence.
"""

from __future__ import annotations

import pickle
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_probe as mp  # noqa: E402
from model_probe import (ERRNO, JNI_NAMES, JNI_STUBS, JVM, MASK, PAGE, STOP_RET, TLS, ModelStop, _CHAINED,  # noqa: E402
                         p64, u64)
from unicorn import UC_PROT_ALL  # noqa: E402
from unicorn import arm64_const as arm  # noqa: E402
from unicorn.unicorn_const import UC_HOOK_CODE  # noqa: E402

ROOT = mp.ROOT
TLS2 = 0x7B00000          # per-thread TLS blocks, 0x1000 each
JOBJ = 0x7B20000          # fake Java handles / string bytes
JOBJ_END = 0x7BE0000
EOSR = 0x7BF0000          # EOS-side synthetic memory + callback stubs
THREAD_STACKS = 0x7C00000  # 1 MiB per thread
STACK_SZ = 0x100000
MAX_THREADS = 12
MONO0 = 12345 * 10**9 + 123456789
REAL0 = 1700000000 * 10**9 + 123456789
CLOCK_TICK_NS = 1000

TASK_CALL = 0x6C064       # worker loop: BLR to std::function operator()
TASK_RET = 0x6C068
REPORT_CTOR = 0x50FD4
REPORT_PUSH = 0x519A4
FUNC_VT = 0xB9470

YIELD = object()

PKG = "com.epicgames.fortnite"
APKDIR = "/data/app/~~synthetic==/com.epicgames.fortnite-synthetic=="
LIBPATH = "/data/app/synthetic/lib/arm64/libeac.so"   # name reported by model dl_iterate_phdr

PROPERTIES = {
    "ro.build.date": "Mon Jan 1 00:00:00 UTC 2024",
    "ro.product.manufacturer": "SyntheticCo", "ro.product.model": "SYN-1", "ro.product.board": "synboard",
    "ro.product.device": "syndevice", "ro.soc.model": "SYNSOC", "ro.build.id": "SYN.240101.001",
    "ro.build.fingerprint": "SyntheticCo/syn/syndevice:14/SYN.240101.001/1:user/release-keys",
    "ro.build.version.release": "14", "ro.bootloader": "synboot-1.0", "ro.build.version.security_patch": "2024-01-01",
    "ro.hardware": "synhw", "ro.build.version.sdk": "34", "ro.debuggable": "0", "ro.secure": "1",
    "ro.build.type": "user", "ro.build.tags": "release-keys", "ro.dalvik.vm.native.bridge": "0",
}


def _maps():
    rows = [
        ("5f00000000-5f00004000", "r--p", "00000000", "fd:00", "100", "/system/bin/app_process64"),
        ("5f00004000-5f00008000", "r-xp", "00004000", "fd:00", "100", "/system/bin/app_process64"),
        ("7000000000-7000100000", "r--p", "00000000", "fd:00", "200", "/apex/com.android.runtime/lib64/bionic/libc.so"),
        ("7000100000-7000200000", "r-xp", "00100000", "fd:00", "200", "/apex/com.android.runtime/lib64/bionic/libc.so"),
        ("7100000000-71000b9000", "r-xp", "00000000", "fd:05", "300", LIBPATH),
        ("71000bd000-71000c5000", "rw-p", "000b9000", "fd:05", "300", LIBPATH),
        ("7200000000-7200100000", "rw-p", "00000000", "00:00", "0", "[anon:libc_malloc]"),
        ("7fff000000-7fff021000", "rw-p", "00000000", "00:00", "0", "[stack]"),
        ("7fff100000-7fff101000", "r-xp", "00000000", "00:00", "0", "[vdso]"),
    ]
    return "".join(f"{a} {p} {o} {d} {i:<10} {n}\n" for a, p, o, d, i, n in rows).encode()


def _smaps():
    out = []
    for line in _maps().decode().splitlines():
        out.append(line)
        out += ["Size:                  4 kB", "Rss:                   4 kB", "Anonymous:             0 kB", "VmFlags: rd mr mw me"]
    return ("\n".join(out) + "\n").encode()


def default_files():
    lib = (ROOT / "reports/libeac.so").read_bytes()
    return {
        "/proc/self/maps": _maps(),
        "/proc/self/smaps": _smaps(),
        "/proc/self/mountinfo": b"1 0 253:0 / / ro,relatime - ext4 /dev/block/dm-0 ro\n"
                                b"2 1 0:5 / /dev rw,nosuid - tmpfs tmpfs rw\n"
                                b"3 1 0:4 / /proc rw,nosuid - proc proc rw\n"
                                b"4 1 253:5 / /data rw,nosuid - f2fs /dev/block/dm-5 rw\n",
        "/proc/self/status": b"Name:\tcom.epicgames.fortnite\nState:\tS (sleeping)\nTgid:\t4242\nPid:\t4242\nPPid:\t1\nTracerPid:\t0\nUid:\t10123\t10123\t10123\t10123\n",
        "/proc/self/cmdline": PKG.encode() + b"\0",
        "/system/build.prop": b"ro.build.type=user\nro.build.tags=release-keys\n",
        LIBPATH: lib,
    }


class Model2(mp.Model):
    """See module docstring.  Python state that must survive save() lives in st."""

    def _install_hooks(self):
        super()._install_hooks()
        uc = self.uc
        uc.hook_add(UC_HOOK_CODE, self._on_task_call, begin=TASK_CALL, end=TASK_CALL)
        uc.hook_add(UC_HOOK_CODE, self._on_task_ret, begin=TASK_RET, end=TASK_RET)
        uc.hook_add(UC_HOOK_CODE, self._on_report_ctor, begin=REPORT_CTOR, end=REPORT_CTOR)
        uc.hook_add(UC_HOOK_CODE, self._on_report_push, begin=REPORT_PUSH, end=REPORT_PUSH)
        uc.hook_add(UC_HOOK_CODE, self._on_eos_stub, begin=EOSR, end=EOSR + 0xFF)

    def _on_stub(self, uc, address, size, _):
        n = len(self.st["libc"])
        super()._on_stub(uc, address, size, _)
        th = self.T() if self.st.get("threads2") else None
        if th is not None:
            for rec in self.st["libc"][n:]:
                rec["thread"], rec["task"] = th["name"], th["task"]

    # ------------------------------------------------------------ setup
    def setup2(self):
        uc = self.uc
        st = self.st
        for base, size in ((TLS2, 0x20000), (JOBJ, JOBJ_END - JOBJ), (EOSR, 0x10000),
                           (THREAD_STACKS, STACK_SZ * MAX_THREADS)):
            uc.mem_map(base, size, UC_PROT_ALL)
        uc.mem_write(EOSR, b"\xc0\x03\x5f\xd6" * 64)
        # JavaVM invoke table slots 3,4,5,7 -> stubs (snapshot had only GetEnv)
        for slot, off in ((3, 0x10), (4, 0x14), (5, 0x18), (7, 0x1C)):
            uc.mem_write(JVM + 0x1000 + slot * 8, p64(JNI_STUBS + off))
        st.update(
            now=MONO0, clock_reads=0, threads2=[], cur_thread=None, mutex_owner={}, sems={}, segments=[],
            task_runs=[], reports=[], pushes=[], eos_calls=[], delivered=[], notify_registry=[],
            jh={}, jh_next=JOBJ + 0x1000, jstr_next=JOBJ + 0x80000, jclass_by_name={}, sched_log=[],
            write_log=[], prop_log=[], model_notes=[], keys2={},
        )
        self.cfg["property_values"] = dict(PROPERTIES)
        self.cfg["files"] = default_files()
        self.cfg["jni_unknown"] = "semantic"
        # pre-existing handles from the JNI_OnLoad replay (fixed responses there)
        self._jreg(0x7204000, "class", cls="android/app/ActivityThread")
        self._jreg(0x7204100, "method", cls="android/app/ActivityThread", name="currentActivityThread",
                   sig="()Landroid/app/ActivityThread;", static=True)
        self._jreg(0x7204200, "method", cls="android/app/ActivityThread", name="getApplication",
                   sig="()Landroid/app/Application;", static=False)
        self._jreg(0x7204300, "object", cls="android/app/ActivityThread")
        self._jreg(0x7204400, "object", cls="android/app/Application")
        self._jreg(0x7204500, "object", cls="android/app/Application")
        st["jclass_by_name"]["android/app/ActivityThread"] = 0x7204000
        # main thread = snapshot context
        main = self._new_thread("main", None, None, kind="main")
        main["ctx"] = pickle.dumps(uc.context_save())
        main["tls"] = TLS
        main["attached"] = True
        main["status"] = "idle"
        st["cur_thread"] = main["id"]
        for t in list(st["threads"]):
            self._new_thread(f"worker@{t['arg']}", int(t["start_routine"], 16), int(t["arg"], 16), kind="pthread",
                             created_at="JNI_OnLoad (recorded, not run)")
        return self

    # ------------------------------------------------------------ helpers
    def now_mono(self):
        return self.st["now"]

    def now_real(self):
        return self.st["now"] - MONO0 + REAL0

    def tick(self):
        self.st["now"] += CLOCK_TICK_NS
        self.st["clock_reads"] += 1

    def T(self):
        return self.st["threads2"][self.st["cur_thread"]]

    def _new_thread(self, name, start, arg, kind="pthread", created_at=None):
        st = self.st
        tid = len(st["threads2"])
        if tid >= MAX_THREADS:
            raise ModelStop("too many threads")
        th = dict(id=tid, name=name, kind=kind, start=hex(start) if start else None, arg=hex(arg) if arg else None,
                  ctx=None, status="runnable" if kind != "main" else "idle", wait=None, pending_x0=None,
                  stack_top=THREAD_STACKS + STACK_SZ * (tid + 1) - 0x100, tls=TLS2 + 0x1000 * tid,
                  attached=False, task=None, task_stack=[], created_at=created_at, synthetic_tid=0x7A1E000 + 0x100 * tid,
                  exit=None, slices=0, insns=0)
        if kind != "main":
            raw = bytes(self.uc.mem_read(TLS, 0x200))
            self.uc.mem_write(th["tls"], raw)
        st["threads2"].append(th)
        st["sched_log"].append(dict(t=self.now_mono() - MONO0, ev="create", thread=name, start=th["start"], arg=th["arg"]))
        return th

    def mark(self):
        st = self.st
        th = self.T()
        st["segments"].append(dict(thread=th["name"], task=th["task"], t_ms=(st["now"] - MONO0) / 1e6,
                                   tr=len(st["transitions"]), libc=len(st["libc"]), jni=len(st["jni"]),
                                   sys=len(st["syscalls"]), ev=len(st["events"])))

    # ------------------------------------------------------------ task hooks
    def _on_task_call(self, uc, address, size, _):
        x0 = self.r(0)
        try:
            vt = u64(uc.mem_read(x0, 8))
            fn = u64(uc.mem_read(x0 + 8, 8)) if vt == FUNC_VT else uc.reg_read(arm.UC_ARM64_REG_X8)
            this = u64(uc.mem_read(x0 + 0x20, 8)) if vt == FUNC_VT else None
        except Exception:
            vt, fn, this = None, None, None
        th = self.T()
        run = dict(id=len(self.st["task_runs"]), thread=th["name"], worker=hex(self.r(19)), fn=hex(fn) if fn else None,
                   func_vtable=hex(vt) if vt else None, this=hex(this) if this else None,
                   t_start_ms=(self.st["now"] - MONO0) / 1e6, tr0=len(self.st["transitions"]), libc0=len(self.st["libc"]),
                   jni0=len(self.st["jni"]), sys0=len(self.st["syscalls"]), reports0=len(self.st["reports"]),
                   pushes0=len(self.st["pushes"]), sp=hex(uc.reg_read(arm.UC_ARM64_REG_SP)))
        self.st["task_runs"].append(run)
        th["task_stack"].append(run["id"])
        th["task"] = f"task#{run['id']}:{run['fn']}"
        self.mark()

    def _on_task_ret(self, uc, address, size, _):
        th = self.T()
        if not th["task_stack"]:
            return
        rid = th["task_stack"].pop()
        run = self.st["task_runs"][rid]
        run.update(t_end_ms=(self.st["now"] - MONO0) / 1e6, ret=hex(self.r(0) & 0xFF), tr1=len(self.st["transitions"]),
                   libc1=len(self.st["libc"]), jni1=len(self.st["jni"]), sys1=len(self.st["syscalls"]),
                   reports1=len(self.st["reports"]), pushes1=len(self.st["pushes"]))
        th["task"] = f"task#{th['task_stack'][-1]}" if th["task_stack"] else None
        self.mark()

    def _on_report_ctor(self, uc, address, size, _):
        data, n = self.r(3), self.r(4)
        try:
            pre = bytes(uc.mem_read(data, min(n, 4096))).hex() if n else ""
        except Exception:
            pre = None
        self.st["reports"].append(dict(thread=self.T()["name"], task=self.T()["task"], t_ms=(self.st["now"] - MONO0) / 1e6,
                                       this=hex(self.r(0)), type=hex(self.r(1) & 0xFFFFFFFF), sub=self.r(2) & 0xFFFF,
                                       len=n, input_hex=pre, caller=self.caller(), transition=len(self.st["transitions"])))

    def _on_report_push(self, uc, address, size, _):
        self.st["pushes"].append(dict(thread=self.T()["name"], task=self.T()["task"], t_ms=(self.st["now"] - MONO0) / 1e6,
                                      x0=hex(self.r(0)), x1=hex(self.r(1)), caller=self.caller(),
                                      transition=len(self.st["transitions"])))

    def read_pending_queue(self):
        uc = self.uc
        b, e = struct.unpack("<QQ", bytes(uc.mem_read(0xC2A30, 16)))
        out = []
        if b and 0 <= e - b <= 64 * 256:
            for el in range(b, e, 64):
                raw = bytes(uc.mem_read(el, 64))
                t, sub = struct.unpack_from("<IH", raw)
                pb, pe = struct.unpack_from("<QQ", raw, 8)
                payload = bytes(uc.mem_read(pb, pe - pb)) if 0 <= pe - pb <= 0x10000 else b""
                out.append(dict(type=hex(t), sub=sub, payload_len=pe - pb, payload_hex=payload.hex(), trailer_hex=raw[32:].hex()))
        return out

    # ------------------------------------------------------------ EOS stubs
    def _on_eos_stub(self, uc, address, size, _):
        off = address - EOSR
        a = [self.r(i) for i in range(6)]
        rec = dict(stub=hex(off), args=[hex(x) for x in a[:4]], caller=self.caller(), thread=self.T()["name"],
                   t_ms=(self.st["now"] - MONO0) / 1e6, transition=len(self.st["transitions"]))
        if off == 0x00:
            rec["role"] = "GetInterface options callback (+0x10), artificial"
        elif off == 0x10:
            rec["role"] = "MessageToServer raw callback (stand-in for EOS sub_9B3554)"
            try:
                client, ptr = struct.unpack("<QQ", bytes(uc.mem_read(a[0], 16)))
                ln = int.from_bytes(uc.mem_read(a[0] + 16, 4), "little")
                data = bytes(uc.mem_read(ptr, ln)) if 0 <= ln <= 0x10000 else b""
            except Exception as exc:
                client, ptr, ln, data = None, None, None, b""
                rec["error"] = str(exc)
            msg = dict(index=len(self.st["delivered"]), t_ms=rec["t_ms"], client_data=hex(client) if client is not None else None,
                       ptr=hex(ptr) if ptr is not None else None, len=ln, hex=data.hex(), poll=self.st.get("poll_index"),
                       forwarded_to=[r["id"] for r in self.st["notify_registry"]])
            self.st["delivered"].append(msg)
            rec["delivered_index"] = msg["index"]
        elif off in (0x20, 0x30):
            rec["role"] = "mode-2 callback stand-in (sub_99A1A0/sub_99A3EC)"
        else:
            rec["role"] = "unknown EOS stub"
        self.st["eos_calls"].append(rec)
        self.w(0, 0)
        uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_X30))

    # ------------------------------------------------------------ time
    def s_clock_gettime(self, a, rec):
        self._clock(a[0], a[1])
        rec["clock"] = a[0]
        return 0

    def _clock(self, clk, tp):
        self.tick()
        if clk in (0, 5, 8):     # REALTIME, REALTIME_COARSE, REALTIME_ALARM
            v = self.now_real()
        elif clk in (2, 3):      # cputime
            v = (self.st["now"] - MONO0) // 10 + 1000000
        else:
            v = self.st["now"]
        self.uc.mem_write(tp, (v // 10**9).to_bytes(8, "little") + (v % 10**9).to_bytes(8, "little"))

    def s_gettimeofday(self, a, rec):
        self.tick()
        v = self.now_real()
        if a[0]:
            self.uc.mem_write(a[0], (v // 10**9).to_bytes(8, "little") + ((v % 10**9) // 1000).to_bytes(8, "little"))
        return 0

    def s_time(self, a, rec):
        v = self.now_real() // 10**9
        if a[0]:
            self.uc.mem_write(a[0], v.to_bytes(8, "little"))
        return v

    # ------------------------------------------------------------ threads
    def s_pthread_create(self, a, rec):
        th = self._new_thread(f"pthread@{a[3]:#x}", a[2], a[3], created_at=f"caller {rec['caller']} t={(self.st['now']-MONO0)/1e6:.3f}ms")
        if a[0]:
            self.uc.mem_write(a[0], p64(th["synthetic_tid"]))
        self.st["threads"].append({"start_routine": hex(a[2]), "arg": hex(a[3]), "synthetic_tid": hex(th["synthetic_tid"]),
                                   "caller": rec["caller"], "transition": rec["transition"], "model2_thread": th["id"]})
        return 0

    def s_pthread_self(self, a, rec):
        return self.T()["synthetic_tid"]

    def s_pthread_join(self, a, rec):
        rec["note"] = "model2: join returns immediately"
        return 0

    def s_pthread_getspecific(self, a, rec):
        return self.st["keys2"].get(f"{self.st['cur_thread']}:{a[0] & 0xFFFFFFFF}", 0)

    def s_pthread_setspecific(self, a, rec):
        self.st["keys2"][f"{self.st['cur_thread']}:{a[0] & 0xFFFFFFFF}"] = a[1]
        return 0

    def _yield(self, wait, provisional):
        th = self.T()
        th["wait"] = wait
        self.yield_req = wait
        self.uc.emu_stop()
        return provisional

    def s_pthread_mutex_lock(self, a, rec):
        m = a[0]
        own = self.st["mutex_owner"].get(m)
        me = self.st["cur_thread"]
        if own is None:
            self.st["mutex_owner"][m] = [me, 1]
            return 0
        if own[0] == me:
            own[1] += 1
            rec["note"] = "recursive acquire"
            return 0
        rec["note"] = f"contended (owner thread {own[0]}) -> block"
        return self._yield(dict(type="mutex", mutex=m), 0)

    def s_pthread_mutex_trylock(self, a, rec):
        m = a[0]
        own = self.st["mutex_owner"].get(m)
        me = self.st["cur_thread"]
        if own is None:
            self.st["mutex_owner"][m] = [me, 1]
            return 0
        if own[0] == me:
            own[1] += 1
            return 0
        return ERRNO["EAGAIN"] + 5  # EBUSY=16

    def _unlock(self, m):
        own = self.st["mutex_owner"].get(m)
        if own is None:
            return "not_locked"
        own[1] -= 1
        if own[1] <= 0:
            del self.st["mutex_owner"][m]
            for th in self.st["threads2"]:   # hand over to one waiter
                if th["status"] == "blocked" and th["wait"] and th["wait"]["type"] == "mutex" and th["wait"]["mutex"] == m:
                    self.st["mutex_owner"][m] = [th["id"], th["wait"].get("count", 1)]
                    th["status"] = "runnable"
                    th["wait"] = None
                    break
        return "ok"

    def s_pthread_mutex_unlock(self, a, rec):
        r = self._unlock(a[0])
        if r != "ok":
            rec["note"] = r
        return 0

    def s_pthread_cond_broadcast(self, a, rec):
        woke = []
        for th in self.st["threads2"]:
            if th["status"] == "blocked" and th["wait"] and th["wait"]["type"] in ("cond", "timedcond") and th["wait"]["cond"] == a[0]:
                self._wake_cond(th, 0)
                woke.append(th["name"])
        if woke:
            rec["woke"] = woke
        return 0

    def _wake_cond(self, th, result):
        m = th["wait"]["mutex"]
        cnt = th["wait"].get("count", 1)
        th["pending_x0"] = result
        own = self.st["mutex_owner"].get(m)
        if own is None:
            self.st["mutex_owner"][m] = [th["id"], cnt]
            th["status"] = "runnable"
            th["wait"] = None
        else:
            th["wait"] = dict(type="mutex", mutex=m, count=cnt)

    def _release_for_wait(self, m):
        own = self.st["mutex_owner"].get(m)
        cnt = 1
        if own is not None and own[0] == self.st["cur_thread"]:
            cnt = own[1]
            own[1] = 1
            self._unlock(m)
        return cnt

    def s_pthread_cond_wait(self, a, rec):
        cnt = self._release_for_wait(a[1])
        rec["note"] = "block until broadcast"
        return self._yield(dict(type="cond", cond=a[0], mutex=a[1], count=cnt, deadline=None), 0)

    def s_pthread_cond_timedwait(self, a, rec):
        sec, nsec = struct.unpack("<qq", bytes(self.uc.mem_read(a[2], 16)))
        abs_real = sec * 10**9 + nsec
        deadline = abs_real - REAL0 + MONO0
        rec["deadline_ms"] = (deadline - MONO0) / 1e6
        if deadline <= self.st["now"]:
            rec["note"] = "deadline passed -> ETIMEDOUT"
            return ERRNO["ETIMEDOUT"]
        cnt = self._release_for_wait(a[1])
        return self._yield(dict(type="timedcond", cond=a[0], mutex=a[1], count=cnt, deadline=deadline), ERRNO["ETIMEDOUT"])

    def s_sem_init(self, a, rec):
        self.st["sems"][a[0]] = a[2] & 0xFFFFFFFF
        return 0

    def s_sem_post(self, a, rec):
        self.st["sems"][a[0]] = self.st["sems"].get(a[0], 0) + 1
        for th in self.st["threads2"]:
            if th["status"] == "blocked" and th["wait"] and th["wait"]["type"] == "sem" and th["wait"]["sem"] == a[0]:
                self.st["sems"][a[0]] -= 1
                th["status"], th["wait"], th["pending_x0"] = "runnable", None, 0
                break
        return 0

    def s_sem_wait(self, a, rec):
        if self.st["sems"].get(a[0], 0) > 0:
            self.st["sems"][a[0]] -= 1
            return 0
        return self._yield(dict(type="sem", sem=a[0]), 0)

    # ------------------------------------------------------------ syscalls
    def _on_intr(self, uc, intno, _):
        if intno != 2:
            self.stop("cpu_exception", intno=intno)
            return
        pc = uc.reg_read(arm.UC_ARM64_REG_PC) - 4
        nr = self.r(8)
        a = [self.r(i) for i in range(6)]
        rec = {"nr": nr, "args": [hex(x) for x in a], "pc": hex(pc), "transition": len(self.st["transitions"]),
               "thread": self.T()["name"], "via": "svc"}
        try:
            ret = self.sys(nr, a, rec)
        except ModelStop as exc:
            rec["note"] = f"stop: {exc}"
            self.st["syscalls"].append(rec)
            self.stop("unmodeled_syscall" if "unmodeled" in str(exc) else "program_stop_syscall", nr=nr, detail=str(exc))
            return
        rec["ret"] = hex(ret & MASK)
        self.st["syscalls"].append(rec)
        self.w(0, ret)

    def s_syscall(self, a, rec):
        nr = a[0]
        args = a[1:] + [0]
        srec = {"nr": nr, "args": [hex(x) for x in args], "pc": rec["caller"], "transition": rec["transition"],
                "thread": self.T()["name"], "via": "libc syscall()"}
        ret = self.sys(nr, args, srec)
        srec["ret"] = hex(ret & MASK)
        self.st["syscalls"].append(srec)
        if ret < 0 and ret > -4096:
            self.set_errno(-ret)
            return -1
        return ret

    def _path(self, p):
        return (self.cstr(p) or b"").decode("utf-8", "replace")

    def sys(self, nr, a, rec):
        uc = self.uc
        files = self.cfg["files"]
        if nr == 113:
            self._clock(a[0], a[1])
            return 0
        if nr in (93, 94):
            rec["note"] = "exit" if nr == 93 else "exit_group"
            raise ModelStop(f"program exit syscall {nr} status {a[0]:#x}")
        if nr == 56:  # openat(dirfd, path, flags, mode)
            path = self._path(a[1])
            rec["path"], rec["flags"] = path, hex(a[2])
            if a[2] & 3:  # write access
                rec["note"] = "write-open denied (synthetic: no such file/permission)"
                return -ERRNO["EACCES"] if path.startswith("/sys/") or path.startswith("/proc/") else -ERRNO["ENOENT"]
            return self._open_fd(path)
        if nr == 63:
            return self._read_fd(a[0], a[1], a[2])
        if nr == 67:  # pread64
            f = self.st["fds"].get(a[0])
            if f is None:
                return -ERRNO["EBADF"]
            chunk = f["data"][a[3]:a[3] + min(a[2], 0x100000)]
            if chunk:
                uc.mem_write(a[1], chunk)
            rec["path"] = f["path"]
            return len(chunk)
        if nr == 62:  # lseek
            f = self.st["fds"].get(a[0])
            if f is None:
                return -ERRNO["EBADF"]
            off = a[1] if a[1] < 1 << 63 else a[1] - (1 << 64)
            f["pos"] = {0: 0, 1: f["pos"], 2: len(f["data"])}[a[2]] + off
            return f["pos"]
        if nr == 57:
            return 0 if self.st["fds"].pop(a[0], None) is not None else -ERRNO["EBADF"]
        if nr in (64, 66):  # write / writev
            data = bytes(uc.mem_read(a[1], min(a[2], 512))) if nr == 64 else b"<writev>"
            f = self.st["fds"].get(a[0])
            rec["path"] = f["path"] if f else None
            rec["data"] = data.decode("latin-1")
            self.st["write_log"].append(dict(fd=a[0], path=rec["path"], data=rec["data"], thread=rec["thread"]))
            if f is None and a[0] not in (1, 2):
                return -ERRNO["EBADF"]
            return a[2] if nr == 64 else 0
        if nr in (79, 80, 291):  # newfstatat / fstat / statx
            if nr == 80:
                f = self.st["fds"].get(a[0])
                if f is None:
                    return -ERRNO["EBADF"]
                path, data = f["path"], f["data"]
            else:
                path = self._path(a[1])
                data = files.get(path)
                rec["path"] = path
                if data is None and path not in ("/", "/data", "/system", "/proc", "/proc/self"):
                    return -ERRNO["ENOENT"]
            rec["path"] = path
            size = len(data or b"")
            buf = a[1] if nr == 80 else a[2]
            if nr == 291:
                buf = a[4]
                st_ = bytearray(256)
                struct.pack_into("<IIQIIIHH", st_, 0, 0x7FF, 0x1000, 0, 1, 10123, 10123, 0o100644 if data is not None else 0o40755, 0)
                struct.pack_into("<QQ", st_, 32, 1000 + len(path), size)
                uc.mem_write(buf, bytes(st_))
                return 0
            mode = 0o100644 if data is not None else 0o40755
            stb = struct.pack("<QQIIIIQQqiiqQqQqQqQQ", 0xFD05, 1000 + len(path), mode, 1, 10123, 10123, 0, 0, size, 4096, 0,
                              (size + 511) // 512, 1700000000, 0, 1700000000, 0, 1700000000, 0, 0, 0)
            uc.mem_write(buf, stb[:128])
            return 0
        if nr in (48, 439):  # faccessat
            path = self._path(a[1])
            rec["path"] = path
            return 0 if path in files else -ERRNO["ENOENT"]
        if nr == 78:  # readlinkat
            path = self._path(a[1])
            rec["path"] = path
            target = {"/proc/self/exe": "/system/bin/app_process64"}.get(path)
            if path.startswith("/proc/self/fd/"):
                fd = int(path.rsplit("/", 1)[1]) if path.rsplit("/", 1)[1].isdigit() else -1
                f = self.st["fds"].get(fd)
                target = f["path"] if f else None
            if target is None:
                return -ERRNO["ENOENT"]
            enc = target.encode()[:a[3]]
            uc.mem_write(a[2], enc)
            return len(enc)
        if nr == 61:  # getdents64
            return 0
        if nr == 17:  # getcwd
            uc.mem_write(a[0], b"/\0")
            return 2
        if nr in (172, 173):
            return 4242 if nr == 172 else 1
        if nr == 178:
            return 1234 + self.st["cur_thread"]
        if nr in (174, 175, 176, 177):
            return 10123
        if nr in (101, 115):  # nanosleep / clock_nanosleep
            req = a[0] if nr == 101 else a[2]
            s, ns = struct.unpack("<qq", bytes(uc.mem_read(req, 16)))
            dur = s * 10**9 + ns
            if nr == 115 and a[1] & 1:  # TIMER_ABSTIME
                dl = dur if a[0] in (1, 4, 7) else dur - REAL0 + MONO0
            else:
                dl = self.st["now"] + dur
            rec["sleep_ms"] = (dl - self.st["now"]) / 1e6
            return self._yield(dict(type="sleep", deadline=dl), 0)
        if nr == 124:
            return self._yield(dict(type="yield"), 0)
        if nr in (134, 135, 132):  # sigaction / sigprocmask / sigaltstack
            if nr == 134 and a[2]:
                uc.mem_write(a[2], b"\0" * 32)
            return 0
        if nr == 167:  # prctl
            rec["note"] = f"prctl option {a[0]}"
            return 0
        if nr == 222:  # mmap
            if a[4] != MASK and (a[4] & 0xFFFFFFFF) != 0xFFFFFFFF and not (a[3] & 0x20):
                f = self.st["fds"].get(a[4])
                if f is None:
                    return -ERRNO["EBADF"]
                p = self.malloc((a[1] + PAGE - 1) & ~(PAGE - 1), PAGE)
                chunk = f["data"][a[5]:a[5] + a[1]]
                uc.mem_write(p, chunk)
                rec["path"] = f["path"]
                return p
            p = self.malloc((a[1] + PAGE - 1) & ~(PAGE - 1), PAGE)
            if p:
                uc.mem_write(p, b"\0" * a[1])
            return p or -ERRNO["ENOMEM"]
        if nr in (215, 226, 233):  # munmap / mprotect / madvise
            return 0
        if nr == 160:
            return self.s_uname([a[0]], {})
        if nr == 179:  # sysinfo
            uc.mem_write(a[0], b"\0" * 112)
            return 0
        if nr == 261:  # prlimit64
            if a[3]:
                uc.mem_write(a[3], p64(8 << 20) + p64(MASK))
            return 0
        if nr == 278:  # getrandom
            uc.mem_write(a[0], self.rng.randbytes(a[1]))
            return a[1]
        if nr == 98:  # futex
            raise ModelStop("unmodeled futex")
        if nr in (117, 129, 131):  # ptrace / kill / tgkill
            rec["note"] = "process-control syscall"
            raise ModelStop(f"program process-control syscall {nr} args {[hex(x) for x in a[:3]]}")
        raise ModelStop(f"unmodeled syscall {nr}")

    def s_sscanf(self, a, rec):
        """General scanf subset: %[*][width][hh|h|l|ll|z]{d,i,u,x,X,o,s,c,n,%} and literals."""
        fmt = (self.cstr(a[1]) or b"").decode("latin-1")
        src = (self.cstr(a[0], 8192) or b"").decode("latin-1")
        rec["format"] = fmt
        rec["input"] = src[:120]
        gp = [2]
        stack = [self.uc.reg_read(arm.UC_ARM64_REG_SP)]

        def nxt():
            if gp[0] < 8:
                v = self.r(gp[0])
                gp[0] += 1
                return v
            v = u64(self.uc.mem_read(stack[0], 8))
            stack[0] += 8
            return v
        i = j = 0
        count = 0
        import re as _re
        while i < len(fmt):
            c = fmt[i]
            if c.isspace():
                while j < len(src) and src[j].isspace():
                    j += 1
                i += 1
                continue
            if c != "%":
                if j < len(src) and src[j] == c:
                    i += 1
                    j += 1
                    continue
                break
            mm = _re.match(r"%(\*)?(\d+)?(hh|h|ll|l|z|j|L)?([diuxXosc%n])", fmt[i:])
            if not mm:
                raise ModelStop(f"sscanf format {fmt!r}")
            i += mm.end()
            skip, width, length, conv = mm.group(1), mm.group(2), mm.group(3), mm.group(4)
            width = int(width) if width else None
            if conv == "%":
                if j < len(src) and src[j] == "%":
                    j += 1
                    continue
                break
            if conv == "n":
                if not skip:
                    self.uc.mem_write(nxt(), j.to_bytes(4, "little"))
                continue
            if conv != "c":
                while j < len(src) and src[j].isspace():
                    j += 1
            if j >= len(src):
                if count == 0:
                    count = -1
                break
            lim = len(src) if width is None else min(len(src), j + width)
            if conv in "sc":
                k = j
                if conv == "s":
                    while k < lim and not src[k].isspace():
                        k += 1
                else:
                    k = j + (width or 1)
                tok = src[j:k]
                j = k
                if not skip:
                    self.uc.mem_write(nxt(), tok.encode("latin-1") + (b"\0" if conv == "s" else b""))
                    count += 1
                continue
            base = {"d": 10, "u": 10, "i": 0, "x": 16, "X": 16, "o": 8}[conv]
            pat = {10: r"[+-]?\d+", 16: r"[+-]?(0[xX])?[0-9a-fA-F]+", 8: r"[+-]?[0-7]+", 0: r"[+-]?(0[xX][0-9a-fA-F]+|0[0-7]*|\d+)"}[base]
            mt = _re.match(pat, src[j:lim])
            if not mt:
                break
            v = int(mt.group(0), base)
            j += mt.end()
            if not skip:
                size = {"hh": 1, "h": 2, "l": 8, "ll": 8, "z": 8, "j": 8, "L": 8}.get(length, 4)
                self.uc.mem_write(nxt(), (v & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))
                count += 1
        return count & MASK if count >= 0 else MASK

    def s_memset(self, a, rec):
        # observation only: keep the contents of heap buffers that the program
        # wipes with memset(p, 0, n) (n in [0x10, 0x1000]) before they disappear
        if (a[1] & 0xFF) == 0 and 0x10 <= a[2] <= 0x1000 and mp.HEAP <= a[0] < mp.HEAP_END and self.st.get("threads2"):
            try:
                data = bytes(self.uc.mem_read(a[0], a[2]))
            except Exception:
                data = b""
            if data.strip(b"\0") and len(self.st.setdefault("wiped", [])) < 2000:
                th = self.T()
                self.st["wiped"].append(dict(t_ms=(self.st["now"] - MONO0) / 1e6, thread=th["name"], task=th["task"],
                                             ptr=hex(a[0]), len=a[2], caller=rec["caller"], hex=data.hex(),
                                             transition=len(self.st["transitions"])))
        return super().s_memset(a, rec)

    def s___memset_chk(self, a, rec):
        if a[2] > a[3]:
            raise ModelStop("__memset_chk overflow")
        return self.s_memset(a, rec)

    def s___system_property_get(self, a, rec):
        r = super().s___system_property_get(a, rec)
        self.st["prop_log"].append(dict(key=rec["str"], value=rec["value"], thread=self.T()["name"], task=self.T()["task"]))
        return r

    # ------------------------------------------------------------ JNI (semantic)
    def _jreg(self, h, kind, **kw):
        self.st["jh"][h] = dict(kind=kind, **kw)
        return h

    def jnew(self, kind, **kw):
        h = self.st["jh_next"]
        self.st["jh_next"] += 0x10
        return self._jreg(h, kind, **kw)

    def jstring(self, s):
        if s is None:
            return 0
        return self.jnew("string", value=s, cls="java/lang/String")

    def jclass(self, name):
        cb = self.st["jclass_by_name"]
        if name not in cb:
            cb[name] = self.jnew("class", cls=name)
        return cb[name]

    def jget(self, h):
        return self.st["jh"].get(h)

    def _on_jni(self, uc, address, size, _):
        off = address - JNI_STUBS
        th = self.T()
        if off < 0x100:
            name = {0: "JavaVM.GetEnv", 0x10: "JavaVM.DestroyJavaVM", 0x14: "JavaVM.AttachCurrentThread",
                    0x18: "JavaVM.DetachCurrentThread", 0x1C: "JavaVM.AttachCurrentThreadAsDaemon"}.get(off, f"JavaVM+{off:#x}")
            rec = {"index": f"vm{off:#x}", "name": name, "args": [hex(self.r(i)) for i in range(3)], "caller": self.caller(),
                   "transition": len(self.st["transitions"]), "thread": th["name"], "task": th["task"]}
            ret = 0
            if off == 0:
                if th["attached"]:
                    uc.mem_write(self.r(1), p64(JVM + 0x2000))
                else:
                    uc.mem_write(self.r(1), p64(0))
                    ret = -2  # JNI_EDETACHED
            elif off in (0x14, 0x1C):
                th["attached"] = True
                uc.mem_write(self.r(1), p64(JVM + 0x2000))
            elif off == 0x18:
                th["attached"] = False
            else:
                ret = -1
            rec["ret"] = hex(ret & MASK)
            self.st["jni"].append(rec)
            self.w(0, ret)
            return
        index = (off - 0x100) // 4
        name = JNI_NAMES[index] if 0 <= index < len(JNI_NAMES) else f"jni_{index}"
        a = [self.r(i) for i in range(6)]
        rec = {"index": index, "name": name, "args": [hex(x) for x in a[:5]], "caller": self.caller(),
               "transition": len(self.st["transitions"]), "thread": th["name"], "task": th["task"]}
        if not th["attached"]:
            rec["warning"] = "JNIEnv used on a thread the model considers detached"
        try:
            ret = self._jni_semantic(name, a, rec)
        except ModelStop as exc:
            rec["model"] = f"stop: {exc}"
            self.st["jni"].append(rec)
            self.stop("unmodeled_jni", index=index, name=name, detail=str(exc))
            return
        rec["ret"] = hex(ret & MASK) if isinstance(ret, int) else ret
        self.st["jni"].append(rec)
        if isinstance(ret, float):
            uc.reg_write(arm.UC_ARM64_REG_D0, struct.unpack("<Q", struct.pack("<d", ret))[0])
        else:
            self.w(0, ret)

    def _jargs(self, kind, a, sig, first):
        """Decode call arguments according to the method signature."""
        params = []
        i = 1
        while sig[i] != ")":
            c = sig[i]
            if c == "L":
                j = sig.index(";", i)
                params.append("L")
                i = j + 1
            elif c == "[":
                while sig[i] == "[":
                    i += 1
                if sig[i] == "L":
                    i = sig.index(";", i)
                params.append("L")
                i += 1
            else:
                params.append(c)
                i += 1
        vals = []
        if kind == "V":
            va = a[first]
            nxt_int, nxt_dbl = self._valist(va)
            for p in params:
                vals.append(nxt_dbl() if p in "FD" else nxt_int())
        elif kind == "A":
            arr = a[first]
            for k, p in enumerate(params):
                raw = u64(self.uc.mem_read(arr + 8 * k, 8))
                vals.append(raw)
        else:
            gp = first
            for p in params:
                if gp < 8:
                    vals.append(self.r(gp))
                    gp += 1
                else:
                    vals.append(0)
        return vals

    def _jdesc(self, v):
        o = self.jget(v)
        if o is None:
            return hex(v)
        if o["kind"] == "string":
            return repr(o["value"])
        return f"<{o['kind']} {o.get('cls')}>"

    def _jni_semantic(self, name, a, rec):
        uc = self.uc
        if name in ("ExceptionCheck",):
            return 0
        if name in ("ExceptionOccurred",):
            return 0
        if name in ("ExceptionClear", "ExceptionDescribe", "DeleteLocalRef", "DeleteGlobalRef", "DeleteWeakGlobalRef",
                    "ReleaseStringUTFChars", "ReleaseStringChars", "ReleaseByteArrayElements", "ReleaseStringCritical"):
            return 0
        if name in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef"):
            return a[1]
        if name in ("PushLocalFrame", "EnsureLocalCapacity"):
            return 0
        if name == "PopLocalFrame":
            return a[1]
        if name == "GetVersion":
            return 0x10006
        if name == "FindClass":
            cname = self._path(a[1])
            rec["strings"] = {"x1": cname}
            return self.jclass(cname)
        if name == "GetObjectClass":
            o = self.jget(a[1])
            cls = o.get("cls") if o else "java/lang/Object"
            rec["object"] = self._jdesc(a[1])
            return self.jclass(cls or "java/lang/Object")
        if name == "GetSuperclass":
            return self.jclass("java/lang/Object")
        if name in ("IsInstanceOf", "IsAssignableFrom"):
            return 1
        if name == "IsSameObject":
            return int(a[1] == a[2])
        if name in ("GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            c = self.jget(a[1])
            cls = c.get("cls") if c else None
            mname, sig = self._path(a[2]), self._path(a[3])
            rec["strings"] = {"class": cls, "name": mname, "sig": sig}
            kind = "method" if "Method" in name else "field"
            return self.jnew(kind, cls=cls, name=mname, sig=sig, static="Static" in name)
        if name == "NewStringUTF":
            s = self._path(a[1])
            rec["strings"] = {"x1": s}
            return self.jstring(s)
        if name in ("GetStringUTFChars", "GetStringChars", "GetStringCritical"):
            o = self.jget(a[1])
            if not o or o["kind"] != "string":
                raise ModelStop(f"{name} on non-string handle {a[1]:#x}")
            s = o["value"]
            rec["strings"] = {"value": s}
            if name == "GetStringUTFChars":
                enc = s.encode() + b"\0"
            else:
                enc = s.encode("utf-16-le") + b"\0\0"
            p = self.st["jstr_next"]
            self.st["jstr_next"] = (p + len(enc) + 15) & ~15
            uc.mem_write(p, enc)
            if a[2]:
                uc.mem_write(a[2], b"\0")
            return p
        if name in ("GetStringUTFLength", "GetStringLength"):
            o = self.jget(a[1])
            if not o or o["kind"] != "string":
                raise ModelStop(f"{name} on non-string handle {a[1]:#x}")
            return len(o["value"].encode()) if "UTF" in name else len(o["value"])
        if name == "GetStringUTFRegion":
            o = self.jget(a[1])
            s = o["value"].encode()[a[2]:a[2] + a[3]]
            uc.mem_write(a[4], s + b"\0")
            return 0
        if name == "GetArrayLength":
            o = self.jget(a[1])
            return len(o.get("items", [])) if o else 0
        if name == "GetObjectArrayElement":
            o = self.jget(a[1])
            items = o.get("items", []) if o else []
            return items[a[2]] if a[2] < len(items) else 0
        if name.startswith("Call") and "Method" in name:
            return self._jcall(name, a, rec)
        if (name.startswith("Get") and name.endswith("Field")) or (name.startswith("GetStatic") and name.endswith("Field")):
            static = "Static" in name
            f = self.jget(a[2])
            if not f or f["kind"] != "field":
                raise ModelStop(f"{name} with unknown field handle {a[2]:#x}")
            rec["strings"] = {"class": f["cls"], "field": f["name"], "sig": f["sig"]}
            target = None if static else self.jget(a[1])
            return self._jfield(f, target, rec)
        raise ModelStop(f"semantic JNI: unmodeled function {name}")

    def _jcall(self, name, a, rec):
        static = "Static" in name
        nonvirt = "Nonvirtual" in name
        mi = 3 if nonvirt else 2
        m = self.jget(a[mi])
        if not m or m["kind"] != "method":
            raise ModelStop(f"{name} with unknown method handle {a[mi]:#x}")
        kind = "V" if name.endswith("MethodV") else ("A" if name.endswith("MethodA") else "")
        args = self._jargs(kind, a, m["sig"], mi + 1)
        recv = self.jget(a[1])
        rec["call"] = {"class": m["cls"], "method": m["name"], "sig": m["sig"], "receiver": self._jdesc(a[1]),
                       "args": [self._jdesc(v) if isinstance(v, int) else v for v in args]}
        ret_t = m["sig"].split(")", 1)[1]
        val, how = self._jdispatch(m, recv, args, ret_t)
        rec["model"] = how
        if isinstance(val, str):
            rec["returned"] = repr(val)
            return self.jstring(val)
        if val is None:
            return 0
        return val

    def _jdispatch(self, m, recv, args, ret_t):
        n = m["name"]
        sargs = [self.jget(v)["value"] if isinstance(v, int) and self.jget(v) and self.jget(v)["kind"] == "string" else v for v in args]
        files_dir = f"/data/user/0/{PKG}/files"
        table_obj = {
            "currentActivityThread": ("android/app/ActivityThread",), "getApplication": ("android/app/Application",),
            "getApplicationContext": ("android/app/Application",), "getContentResolver": ("android/content/ContentResolver",),
            "getPackageManager": ("android/content/pm/PackageManager",), "getPackageInfo": ("android/content/pm/PackageInfo",),
            "getApplicationInfo": ("android/content/pm/ApplicationInfo",), "getSystemService": ("java/lang/Object",),
        }
        if n in table_obj and ret_t.startswith("L") and ret_t != "Ljava/lang/String;":
            return self.jnew("object", cls=table_obj[n][0]), "semantic"
        if n in ("getFilesDir", "getCacheDir", "getExternalFilesDir", "getDataDir", "getNoBackupFilesDir", "getCodeCacheDir"):
            path = {"getFilesDir": files_dir, "getCacheDir": f"/data/user/0/{PKG}/cache",
                    "getDataDir": f"/data/user/0/{PKG}", "getExternalFilesDir": f"/storage/emulated/0/Android/data/{PKG}/files",
                    "getNoBackupFilesDir": f"/data/user/0/{PKG}/no_backup", "getCodeCacheDir": f"/data/user/0/{PKG}/code_cache"}[n]
            return self.jnew("object", cls="java/io/File", path=path), "semantic"
        if ret_t == "Ljava/lang/String;":
            if n == "getString" and len(sargs) >= 2 and sargs[1] == "android_id":
                return "0123456789abcdef", "semantic (synthetic android_id)"
            if n in ("getAbsolutePath", "getPath", "getCanonicalPath"):
                return (recv or {}).get("path", files_dir), "semantic"
            if n == "getPackageName":
                return PKG, "semantic"
            if n == "getProperty" or n == "get":
                key = sargs[0] if sargs else None
                return self.cfg["property_values"].get(key, ""), "semantic (property)"
            if n == "getInstallerPackageName" or n == "getInstallingPackageName":
                return "com.android.vending", "semantic"
            return f"synthetic:{n}", "default string"
        if ret_t.startswith("L") or ret_t.startswith("["):
            cls = ret_t[1:-1] if ret_t.startswith("L") else "array"
            o = self.jnew("object", cls=cls, items=[]) if ret_t.startswith("[") else self.jnew("object", cls=cls)
            return o, "default object"
        if ret_t == "Z":
            return 0, "default false"
        if ret_t in ("I", "J", "S", "B", "C"):
            if n == "getInt" and sargs and sargs[-2:-1] == ["adb_enabled"]:
                return 0, "semantic"
            return 0, "default 0"
        if ret_t in ("F", "D"):
            return 0.0, "default 0.0"
        if ret_t == "V":
            return 0, "void"
        return 0, "default"

    def _jfield(self, f, target, rec):
        n, sig = f["name"], f["sig"]
        static_strings = {"MANUFACTURER": PROPERTIES["ro.product.manufacturer"], "MODEL": PROPERTIES["ro.product.model"],
                          "BOARD": PROPERTIES["ro.product.board"], "DEVICE": PROPERTIES["ro.product.device"],
                          "FINGERPRINT": PROPERTIES["ro.build.fingerprint"], "HARDWARE": PROPERTIES["ro.hardware"],
                          "BRAND": "synbrand", "PRODUCT": "synproduct", "RELEASE": "14", "ID": PROPERTIES["ro.build.id"],
                          "ANDROID_ID": "android_id", "TAGS": "release-keys", "TYPE": "user",
                          "dataDir": f"/data/user/0/{PKG}", "sourceDir": f"{APKDIR}/base.apk",
                          "publicSourceDir": f"{APKDIR}/base.apk", "nativeLibraryDir": f"{APKDIR}/lib/arm64",
                          "packageName": PKG, "versionName": "43.11-synthetic", "processName": PKG}
        if sig == "Ljava/lang/String;":
            v = static_strings.get(n, f"synthetic:{n}")
            rec["model"] = "semantic" if n in static_strings else "default string"
            rec["returned"] = repr(v)
            return self.jstring(v)
        if sig == "J":
            rec["model"] = "semantic" if n in ("firstInstallTime", "lastUpdateTime") else "default 0"
            return 1700000000000 if n in ("firstInstallTime", "lastUpdateTime") else 0
        if sig == "I":
            v = {"SDK_INT": 34, "versionCode": 4311, "targetSdkVersion": 34, "flags": 0x38be44, "uid": 10123}.get(n, 0)
            rec["model"] = "semantic" if v else "default 0"
            return v
        if sig == "Z":
            rec["model"] = "default false"
            return 0
        if sig.startswith("L") or sig.startswith("["):
            rec["model"] = "default object"
            return self.jnew("object", cls=sig[1:-1] if sig.startswith("L") else "array", items=[])
        rec["model"] = "default 0"
        return 0

    # ------------------------------------------------------------ scheduler
    def _switch_to(self, th):
        uc = self.uc
        st = self.st
        cur = st["threads2"][st["cur_thread"]] if st["cur_thread"] is not None else None
        if cur is not None and cur is not th and cur["ctx"] is not None and cur.get("_live"):
            cur["ctx"] = pickle.dumps(uc.context_save())
            cur["_live"] = False
        st["cur_thread"] = th["id"]
        if th["ctx"] is None:   # first run of a pthread
            for i in range(31):
                self.w(i, 0)
            self.w(0, int(th["arg"], 16) if th["arg"] else 0)
            uc.reg_write(arm.UC_ARM64_REG_SP, th["stack_top"])
            uc.reg_write(arm.UC_ARM64_REG_X30, STOP_RET)
            uc.reg_write(arm.UC_ARM64_REG_PC, int(th["start"], 16))
            th["ctx"] = b"started"
        elif cur is not th or not th.get("_live"):
            uc.context_restore(pickle.loads(th["ctx"]))
        uc.reg_write(arm.UC_ARM64_REG_TPIDR_EL0, th["tls"])
        th["_live"] = True
        if th["pending_x0"] is not None:
            self.w(0, th["pending_x0"])
            th["pending_x0"] = None
        self.mark()

    def run_slice(self, th, max_insns=400_000_000, timeout_s=0):
        """Run thread th until it blocks, exits, faults, or the slice ends."""
        uc = self.uc
        self._switch_to(th)
        self.yield_req = None
        self.st["stop_reason"] = None
        self.resume_skip = None
        self.max_transitions = None
        pc = uc.reg_read(arm.UC_ARM64_REG_PC)
        th["slices"] += 1
        err = None
        try:
            uc.emu_start(pc, STOP_RET, timeout=int(timeout_s * 1_000_000), count=max_insns)
        except Exception as exc:
            err = str(exc)
        pc_now = uc.reg_read(arm.UC_ARM64_REG_PC)
        if err is not None:
            th["status"] = "faulted"
            th["exit"] = dict(reason="unicorn_error", error=err, pc=hex(pc_now), t_ms=(self.st["now"] - MONO0) / 1e6,
                              last_blocks=[hex(b) for _, b in list(self.blocks)[-40:]])
        elif self.st["stop_reason"] is not None:
            th["status"] = "faulted"
            th["exit"] = dict(self.st["stop_reason"], t_ms=(self.st["now"] - MONO0) / 1e6,
                              last_blocks=[hex(b) for _, b in list(self.blocks)[-40:]])
        elif self.yield_req is not None:
            w = self.yield_req
            if w["type"] == "yield":
                th["status"] = "runnable"
                th["wait"] = None
            else:
                th["status"] = "blocked"
        elif pc_now == STOP_RET:
            th["status"] = "exited" if th["kind"] != "main" else "idle"
            th["exit"] = dict(reason="returned", x0=hex(self.r(0)), t_ms=(self.st["now"] - MONO0) / 1e6)
        else:
            th["status"] = "runnable"
            self.st["sched_log"].append(dict(t=(self.st["now"] - MONO0) / 1e6, ev="slice_budget", thread=th["name"], pc=hex(pc_now)))
        th["ctx"] = pickle.dumps(uc.context_save())
        th["_live"] = False
        self.mark()
        return th["status"]

    def main_call(self, fn, args, label):
        """Run fn(*args) on the main thread (blocking points are scheduled)."""
        th = self.st["threads2"][0]
        uc = self.uc
        self._switch_to(th)
        for i, v in enumerate(args):
            self.w(i, v)
        uc.reg_write(arm.UC_ARM64_REG_X30, STOP_RET)
        uc.reg_write(arm.UC_ARM64_REG_PC, fn)
        uc.reg_write(arm.UC_ARM64_REG_SP, 0x7100000 + PAGE * 3)
        th["ctx"] = pickle.dumps(uc.context_save())
        th["_live"] = False
        th["status"] = "runnable"
        th["task"] = label
        th["exit"] = None

    def hydra_dump(self, hydra=0x7500098):
        uc = self.uc
        q = lambda a: int.from_bytes(uc.mem_read(a, 8), "little")
        d = lambda a: int.from_bytes(uc.mem_read(a, 4), "little")
        out = {"hydra": hex(hydra), "state_+0xC": d(hydra + 0xC), "active_protocol_+0x10": hex(q(hydra + 0x10)),
               "mode_+0x13CC": d(hydra + 0x13CC), "max_msg_+0x1498": d(hydra + 0x1498)}
        for off in range(0x13D0, 0x1448, 8):
            out[f"q+{off:#x}"] = hex(q(hydra + off))
        return out

    def save2(self, path):
        acts = self.st.get("eos_actions", [])
        self.st["eos_actions"] = [{k: v for k, v in a.items() if not callable(v)} for a in acts]
        for th in self.st["threads2"]:
            if th.get("_live"):
                th["ctx"] = pickle.dumps(self.uc.context_save())
                th["_live"] = False
        self.save(path)
