"""Driver for model2 (cooperative threads + minimal EOS) from the JNI_OnLoad snapshot.

  python3 model2_run.py smoke   # threads only, 5 s model time
  python3 model2_run.py full    # threads + EOS GetInterface/BeginSession/polls, MODEL2_SECONDS (default 660)

Env: MODEL2_TAG, MODEL2_SECONDS, MODEL2_POLL_MS, MODEL2_INJECT_TASKS=1, MODEL2_FORCE_HYDRA=v5|v6.
Writes outputs/libeac-model2-<tag>.json, work/model2_progress_<tag>.log, work/model2_snapshot_<tag>.pkl.  Synthetic only.
"""

import json
import os
import struct
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_probe import compress_calls, compress_transitions, p64, MASK  # noqa: E402
from model2_probe import EOSR, MONO0, Model2, ERRNO  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SNAP = ROOT / "scripts/model_snapshot_after_jni_onload.pkl"
TAG = os.environ.get("MODEL2_TAG", sys.argv[1] if len(sys.argv) > 1 else "smoke")
LOG = ROOT / f"scripts/model2_progress_{TAG}.log"
GETIF = 0x35DE0
MS = 10**6


def log(*a):
    line = " ".join(str(x) for x in a)
    print(line, flush=True)
    with LOG.open("a") as f:
        f.write(line + "\n")


# ----------------------------------------------------------------- EOS inputs
def write_eos_inputs(m):
    uc = m.uc
    # GetInterface options (same artificial layout as trace_eos_getinterface*.py)
    opt = EOSR + 0x400
    uc.mem_write(opt, p64(0x600000002) + p64(240) + p64(EOSR + 0x00) + p64(EOSR + 0x500))
    for i in range(6):
        sp = EOSR + 0x600 + 0x40 * i
        uc.mem_write(EOSR + 0x500 + 8 * i, p64(sp))
        uc.mem_write(sp, f"synthetic-{i}".encode() + b"\0")
    uc.mem_write(EOSR + 0x900, b"\0" * 240)
    # BeginSession public options (EOS_AntiCheatClient_BeginSessionOptions):
    # ApiVersion=3, LocalUserId=opaque synthetic handle, Mode=1 (client-server)
    uc.mem_write(EOSR + 0xA00, struct.pack("<IIQI", 3, 0, EOSR + 0xF00, 1) + b"\0" * 12)
    uid = b"0002aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    uc.mem_write(EOSR + 0xD00, uid + b"\0")
    uc.mem_write(EOSR + 0xF00, b"SYNTHETIC-PUID-HANDLE\0")
    return opt, EOSR + 0x900


def begin_session_internal(m):
    """Raw-table BeginSession 2nd argument, layout from libEOSSDK 0x9989F0 (v61..v70)."""
    ts_us = (m.st["now"] // 10**9) * 1000000 + (m.st["now"] % 10**9) // 1000
    uid = b"0002aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    blob = (p64(3) + p64(EOSR + 0x10) + p64(0) + p64(0) + p64(0) + p64(EOSR + 0xC00)
            + p64(EOSR + 0xD00) + struct.pack("<II", len(uid), 0) + p64(0) + p64(0) + p64(ts_us))
    m.uc.mem_write(EOSR + 0xB00, blob)
    m.uc.mem_write(EOSR + 0xC00, b"SYNTHETIC-EOS-SERVICE-OBJECT\0".ljust(0x100, b"\0"))
    return EOSR + 0xB00


# ----------------------------------------------------------------- scheduler
def wake_due(m, now):
    for th in m.st["threads2"]:
        if th["status"] != "blocked" or not th["wait"]:
            continue
        w = th["wait"]
        if w.get("deadline") is not None and w["deadline"] <= now:
            if w["type"] == "timedcond":
                m._wake_cond(th, ERRNO["ETIMEDOUT"])
            elif w["type"] == "sleep":
                th["status"], th["wait"] = "runnable", None


def next_deadline(m):
    ds = [th["wait"]["deadline"] for th in m.st["threads2"]
          if th["status"] == "blocked" and th["wait"] and th["wait"].get("deadline") is not None]
    return min(ds) if ds else None


def schedule(m, until_ns, script, wall_limit_s, slice_insns=300_000_000):
    """script: list of [due_ns, action, args]; actions run on the main thread in order."""
    t0 = time.time()
    st = m.st
    main = st["threads2"][0]
    order = Counter()
    script = list(script)
    pending_action = None
    last_report = time.time()
    while True:
        if time.time() - t0 > wall_limit_s:
            log("wall limit reached")
            return "wall_limit"
        wake_due(m, st["now"])
        # main thread scripted actions
        if main["status"] == "idle":
            if pending_action is not None:
                act = pending_action
                pending_action = None
                act["result"] = main["exit"]
                act["t_end_ms"] = (st["now"] - MONO0) / 1e6
                act["tr_end"] = len(st["transitions"])
                cb = act.get("after")
                if cb:
                    cb(m, act)
                log(f"  main action {act['name']} done x0={main['exit'] and main['exit'].get('x0')} t={act['t_end_ms']:.1f}ms")
            if script and script[0]["due"] <= st["now"]:
                act = script.pop(0)
                act["t_start_ms"] = (st["now"] - MONO0) / 1e6
                act["tr_start"] = len(st["transitions"])
                st["eos_actions"].append(act)
                if act["kind"] == "python":
                    act["fn"](m, act)
                    act["t_end_ms"] = act["t_start_ms"]
                    act["tr_end"] = act["tr_start"]
                    continue
                fn, args = act["prepare"](m, act)
                m.main_call(fn, args, act["name"])
                pending_action = act
        runnable = [th for th in st["threads2"] if th["status"] == "runnable"]
        if runnable:
            th = min(runnable, key=lambda t: (order[t["id"]], t["id"]))
            order[th["id"]] += 1
            status = m.run_slice(th, max_insns=slice_insns)
            if status == "faulted":
                log(f"thread {th['name']} faulted: {json.dumps(th['exit'])[:600]}")
                if th["kind"] == "main" and pending_action is not None:
                    pending_action["result"] = th["exit"]
                    pending_action = None
                    th["status"] = "idle"
            continue
        # nothing runnable: advance model time
        cands = []
        d = next_deadline(m)
        if d is not None:
            cands.append(d)
        if main["status"] == "idle" and script:
            cands.append(script[0]["due"])
        if not cands:
            log("no runnable thread and no future event")
            return "idle_no_events"
        nxt = max(min(cands), st["now"])
        if nxt >= until_ns:
            st["now"] = until_ns
            return "model_time_limit"
        st["now"] = nxt
        if time.time() - last_report > 30:
            last_report = time.time()
            log(f"  t={(st['now']-MONO0)/1e9:.1f}s tr={len(st['transitions'])} tasks={len(st['task_runs'])} "
                f"reports={len(st['reports'])} delivered={len(st['delivered'])} wall={time.time()-t0:.0f}s")


# ----------------------------------------------------------------- EOS script
def build_script(m, start_ns, poll_ms, until_ns):
    opt, out = write_eos_inputs(m)
    st = m.st

    def prep_getif(m, act):
        return GETIF, (opt, out)

    def after_getif(m, act):
        raw = bytes(m.uc.mem_read(out, 240))
        st["eos_table"] = {hex(i): hex(int.from_bytes(raw[i:i + 8], "little")) for i in range(0, 240, 8)}
        act["table"] = st["eos_table"]

    def prep_begin(m, act):
        tbl = int(st["eos_table"]["0x10"], 16)
        return tbl, (EOSR + 0xA00, begin_session_internal(m))

    def after_begin(m, act):
        act["mode_global_0xC2AB0"] = int.from_bytes(m.uc.mem_read(0xC2AB0, 4), "little")
        act["callback_globals"] = {hex(a): hex(int.from_bytes(m.uc.mem_read(a, 8), "little"))
                                   for a in (0xC2A80, 0xC2AA0, 0xC2AA8, 0xC2AB8)}

    def add_notify(m, act):
        st["notify_registry"].append(dict(id=1, client_data="0xGAME", note="EOS_AntiCheatClient_AddNotifyMessageToServer modeled "
                                          "in Python only (EOS-side registry at service+0x1C0); libeac is not involved"))

    force = os.environ.get("MODEL2_FORCE_HYDRA", "")
    HY = 0x7500098

    def force_hydra(m, act):
        # FORCED STATE (assumption, not observed behaviour): emulate the effect of a
        # completed server handshake that the model cannot produce: active protocol
        # pointer hydra+0x10 -> embedded v5 (+0x18) or v6 (+0x9D8) object, mode
        # hydra+0x13CC = 2; hydra+0x13F0 (compared against now-120 s in 0x4C928) is
        # refreshed before every poll.
        proto = HY + (0x9D8 if force == "v6" else 0x18)
        before = m.hydra_dump()
        m.uc.mem_write(HY + 0x10, p64(proto))
        m.uc.mem_write(HY + 0x13CC, (2).to_bytes(4, "little"))
        act.update(protocol=hex(proto), hydra_before=before, hydra_after=m.hydra_dump())

    def prep_poll(m, act):
        st["poll_index"] = act["poll"]
        if force:
            m.uc.mem_write(HY + 0x13F0, p64(m.st["now"]))
        return int(st["eos_table"]["0x8"], 16), ()

    script = [
        dict(due=start_ns, name="EOS_AntiCheatClient_GetInterface(0x35DE0)", kind="call", prepare=prep_getif, after=after_getif),
        dict(due=start_ns + 100 * MS, name="AddNotifyMessageToServer (python-side)", kind="python", fn=add_notify),
        dict(due=start_ns + 200 * MS, name="BeginSession raw+0x10 (mode 1)", kind="call", prepare=prep_begin, after=after_begin),
    ]
    if os.environ.get("MODEL2_INJECT_TASKS", "0") == "1":
        # FORCED STEP (assumption): the four periodic reporter tasks built during
        # JNI_OnLoad sit in a live vector<Task> {begin,end,cap} at 0x7501DF8 and
        # were never handed to a worker in the model (the hand-off is in
        # protected code with an unknown trigger).  Hand each to worker 2
        # (0x7501C80, empty queue) through the real wrapper 0x6BC24(worker, task,
        # delay=u32 task+0x80, period=u32 task+0x84) -- literal values, ms.
        vb, ve = struct.unpack("<QQ", bytes(m.uc.mem_read(0x7501DF8, 16)))
        for i, task in enumerate(range(vb, ve, 0x90)):
            def prep_inj(m, act, task=task):
                d, per = struct.unpack("<II", bytes(m.uc.mem_read(task + 0x80, 8)))
                fn = int.from_bytes(m.uc.mem_read(task + 8, 8), "little")
                act.update(task=hex(task), fn=hex(fn), delay_ms=d, period_ms=per, worker="0x7501c80")
                return 0x6BC24, (0x7501C80, task, d, per)
            script.append(dict(due=start_ns + 250 * MS, name=f"FORCED enqueue pending reporter task #{i} via 0x6BC24",
                               kind="call", prepare=prep_inj))
    if force:
        script.append(dict(due=start_ns + 280 * MS, name=f"FORCED hydra state (protocol {force}, mode 2)", kind="python", fn=force_hydra))
    t = start_ns + 300 * MS
    k = 0
    while t < until_ns:
        script.append(dict(due=t, name=f"poll raw+0x8 #{k}", kind="call", prepare=prep_poll, poll=k))
        t += poll_ms * MS
        k += 1
    return script


# ----------------------------------------------------------------- results
def summarize(m, outcome, secs, out_name):
    st = m.st
    tr = st["transitions"]

    def task_summary(r):
        a, b = r["tr0"], r.get("tr1", len(tr))
        libc = st["libc"][r["libc0"]:r.get("libc1", len(st["libc"]))]
        jni = st["jni"][r["jni0"]:r.get("jni1", len(st["jni"]))]
        sysc = st["syscalls"][r["sys0"]:r.get("sys1", len(st["syscalls"]))]
        own = [x for x in libc if x.get("thread") == r["thread"]]
        ownj = [x for x in jni if x.get("thread") == r["thread"]]
        owns = [x for x in sysc if x.get("thread") == r["thread"]]
        files = [dict(api=x["name"], path=x.get("str"), mode=x.get("mode"), ret=x.get("ret")) for x in own
                 if x["name"] in ("fopen", "opendir", "dlopen", "popen")]
        files += [dict(api=f"sys{x['nr']}", path=x.get("path"), ret=x.get("ret")) for x in owns if x.get("path")]
        props = [dict(key=x.get("str"), value=x.get("value")) for x in own if x["name"] == "__system_property_get"]
        return dict({k: v for k, v in r.items() if not k.endswith(("0", "1")) or k in ("tr0", "tr1")},
                    protected_transitions=b - a,
                    distinct_handlers=len({t[0] for t in tr[a:b]}),
                    transitions_compressed=compress_transitions(tr[a:b])[:400],
                    libc_counts=dict(Counter(x["name"] for x in own)),
                    jni_calls=[{k: x.get(k) for k in ("name", "strings", "call", "ret", "returned", "model", "caller")} for x in ownj][:200],
                    syscalls=[{k: x.get(k) for k in ("nr", "path", "ret", "note", "pc", "sleep_ms")} for x in owns][:200],
                    files=files, properties=props,
                    reports=st["reports"][r["reports0"]:r.get("reports1", len(st["reports"]))],
                    pushes=st["pushes"][r["pushes0"]:r.get("pushes1", len(st["pushes"]))])

    actions = []
    for act in st.get("eos_actions", []):
        a = {k: v for k, v in act.items() if k not in ("prepare", "after", "fn")}
        if "tr_start" in a:
            a["protected_transitions"] = a.get("tr_end", len(tr)) - a["tr_start"]
        actions.append(a)
    # main-thread (EOS) segment detail: syscalls/jni/libc on main thread
    main_libc = [x for x in st["libc"] if x.get("thread") == "main"]
    result = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "evidence_level": "synthetic (Unicorn replay, cooperative scheduler, artificial libc/JNI/syscall/file/property/EOS model); not Android runtime evidence",
        "outcome": outcome,
        "wall_seconds": secs,
        "model_time_s": (st["now"] - MONO0) / 1e9,
        "clock_reads": st["clock_reads"],
        "threads": [{k: v for k, v in th.items() if k not in ("ctx", "_live")} for th in st["threads2"]],
        "task_runs": [task_summary(r) for r in st["task_runs"]],
        "task_run_index": [dict(id=r["id"], thread=r["thread"], fn=r["fn"], this=r["this"], t_start_ms=r["t_start_ms"],
                                t_end_ms=r.get("t_end_ms"), ret=r.get("ret"), transitions=r.get("tr1", len(tr)) - r["tr0"],
                                reports=r.get("reports1", len(st["reports"])) - r["reports0"]) for r in st["task_runs"]],
        "eos_actions": actions,
        "eos_stub_calls": st["eos_calls"],
        "delivered_messages": st["delivered"],
        "notify_registry": st["notify_registry"],
        "report_ctor_calls": st["reports"],
        "report_pushes": st["pushes"],
        "pending_queue_0xC2A30_at_end": m.read_pending_queue(),
        "hydra_fields_at_end": m.hydra_dump(),
        "mode_global_0xC2AB0_at_end": int.from_bytes(m.uc.mem_read(0xC2AB0, 4), "little"),
        "transition_count_total": len(tr),
        "transition_count_model2": len(tr) - st["model2_tr_start"],
        "jni_calls_model2": len(st["jni"]) - st["model2_jni_start"],
        "libc_calls_model2": len(st["libc"]) - st["model2_libc_start"],
        "main_thread_libc_compressed": compress_calls(main_libc)[:300],
        "syscalls_model2": compress_calls(st["syscalls"][st["model2_sys_start"]:], key="nr")[:600],
        "write_log": st["write_log"][:200],
        "wiped_buffers_main_and_hydra": [w for w in st.get("wiped", []) if w["thread"] in ("main", "pthread@0x75016d0")][:400],
        "wiped_buffers_count": len(st.get("wiped", [])),
        "property_log": st["prop_log"][:400],
        "sched_log": st["sched_log"][:400],
        "invalid_memory": st["invalid"][:100],
        "automapped_pages": st["automapped"],
        "heap_used": hex(st["heap_next"] - 0x7500000),
    }
    out = ROOT / "outputs" / out_name
    out.write_text(json.dumps(result, indent=1, default=str) + "\n")
    log("wrote", out)
    return result


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "smoke"
    seconds = float(os.environ.get("MODEL2_SECONDS", "660" if mode == "full" else "5"))
    poll_ms = int(os.environ.get("MODEL2_POLL_MS", "1000"))
    wall = float(os.environ.get("MODEL2_WALL", "20000"))
    LOG.write_text("")
    t0 = time.time()
    m = Model2.load(SNAP, block_ring=200)
    m.setup2()
    st = m.st
    st["model2_tr_start"], st["model2_jni_start"] = len(st["transitions"]), len(st["jni"])
    st["model2_libc_start"], st["model2_sys_start"] = len(st["libc"]), len(st["syscalls"])
    st["eos_actions"] = []
    until = MONO0 + int(seconds * 1e9)
    script = []
    if mode == "full":
        script = build_script(m, MONO0 + 2000 * MS, poll_ms, until)
    log(f"model2 {mode}: seconds={seconds} poll_ms={poll_ms} threads={[t['name'] for t in st['threads2']]}")
    outcome = schedule(m, until, script, wall)
    secs = round(time.time() - t0, 1)
    log("outcome", outcome, secs)
    for th in st["threads2"]:
        log(" thread", th["name"], th["status"], json.dumps(th["wait"]) if th["wait"] else "", json.dumps(th["exit"])[:400] if th["exit"] else "")
    summarize(m, outcome, secs, f"libeac-model2-{TAG}.json")
    if mode == "full":
        m.save2(ROOT / f"scripts/model2_snapshot_{TAG}.pkl")


if __name__ == "__main__":
    main()
