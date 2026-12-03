"""Driver for the extended synthetic JNI_OnLoad replay (model_probe.Model).

  python3 model_run.py prefix   # init_array + JNI_OnLoad up to the end of the
                                # second RX checksum pass, then pickle snapshot
  python3 model_run.py continue # restore snapshot, run until JNI_OnLoad returns
                                # or a program/model stop; write JSON results

Synthetic, offline; not Android runtime evidence.
"""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_probe import (JNI, JVM, Model, compress_calls, compress_transitions)  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SNAP = ROOT / "scripts/model_snapshot_after_checksums.pkl"
INIT_ARRAY = [0xB0484, 0xB0954, 0x5BB1C, 0x70980]  # .init_array after RELATIVE relocation
JNI_ONLOAD = 0x355B0  # export; B 0xD65BC


def checksum_passes_done(m):
    tr = m.st["transitions"]
    seen = any(t[0] == 0x295090 for t in tr[-4000:]) or m.st.get("_seen_295090")
    if seen:
        m.st["_seen_295090"] = True
    return bool(seen) and tr and tr[-1][0] != 0x295090


def prefix(seed=0):
    t0 = time.time()
    m = Model(seed=seed, jni_responses=JNI).build()
    init_results = []
    for fn in INIT_ARRAY:
        r = m.call(fn, (), phase=f"init_array_{fn:#x}", max_instructions=200_000_000)
        init_results.append({"fn": hex(fn), "result": r, "libc_calls_so_far": len(m.st["libc"])})
        if r["reason"] != "returned":
            print("init failed", hex(fn), r)
            break
    m.st["init_array_results"] = init_results
    m.st["init_libc_count"] = len(m.st["libc"])
    # JNI_OnLoad(JavaVM*, reserved)
    # stop right after the second RX checksum pass (0x295090) has exited
    def after_second_pass(tr):
        return len(tr) >= 2 and tr[-2][0] == 0x295090 and tr[-1][0] != 0x295090
    m.stop_predicate = after_second_pass
    r = m.call(JNI_ONLOAD, (JVM, 0), phase="JNI_OnLoad", max_transitions=200_000)
    m.stop_predicate = None
    print("prefix stop", r, round(time.time() - t0, 1), flush=True)
    m.st["prefix_stop"] = r
    m.st["prefix_seconds"] = round(time.time() - t0, 1)
    if r["reason"] == "transition_limit":
        m.save(SNAP)
        print("saved", SNAP)
        start_index = len(m.st["transitions"])
        t1 = time.time()
        m.enable_block_ring(20000)
        r = m.resume(max_transitions=2_000_000)
        print("final stop", r, round(time.time() - t1, 1), flush=True)
        write_results(m, r, start_index, round(time.time() - t1, 1), "libeac-model-jni-onload-continuation.json")
        m.save(ROOT / "scripts/model_snapshot_after_jni_onload.pkl")
    return m


def continue_run(limit=2_000_000, block_ring=20000, out_name="libeac-model-jni-onload-continuation.json", **overrides):
    t0 = time.time()
    m = Model.load(SNAP, block_ring=block_ring, **overrides)
    start_index = len(m.st["transitions"])
    r = m.resume(max_transitions=limit)
    secs = round(time.time() - t0, 1)
    print("continue stop", r, secs, flush=True)
    write_results(m, r, start_index, secs, out_name)
    return m


def write_results(m, r, start_index, secs, out_name):
    st = m.st
    tr = st["transitions"]
    blocks = list(m.blocks)[-200:]
    result = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "evidence_level": "synthetic (Unicorn replay with artificial libc/JNI/syscall model); not Android runtime evidence",
        "model": {
            "relocations_applied": m.reloc_counts,
            "config": {k: (v if k != "jni_responses" else {str(i): hex(x) for i, x in v.items()}) for k, v in m.cfg.items() if k != "files"},
            "files": sorted(m.cfg["files"]),
        },
        "init_array": st.get("init_array_results"),
        "prefix_stop": st.get("prefix_stop"),
        "snapshot_transition_index": start_index,
        "final_stop": r,
        "seconds_continue": secs,
        "jni_onload_return": r.get("x0") if r.get("reason") == "returned" else None,
        "transition_count": len(tr),
        "transitions_compressed": compress_transitions(tr),
        "jni_calls": st["jni"],
        "libc_calls_compressed": compress_calls(st["libc"]),
        "libc_call_count": len(st["libc"]),
        "syscalls": compress_calls(st["syscalls"], key="nr"),
        "threads_created": st["threads"],
        "callbacks_registered": st["callbacks"],
        "events": st["events"],
        "invalid_memory": st["invalid"][:200],
        "automapped_pages": st["automapped"],
        "heap_used": hex(st["heap_next"] - 0x7500000),
        "frees": st["freed"],
        "last_blocks": [(i, hex(a)) for i, a in blocks],
    }
    out = m_root() / "outputs" / out_name
    out.write_text(json.dumps(result, indent=1) + "\n")
    print("wrote", out)


def m_root():
    return ROOT


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "prefix"
    if mode == "prefix":
        prefix()
    elif mode == "continue":
        continue_run()
