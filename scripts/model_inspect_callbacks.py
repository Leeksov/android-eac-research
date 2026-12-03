"""Resolve thread/callback entry points from the final synthetic snapshot.

Loads work/model_snapshot_after_jni_onload.pkl (state when the synthetic
JNI_OnLoad returned), and for every pthread_create argument object, every
object in the 0xC29F0 listener vector and every heap object reachable from the
registered scheduler queue, reads its vtable pointer, the RTTI name
(vtable[-1] -> typeinfo -> name) and the relocated vtable slots.  The vtable
contents are static (.data.rel.ro after R_AARCH64_RELATIVE); object
contents are synthetic replay state.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_probe import Model  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
m = Model.load(ROOT / "scripts/model_snapshot_after_jni_onload.pkl")
uc = m.uc


def q(a):
    return int.from_bytes(uc.mem_read(a, 8), "little")


def rtti(vt):
    if not (0xB9160 <= vt < 0xBE188):
        return None
    try:
        ti = q(vt - 8)
        name = q(ti + 8)
        return m.cstr(name, 200).decode("latin-1")
    except Exception:
        return None


def describe(obj, slots=8):
    try:
        vt = q(obj)
    except Exception:
        return {"object": hex(obj), "error": "unreadable"}
    row = {"object": hex(obj), "vtable": hex(vt), "rtti": rtti(vt)}
    if row["rtti"] is not None:
        row["slots"] = {hex(8 * i): hex(q(vt + 8 * i)) for i in range(slots)}
    return row


out = {"evidence_level": "vtables/RTTI: static after relocation; object identity and contents: synthetic replay state at JNI_OnLoad return",
       "threads": [], "listener_vector_0xc29f0": [], "atexit": [], "heap_vtable_objects": []}
for t in m.st["threads"]:
    arg = int(t["arg"], 16)
    d = describe(arg, 8)
    d["start_routine"] = t["start_routine"]
    d["note"] = "0x6B420 calls (*(arg->vtable+0x20))(arg)"
    if "slots" in d:
        d["effective_thread_entry"] = d["slots"]["0x20"]
    out["threads"].append(d)

begin, end = q(0xC29F0), q(0xC29F8)
out["listener_vector_range"] = [hex(begin), hex(end)]
a = begin
while a < end and len(out["listener_vector_0xc29f0"]) < 64:
    obj = q(a)
    d = describe(obj, 8)
    d["control_block"] = hex(q(a + 8))
    out["listener_vector_0xc29f0"].append(d)
    a += 16

for c in m.st["callbacks"]:
    out["atexit"].append(c)

# scan the synthetic heap for objects whose first word is a vtable with RTTI
seen = {}
heap_end = m.st["heap_next"]
for p in range(0x7500000, heap_end, 8):
    vt = q(p)
    name = rtti(vt)
    if name:
        seen.setdefault(name, []).append({"object": hex(p), "vtable": hex(vt)})
out["heap_vtable_objects"] = {k: v[:8] for k, v in sorted(seen.items())}
dst = ROOT / "reports/libeac-model-callback-entries.json"
dst.write_text(json.dumps(out, indent=1) + "\n")
print(json.dumps({"threads": out["threads"], "listeners": [(d.get("rtti"), d.get("slots", {}).get("0x18")) for d in out["listener_vector_0xc29f0"]],
                  "heap_types": {k: len(v) for k, v in out["heap_vtable_objects"].items()}}, indent=1))
