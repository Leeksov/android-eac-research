"""Who calls the background-worker / enqueue primitives?
Combines: (a) static readable direct bl/b xrefs, (b) VM inter-function callee
edges from libeac-vm-function-map.json (synthetic evidence)."""
import sys, os, re, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'reporters_lib'))
import xrefs as XR

PRIM = {
 0x6b988:'Enqueue', 0x6bc24:'enq_wrap3(worker,task,delay,period)', 0x6b978:'enq_oneshot(1,0,0)',
 0x6bc14:'enq_wrap2', 0x6bf10:'worker_loop', 0x6bd60:'node_ctor', 0x6c0ac:'reenqueue',
 0x6b420:'worker_thread_start', 0x52810:'broadcast_slot3', 0x52028:'scheduler', 0x529f8:'vec_grow(task)',
 0x38194:'task_vec_copy', 0x52488:'task_vec_reserve', 0x36d60:'get_listeners',
 0x4ccf8:'flush', 0x4c928:'GetOutgoingMessage', 0x4b3b8:'poll',
}

# (a) static readable direct calls
calls, data = XR.load()
print("=== (a) STATIC readable direct bl/b callers ===")
for p, nm in sorted(PRIM.items()):
    cs = calls.get(p, [])
    if cs:
        print(f"0x{p:x} {nm}: " + ", ".join(f"{a:#x}({m})" for a, m in cs))
    else:
        print(f"0x{p:x} {nm}: (no readable direct caller)")

# (b) VM inter-function edges
fm = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'outputs', 'libeac-vm-function-map.json')))
def addr_of(callee):
    m = re.search(r'(?:native_fn_|sub_)([0-9a-fA-F]+)', callee)
    return int(m.group(1), 16) if m else None

edges = []          # (caller_name, caller_stub, callee_addr, via)
callee_index = {}   # callee_addr -> list of (caller_name, via)
for fn in fm['functions']:
    ents = fn.get('entries') or []
    cname = ents[0].get('name') if ents else '?'
    cstub = ents[0].get('stub') if ents else '?'
    for c in fn.get('callees') or []:
        a = addr_of(c.get('callee', ''))
        edges.append((cname, cstub, a, c.get('via'), c.get('callee')))
        if a is not None:
            callee_index.setdefault(a, []).append((cname, cstub, c.get('via')))

print("\n=== (b) VM function-map callers (synthetic edges) ===")
for p, nm in sorted(PRIM.items()):
    callers = callee_index.get(p, [])
    if callers:
        print(f"0x{p:x} {nm}:")
        for cn, cs, via in callers:
            print(f"    <- {cn} (stub {cs}) via {via}")
    else:
        print(f"0x{p:x} {nm}: (no VM-map caller)")

print("\n=== full callee set of sub_52028 (the scheduler) ===")
for fn in fm['functions']:
    ents = fn.get('entries') or []
    if ents and ents[0].get('name') == 'sub_52028':
        for c in fn.get('callees') or []:
            print("   ", c.get('callee'), 'via', c.get('via'))

print("\n=== every protected function and its 'enqueue/worker/flush'-relevant callees ===")
WATCH = set(PRIM)
for fn in fm['functions']:
    ents = fn.get('entries') or []
    cname = ents[0].get('name') if ents else '?'
    hits = []
    for c in fn.get('callees') or []:
        a = addr_of(c.get('callee', ''))
        if a in WATCH:
            hits.append((hex(a), PRIM[a], c.get('via')))
    if hits:
        print(f"  {cname}: {hits}")

json.dump({'static_readable': {hex(p): [[hex(a), m] for a, m in calls.get(p, [])] for p in PRIM},
           'vm_map_callers': {hex(p): callee_index.get(p, []) for p in PRIM}},
          open(os.path.join(os.path.dirname(__file__), 'objmap_callers.json'), 'w'), indent=1)
print("\n-> objmap_callers.json")
