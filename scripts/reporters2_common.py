"""Shared helpers for the reporters2 stream (synthetic Unicorn model, model_probe.Model).
Nothing here is Android runtime evidence."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_probe import Model, JNI, u64, p64  # noqa
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

ROOT = Path(_REPO + '')
SNAP_CHK = ROOT / 'scripts/model_snapshot_after_checksums.pkl'
SNAP_JNI = ROOT / 'scripts/model_snapshot_after_jni_onload.pkl'
SHA = 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191'

def handler_to_function():
    d = json.loads((ROOT / 'reports/libeac-vm-function-map.json').read_text())
    out = {}
    for f in d['functions']:
        name = f['entries'][0].get('name') or ('sub_%s' % f['entries'][0]['stub'][2:]) if f['entries'] else None
        for h in f['inventory_handlers'] + f.get('other_handlers', []):
            out[int(h, 16)] = name
    return out

H2F = handler_to_function()

def cur_fn(m):
    tr = m.st['transitions']
    if not tr:
        return None
    h = tr[-1][0]
    return {'handler': hex(h), 'function': H2F.get(h), 'transition': len(tr)}

def regs(m, n=8):
    return [m.r(i) for i in range(n)]

def rd(m, a, n):
    return bytes(m.uc.mem_read(a, n))

def hook_pc(m, addr, fn):
    m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: fn(m), begin=addr, end=addr)
