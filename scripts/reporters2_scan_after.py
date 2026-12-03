"""Inspect the post-JNI_OnLoad synthetic snapshot: the deferred task vector and its owner."""
import struct, sys
from reporters2_common import *
m = Model.load(SNAP_JNI)
V = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x7501df8
b, e, c = struct.unpack('<3Q', rd(m, V, 24)); print('vec', hex(b), hex(e), hex(c), (e - b) / 0x90)
for p in range(b, e, 0x90):
    t = rd(m, p, 0x90)
    print(hex(p), 'fn', hex(u64(t, 8)), 'this', hex(u64(t, 0x40)), 'flag', t[0x48], [hex(struct.unpack_from('<I', t, o)[0]) for o in range(0x4c, 0x90, 4)])
# who points at V or into the region before V
heap = rd(m, 0x7500000, 0x10000)
for off in range(0, len(heap) - 8, 8):
    v = u64(heap, off)
    if V - 0x800 <= v <= V + 0x40 or v == V:
        print('ptr at', hex(0x7500000 + off), '->', hex(v))
for g in range(0xC0000, 0xC8000, 8):
    v = u64(rd(m, g, 8))
    if 0x7501d00 <= v <= 0x7501e00: print('global', hex(g), hex(v))
print(rd(m, V - 0x100, 0x140).hex())
