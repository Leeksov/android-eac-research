"""checksum2: black-box probe from 0x124120 (native output in ctx) to 0x15E750 (A/B). machine replay."""
import sys; sys.path.insert(0, 'work')
from checksum2_lib import *
CP = 0x7102b50
CA, CB = 0xEB8339E556F5883D, 0xDB3B4DE2FAB16E6F
ST124 = state('pass1', 0x124120, 1)
NAT = [0x163beb28a63fd153, 0xab596a0bfe5e09d4, 0x9a48f017b308e494, 0x49a7e37a14f2b1ad]
SLOTS124 = (0x2C0, 0x148, 0xE0, 0x40)


def AB(words=None, extra=None, ret_uc=False):
    u = {}
    if words is not None:
        for i, w in enumerate(words):
            u[CP + SLOTS124[i]] = w
            u[CP + 0x360 + 8 * i] = w
    for k, v in (extra or {}).items(): u[CP + k] = v
    uc, hit, log, cp = run(ST124, {0x15E750}, u64=u, count=400000)
    assert hit == 0x15E750, hit
    A = (CA * rq(uc, CP + 0x2C0)) & MASK; B = (CB * rq(uc, CP + 0x2D0)) & MASK
    return (A, B, uc) if ret_uc else (A, B)
