"""checksum2: black-box probe of 0x266344 visit 1 (lane transform T). machine replay."""
import sys, random; sys.path.insert(0, 'work')
from checksum2_lib import *
from checksum_model import LANES, inv
ST = state('pass1', 0x266344, 1)
CP = 0x7102b50
SL = (0x2D0, 0x2C0, 0x148, 0xE0)


def T4(plain):
    """plain: dict slot->plain acc; returns buffer words [0x360..0x378]"""
    u = {CP + s: (LANES[s][2] * plain[s]) & MASK for s in SL}
    uc, hit, log, cp = run(ST, {0x266344}, u64=u, count=50000)
    assert hit == 0x266344
    return [rq(uc, CP + 0x360 + 8 * i) for i in range(4)]
