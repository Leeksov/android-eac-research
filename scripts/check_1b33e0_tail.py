"""Independent modulo-2**64 check of parsed 0x1B33E0 paired exit sets."""

import itertools
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
CASES = json.loads((BASE / "scripts/proof_1b33e0_pairs.json").read_text())["cases"]
MASK = (1 << 64) - 1

for state_hex, row in CASES.items():
    state = int(state_hex, 16)
    delta = -0xB62
    gate = (state & 0xFF) & int(state > 0x37521F2F2FFD7503)
    v49 = int(state > 0x5A3E1528E00DAF8F and bool(state & 1))
    v44 = int(state > 0xAAD1150B1ABF5747 and bool(state & 1))
    actual = set()
    for v47, v51 in itertools.product((0, 1), repeat=2):
        if not gate and v51:
            continue
        v52 = 7680 * v47 + 13084
        v53 = 7680 * v47 - v52 * gate
        v50 = v47 * (delta + 0x7362DC678293B11F)
        v54 = (v51 | gate) * (delta - v50 + (state ^ 0x924D55238BFBF876) - 0x5D2B692D1AC400B4)
        middle = delta - v50 + (state ^ 0xF1BE3F52D177ACD2) - v54 - 0x894F4FF87E74CA2
        next_state = (v50 + v54 + middle * v49
                      + ((state ^ 0x4ED0ABBFE5756BEC) - (v50 + v54)
                         - middle * v49 - 0x16DF77BB2085D47A) * v44 - 0x7362DC67828676D5) & MASK
        target = (delta - 7680 * v47 + v52 * gate + (v53 - 7108) * v51
                  + (v53 - (v53 - 7108) * v51 + 13596) * v49
                  + (v53 - (v53 - 7108) * v51
                     - (v53 - (v53 - 7108) * v51 + 13596) * v49 - 39336) * v44 + 862278) & MASK
        actual.add((next_state, target))
    expected = {(int(item["next_state"], 16), int(item["target"], 16)) for item in row["transitions"]}
    assert actual == expected, (state_hex, actual, expected)
    print(state_hex, len(actual), "paired exits verified")
