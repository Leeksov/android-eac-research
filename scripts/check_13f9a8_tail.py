"""Independent modulo-2**64 check of parsed 0x13F9A8 paired exit sets."""

import itertools
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
CASES = json.loads((BASE / "scripts/proof_13f9a8_pairs.json").read_text())["cases"]
MASK = (1 << 64) - 1

for state_hex, row in CASES.items():
    state = int(state_hex, 16)
    v58 = int(state > 0x6931596F58B5CDF5)
    v60 = (state & 1) if state > 0x8E5DBBB913A90BBD else 0
    v18 = (state & 1) if state > 0xC6F11CBE9142D717 else 0
    if state <= 0x8E5DBBB913A90BBD:
        choices = [(0, 0, int(state < 0x6931596F58B5CDF6))]
    elif state <= 0xC6F11CBE9142D717:
        choices = [(v20, 0, v20) for v20 in (0, 1)]
    else:
        choices = [(1, v53, v49) for v53, v49 in itertools.product((0, 1), repeat=2)]
    actual = set()
    for v61, v53, v49 in choices:
        v59 = 18780 * v58 + 7668
        v63 = 18780 * v58 - v59 * v60
        v51_base = (state ^ 0xF0654AB69BED5F28) - 0xB62
        v51 = v51_base + v49 * (0x60933A69082157DE - v51_base)
        v54 = v51 + (0x80F99C2A88770672 - v51) * v18
        next_state = (v54 + (0x90E06DB7750C4ED2 - v54) * v53 - 0x74E9D7636145793B) & MASK
        target = (-0xB62 - 18780 * v58 + v59 * v60 + v63 * v61
                  + (v63 - v63 * v61 - 31948) * v53 + 868954) & MASK
        actual.add((next_state, target))
    expected = {(int(item["next_state"], 16), int(item["target"], 16)) for item in row["transitions"]}
    assert actual == expected, (state_hex, actual, expected)
    print(state_hex, len(actual), "paired exits verified")
