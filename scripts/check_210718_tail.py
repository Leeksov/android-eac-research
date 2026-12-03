"""Independently recompute the 0x210718 tail with direct modulo-2**64 arithmetic."""

import itertools
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
CASES = json.loads((BASE / "scripts/proof_210718_pairs.json").read_text())["cases"]
MASK = (1 << 64) - 1

for state_hex, row in CASES.items():
    state = int(state_hex, 16)
    delta = -0xB62 & MASK
    v17 = state & 1 if state > 0xC8C230FCDE23CCF3 else 0
    v29 = int(state > 0xEDECC13269CE5FCD and bool(state & 1))
    actual = set()
    for v26, v27 in itertools.product((0, 1), repeat=2):
        if state <= 0xC8C230FCDE23CCF3 and v27:
            continue
        v30 = -9964 * v26 - 15916
        v31 = v26 * (0x9F248A1331FF3FBE - (delta + (state ^ 0xE8BF2377D486B95C)))
        v33 = -9964 * v26 - v30 * v17
        base = delta + (state ^ 0xE8BF2377D486B95C) + v31
        middle = base + (0xD3D9E3101C112203 - (state ^ 0xE8BF2377D486B95C) - v31) * v17
        next_state = (middle + (0xB3C7637919FAA7CE - middle) * v27 + 0x2C261CEFE3FBBE17) & MASK
        target = (delta + 9964 * v26 + v30 * v17 + (v33 + 33636) * v27
                  + (v33 - (v33 + 33636) * v27 + 21660) * v29 + 854154) & MASK
        actual.add((next_state, target))
    expected = {(int(item["next_state"], 16), int(item["target"], 16)) for item in row["transitions"]}
    assert actual == expected, (state_hex, actual, expected)
    print(state_hex, len(actual), "paired exits verified")
