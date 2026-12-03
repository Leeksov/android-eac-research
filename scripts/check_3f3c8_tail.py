"""Independent modulo-2**64 check of parsed 0x3F3C8 paired exit sets."""

import itertools
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
CASES = json.loads((BASE / "scripts/proof_3f3c8_pairs.json").read_text())["cases"]
MASK = (1 << 64) - 1

for state_hex, row in CASES.items():
    state = int(state_hex, 16)
    delta = -0xB62
    v30 = int(state > 0x677486C8480D6D71)
    v33 = v30 * (state & 1)
    v32 = int(state > 0x9772DB86390815C3) * (state & 1)
    v40 = int(state > 0xDB708865ABB976C7) * (state & 1)
    actual = set()
    for v34, v28, v41 in itertools.product((0, 1), repeat=3):
        if (not v30 and v34) or (not v32 and v28) or (not v40 and v41):
            continue
        v29 = state ^ 0x9350E474A2ABCB23
        v42 = -63428 * v33 + 9364
        v43 = -63428 * v33 - v34 * v42
        v37 = (v34 | v33) * (delta - v29 + (state ^ 0xD419A77656610A69) + 0x4424E0AD219EFDE6)
        v44 = (delta - v29 - v37 - 0x75F6E88EEA4DAEBE) * v32
        v45 = (v43 + 30168) * v32
        v47 = v43 - v45
        base = v29 + v37 + v44
        v48 = (base + (0x9C6370E928AC07BB - base) * v28
               + (delta - v29 + (state ^ 0x6F1BD2035DF1A51E) - v37 - v44
                  - (0x9C6370E928AC07BB - base) * v28 - 0x6893E919ED36C5F) * v40)
        next_state = (v48 + (0xBDA5110D0A053059 - v48) * v41 + 0x75F6E88EEA5A8C70) & MASK
        target = (delta + 63428 * v33 + v34 * v42 + v45 + (v47 + 5812) * v28
                  + (v47 - (v47 + 5812) * v28 + 58964) * v40
                  + (v47 - (v47 + 5812) * v28
                     - (v47 - (v47 + 5812) * v28 + 58964) * v40 + 63864) * v41 + 822942) & MASK
        actual.add((next_state, target))
    expected = {(int(item["next_state"], 16), int(item["target"], 16)) for item in row["transitions"]}
    assert actual == expected, (state_hex, actual, expected)
    print(state_hex, len(actual), "paired exits verified")
