"""Independent 64-bit arithmetic check of the 0x3A57C exit proof."""

import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
CASES = json.loads((BASE / "scripts/proof_3a57c_pairs.json").read_text())["cases"]
MASK = (1 << 64) - 1

for state_hex, row in CASES.items():
    state = int(state_hex, 16)
    v11 = int(state > 0x7750D5AF3F92B5FB and bool(state & 1))
    v39 = int(state > 0xA7D60FAB32E72D0F and bool(state & 1))
    v42 = int(state > 0xCAF18AD802E178F5 and bool(state & 1))
    actual = set()
    for v35 in ((0, 1) if state > 0x7750D5AF3F92B5FB else (0,)):
        v37 = v11 * ((state ^ 0x71AC2964D2140FB9) - (state ^ 0x22323F1940128595) + 0x3F97B8E8133EA254)
        v44 = (state ^ 0x22323F1940128595) + v37 - 0xB62
        v45 = v35 * (0x93E901F1A7392C75 - v44)
        v48 = ((state ^ 0x79DFA346794C33DC) - ((state ^ 0x22323F1940128595) + v37)
               - v45 + 0x73B9865874E3A3BF) * v39
        v47 = 42412 * v11 - 40756
        v49 = 42412 * v11 - v35 * v47
        next_state = (-0xB62 + (state ^ 0x22323F1940128595) + v37 + v45 + v48
                      + ((state ^ 0x978BFB12E1931CF2) - v44 - v45 - v48 - 0x30E4606749EDAB0B) * v42
                      - 0x4AC80E97D9CCAF8C) & MASK
        target = (-0xB62 - 42412 * v11 + v35 * v47 + (v49 - 3848) * v39
                  + (v49 - (v49 - 3848) * v39 - 55592) * v42 + 878534) & MASK
        actual.add((next_state, target))
    expected = {(int(item["next_state"], 16), int(item["target"], 16)) for item in row["transitions"]}
    assert actual == expected, (state_hex, actual, expected)
    print(state_hex, len(actual), "paired exits verified")
