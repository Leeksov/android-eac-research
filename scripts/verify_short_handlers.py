"""Differential checks for two IDA-derived short-block formulas.

This verifies the transcription against bounded offline execution. IDA's
complete instruction sequences are the evidence for the universal formulas.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from devirt_probe import run


ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
CASES = 128
checks = []

for seed in range(CASES):
    original = random.Random(seed).randbytes(0x340)
    old_x0 = int.from_bytes(original[0x1D8:0x1E0], "little")
    for start, stop, state, target, next_state in (
        (0x1CCC70, 0x1CCC88, 0x5D88CFC62DBE3F79, 0xD77BC, 0x4AF58),
        (0x4F1FC, 0x4F23C, 0xF548EA0AE909186B, 0xD0328, 0x52868),
    ):
        registers = {}
        actual_target, _, pc, mapped, error = run(seed, block_start=start, stop=stop, context_state=state, registers=registers)
        assert error is None and pc == stop and not mapped, (hex(start), seed, pc, mapped, error)
        assert actual_target == target and registers["ctx_state"] == next_state
        if start == 0x1CCC70:
            assert registers["ctx_x0"] == old_x0
            assert registers["ctx_x8"] == int.from_bytes(original[0x2D0:0x2D8], "little")
        else:
            summed = (old_x0 + 0x1A78) & MASK
            carry = int(((summed >> 3) & 0x3FFFFFFFF) < 0x34F)
            expected_x0 = ((summed & 0x1FFFFFFFFF) | (((old_x0 >> 37) + carry) << 37)) & MASK
            assert registers["ctx_x0"] == expected_x0
            assert registers["ctx_x8"] == 0x1A78
    checks.append(seed)

out = {
    "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
    "scope": "128 bounded offline synthetic contexts per block; differential transcription check, not runtime reachability proof",
    "handlers": ["0x1ccc70", "0x4f1fc"],
    "seeds_checked": len(checks),
    "assertions": ["computed target", "next state", "saved X0", "saved X8", "no extra mapped pages"],
    "status": "passed",
}
(ROOT / "reports/libeac-short-handlers-verification.json").write_text(json.dumps(out, indent=2))
print(out)
