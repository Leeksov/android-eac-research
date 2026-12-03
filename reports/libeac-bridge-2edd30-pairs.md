# Bridge `0x2EDD30`: paired exits including a self-loop

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x2EDD30..0x2EF1D0`; it writes the context state at `0x2EF194: STR X9,[X26,#0x310]` and exits with `BR X0` at `0x2EF1CC`. A replay of 6,822 synthetic paths paired **all 484 writes** at this site with entries to the function. Every paired entry and the state immediately before its write was `0x5B78AD7E770A9A3D`. Six additional function entries stopped at the instruction bound before reaching this write; there were no writes without a matched entry.

This odd input state is below `0xAC5B6FFA68981561`, forcing Hex-Rays selectors `v62=v63=v180=0`. The remaining `v169`, `v92`, `v233`, and `v99` are Boolean. The repeated equality used in `v171` is the same conjunction assigned to `v169`, so the proof preserves that correlation. Parsing and simplifying the 64-bit state and target expressions gives five conservative pairs:

| Next state | Exit target | IDA classification | Synthetic observation |
| --- | --- | --- | --- |
| `0xB4B60` | `0xCEA88` | Restore-for-call gateway | No |
| `0xB4B60` | `0xCEC8C` | Restore-for-call gateway | No |
| `0x5B78AD7E770A9A3D` | `0xD82C4` | `B 0x2EDD30` (self-loop) | Yes: 438 writes |
| `0xB43C1DAD67639E65` | `0xCE8CC` | `B 0x194D00` | Yes: 46 changed-input links |
| `0xE1B8B11E227174BD` | `0xD7C64` | `B 0x2D7D94` | No |

Standalone six-seed calls with this state selected only the self-loop; continuous-context traces also selected the exit to `0x194D00` after earlier loop iterations. This difference is consistent with other saved-context fields affecting the Boolean selectors. `0xCE8CC` and `0xD7C64` were restored from IDA data items as the listed branches.

These are conservative paired alternatives for one observed bridge-entry state. They do not prove which alternatives are reachable in the Android app or simplify the bridge's other context effects. Audit files: `reports/libeac-proof-bridge-2edd30-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples, and `reports/libeac-bridge-entry-state-audit.json`.
