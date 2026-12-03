# `libeac.so`: paired exits for handler `0x607B8`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The one exact state-setting predecessor enters with `ctx[0x310]=0xEFE732BA2E70B991`. This odd state exceeds `0x9DCEE8B8FD0CCF9B`, so the Hex-Rays assignments at `0x6093C` and `0x60970` force `v8=v10=1`. The remaining `v18` at `0x609F0` is Boolean. Parsing the exit and next-state expressions into 64-bit Z3 and enumerating `v18∈{0,1}` gives:

| `v18` | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| 0 | `0x96644` | `0xC89D4` | Yes |
| 1 | `0xEABDD803E76CEE3B` | `0xC999C` | No |

The cancellation in `v21 = v19 + (delta + (state ^ 0x5EFBB6233524DBFD) - v19 + 0x4EE37B66E4B50F3A) * v10` removes the context-derived `v19` when `v10=1`. These are conservative paired alternatives: reachability of `v18=1` has not been established. The block performs many other context/memory operations, which are not covered by this exit proof.

IDA decodes `0xC89D4` as a restore-for-call gateway. It initially classified `0xC999C` as part of a data item; its four image bytes decode as `B 0xF3880`, and this instruction was defined through IDA MCP. The result and proof configuration are in `reports/libeac-proof-607b8-pairs.json` and `reports/libeac-proof-607b8-config.json`.
