# Handler `0xFD288`: paired exits for both literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through the state write `0xFDE7C: STR X8,[X20,#0x310]` and terminal `0xFDE88: BR X0`. The observed literal inputs are `0x257B13642B8A6AC9` and `0xFD12AADD24B941A7`. The target and next-state expressions at the end were parsed into 64-bit bitvector arithmetic.

The state comparisons in the pseudocode fix `v76`, `v134`, and `v195` to zero for the lower input and one for the higher input. The lower state also forces `v189`, `v135`, `v151`, `v153`, and `v144` to zero. For the higher state, `v189`, `v135`, `v136`, `v190`, and `v151` remain Boolean; the proof preserves `v144 = v189 & v136` and `v153 = v135 && v190`. Exhaustive enumeration gives these conservative pairs:

| Literal input | Next state | Exit target | Six-seed observation |
| --- | --- | --- | --- |
| `0x257B13642B8A6AC9` | `0xF9352402B8CF3CFB` | `0xD1C54` | Yes |
| `0xFD12AADD24B941A7` | `0x434C94AB251826B1` | `0xD41FC` or `0xD514C` | No |
| `0xFD12AADD24B941A7` | `0xF9352402B8CF3CFB` | `0xD41FC` or `0xD514C` | `0xD41FC` |

All three targets are `ADR X17; B 0xC800C` restore-context gateways in the exact IDA image. The Boolean abstraction can include unreachable combinations. Other context writes and Android runtime reachability are not established. Evidence: `outputs/libeac-proof-fd288-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the state-transition graph.
