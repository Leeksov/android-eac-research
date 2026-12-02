# Handler `0x264200`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write at `0x264754` and terminal `BR X0`. Four known odd literal inputs enter it. Comparisons with `0x2EA1FD5ED2CB919D`, `0x8301F3E356CFC9A7`, and `0xD0217D4C0C58CEA7` fix the tail selectors `v51`, `v50`, and `v12` for each input. Only the highest input leaves the Boolean hash predicate `v30` unresolved. With `ctx+0x8=-0xB62`, exact arithmetic gives these conservative paired sets:

| Literal input | Next state | Exit target |
| --- | --- | --- |
| `0x216C2BC13086EC43` | `0xA11EC3152CB306D4` | `0xCF6B8` |
| `0x4383E8DAE5D9F4DF` | `0xFFFFFFFFFFFFFE70` | `0xC833C` |
| `0xF1E689A9E9646B87` | `0x6046C` or `0x6CAE50B670FEC1FB` | `0xCC40C` or `0xCFDEC`, respectively |
| `0xAB9FBADBCFAFC513` | `0xD2C78` | `0xCB094` |

All six-seed synthetic outcomes are inside these sets. `0xC833C` is the restore-for-call continuation; the other targets are code or `ADR X17` gateways in IDA's static image. The unsampled high-state alternative is permitted by the Boolean abstraction, not proven reachable from Android. Other context effects remain open. Evidence: `outputs/libeac-proof-264200-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the graph.
