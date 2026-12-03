# Handler `0x11A28C`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write at `0x11AC18` and terminal `BR X0`. Four known odd literal states enter it. Comparisons with `0x9F43D358C35EC8F9`, `0xB4D56335A80808D7`, and `0x644457CEA9B9EF17` fix the state-bit selectors `v49`, `v12`, and `v32` for each input. The tail's `v45=v38|v32`, `v51=v25|v12`, `v81=v12`, and `v104=v25` correlations were preserved. `v44`, `v26`, and `v25` are bounded Boolean predicates. Parsing both terminal expressions and enumerating these predicates gives the following conservative pairs:

| Literal input | Conservative next-state / target pairs | Six-seed observation |
| --- | --- | --- |
| `0xB3016BE517944FEB` | `0x0FCDD9C80834B0EC` / `0xD1070`; or `0x8C27D5727AB1D23B` / `0xCD190` | First pair |
| `0xED6958245F655489` | `0x75D54` / `0xC833C` or `0xD3634` | `0xD3634` |
| `0x8CCF81BD1FE6FF7F` | `0x74158` / `0xD2D78` | Same |
| `0x5555F091B6DAC93D` | `0x35EA0` / `0xD66C4`; or `0x94E4296284A4D207` / `0xCBE84` | First pair |

`0xC833C` is the restore-for-call continuation; the other addresses were checked in IDA's static image. Unsampled alternatives are allowed by the Boolean abstraction, not proven Android-runtime paths. Other register/context effects remain unresolved. Evidence: `reports/libeac-proof-11a28c-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the graph.
