# `libeac.so`: paired exits for handler `0x20309C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three odd literal states enter this handler. Hex-Rays compares state against `0xBAB181339E4B9E8B` (`v17`) and `0xB288F35A608A15BF` (`v32`). It assigns `v24=state&v17`, `v27=v21&v26` (Boolean), `v31=v27|v24`, and `v35=v30&v34|(state&v32)`. The state thresholds fix these selectors except `v27` for the middle input. Parsing the exit and next-state expressions into 64-bit Z3 gives:

| Input state | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| `0xB8AE0E2927315659` | `0xFFFFFFFFFFFFFF30` | `0xC833C` | Yes |
| `0xC6806E3214A918FB` | `0xB4A60` | `0xCA48C` | Yes |
| `0xC6806E3214A918FB` | `0xB4A60` | `0xCEBE0` | No |
| `0xA2B174D89BD94967` | `0x49D2C` | `0xCEBE0` | Yes |

The middle input's next state is fixed despite the unresolved Boolean target selector. IDA decodes `0xCA48C` and `0xCEBE0` as restore-for-call gateways and `0xC833C` as context restoration. The unsampled alternative is conservative, not proven reachable. Other context/memory effects remain open.

Audit files: `reports/libeac-proof-20309c-pairs.json`, `reports/libeac-proof-20309c-config.json`, and `reports/libeac-handler-20309c-hexrays.c`.
