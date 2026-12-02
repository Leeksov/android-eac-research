# `libeac.so`: paired exits for handler `0x27FF04`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact predecessor states lie on opposite sides of the comparison at `0x280220`: `v35 = (state > 0x4B260073E940DDC3)` and `v36 = state & v35`. The lower state forces `v36=v38=0`; the higher odd state forces `v36=1`. `v27` and `v38` are Boolean. Inlining the unique `v39` assignment and exhaustively enumerating those selectors in the parsed 64-bit exit/state expressions gives:

| Input state | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| `0x1963AAFD32A8424F` | `0x6E340` | `0xCC87C` | Yes |
| `0x1963AAFD32A8424F` | `0xAD94DC9CB8C1B329` | `0xD12EC` | No |
| `0xE7EB0012B3515C07` | `0x49B05297C753328B` | `0xCAF64` | Yes |
| `0xE7EB0012B3515C07` | `0x85D58132A9E2C32F` | `0xD6B28` | No |

For the high state, `v27` cancels from the final paired result; `v38` selects its two alternatives. The unsampled alternatives are conservative and not proven reachable. IDA decodes three target addresses as code. It initially classified `0xD12EC` as data; its bytes decode as `B 0x1EE990`, and that instruction was defined through IDA MCP. Other context/memory effects remain open.

Audit files: `outputs/libeac-proof-27ff04-pairs.json`, `outputs/libeac-proof-27ff04-config.json`, and `outputs/libeac-handler-27ff04-hexrays.c`.
