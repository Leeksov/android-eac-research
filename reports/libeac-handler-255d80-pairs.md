# `libeac.so`: paired exits for handler `0x255D80`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The one exact predecessor sets state `0xDB56A25795673A87`, which is odd and exceeds `0x59CC88152278743D`. Hex-Rays therefore fixes `v14=1` and `v6&v14=1`. `v22` is Boolean because it ANDs two Boolean equality conditions. Substituting these into the parsed target and state-write expressions gives the conservative paired set:

| `v22` | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| 0 | `0x94E24` | `0xD8208` | Yes |
| 1 | `0x407C125813E67D63` | `0xCA418` | No |

The context-derived `v25` cancels from `v26` when `v6&v14=1`; the next-state expression then selects the constant at `v22=1`. IDA decodes `0xD8208` as a restore-for-call gateway and `0xCA418` as `B 0x10F7C0`. Reachability of `v22=1` and the block's other memory/context effects remain open.

Audit files: `reports/libeac-proof-255d80-pair.json`, `reports/libeac-proof-255d80-config.json`, and `reports/libeac-handler-255d80-hexrays.c`.
