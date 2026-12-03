# `libeac.so`: target sets for handler `0x16CED4`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three exact state-setting predecessors enter this handler. Its indirect exit is at `0x16DC94`. An executed `MOVK` at `0x16D134` was recovered from an IDA data item before using the full Hex-Rays expression. The exit was translated to 64-bit Z3; eight uniquely assigned locals were inlined. The three odd input literals and comparisons with `0x67BFFAC17A8FFD33` and `0xA819AA98BE84A6CF` force the principal selectors. Remaining `v101`, `v104`, `v110`, `v145`, and `v151` are treated as Boolean according to their IDA assignments.

Exhaustive enumeration under these constraints gives conservative target sets:

| Input state | Possible targets | Sampled target |
| --- | --- | --- |
| `0xBDCB1E3C4BB60089` | `0xD0660`, `0xD3F08`, `0xD8290` | `0xD3F08` |
| `0x6540126163A266CD` | `0xD16D4`, `0xD2D78`, `0xD3634` | `0xD16D4` |
| `0x8C27D5727AB1D23B` | `0xCA8C4`, `0xD3634` | `0xD3634` |

The sampled addresses lie within the sets. IDA marks the sampled targets as code. The unsampled `0xCA8C4` remains undefined in IDA; its bytes decode as `B 0x11A28C`, so it is kept as a candidate without reclassification.

The next-state write at `0x16DC8C`, reachability of the alternative targets, and other memory/register effects are **not** proven. This is a target-only result.
