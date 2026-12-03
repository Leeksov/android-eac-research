# `libeac.so`: target sets for handler `0x2C397C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three exact state-setting predecessors enter this handler. Its indirect exit is at `0x2C45F0`. The Hex-Rays exit expression was parsed to 64-bit Z3; eleven single-assignment locals were inlined in dependency order. Thresholds on the fixed odd input literals force `v137`, `v138`, `v74`, `v77`, and `v72` where indicated. The remaining `v95`, `v83`, `v72`, `v138`, and `v77` values are treated as Boolean, as supported by their IDA assignments.

Exhaustive enumeration of the remaining Boolean combinations gives conservative target sets:

| Input state | Possible target addresses | Sampled target |
| --- | --- | --- |
| `0xC1133B99B5482449` | `0xD3B38`, `0xD8290` | `0xD3B38` |
| `0x0B423158CC3FB41B` | `0xD3634`, `0xD38A8`, `0xD76F8` | `0xD38A8` |
| `0x3C329446B2F03BE7` | `0xC833C`, `0xD3634`, `0xD6D30` | `0xD6D30` |

All listed addresses are code in IDA. The second literal's leading zero nibble is material to the threshold comparisons. The two synthetic-context samples per input agree with the sets.

**Next-state values are not proven.** In some selector combinations, the write to `context+0x310` still depends on another context slot (`+0x120`), so the target proof must not be presented as a complete paired transition. Reachability of alternative targets and other memory/register effects also remain unresolved.
