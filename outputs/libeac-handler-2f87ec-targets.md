# `libeac.so`: target sets for handler `0x2F87EC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three exact state-setting predecessors enter this handler. Its indirect exit is at `0x2F94D4`. The Hex-Rays exit expression was parsed into 64-bit Z3, with four uniquely assigned locals inlined. The odd input literals and comparisons with `0x2C65A24B15E91BD5` and `0xD185995BAEEA24E7` fix `v52` and `v99` per state and force `v105=0` for the two lower literals. Remaining `v50`, `v92`, `v105`, and `v165` are Boolean by their IDA assignments.

Exhaustive enumeration under these constraints gives conservative target sets:

| Input state | Possible targets | Sampled targets |
| --- | --- | --- |
| `0x061C41A8170E0F9F` | `0xD1E28`, `0xD548C`, `0xD5B48` | `0xD548C` |
| `0xF95F30C08C80A2A5` | `0xCFE5C`, `0xD1830` | `0xD1830` |
| `0x6C2D88C007CAFFB1` | `0xCA40C`, `0xD5B48`, `0xD8528` | `0xCA40C`, `0xD8528` |

The sampled addresses lie within the sets; IDA confirms code at all listed targets. The first literal's leading zero nibble is material to the threshold comparisons.

The next-state write at `0x2F94CC` is **not** fully proven. Some selector combinations retain a dependency on `v148`, which includes values read from the context. Reachability of alternative targets and other memory/register effects also remain unresolved.
