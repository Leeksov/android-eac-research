# `libeac.so`: target set for handler `0x12D450`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

One exact state-setting predecessor enters this handler with literal `0xC64A53D8DC24A11D`. The indirect exit is at `0x12E160`. IDA shows `v4=context+0x310`, `v9=(v4>0x75ED50D5C475ED19)`, and `v186=v9 & v4`; the odd input literal forces `v186=1`.

The Hex-Rays exit expression was parsed into 64-bit Z3, with eight uniquely assigned locals inlined. The remaining `v107`, `v67`, `v194`, and `v84` are Boolean by their IDA assignments. Exhaustive enumeration of their 16 combinations yields the conservative target set:

| Input state | Possible targets | Sampled targets |
| --- | --- | --- |
| `0xC64A53D8DC24A11D` | `0xC833C`, `0xCCAB8`, `0xD7F00` | `0xCCAB8`, `0xD7F00` |

All three target addresses are code in IDA. The sampled targets lie within the set. Reachability of `0xC833C`, the next-state write, and other memory/register effects are **not** proven; this is a target-only result.
