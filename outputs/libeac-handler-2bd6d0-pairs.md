# `libeac.so`: paired exits for handler `0x2BD6D0`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler. Hex-Rays gives `v28 = (state > 0x4B9676B3C4CB75E5)`, `v32 = state & v28`, `v33 = v28 && opaque_condition`, and `v36 = v33 | v32`. The high state is odd and above the threshold, forcing `v36=1`. The low state is below it, forcing `v36=0`. `v35` is a Boolean equality conjunction. Parsing the exit and next-state expressions into 64-bit Z3 and enumerating `v35∈{0,1}` gives:

| Input state | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| `0xC5BDA4ECB52EC121` | `0xFFFFFFFFFFFFFFB0` | `0xC833C` | Yes |
| `0x23CEB95AD8CD40B5` | `0x6B100` | `0xCCBDC` | Yes |
| `0x23CEB95AD8CD40B5` | `0x3038B7270FB73E49` | `0xD2FC4` | No |

The high-state result is independent of `v35`; the low-state alternative with `v35=1` is conservative and not proven reachable. Other context/memory effects remain open. IDA decodes `0xC833C` as context restoration and `0xCCBDC` as a restore-for-call gateway. It initially classified `0xD2FC4` as data; its instruction bytes decode as `B 0x22F4D8`, and the instruction was defined through IDA MCP.

The parsed result, proof configuration, and IDA pseudocode are retained as `outputs/libeac-proof-2bd6d0-pairs.json`, `outputs/libeac-proof-2bd6d0-config.json`, and `outputs/libeac-handler-2bd6d0-hexrays.c`.
