# `libeac.so`: paired transitions for handler `0x3C330`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler. It writes `context+0x310` at `0x3D04C` and exits with `BR X0` at `0x3D06C`. Both literals are odd and above `0x2C79BF48F4FA0E19`, forcing `v109=1`. The first is below `0xAA4A2ACE313C0D2B`, forcing `v104=v108=v141=0`; the second is above it, fixing `v141=1` while `v104` and `v108` remain Boolean.

The exit and next-state expressions were parsed into 64-bit Z3. Nine unique assignments were inlined for the exit and eight for the next state. Exhaustive enumeration of the remaining Boolean selectors gives these conservative *paired* sets:

| Input state | Possible `(next state, target)` pairs |
| --- | --- |
| `0xA50D2C6551BB19A3` | `(0x62BA3F6190D5E932, 0xCEE54)`; `(0x68A4BFA26FD15D2A, 0xCEE54)`; `(0xEFCC20BC35905573, 0xCEE54)`; `(0xEFCC20BC35905573, 0xD10D4)` |
| `0xB01DDA3A495D3F15` | `(0x4DEC8, 0xD8378)`; `(0x744B28FAC687227D, 0xCE550)`; `(0xBF9B29DBAFBA4383, 0xD10D4)` |

The two synthetic-context samples selected `(0x68A4BFA26FD15D2A,0xCEE54)` for the first input and the first two pairs for the second input. Every sampled pair is in the proven set. IDA confirms code at all four target addresses; `0xD10D4` branches to another protected block at `0x1EBC90`.

The other pairs are conservative possibilities, not proven reachable from real predecessors. Memory/register effects and runtime policy remain unresolved.
