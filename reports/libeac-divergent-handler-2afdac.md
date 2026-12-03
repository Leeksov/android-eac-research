# `libeac.so`: paired transitions for handler `0x2AFDAC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler. It writes `context+0x310` at `0x2B0DC8` and exits with `BR X0` at `0x2B0E00`. The Hex-Rays exit and next-state expressions were parsed into 64-bit Z3. Five unique assignments were inlined for the exit and two for the next state. IDA shows `v184` is a one-bit extraction and `v180` a Boolean comparison. The input literals' comparisons with `0x3174FAE10360E025` and `0x66F93D2735E3B9FD` force the other relevant selectors.

Exhaustive enumeration gives these conservative *paired* transitions:

| Input state | Possible `(next state, target)` pairs |
| --- | --- |
| `0xFDD9D864F31B2E03` | `(0x4EF9CF490A9F6DF7, 0xCA968)` |
| `0x1B895269BDD827CF` | `(0xB4A80, 0xCB4D0)`; `(0xB4A80, 0xD29E8)`; `(0xE7BF3B6A8FF855CD, 0xCB4D0)`; `(0xE7BF3B6A8FF855CD, 0xD548C)` |

The two synthetic-context samples for the second input selected `(0xB4A80,0xD29E8)` and `(0xE7BF3B6A8FF855CD,0xD548C)`; both are in the proven set. IDA confirms code at all four target addresses. Reachability of the alternative pairs and the handler's other memory/register effects remain unresolved.
