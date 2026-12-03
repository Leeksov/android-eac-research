# `libeac.so`: paired transitions for handler `0x1730C8`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

One exact state-setting predecessor enters this handler with literal `0xCFBA579EC5A28453`. The handler writes `context+0x310` at `0x173DA0` and exits with `BR X0` at `0x173DDC`. The odd input literal exceeds `0xC4990AB50402384D`, so the decompiled selector `v30` is fixed at `1`.

The exit and next-state expressions were parsed into 64-bit Z3. Seven uniquely assigned locals were inlined for the exit and one for the next state. IDA shows that `v140` is Boolean and that the repeated predicate in `v141` is the same one, giving `v141=-43100*v140`; preserving this relation is necessary for sound cancellation. The remaining `v163`, `v74`, and `v87` are bounded to one bit by their assignments.

Exhaustive enumeration of the four remaining Boolean selectors gives the conservative *paired* set:

| Next state | Target | Observation |
| --- | --- | --- |
| `0x494BCFD4F9A5C08B` | `0xD3818` | Seen in one synthetic-context run. |
| `0x494BCFD4F9A5C08B` | `0xD6150` | Seen in one synthetic-context run. |
| `0x828B62C137B36C8D` | `0xD3818` | Not observed. |

IDA confirms code at both target addresses. The third pair is retained as a possible branch under the stated constraints; its runtime reachability and the handler's other memory/register effects remain unresolved.
