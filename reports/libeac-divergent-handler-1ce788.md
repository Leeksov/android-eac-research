# `libeac.so`: parsed transitions for handler `0x1CE788..0x1CEECC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Four exact state-setting predecessors enter this handler. Its indirect exit and the write to `context+0x310` were parsed from Hex-Rays expressions into 64-bit Z3 expressions. The assignments for `v53`, `v54`, `v56`, `v62` (exit) and `v55`, `v57`, `v60`, `v61`, `v63` (next state) were inlined. IDA shows that the remaining selectors `v27`, `v37`, `v40`, and `v52` are Boolean. Comparisons with `0x75729491FFC6C34F`, `0xDC19B78521A198FF`, and `0xF1A9FD295064BF29` force them or leave them unknown for each fixed input literal.

Exhaustively evaluating the remaining Boolean combinations gives these conservative *paired* sets:

| Input state | Possible `(next state, target)` pairs |
| --- | --- |
| `0x9848067847FF1FB3` | `(0xFFFFFFFFFFFFFFC0, 0xC833C)` |
| `0xF0953EAB86C3CF5F` | `(0xCA448, 0xCF0E4)`; `(0xF3D2698F949A5619, 0xCBA2C)` |
| `0xF29F811CA2763763` | `(0x4D2AC, 0xD439C)`; `(0x4D2AC, 0xD4580)`; `(0x4F6BC, 0xCA780)` |
| `0x50862954812B471F` | `(0x38C9E2E33D53C814, 0xC833C)`; `(0x38C9E2E33D53C814, 0xCB1A8)` |

The two synthetic-context samples per input agree with these sets. For `0xF29F811CA2763763`, they selected two distinct pairs. This is an exhaustive proof **under the stated Boolean and threshold constraints**, not proof that every listed pair is reachable from a real predecessor.

IDA marks the sampled targets as code. The unsampled alternative `0xCBA2C` remains undefined in IDA; its bytes decode as `B 0x13F9A8`, so it is retained as a candidate without reclassification. Other memory/register effects and runtime policy remain unresolved.
