# `libeac.so`: divergent handler `0x1D9BC4..0x1DA22C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three exact state-setting predecessors enter this handler. It writes `context+0x310` at `0x1DA224` and exits with `BR X0` at `0x1DA22C`. The exit expression is a nested selector ladder: `v44` takes priority, then `v38`, then `v39`; the same selectors control the next-state expression. Comparisons with `0x870458FED501EC7B` and `0xC2468380681ED19F` force several selectors for each input literal.

Z3 proves these conservative *paired* transition sets under `context+0x8=-0xB62`:

| Input state | Possible `(next state, target)` pairs |
| --- | --- |
| `0xF4F9C0CEEE5A9AEB` | `(0x4D91C, 0xD3804)` |
| `0x89236C6991FBF40B` | `(0x4E760, 0xD2808)`; `(0x4E760, 0xD6E20)`; `(0x6B120, 0xCF39C)` |
| `0x3F33F16307A3914D` | `(0x4C7F8, 0xCC6CC)`; `(0x4C7F8, 0xCECCC)` |

Z3 returned `unsat` for any pair outside each row's set. The two synthetic-context samples selected the sole pair in row one, the first and third listed pairs in row two, and the second listed pair in row three. IDA confirms code at all six target addresses. Reachability of the other alternatives and the handler's memory/register effects remain unresolved.
